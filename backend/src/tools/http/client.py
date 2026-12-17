"""Domain-independent synchronous HTTP client with bounded streaming and timeouts."""

from dataclasses import dataclass
from threading import Event
from time import perf_counter
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

DEFAULT_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2 MiB identity-response body cap
DEFAULT_TIMEOUT_SECONDS: float = 30.0
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 10.0


def _sanitize_url_for_error(url: str) -> str:
    """Strip userinfo, query parameters, and fragments before placing a URL in error text."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parts.port}" if parts.port is not None else host
        return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))
    except ValueError:
        return "<invalid-url>"


def _parse_content_length(raw: str | None) -> tuple[int | None, bool]:
    """Parse Content-Length header safely; returns (length_or_none, is_malformed)."""
    if raw is None:
        return None, False
    cleaned = raw.strip()
    if not cleaned:
        return None, True
    try:
        value = int(cleaned)
    except ValueError:
        return None, True
    if value < 0:
        return None, True
    return value, False


def _classify_request_error(exc: httpx.HTTPError) -> str:
    if isinstance(exc, httpx.ConnectTimeout):
        return "connect_timeout"
    if isinstance(exc, httpx.ReadTimeout):
        return "read_timeout"
    if isinstance(exc, httpx.WriteTimeout):
        return "write_timeout"
    if isinstance(exc, httpx.PoolTimeout):
        return "pool_timeout"
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.ReadError)):
        return "connection_interrupted"
    if isinstance(exc, httpx.ConnectError):
        return "connect_error"
    return "transport_error"


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """HTTP response data safe to pass without exposing httpx.Response."""

    status_code: int
    headers: dict[str, str]
    text: str
    json_body: Any | None
    duration_ms: float
    body_complete: bool | None = None
    response_truncated: bool = False
    response_bytes: int | None = None


class HttpClientError(Exception):
    """Raised when an HTTP request fails before a valid bounded response is received."""

    def __init__(
        self,
        message: str,
        *,
        duration_ms: float | None = None,
        category: str | None = None,
    ) -> None:
        super().__init__(message)
        self.duration_ms = duration_ms
        self.category = category


class HttpClient:
    """Perform bounded HTTP requests without target-specific behavior."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        *,
        trust_env: bool = True,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer.")
        self._client = client
        self._trust_env = trust_env
        self._max_response_bytes = max_response_bytes

    @staticmethod
    def _build_timeout(timeout: float | None) -> httpx.Timeout | None:
        if timeout is None:
            return None
        total = float(timeout)
        short = min(total, DEFAULT_CONNECT_TIMEOUT_SECONDS)
        return httpx.Timeout(connect=short, read=total, write=short, pool=short)

    def _consume_stream(
        self,
        response: httpx.Response,
        *,
        method: str,
        safe_url: str,
        started_at: float,
        deadline: float | None,
        max_bytes: int,
        cancel_event: Event | None,
    ) -> HttpResponse:
        declared_length, cl_malformed = _parse_content_length(response.headers.get("content-length"))
        content_encoding = (response.headers.get("content-encoding") or "identity").strip().lower()
        if content_encoding != "identity":
            raise HttpClientError(
                f"Unsupported compressed HTTP response for {method.upper()} {safe_url}.",
                duration_ms=(perf_counter() - started_at) * 1000,
                category="unsupported_content_encoding",
            )
        if declared_length is not None and declared_length > max_bytes:
            duration_ms = (perf_counter() - started_at) * 1000
            raise HttpClientError(
                f"HTTP response exceeded the {max_bytes}-byte size limit for {method.upper()} {safe_url}.",
                duration_ms=duration_ms,
                category="response_too_large",
            )

        raw_buf = bytearray()
        for chunk in response.iter_bytes():
            if cancel_event is not None and cancel_event.is_set():
                duration_ms = (perf_counter() - started_at) * 1000
                raise HttpClientError(
                    f"HTTP request cancelled for {method.upper()} {safe_url}.",
                    duration_ms=duration_ms,
                    category="cancelled",
                )
            if deadline is not None and perf_counter() > deadline:
                duration_ms = (perf_counter() - started_at) * 1000
                raise HttpClientError(
                    f"HTTP request exceeded total deadline for {method.upper()} {safe_url}.",
                    duration_ms=duration_ms,
                    category="deadline_exceeded",
                )
            if not chunk:
                continue
            if len(raw_buf) + len(chunk) > max_bytes:
                duration_ms = (perf_counter() - started_at) * 1000
                raise HttpClientError(
                    f"HTTP response exceeded the {max_bytes}-byte size limit for {method.upper()} {safe_url}.",
                    duration_ms=duration_ms,
                    category="response_too_large",
                )
            raw_buf.extend(chunk)

        raw_bytes = bytes(raw_buf)
        duration_ms = (perf_counter() - started_at) * 1000
        encoding = response.encoding or "utf-8"
        try:
            text = raw_bytes.decode(encoding, errors="replace")
        except LookupError:
            text = raw_bytes.decode("utf-8", errors="replace")

        try:
            json_body_value: Any | None = httpx._compat.json.loads(text) if hasattr(httpx, "_compat") and hasattr(httpx._compat, "json") else None
        except Exception:
            json_body_value = None
        if json_body_value is None and text:
            import json as _json
            try:
                json_body_value = _json.loads(text)
            except ValueError:
                json_body_value = None

        body_complete = True
        if cl_malformed:
            body_complete = False
        elif declared_length is not None:
            body_complete = len(raw_bytes) == declared_length

        return HttpResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            text=text,
            json_body=json_body_value,
            duration_ms=duration_ms,
            body_complete=body_complete,
            response_truncated=False,
            response_bytes=len(raw_bytes),
        )

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        json_body: object | None = None,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
        cancel_event: Event | None = None,
    ) -> HttpResponse:
        """Send one bounded request without following redirects and preserve all HTTP statuses."""

        effective_max_bytes = (
            self._max_response_bytes if max_response_bytes is None else max_response_bytes
        )
        if isinstance(effective_max_bytes, bool) or not isinstance(effective_max_bytes, int) or effective_max_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer.")

        safe_url = _sanitize_url_for_error(url)
        started_at = perf_counter()
        if cancel_event is not None and cancel_event.is_set():
            raise HttpClientError(
                f"HTTP request cancelled before dispatch for {method.upper()} {safe_url}.",
                duration_ms=0.0,
                category="cancelled",
            )

        effective_timeout = self._build_timeout(timeout)
        deadline = (started_at + float(timeout)) if timeout is not None else None
        request_headers = {
            key: value for key, value in (headers or {}).items()
            if key.lower() != "accept-encoding"
        }
        request_headers["Accept-Encoding"] = "identity"
        request_kwargs: dict[str, Any] = {
            "method": method,
            "url": url,
            "headers": request_headers,
            "json": json_body,
        }
        if effective_timeout is not None:
            request_kwargs["timeout"] = effective_timeout

        def _run_on_client(active_client: Any, *, force_no_redirects: bool, default_timeout: httpx.Timeout | None = None) -> HttpResponse:
            if hasattr(active_client, "stream"):
                stream_kwargs = dict(request_kwargs)
                if force_no_redirects:
                    stream_kwargs["follow_redirects"] = False
                if "timeout" not in stream_kwargs and default_timeout is not None:
                    stream_kwargs["timeout"] = default_timeout
                with active_client.stream(**stream_kwargs) as response:
                    return self._consume_stream(
                        response,
                        method=method,
                        safe_url=safe_url,
                        started_at=started_at,
                        deadline=deadline,
                        max_bytes=effective_max_bytes,
                        cancel_event=cancel_event,
                    )
            # Compatibility path for minimal test doubles implementing only .request()
            compat_kwargs = dict(request_kwargs)
            if timeout is not None:
                compat_kwargs["timeout"] = timeout
            response = active_client.request(**compat_kwargs)
            if (response.headers.get("content-encoding") or "identity").strip().lower() != "identity":
                raise HttpClientError(
                    f"Unsupported compressed HTTP response for {method.upper()} {safe_url}.",
                    duration_ms=(perf_counter() - started_at) * 1000,
                    category="unsupported_content_encoding",
                )
            raw_content = response.content
            if len(raw_content) > effective_max_bytes:
                duration_ms = (perf_counter() - started_at) * 1000
                raise HttpClientError(
                    f"HTTP response exceeded the {effective_max_bytes}-byte size limit for {method.upper()} {safe_url}.",
                    duration_ms=duration_ms,
                    category="response_too_large",
                )
            duration_ms = (perf_counter() - started_at) * 1000
            try:
                json_body_value: Any | None = response.json()
            except ValueError:
                json_body_value = None
            declared_length, cl_malformed = _parse_content_length(response.headers.get("content-length"))
            body_complete = False if cl_malformed else (
                len(raw_content) == declared_length if declared_length is not None else True
            )
            return HttpResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=response.text,
                json_body=json_body_value,
                duration_ms=duration_ms,
                body_complete=body_complete,
                response_truncated=False,
                response_bytes=len(raw_content),
            )

        try:
            if self._client is not None:
                return _run_on_client(self._client, force_no_redirects=True)
            default_timeout = effective_timeout or self._build_timeout(DEFAULT_TIMEOUT_SECONDS)
            with httpx.Client(
                trust_env=self._trust_env,
                follow_redirects=False,
            ) as client:
                return _run_on_client(client, force_no_redirects=False, default_timeout=default_timeout)
        except HttpClientError:
            raise
        except httpx.HTTPError as exc:
            duration_ms = (perf_counter() - started_at) * 1000
            category = _classify_request_error(exc)
            verb = "timed out" if category in {"connect_timeout", "read_timeout", "deadline_exceeded"} else "failed"
            raise HttpClientError(
                f"HTTP request {verb} ({category}) for {method.upper()} {safe_url}: {type(exc).__name__}",
                duration_ms=duration_ms,
                category=category,
            ) from exc
