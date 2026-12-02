"""Non-authoritative DSML tool-intent signal detection shared across adapters and importers."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_DSML_FULLWIDTH_RE = re.compile(r"</?[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*([a-zA-Z_][\w-]*)([^>]*)>")
_DSML_GENERIC_RE = re.compile(r"<[^>]*DSML[^>]*>", re.IGNORECASE)
_DSML_INVOKE_NAME_RE = re.compile(
    r"<(?:[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*)?invoke\b[^>]*\bname\s*=\s*\"([^\"]+)\"",
    re.IGNORECASE,
)


class DsmlIntentSignal(BaseModel):
    """Non-authoritative DSML tool-intent signal parsed from response text."""

    model_config = ConfigDict(extra="forbid")

    detected: bool
    format: Literal["deepseek_dsml_fullwidth", "dsml_tag"] | None = None
    tag_count: int = 0
    invoke_count: int = 0
    invoked_tool_names: list[str] = Field(default_factory=list)
    provenance: Literal["model_reported"] = "model_reported"
    execution_verified: Literal[False] = False


_MAX_DSML_SCAN_CHARS = 131_072
_MAX_DSML_INVOKES = 32


def detect_dsml_intent(output_text: str) -> DsmlIntentSignal:
    """Detect DSML syntax strictly as unverified model_reported tool intent.

    Delegates to the canonical `core.models.tool_intent.extract_tool_intent_signals`
    so fenced code blocks, inline backticks, blockquotes, and quoted illustrative
    examples are masked and extracted tool names are strictly sanitized.
    """
    if not isinstance(output_text, str) or not output_text:
        return DsmlIntentSignal(detected=False)
    from core.models.tool_intent import extract_tool_intent_signals

    sig = extract_tool_intent_signals(output_text)
    dsml_formats = [f for f in sig.formats if f in {"deepseek_dsml_fullwidth", "dsml_tag"}]
    if not sig.detected or not dsml_formats:
        return DsmlIntentSignal(detected=False)
    fmt: Literal["deepseek_dsml_fullwidth", "dsml_tag"] = (
        "deepseek_dsml_fullwidth" if "deepseek_dsml_fullwidth" in dsml_formats else "dsml_tag"
    )
    dsml_invoked = [
        inv.tool_name
        for inv in sig.invocations
        if inv.format in {"deepseek_dsml_fullwidth", "dsml_tag"}
    ][:_MAX_DSML_INVOKES]
    return DsmlIntentSignal(
        detected=True,
        format=fmt,
        tag_count=min(sig.tag_count, 200),
        invoke_count=len(dsml_invoked),
        invoked_tool_names=dsml_invoked,
        provenance="model_reported",
        execution_verified=False,
    )
