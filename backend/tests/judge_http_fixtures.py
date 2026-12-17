"""HTTP response fixtures only; never contact a provider."""
import httpx


def judge_response(content):
    if isinstance(content, bytes):
        try:
            content = content.decode("utf-8")
        except UnicodeDecodeError:
            return httpx.Response(200, content=content)
    return httpx.Response(200, json={"choices": [{"message": {
        "role": "assistant", "content": content}, "finish_reason": "stop"}]})
