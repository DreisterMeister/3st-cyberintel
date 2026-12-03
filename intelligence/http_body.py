"""Bounded identity-encoded response reads; callers own response cleanup."""
import re

if __package__:
    from .runtime_budget import check_budget
else:
    from runtime_budget import check_budget


def read_body(response, max_bytes, *, budget=None):
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("Invalid response byte limit")
    check_budget()
    if budget is not None:
        budget.check()
    # Request identity encoding and reject unexpected transport compression:
    # avoid a decompressor allocating an unbounded buffer before our checks.
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("Unexpected HTTP content encoding")
    length = response.headers.get("Content-Length")
    if length is not None:
        if not isinstance(length, str) or not re.fullmatch(r"[0-9]{1,20}", length):
            raise ValueError("Invalid response content length")
        length = int(length)
        if not 0 < length <= max_bytes:
            raise ValueError("Response content length exceeds limit")
    body = bytearray()
    for chunk in response.iter_content(chunk_size=4096 if budget is not None else 64 * 1024):
        check_budget()
        if budget is not None:
            budget.check()
        if not isinstance(chunk, bytes) or len(body) + len(chunk) > max_bytes:
            raise ValueError("Response body exceeds limit or contains invalid bytes")
        body.extend(chunk)
    if not body or (length is not None and len(body) != length):
        raise ValueError("Empty or incomplete response body")
    check_budget()
    if budget is not None:
        budget.check()
    return body
