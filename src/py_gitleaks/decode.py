"""Bounded base64 and URL percent-decoding pass for encoded secret detection."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import unquote

from py_gitleaks.types import DecodeKind

# Avoid O(N) lookbehind at every character; enforce boundary checks only on matched runs.
_BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{24,4096}={0,2}", re.ASCII)
_B64_BOUNDARY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-="
)
_B64_LEAD_CHARS = _B64_BOUNDARY_CHARS - {"="}
_PERCENT_TOKEN_RE = re.compile(r"""[^\s"'`%]*%[0-9A-Fa-f]{2}[^\s"'`]*""", re.ASCII)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$", re.ASCII)
_HAS_UPPER_RE = re.compile(r"[A-Z]", re.ASCII)
_HAS_LOWER_RE = re.compile(r"[a-z]", re.ASCII)
_PRINTABLE_BYTES = bytes(range(32, 127)) + b"\t\n\r"


@dataclass(frozen=True, slots=True)
class DecodedSegment:
    """Decoded text segment with exact character span in the original input."""

    kind: DecodeKind
    decoded: str
    orig_start: int
    orig_end: int


def _is_mostly_printable_utf8(data: bytes) -> bool:
    n = len(data)
    if n < 8 or b"\x00" in data:
        return False
    non_printable = len(data.translate(None, _PRINTABLE_BYTES))
    return (n - non_printable) / n >= 0.92


def _try_decode_base64(token: str) -> str | None:
    if _HEX_ONLY_RE.match(token):
        return None
    if not _HAS_UPPER_RE.search(token) or not _HAS_LOWER_RE.search(token):
        return None
    std = token.replace("-", "+").replace("_", "/")
    mod = len(std) % 4
    if mod == 1:
        return None
    padded = std if mod == 0 else std + ("=" * (4 - mod))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not _is_mostly_printable_utf8(raw):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded.strip()) < 8 or decoded == token:
        return None
    return decoded


def _try_decode_percent(raw: str) -> str | None:
    if "%" not in raw:
        return None
    decoded = unquote(raw)
    if decoded == raw or len(decoded) < 8:
        return None
    return decoded


def extract_decoded_segments(
    text: str,
    *,
    max_segments: int = 64,
) -> list[DecodedSegment]:
    """Extract bounded base64 and percent-decoded segments with original spans."""
    text_len = len(text)
    if text_len < 16 or max_segments <= 0:
        return []
    out: list[DecodedSegment] = []

    for m in _BASE64_RUN_RE.finditer(text):
        if len(out) >= max_segments:
            break
        start, end = m.span()
        if start > 0 and text[start - 1] in _B64_LEAD_CHARS:
            continue
        if end < text_len and text[end] in _B64_BOUNDARY_CHARS:
            continue
        token = m.group(0)
        decoded = _try_decode_base64(token)
        if decoded is not None:
            out.append(
                DecodedSegment(
                    kind="base64",
                    decoded=decoded,
                    orig_start=start,
                    orig_end=end,
                )
            )

    if "%" in text and len(out) < max_segments:
        for m in _PERCENT_TOKEN_RE.finditer(text):
            if len(out) >= max_segments:
                break
            raw = m.group(0)
            if len(raw) > 4096:
                continue
            decoded = _try_decode_percent(raw)
            if decoded is not None:
                out.append(
                    DecodedSegment(
                        kind="percent",
                        decoded=decoded,
                        orig_start=m.start(),
                        orig_end=m.end(),
                    )
                )

    return out
