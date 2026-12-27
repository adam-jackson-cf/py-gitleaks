"""Linear-size decoding passes matching Gitleaks 8.30.1's codec."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import cast

from py_gitleaks.types import DecodeKind

# Preserve upstream leftmost-match/branch precedence. In particular, percent
# segments start at the first escape and end at the last escape on that line;
# they do not include the surrounding URL/token. Starting at '%' rather than an
# optional arbitrary prefix avoids retrying the whole line at every character.
_ENCODING_RE = re.compile(
    r"(?P<percent>%[0-9A-Fa-f]{2}(?:[^\n]*%[0-9A-Fa-f]{2})?)"
    r"|(?P<unicode>(?:U\+[a-fA-F0-9]{4}(?:[ \t\n\f\r]|$))+"
    r"|(?:\\{1,2}[uU][a-fA-F0-9]{4})+)"
    r"|(?P<hex>[0-9A-Fa-f]{32,})"
    r"|(?P<base64>[\w/+\-]{16,}={0,2})",
    re.ASCII,
)
_B64_SUPERSET_RE = re.compile(r"[\w/+\-]{16,}={0,2}", re.ASCII)
_HEX_PREFIX_RE = re.compile(r"[0-9A-Fa-f]{32,}", re.ASCII)
_ESCAPE_RE = re.compile(r"\\{1,2}[uU]([a-fA-F0-9]{4})", re.ASCII)
_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})", re.ASCII)
_LIKELY_BASE64_RE = re.compile(r"[0-9+/\-_]", re.ASCII)
_DIGIT_RE = re.compile(r"[0-9]", re.ASCII)
_PRINTABLE_BYTES = bytes(range(9, 127))
_PRECEDENCE = {"percent": 4, "unicode": 3, "hex": 2, "base64": 1}


@dataclass(frozen=True, slots=True)
class DecodedSegment:
    """Decoded text and its half-open character span in this pass's input."""

    kind: DecodeKind
    decoded: str
    orig_start: int
    orig_end: int


def _decode_ascii(data: bytes) -> str | None:
    if data.translate(None, _PRINTABLE_BYTES):
        return None
    return data.decode("ascii")


def _try_decode_base64(token: str) -> str | None:
    if _LIKELY_BASE64_RE.search(token) is None:
        return None
    # Go tries StdEncoding (padding required), then RawURLEncoding (padding
    # forbidden). Accepting padded URL-safe or unpadded standard '+'/'/' data
    # would differ from the oracle.
    decoded = None
    if len(token) % 4 == 0:
        try:
            decoded = _decode_ascii(base64.b64decode(token, validate=True))
        except (binascii.Error, ValueError):
            decoded = None
    if decoded is not None:
        return decoded
    if "=" in token or "+" in token or "/" in token:
        return None
    try:
        return _decode_ascii(
            base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        )
    except (binascii.Error, ValueError):
        return None


def _try_decode_percent(token: str) -> str | None:
    # Only escaped bytes must be printable ASCII; literal Unicode and malformed
    # escapes inside the segment are retained verbatim, like upstream.
    invalid = False

    def replace(match: re.Match[str]) -> str:
        nonlocal invalid
        value = int(match[1], 16)
        if not 9 <= value < 127:
            invalid = True
        return chr(value)

    decoded = _PERCENT_RE.sub(replace, token)
    return None if invalid else decoded


def _try_decode_hex(token: str) -> str | None:
    if len(token) % 2 or _DIGIT_RE.search(token) is None:
        return None
    return _decode_ascii(bytes.fromhex(token))


def _unicode_rune(value: int) -> str:
    # Go's conversion of a surrogate rune to UTF-8 yields RuneError, not a
    # surrogate pair or a Python string containing an unencodable surrogate.
    return "\ufffd" if 0xD800 <= value <= 0xDFFF else chr(value)


def _decode_unicode(token: str) -> str:
    if token.startswith("U+"):
        return "".join(_unicode_rune(int(cp[2:], 16)) for cp in token.split())
    return "".join(_unicode_rune(int(m[1], 16)) for m in _ESCAPE_RE.finditer(token))


def extract_decoded_segments(
    text: str,
    *,
    max_segments: int | None = None,
) -> list[DecodedSegment]:
    """Extract one in-place decoding pass, without token-size/count truncation.

    Work and output are bounded by the input size. An explicit segment budget
    raises instead of returning an incomplete scan. Recursive depth is managed
    by the caller, which must replace these segments in the full input before
    extracting another pass.
    """
    out: list[DecodedSegment] = []
    cache: dict[tuple[str, str], str | None] = {}
    if "%" not in text and "U+" not in text and "\\u" not in text and "\\U" not in text:
        # Fast path: single-class C fast-scan when percent/unicode escapes are absent.
        for match in _B64_SUPERSET_RE.finditer(text):
            token = match[0]
            start = match.start()
            if len(token) >= 32 and (hex_match := _HEX_PREFIX_RE.match(token)) is not None:
                kind: DecodeKind = "hex"
                token = hex_match[0]
                end = start + len(token)
            else:
                kind = "base64"
                end = match.end()
                if token[-1] == "=" and _HEX_PREFIX_RE.match(text, end) is not None:
                    continue
            fast_key: tuple[str, str] = (kind, token)
            if fast_key not in cache:
                cache[fast_key] = (
                    _try_decode_hex(token) if kind == "hex" else _try_decode_base64(token)
                )
            decoded = cache[fast_key]
            if not decoded:
                continue
            if max_segments is not None and len(out) >= max_segments:
                raise ValueError("decoded segment budget exceeded")
            out.append(DecodedSegment(kind, decoded, start, end))
        return out

    matches = list(_ENCODING_RE.finditer(text))
    for index, match in enumerate(matches):
        group_kind = match.lastgroup
        assert group_kind is not None
        precedence = _PRECEDENCE[group_kind]
        # Upstream treats touching endpoints as overlapping, even though its
        # regexp produces non-overlapping half-open matches.
        if index and matches[index - 1].end() == match.start():
            previous_kind = matches[index - 1].lastgroup
            assert previous_kind is not None
            if _PRECEDENCE[previous_kind] > precedence:
                continue
        if index + 1 < len(matches) and match.end() == matches[index + 1].start():
            next_kind = matches[index + 1].lastgroup
            assert next_kind is not None
            if _PRECEDENCE[next_kind] > precedence:
                continue
        token = match[0]
        key = (group_kind, token)
        if key not in cache:
            if group_kind == "percent":
                cache[key] = _try_decode_percent(token)
            elif group_kind == "unicode":
                cache[key] = _decode_unicode(token)
            elif group_kind == "hex":
                cache[key] = _try_decode_hex(token)
            else:
                cache[key] = _try_decode_base64(token)
        decoded = cache[key]
        if not decoded:
            continue
        if max_segments is not None and len(out) >= max_segments:
            raise ValueError("decoded segment budget exceeded")
        out.append(DecodedSegment(cast(DecodeKind, group_kind), decoded, match.start(), match.end()))
    return out
