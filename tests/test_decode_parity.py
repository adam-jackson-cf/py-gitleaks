"""Synthetic codec and exact-field differential tests for Gitleaks 8.30.1."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from pathlib import Path

import pytest

from py_gitleaks import create_scanner, extract_decoded_segments
from test_gitleaks_parity import _assert_report_parity, _resolve_gitleaks_binary

_SECRET = "SYNTH_" + "A1b2C3d4E5f6G7h8I9j0"
_CONFIG = """[[rules]]
id = "synthetic-decoder"
description = "Synthetic decoder parity"
regex = '''SYNTH_[A-Za-z0-9]{20}'''
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode("ascii")


def _percent(text: str) -> str:
    return "".join(f"%{byte:02X}" for byte in text.encode())


def _cases() -> dict[str, str]:
    values = {
        "base64": _b64(_SECRET),
        "base64_url_raw": base64.urlsafe_b64encode((_SECRET + ">>").encode()).decode().rstrip("="),
        "hex": _SECRET.encode().hex(),
        "unicode": "".join(f"\\u{ord(ch):04x}" for ch in _SECRET),
        "unicode_doubled": "".join(f"\\\\u{ord(ch):04x}" for ch in _SECRET),
        "codepoints": " ".join(f"U+{ord(ch):04X}" for ch in _SECRET) + " ",
        "percent": _percent(_SECRET),
        "percent_partial": _SECRET.replace("_", "%5F"),
        "percent_non_ascii": _percent(_SECRET + "é"),
        "percent_control": _percent(_SECRET) + "%00",
        "base64_non_ascii": _b64(_SECRET + "é"),
        "base64_extra_padding": _b64(_SECRET + "!!") + "==",
        "hex_partial": "SYNTH_" + _SECRET[6:].encode().hex(),
        "recursive_base64": _b64(_b64(_SECRET)),
        "two_encoded_segments": _b64(_SECRET) + '" and "' + _SECRET.encode().hex(),
        "recursive_mixed": _b64(_percent(_SECRET.encode().hex())),
        "percent_multiple": _percent(_SECRET) + '" and "' + _percent(_SECRET),
        "direct_and_encoded": _SECRET + '" and "' + _b64(_SECRET),
    }
    for layers in (5, 6):
        nested = _SECRET
        for _ in range(layers):
            nested = _b64(nested)
        values[f"recursive_depth_{layers}"] = nested
    return {name: f'heading\nvalue="{value}"; tail\n' for name, value in values.items()}


@pytest.mark.parametrize("depth", [0, 1, 2, 3, 5, 6, None])
def test_encoded_fields_match_gitleaks_8301(tmp_path: Path, depth: int | None) -> None:
    binary = _resolve_gitleaks_binary()
    if not binary:
        pytest.skip("gitleaks 8.30.1 oracle is not installed")
    config = tmp_path / "oracle.toml"
    config.write_text(_CONFIG, encoding="utf-8")
    root = tmp_path / "corpus"
    root.mkdir()
    cases = _cases()
    for name, text in cases.items():
        (root / f"{name}.txt").write_bytes(text.encode("utf-8"))
    result = subprocess.run(
        [binary, "dir", "--no-banner", "--exit-code", "0", "--config", str(config),
         "--max-decode-depth", str(5 if depth is None else depth),
         "--report-format", "json", "--report-path", "-", str(root)],
        capture_output=True, text=True, check=True, timeout=10,
    )
    oracle = json.loads(result.stdout) or []
    expected: dict[str, list[dict[str, object]]] = {name: [] for name in cases}
    for item in oracle:
        expected[Path(item["File"]).stem].append(item)
    scanner = create_scanner(config_path=config, decode_depth=depth)
    for name, text in cases.items():
        findings = scanner.scan(text, file_path=f"{name}.txt")
        _assert_report_parity(expected[name], findings, root)
        for finding in findings:
            assert finding.fingerprint == f"{name}.txt:synthetic-decoder:{finding.start_line}"
            assert finding.line.strip("\r\n") == text.splitlines()[finding.start_line - 1]


@pytest.mark.parametrize(
    ("encoded", "kind", "decoded"),
    [
        ("466973684D617048756E6B79212121363334", "hex", "FishMapHunky!!!634"),
        (r"\u0068\u0065\u006c\u006c\u006f", "unicode", "hello"),
        ("U+0061 U+0062 U+0063 ", "unicode", "abc"),
        (r"\uD83D\uDE00", "unicode", "\ufffd\ufffd"),
        ("%09%0A%0B%0C%0D%1F", "percent", "\t\n\v\f\r\x1f"),
        ("%41?%ZZ?%42", "percent", "A?%ZZ?B"),
        ("%41é%42", "percent", "AéB"),
        ("Z2l0bGVha3M-PmZpbmRzLXNlY3JldHM", "base64", "gitleaks>>finds-secrets"),
    ],
)
def test_upstream_codec_vectors(encoded: str, kind: str, decoded: str) -> None:
    segments = extract_decoded_segments('"' + encoded + '"')
    assert [(s.kind, s.decoded, s.orig_start, s.orig_end) for s in segments] == [
        (kind, decoded, 1, len(encoded) + 1)
    ]


@pytest.mark.parametrize("encoded", ["%00", "%08", "%7F", "%C3%A9", "414141414141414141414141414141414", "Z2l0bGVha3M-PmZpbmRzLXNlY3JldHM=", "dGVzdC1zZWNyZXQh=="])
def test_nonprintable_and_invalid_encodings_are_not_decoded(encoded: str) -> None:
    assert extract_decoded_segments('"' + encoded + '"') == []


def test_long_segments_and_late_tokens_are_not_silently_truncated() -> None:
    large = _b64("! " * 4000 + _SECRET)
    text = "\n".join([_b64(_SECRET)] * 80 + [large])
    segments = extract_decoded_segments(text)
    assert [s.decoded for s in segments] == [_SECRET] * 80 + ["! " * 4000 + _SECRET]
    assert segments[-1].orig_end == len(text)
    with pytest.raises(ValueError, match="segment budget"):
        extract_decoded_segments(text, max_segments=64)


def test_percent_minified_line_is_linear_without_losing_the_tail() -> None:
    text = "?" * 25_000 + "%41" + "?" * 25_000 + "%42"
    start = time.perf_counter()
    segments = extract_decoded_segments(text)
    elapsed = time.perf_counter() - start
    assert [(s.decoded, s.orig_start, s.orig_end) for s in segments] == [
        ("A" + "?" * 25_000 + "B", 25_000, len(text))
    ]
    assert elapsed < 0.05, f"50KB percent decoding took {elapsed * 1000:.2f}ms"


def test_invalid_percent_at_end_of_minified_line_is_linear() -> None:
    text = "?" * 50_000 + "%ZZ"
    start = time.perf_counter()
    assert extract_decoded_segments(text) == []
    assert time.perf_counter() - start < 0.05
