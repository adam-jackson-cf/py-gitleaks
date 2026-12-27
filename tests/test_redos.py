"""ReDoS & worst-case latency guardrails across all 221+ compiled rules."""

from __future__ import annotations

import base64
import json
import re
import subprocess
import time
from pathlib import Path

from py_gitleaks import DEFAULT_CATALOG, PYTHON_REGEX_ADAPTER, create_scanner, load_toml_config
from py_gitleaks.types import flags_to_re_int
from test_gitleaks_parity import _assert_report_parity, _resolve_gitleaks_binary

_ENAIBLE_CONFIG = Path("/Users/adamjackson/Projects/work/enaible-analyzers/src/enaible/config/security/gitleaks.toml")


def test_every_compiled_rule_under_50ms_on_100kb_adversarial_input() -> None:
    filler = f"{'a' * 100} : {' ' * 20} \"{'x' * 80}\"\n"
    big_tail = filler * 450  # ~100 KB

    slow_rules: list[tuple[str, float]] = []
    tested_content_rules = 0

    for rule in DEFAULT_CATALOG.rules:
        if rule.regex is None:
            continue
        tested_content_rules += 1
        kw = rule.keywords[0] if rule.keywords else "secret"
        if rule.id in ("curl-auth-header", "curl-auth-user"):
            adversarial = (
                f"curl {' --header-nope ' * 4000}"
                f' -H "X-Unrelated: {"a" * 2000}"\n{big_tail}'
            )
        else:
            adversarial = f'{kw} = "{"a" * 5000}"\n{kw}: {big_tail}'

        if rule.id in ("curl-auth-header", "curl-auth-user"):
            compiled_curl = PYTHON_REGEX_ADAPTER.compile(rule.regex.source, rule.regex.flags)
            t0 = time.perf_counter()
            compiled_curl.match_all(adversarial)
        else:
            compiled = re.compile(rule.regex.source, flags_to_re_int(rule.regex.flags))
            t0 = time.perf_counter()
            for count, _ in enumerate(compiled.finditer(adversarial), start=1):
                if count >= 100:
                    break
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > 50.0:
            slow_rules.append((rule.id, round(elapsed_ms, 2)))

    assert tested_content_rules == 221
    assert slow_rules == [], f"Rules exceeding 50ms budget: {slow_rules}"


def test_enaible_custom_rules_under_50ms_on_100kb_adversarial_input() -> None:
    if not _ENAIBLE_CONFIG.is_file():
        return
    catalog = load_toml_config(_ENAIBLE_CONFIG)
    custom_rules = [
        r for r in catalog.rules if r.id in ("basic-auth-credentials", "secret-keyword")
    ]
    assert len(custom_rules) == 2

    filler_url = "https://" + ("user_name" * 10) + ":" + ("a" * 120) + " " * 20 + "\n"
    adversarial_url = filler_url * 450  # ~100 KB
    filler_kw = 'api_key = "' + ("a" * 120) + '" ' + ("x" * 80) + "\n"
    adversarial_kw = filler_kw * 450  # ~100 KB

    slow: list[tuple[str, float]] = []
    for rule in custom_rules:
        assert rule.regex is not None
        compiled = re.compile(rule.regex.source, flags_to_re_int(rule.regex.flags))
        payload = adversarial_url if rule.id == "basic-auth-credentials" else adversarial_kw
        t0 = time.perf_counter()
        for count, _ in enumerate(compiled.finditer(payload), start=1):
            if count >= 100:
                break
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > 50.0:
            slow.append((rule.id, round(elapsed_ms, 2)))

    assert slow == [], f"Custom rules exceeding 50ms budget: {slow}"


def test_full_scanner_50kb_benign_json_under_50ms() -> None:
    scanner = create_scanner()
    chunk = (
        '{"tool":"exec_command","cmd":"pytest","status":"ok",'
        '"key":"value_without_secret","token":"configuration_template"}'
    )
    payload = chunk * 450  # ~53 KB
    t0 = time.perf_counter()
    findings = scanner.scan(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert findings == []
    assert elapsed_ms < 50.0, f"50KB benign JSON scan took {elapsed_ms:.2f}ms (budget 50ms)"


def test_full_scanner_50kb_adversarial_curl_multiline_under_50ms() -> None:
    scanner = create_scanner()
    payload = f"curl {' -X POST ' * 5000}"
    t0 = time.perf_counter()
    findings = scanner.scan(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert findings == []
    assert elapsed_ms < 50.0, f"50KB curl multiline scan took {elapsed_ms:.2f}ms (budget 50ms)"


def test_full_scanner_minified_invalid_percent_preserves_encoded_tail_under_50ms() -> None:
    scanner = create_scanner()
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    encoded = base64.b64encode(secret.encode("ascii")).decode("ascii")
    payload = "?" * 50_000 + '%ZZ "' + encoded + '"'
    t0 = time.perf_counter()
    findings = scanner.scan(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert [(f.rule_id, f.secret) for f in findings] == [("github-pat", secret)]
    assert elapsed_ms < 50.0, f"50KB minified encoded-tail scan took {elapsed_ms:.2f}ms"


def test_linear_curl_adapter_preserves_regex_priority_and_capture_spans() -> None:
    payloads = [
        'curl -u first_user:FirstPass99 -u second_user:SecondPass88 ',
        'curl -H "Authorization: Bearer FirstToken123" -H "X-Api-Key: SecondToken456"',
        'curl \n -H "Authorization: Bearer FirstToken123"\n -H "X-Api-Key: SecondToken456"',
        'curl \r\r\r\r\r\r\n -u user_name:SecretPass99 ',
        'curl \n\n\n\n\n\n\n\n\n\n -u user_name:SecretPass99 ',
        'curl \n\n\n\n\n\n\n\n\n\n\n -u user_name:SecretPass99 ',
        'curl -u "username:some -u nested:password value" ',
        'curl -u "username:SecretPass99" \ncurl -u other_user:OtherPass88 ',
        'before curl -H "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" after',
        'curl -u :Password123 ',
        'curl -u username: ',
        'CURL -H "AUTHORIZATION: BEARER SyntheticBearer123456"',
    ]
    for rule in DEFAULT_CATALOG.rules:
        if rule.id not in ("curl-auth-header", "curl-auth-user"):
            continue
        assert rule.regex is not None
        for flags in (rule.regex.flags, "i"):
            linear = PYTHON_REGEX_ADAPTER.compile(rule.regex.source, flags)
            native = re.compile(rule.regex.source, flags_to_re_int(flags))
            for payload in payloads:
                expected = [(m.start(), m.group(), m.groups(),
                             tuple(m.span(i) if m.start(i) >= 0 else None
                                   for i in range(1, native.groups + 1)))
                            for m in native.finditer(payload)]
                actual = [(m.index, m.text, m.groups, m.group_spans)
                          for m in linear.match_all(payload)]
                assert actual == expected, rule.id


def test_linear_curl_rejects_repeated_starts_under_50ms() -> None:
    payload = ("curl " * 10_000) + ' -H "X-Unrelated: nothing" -u "invalid"'
    for rule in DEFAULT_CATALOG.rules:
        if rule.id not in ("curl-auth-header", "curl-auth-user"):
            continue
        assert rule.regex is not None
        compiled = PYTHON_REGEX_ADAPTER.compile(rule.regex.source, rule.regex.flags)
        start = time.perf_counter()
        assert compiled.match_all(payload) == []
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert elapsed_ms < 50.0, f"{rule.id} repeated-start scan took {elapsed_ms:.2f}ms"


def test_long_curl_matches_oracle_without_line_length_cap(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if not binary:
        import pytest

        pytest.skip("gitleaks 8.30.1 oracle is not installed")
    root = tmp_path / "corpus"
    root.mkdir()
    options = " --verbose" * 1200
    cases = {
        "long_user": f"curl{options} -u user_name:SecretPass99 ",
        "long_header": f'curl{options} -H "Authorization: Bearer SyntheticBearer123456"',
        "greedy_user": "curl -u first_user:FirstPass99 -u second_user:SecondPass88 ",
        "lazy_header": 'curl -H "X-Api-Key: FirstToken123" -H "X-Api-Key: SecondToken456"',
        "multiline": 'curl \r\r\r\r\r\r\n -u user_name:SecretPass99 ',
        "uppercase": 'CURL -H "AUTHORIZATION: BEARER SyntheticBearer123456"',
    }
    scanner = create_scanner(decode_depth=0)
    findings = []
    for name, text in cases.items():
        path = root / f"{name}.txt"
        path.write_text(text, encoding="utf-8")
        findings.extend(scanner.scan(text, file_path=str(path)))
    result = subprocess.run(
        [binary, "dir", "--no-banner", "--exit-code", "0", "--max-decode-depth", "0",
         "--report-format", "json", "--report-path", "-", str(root)],
        capture_output=True, text=True, check=True, timeout=10,
    )
    _assert_report_parity(json.loads(result.stdout) or [], findings, root)
