"""ReDoS & worst-case latency guardrails across all 221+ compiled rules."""

from __future__ import annotations

import re
import time
from pathlib import Path

from py_gitleaks import DEFAULT_CATALOG, create_scanner, load_toml_config
from py_gitleaks.types import flags_to_re_int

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
    scanner = create_scanner(decode_depth=0)
    chunk = (
        '{"tool":"exec_command","cmd":"pytest","status":"ok",'
        '"key":"value_without_secret","token":"configuration_template"}\n'
    )
    payload = chunk * 450  # ~53 KB
    t0 = time.perf_counter()
    findings = scanner.scan(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert findings == []
    assert elapsed_ms < 50.0, f"50KB benign JSON scan took {elapsed_ms:.2f}ms (budget 50ms)"


def test_full_scanner_50kb_adversarial_curl_multiline_under_50ms() -> None:
    scanner = create_scanner(decode_depth=0)
    payload = f"curl {' -X POST ' * 1000}\n" * 5
    t0 = time.perf_counter()
    findings = scanner.scan(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert findings == []
    assert elapsed_ms < 50.0, f"50KB curl multiline scan took {elapsed_ms:.2f}ms (budget 50ms)"
