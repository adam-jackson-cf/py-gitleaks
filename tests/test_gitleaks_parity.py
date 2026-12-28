"""Exact differential reports against the pinned Gitleaks 8.30.1 oracle."""

from __future__ import annotations

import base64
import json
import math
import os
import shutil
import subprocess
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from py_gitleaks import Finding, create_scanner

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "parity_scenarios.json"
_ENAIBLE_ROOT = Path("/Users/adamjackson/Projects/work/enaible-analyzers")
_ENAIBLE_CONFIG = _ENAIBLE_ROOT / "src" / "enaible" / "config" / "security" / "gitleaks.toml"
_DEFAULT_GITLEAKS_SHIM = Path("/Users/adamjackson/.local/share/mise/shims/gitleaks")
_REPORT_FIELDS = (
    "File", "RuleID", "Description", "StartLine", "EndLine", "StartColumn", "EndColumn",
    "Secret", "Match", "Fingerprint", "Tags",
)


@dataclass(frozen=True)
class ParityScenario:
    name: str
    source: str
    rel_path: str
    content: str
    expect_positive: bool
    expected_rule_ids: tuple[str, ...] = ()
    expected_line: int | None = None


def _build_content(raw: dict[str, Any]) -> str:
    if "b64_parts" in raw:
        joined = "".join(str(p) for p in raw["b64_parts"])
        encoded = base64.b64encode(joined.encode()).decode("ascii")
        return f"{raw.get('prefix', '')}{encoded}{raw.get('suffix', '')}"
    return "".join(str(p) for p in raw.get("parts", ()))


def _load_scenarios(section: str) -> list[ParityScenario]:
    data = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    return [
        ParityScenario(
            name=str(item["name"]), source=str(item.get("source", "")),
            rel_path=str(item["rel_path"]), content=_build_content(item),
            expect_positive=bool(item["expect_positive"]),
            expected_rule_ids=tuple(str(r) for r in item.get("expected_rule_ids", ())),
            expected_line=int(item["expected_line"]) if "expected_line" in item else None,
        )
        for item in data[section]
    ]


def _resolve_gitleaks_binary() -> str | None:
    binary = os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks")
    if not binary and _DEFAULT_GITLEAKS_SHIM.is_file():
        binary = str(_DEFAULT_GITLEAKS_SHIM)
    if binary:
        result = subprocess.run([binary, "version"], capture_output=True, text=True, check=True, timeout=10)
        assert result.stdout.strip() == "8.30.1", "oracle must be exactly Gitleaks 8.30.1"
    return binary


def _run_gitleaks_dir(
    binary: str,
    root_dir: Path,
    *,
    config_path: Path | None = None,
    decode_depth: int = 1,
    redact: bool = False,
    extra_args: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    cmd = [binary, "dir", "--no-banner", "--exit-code", "0", "--report-format", "json",
           "--report-path", "-", "--max-decode-depth", str(decode_depth)]
    if redact:
        cmd.append("--redact")
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(extra_args)
    cmd.append(str(root_dir))
    result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode == 0, f"oracle failed with exit code {result.returncode}"
    parsed = json.loads(result.stdout or "null") or []
    assert isinstance(parsed, list)
    return parsed


def _relativize(file_str: str, root_dir: Path) -> str:
    try:
        return Path(file_str).resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return file_str


def _report_key(item: dict[str, Any], root: Path) -> tuple[object, ...]:
    normalized = dict(item)
    original_file = str(item["File"])
    relative = _relativize(original_file, root)
    normalized["File"] = relative
    # Normalize only the source-root prefix; preserve every fingerprint component.
    fingerprint = str(item["Fingerprint"])
    normalized["Fingerprint"] = relative + fingerprint[len(original_file):]
    if item["Match"] == f"file detected: {original_file}":
        normalized["Match"] = f"file detected: {relative}"
    normalized["Tags"] = tuple(item.get("Tags") or ())
    return tuple(normalized[field] for field in _REPORT_FIELDS)


def _assert_report_parity(
    oracle: list[dict[str, Any]], findings: list[Finding], root: Path, *, redact: bool = False
) -> None:
    actual = [finding.to_gitleaks_dict(redact=redact) for finding in findings]
    oracle_set = {_report_key(item, root) for item in oracle}
    py_set = {_report_key(item, root) for item in actual}
    # Equality rejects extra false positives, missing findings, and field drift.
    # Do not include raw report contents in failures: real-repository runs may find secrets.
    if oracle_set != py_set:
        pytest.fail(
            f"Exact report mismatch: {len(oracle_set - py_set)} missing, "
            f"{len(py_set - oracle_set)} extra or changed; fields={_REPORT_FIELDS}",
            pytrace=False,
        )
    if Counter(_report_key(item, root) for item in oracle) != Counter(
        _report_key(item, root) for item in actual
    ):
        pytest.fail("Report multiplicity mismatch", pytrace=False)
    oracle_entropy = {_report_key(item, root): float(item["Entropy"]) for item in oracle}
    for item in actual:
        # Go reports float32 entropy using its shortest decimal serialization.
        assert math.isclose(float(item["Entropy"]), oracle_entropy[_report_key(item, root)],
                            rel_tol=0, abs_tol=1e-6), "Entropy differs from float32 oracle"


def test_default_scenarios_match_expected_classification() -> None:
    scanner = create_scanner(decode_depth=1)
    for scenario in _load_scenarios("default_scenarios"):
        findings = scanner.scan(scenario.content, file_path=scenario.rel_path)
        rule_ids = {finding.rule_id for finding in findings}
        if scenario.expect_positive:
            assert set(scenario.expected_rule_ids) <= rule_ids, scenario.name
            if scenario.expected_line is not None:
                assert scenario.expected_line in {
                    f.start_line for f in findings if f.rule_id in scenario.expected_rule_ids
                }, scenario.name
        else:
            assert not findings, scenario.name


def test_enaible_scenarios_match_expected_classification() -> None:
    if not _ENAIBLE_CONFIG.is_file():
        pytest.skip("Enaible config not available locally")
    scanner = create_scanner(config_path=_ENAIBLE_CONFIG, decode_depth=1)
    for scenario in _load_scenarios("enaible_scenarios"):
        findings = scanner.scan(scenario.content, file_path=scenario.rel_path)
        if scenario.expect_positive:
            assert set(scenario.expected_rule_ids) <= {f.rule_id for f in findings}, scenario.name
            if scenario.expected_line is not None:
                assert scenario.expected_line in {
                    f.start_line for f in findings if f.rule_id in scenario.expected_rule_ids
                }, scenario.name
        else:
            assert not findings, scenario.name


def _corpus_parity(tmp_path: Path, section: str, config: Path | None = None) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    scenarios = _load_scenarios(section)
    for scenario in scenarios:
        target = tmp_path / scenario.rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(scenario.content.encode())
    oracle = _run_gitleaks_dir(binary, tmp_path, config_path=config)
    scanner = create_scanner(config_path=config, decode_depth=1)
    findings = scanner.scan_files([tmp_path / s.rel_path for s in scenarios], root=tmp_path)
    _assert_report_parity(oracle, findings, tmp_path)


def test_differential_parity_default_corpus_against_gitleaks_binary(tmp_path: Path) -> None:
    _corpus_parity(tmp_path, "default_scenarios")


def test_differential_parity_enaible_custom_config_against_gitleaks_binary(tmp_path: Path) -> None:
    if not _ENAIBLE_CONFIG.is_file():
        pytest.skip("Enaible config not available locally")
    _corpus_parity(tmp_path, "enaible_scenarios", _ENAIBLE_CONFIG)


def test_real_repo_differential_parity_enaible_analyzers() -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None or not _ENAIBLE_CONFIG.is_file():
        pytest.skip("Gitleaks oracle or Enaible repository not available locally")
    scanner = create_scanner(config_path=_ENAIBLE_CONFIG, decode_depth=1)
    # Non-overlapping trees: scan each real source once.
    for target_dir in [_ENAIBLE_ROOT / "src", _ENAIBLE_ROOT / "tests"]:
        if not target_dir.is_dir():
            continue
        oracle = _run_gitleaks_dir(binary, target_dir, config_path=_ENAIBLE_CONFIG, redact=True)
        files = sorted(p for p in target_dir.rglob("*") if p.is_file()
                       and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts)
        start = time.perf_counter()
        findings = scanner.scan_files(files, root=target_dir)
        elapsed = time.perf_counter() - start
        _assert_report_parity(oracle, findings, target_dir, redact=True)
        print(f"Real-repo {target_dir.name}: {len(findings)} findings in {len(files)} files")
        assert elapsed < 0.5, f"Real-repo scan took {elapsed * 1000:.1f}ms (budget 500ms)"


def test_secret_group_two_and_unicode_byte_columns(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    target = tmp_path / "sonar.txt"
    token = "squ_" + "a1b2c3d4" * 5
    target.write_text(f"préface\nSONAR_TOKEN={token}\r\n", encoding="utf-8")
    oracle = _run_gitleaks_dir(binary, tmp_path)
    findings = create_scanner(decode_depth=1).scan_file(target, display_path="sonar.txt")
    assert any(f.rule_id == "sonar-api-token" and f.secret == token for f in findings)
    _assert_report_parity(oracle, findings, tmp_path)


@pytest.mark.parametrize("prefix", ["", "préface ", "heading\n", "heading\r\n", "heading\npréface "])
@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_byte_columns_and_final_line_oracle(tmp_path: Path, prefix: str, ending: str) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    target = tmp_path / "columns.txt"
    target.write_bytes((prefix + token + ending).encode())
    oracle = _run_gitleaks_dir(binary, tmp_path)
    findings = create_scanner(decode_depth=1).scan_file(target, display_path="columns.txt")
    assert [f.secret for f in findings] == [token]
    _assert_report_parity(oracle, findings, tmp_path)


def test_bearer_and_connection_rules_against_oracle(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    config = Path(__file__).parent / "fixtures" / "connection_rules.toml"
    secret = "K9mP2xL7qR4vT8wZ1bN5cF3jH6yD"
    cases = {
        "bearer.txt": f'Authorization: "Bearer {secret}"\n',
        "adonet.txt": f'Server=db.prod.internal;User ID=svc;Password={secret};\n',
        "jdbc.txt": f'jdbc:postgresql://db.prod.internal/app?password={secret}&ssl=true\n',
        "allowlisted.txt": f'Server=localhost;Password={secret};\n',
    }
    for name, content in cases.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    oracle = _run_gitleaks_dir(binary, tmp_path, config_path=config)
    findings = create_scanner(config_path=config, decode_depth=1).scan_files(
        [tmp_path / name for name in cases], root=tmp_path
    )
    assert {f.rule_id for f in findings} == {
        "bearer-auth-token", "adonet-connection-password", "jdbc-connection-password"
    }
    _assert_report_parity(oracle, findings, tmp_path)


def test_leading_newline_allowlist_and_offset_parity_against_oracle(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    az_secret = "abc8Q~1234567890abcdefghijklmnopqrstuv"
    config = tmp_path / "line_allowlist.toml"
    config.write_text(
        '[extend]\nuseDefault = true\n'
        '[[allowlists]]\nregexTarget = "line"\nregexes = ["Sec-WebSocket-Key"]\n',
        encoding="utf-8",
    )
    root = tmp_path / "src"
    root.mkdir()
    b64_az = base64.b64encode(f"hello\n{az_secret}\nworld".encode()).decode("ascii")
    cases = {
        "allow_line1.txt": f"hello # gitleaks:allow\n{az_secret}\nworld",
        "allow_line2.txt": f"hello\n{az_secret} # gitleaks:allow\nworld",
        "line_al_l1.txt": f"Sec-WebSocket-Key: foo\n{az_secret}\n",
        "line_al_l2.txt": f"hello\n{az_secret} Sec-WebSocket-Key\n",
        "plain.txt": f"hello\n{az_secret}\nworld",
        "decoded.txt": f'x="{b64_az}"\n',
    }
    for name, content in cases.items():
        (root / name).write_bytes(content.encode("utf-8"))
    oracle = _run_gitleaks_dir(binary, root, config_path=config, decode_depth=1)
    findings = create_scanner(config_path=config, decode_depth=1).scan_files(
        [root / name for name in cases], root=root
    )
    assert {f.file_path for f in findings} == {
        "allow_line1.txt", "line_al_l1.txt", "plain.txt", "decoded.txt"
    }
    _assert_report_parity(oracle, findings, root)


@pytest.mark.parametrize(
    ("name", "regex", "content"),
    [
        ("multiline", r"(?m)^secret=([a-z0-9]{10,})$", "first\nsecret=abcdefghij12\nlast\n"),
        ("dotall", r"(?s)BEGIN.*END", "BEGIN\nmiddle\nEND\n"),
        ("ungreedy", r"(?U)a.*b", "a1b2b\n"),
        ("ungreedy_flip", r"(?U)a.*?b", "a1b2b\n"),
        ("ungreedy_braces", r"(?U)a{1,3}", "aaa\n"),
        ("combined_s_neg_i_hit", r"(?i)abc(?s-i)DEF.GHI", "ABCDEF\nGHI\n"),
        ("combined_s_neg_i_miss", r"(?i)abc(?s-i)DEF.GHI", "ABCdef\nGHI\n"),
        ("combined_neg_is", r"(?i)abc(?-is)DEF.GHI", "ABCDEF\nGHI\n"),
        ("negated_class_rbracket", r"(?i)[^]a](?-i)x", "bx\nax\n]x\nbX\n"),
        ("mid_multiline_alt", r"foo|(?m)^bar$|^baz$", "line1\nbaz\n"),
        ("dollar_trailing_nl", r"SECRET_[0-9]{8}$", "SECRET_12345678\n"),
        ("dollar_eof", r"SECRET_[0-9]{8}$", "SECRET_12345678"),
        ("cross_case_A_under", r"(?i)[A-_]+(?-i)X", "abcX\n^X\n_X\n"),
        ("cross_case_Z_a", r"(?i)[Z-a]+(?-i)X", "zX\nAX\n[X\n"),
        ("hex_escape_outside", r"(?i)\x61(?-i)X", "AX\naX\n"),
        ("hex_escape_class", r"(?i)[\x61-\x63](?-i)X", "BX\nbX\n"),
        ("escaped_range_rbracket", r"(?i:[A-\]]+)X", "abcX\n]X\n[X\n"),
    ],
)
def test_re2_flags_and_charclass_parity_against_oracle(
    tmp_path: Path, name: str, regex: str, content: str
) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    config = tmp_path / f"{name}.toml"
    config.write_text(
        f'[[rules]]\nid = "re2-{name}"\ndescription = "RE2 parity"\nregex = {json.dumps(regex)}\n',
        encoding="utf-8",
    )
    root = tmp_path / "src"
    root.mkdir()
    target = root / "sample.txt"
    target.write_bytes(content.encode("utf-8"))
    oracle = _run_gitleaks_dir(binary, root, config_path=config, decode_depth=0)
    findings = create_scanner(config_path=config, decode_depth=0).scan_file(
        target, display_path="sample.txt"
    )
    _assert_report_parity(oracle, findings, root)


def test_custom_override_hoisting_and_curl_parity_against_oracle(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")
    config = tmp_path / "overrides.toml"
    config.write_text(
        '[[rules]]\nid = "generic-api-key"\ndescription = "Custom generic"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?(?:access|auth|mysecret)[\\s=]+([a-z0-9]{12,})\'\'\'\n'
        'secretGroup = 1\n'
        '[[rules]]\nid = "top-alt"\ndescription = "Top alt"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?foo=([a-z0-9]{10,})|bar=([a-z0-9]{10,})\'\'\'\n'
        '[[rules]]\nid = "curl-auth-header"\ndescription = "Custom curl header"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})\\s+Bearer\\s+([A-Za-z0-9]{16,})\'\'\'\n'
        'secretGroup = 1\n'
        '[[rules]]\nid = "curl-auth-user"\ndescription = "Custom curl user"\n'
        'regex = \'\'\'(?:)(?:)\\bcurl\\b\\s+token=([A-Za-z0-9]{16,})\'\'\'\n'
        'secretGroup = 1\n',
        encoding="utf-8",
    )
    root = tmp_path / "src"
    root.mkdir()
    target = root / "cases.txt"
    target.write_text(
        "mysecret=abcdefghij1234\n"
        "prefix_bar=abcdefghij12\n"
        "curl -v Bearer AbCdEfGh12345678\n"
        "curl token=ZyXwVuTs87654321\n",
        encoding="utf-8",
    )
    oracle = _run_gitleaks_dir(binary, root, config_path=config, decode_depth=0)
    findings = create_scanner(config_path=config, decode_depth=0).scan_file(
        target, display_path="cases.txt"
    )
    assert {f.rule_id for f in findings} == {
        "generic-api-key", "top-alt", "curl-auth-header", "curl-auth-user"
    }
    _assert_report_parity(oracle, findings, root)

    # Also verify built-in atlassian-api-token preserves exact branch columns under guarded hoisting.
    suffix = (
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ_-"
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ_-"
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ_-"
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ_-"
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwX"
    )
    at_root = tmp_path / "atlassian"
    at_root.mkdir()
    at_file = at_root / "tokens.txt"
    at_file.write_text(
        f"prefix.ATATT3{suffix}\nmy_jira_token = 'a1b2c3d4e5f6g7h8i9j0a1b2'\n",
        encoding="utf-8",
    )
    at_oracle = _run_gitleaks_dir(binary, at_root, decode_depth=0)
    at_findings = create_scanner(decode_depth=0).scan_file(at_file, display_path="tokens.txt")
    assert len(at_findings) == 2
    _assert_report_parity(at_oracle, at_findings, at_root)


def test_round2_edge_cases_parity_against_oracle(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle not installed")

    # 1. Built-in sidekiq-sensitive-url with vs without trailing newline ($ -> \Z).
    sk_root = tmp_path / "sidekiq"
    sk_root.mkdir()
    (sk_root / "trailing_nl.txt").write_bytes(
        b"https://a1b2c3d4:e5f6a7b8@gems.contribsys.com\n"
    )
    (sk_root / "no_nl.txt").write_bytes(b"https://a1b2c3d4:e5f6a7b8@gems.contribsys.com")
    sk_oracle = _run_gitleaks_dir(binary, sk_root, decode_depth=0)
    sk_findings = create_scanner(decode_depth=0).scan_files(
        [sk_root / "trailing_nl.txt", sk_root / "no_nl.txt"], root=sk_root
    )
    assert [f.file_path for f in sk_findings] == ["no_nl.txt"]
    _assert_report_parity(sk_oracle, sk_findings, sk_root)

    # 2. Captured leading/trailing newlines inside secretGroup + LinearCurlRegex edge fallbacks.
    cfg = tmp_path / "round2.toml"
    cfg.write_text(
        '[[rules]]\nid = "nl-both"\ndescription = "NL both"\n'
        'regex = \'\'\'(\\nSECRET_[0-9]{8}\\n)\'\'\'\nsecretGroup = 1\n'
        '[[rules]]\nid = "nl-mid"\ndescription = "NL mid"\n'
        'regex = \'\'\'head(\\nMIDSEC_[0-9]{8}\\n)tail\'\'\'\nsecretGroup = 1\n'
        '[[rules]]\nid = "hoist-nl"\ndescription = "Hoisted prefix + trailing newline"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?token=(SYNTH_[A-Z0-9]{8}\\n)\'\'\'\nsecretGroup = 1\n'
        '[[rules]]\nid = "curl-auth-header"\ndescription = "Curl alt"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})[ \\t\\n\\r](?:-H)\\s+"Bearer\\s+([A-Za-z0-9]{16,})"|ALT_SECRET_([A-Za-z0-9]{16,})\'\'\'\n'
        '[[rules]]\nid = "curl-auth-user"\ndescription = "Curl non-ASCII"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*|.*(?:[\\r\\n]{1,2}.*){1,5})[ \\t\\n\\r](?:-u)\\s+"[à-ÿ]:([A-Za-z0-9]{16,})"\'\'\'\n'
        'secretGroup = 1\n',
        encoding="utf-8",
    )
    r2_root = tmp_path / "r2"
    r2_root.mkdir()
    target = r2_root / "cases.txt"
    target.write_bytes(
        (
            "prefix\nSECRET_12345678\nsuffix\n"
            "head\nMIDSEC_87654321\ntail\n"
            "my_prefix_token=SYNTH_12345678\nnext\n"
            'ALT_SECRET_AbCdEfGh12345678\ncurl -u "é:ZyXwVuTs87654321"\n'
        ).encode()
    )
    r2_oracle = _run_gitleaks_dir(binary, r2_root, config_path=cfg, decode_depth=0)
    r2_findings = create_scanner(config_path=cfg, decode_depth=0).scan_file(
        target, display_path="cases.txt"
    )
    assert {f.rule_id for f in r2_findings} == {
        "nl-both", "nl-mid", "hoist-nl", "curl-auth-header", "curl-auth-user"
    }
    _assert_report_parity(r2_oracle, r2_findings, r2_root)
