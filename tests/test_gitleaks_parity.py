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
