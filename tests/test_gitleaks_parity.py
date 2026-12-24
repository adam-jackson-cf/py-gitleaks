"""Differential parity suite verifying py-gitleaks against real gitleaks v8.30.1 Go binary."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from py_gitleaks import create_scanner

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "parity_scenarios.json"
_ENAIBLE_ROOT = Path("/Users/adamjackson/Projects/work/enaible-analyzers")
_ENAIBLE_CONFIG = _ENAIBLE_ROOT / "src" / "enaible" / "config" / "security" / "gitleaks.toml"
_DEFAULT_GITLEAKS_SHIM = Path("/Users/adamjackson/.local/share/mise/shims/gitleaks")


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
        encoded = base64.b64encode(joined.encode("utf-8")).decode("ascii")
        return f"{raw.get('prefix', '')}{encoded}{raw.get('suffix', '')}"
    return "".join(str(p) for p in raw.get("parts", ()))


def _load_scenarios(section: str) -> list[ParityScenario]:
    data = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    out: list[ParityScenario] = []
    for item in data[section]:
        out.append(
            ParityScenario(
                name=str(item["name"]),
                source=str(item.get("source", "")),
                rel_path=str(item["rel_path"]),
                content=_build_content(item),
                expect_positive=bool(item["expect_positive"]),
                expected_rule_ids=tuple(str(r) for r in item.get("expected_rule_ids", ())),
                expected_line=(
                    int(item["expected_line"]) if "expected_line" in item else None
                ),
            )
        )
    return out


def _resolve_gitleaks_binary() -> str | None:
    env_bin = os.environ.get("GITLEAKS_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which("gitleaks")
    if on_path:
        return on_path
    if _DEFAULT_GITLEAKS_SHIM.is_file():
        return str(_DEFAULT_GITLEAKS_SHIM)
    return None


def _run_gitleaks_dir(
    binary: str,
    root_dir: Path,
    *,
    config_path: Path | None = None,
) -> list[dict[str, Any]]:
    cmd = [
        binary,
        "dir",
        "--no-banner",
        "--redact",
        "--exit-code",
        "0",
        "--report-format",
        "json",
        "--report-path",
        "-",
    ]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.append(str(root_dir))

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"gitleaks dir failed ({res.returncode}): {res.stderr}")
    raw = (res.stdout or "").strip()
    if not raw or raw == "null":
        return []
    parsed = json.loads(raw)
    assert isinstance(parsed, list)
    return parsed


def _relativize(file_str: str, root_dir: Path) -> str:
    try:
        return Path(file_str).resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        prefix = root_dir.as_posix().rstrip("/") + "/"
        if file_str.startswith(prefix):
            return file_str[len(prefix) :]
        return file_str


def test_default_scenarios_match_expected_classification() -> None:
    scenarios = _load_scenarios("default_scenarios")
    assert len(scenarios) >= 50
    scanner = create_scanner(decode_depth=1)

    for sc in scenarios:
        findings = scanner.scan(sc.content, file_path=sc.rel_path)
        rule_ids = sorted({f.rule_id for f in findings})
        if sc.expect_positive:
            assert rule_ids, f"expected positive for {sc.name}"
            for expected_id in sc.expected_rule_ids:
                assert expected_id in rule_ids, f"{sc.name} missing {expected_id} (got {rule_ids})"
            if sc.expected_line is not None:
                lines = {f.start_line for f in findings if f.rule_id in sc.expected_rule_ids}
                assert sc.expected_line in lines, f"{sc.name} expected line {sc.expected_line}, got {lines}"
        else:
            assert rule_ids == [], f"false positive on {sc.name}: {rule_ids}"


def test_enaible_scenarios_match_expected_classification() -> None:
    if not _ENAIBLE_CONFIG.is_file():
        pytest.skip("Enaible gitleaks.toml not present locally")
    scenarios = _load_scenarios("enaible_scenarios")
    assert len(scenarios) >= 16
    scanner = create_scanner(config_path=_ENAIBLE_CONFIG, decode_depth=1)

    for sc in scenarios:
        findings = scanner.scan(sc.content, file_path=sc.rel_path)
        rule_ids = sorted({f.rule_id for f in findings})
        if sc.expect_positive:
            assert rule_ids, f"expected positive for {sc.name}"
            for expected_id in sc.expected_rule_ids:
                assert expected_id in rule_ids, f"{sc.name} missing {expected_id} (got {rule_ids})"
            if sc.expected_line is not None:
                lines = {f.start_line for f in findings if f.rule_id in sc.expected_rule_ids}
                assert sc.expected_line in lines, f"{sc.name} expected line {sc.expected_line}, got {lines}"
        else:
            assert rule_ids == [], f"false positive on {sc.name}: {rule_ids}"


def test_differential_parity_default_corpus_against_gitleaks_binary(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("gitleaks binary not installed")

    scenarios = _load_scenarios("default_scenarios")
    for sc in scenarios:
        target = tmp_path / sc.rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(sc.content.encode("utf-8"))

    oracle_items = _run_gitleaks_dir(binary, tmp_path)
    oracle_by_file: dict[str, set[tuple[str, int]]] = {}
    for item in oracle_items:
        rel = _relativize(str(item["File"]), tmp_path)
        oracle_by_file.setdefault(rel, set()).add((str(item["RuleID"]), int(item["StartLine"])))

    scanner = create_scanner(decode_depth=1)
    mismatches: list[dict[str, Any]] = []

    for sc in scenarios:
        oracle_set = oracle_by_file.get(sc.rel_path, set())
        py_findings = scanner.scan_file(tmp_path / sc.rel_path, display_path=sc.rel_path)
        py_set = {(f.rule_id, f.start_line) for f in py_findings}

        oracle_rules = sorted({r for r, _ in oracle_set})
        py_rules = sorted({r for r, _ in py_set})
        oracle_hit = bool(oracle_set)
        py_hit = bool(py_set)
        every_oracle_matched = oracle_set.issubset(py_set)
        if oracle_hit != py_hit or not every_oracle_matched:
            mismatches.append(
                {
                    "scenario": sc.name,
                    "rel_path": sc.rel_path,
                    "oracle": sorted(oracle_set),
                    "py_gitleaks": sorted(py_set),
                    "oracle_rules": oracle_rules,
                    "py_rules": py_rules,
                }
            )

    assert mismatches == [], f"Differential parity mismatches:\n{json.dumps(mismatches, indent=2)}"


def test_differential_parity_enaible_custom_config_against_gitleaks_binary(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None or not _ENAIBLE_CONFIG.is_file():
        pytest.skip("gitleaks binary or Enaible config not available locally")

    scenarios = _load_scenarios("enaible_scenarios")
    for sc in scenarios:
        target = tmp_path / sc.rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(sc.content.encode("utf-8"))

    oracle_items = _run_gitleaks_dir(binary, tmp_path, config_path=_ENAIBLE_CONFIG)
    oracle_by_file: dict[str, set[tuple[str, int]]] = {}
    for item in oracle_items:
        rel = _relativize(str(item["File"]), tmp_path)
        oracle_by_file.setdefault(rel, set()).add((str(item["RuleID"]), int(item["StartLine"])))

    scanner = create_scanner(config_path=_ENAIBLE_CONFIG, decode_depth=1)
    mismatches: list[dict[str, Any]] = []

    for sc in scenarios:
        oracle_set = oracle_by_file.get(sc.rel_path, set())
        py_findings = scanner.scan_file(tmp_path / sc.rel_path, display_path=sc.rel_path)
        py_set = {(f.rule_id, f.start_line) for f in py_findings}
        if oracle_set != py_set:
            mismatches.append(
                {
                    "scenario": sc.name,
                    "rel_path": sc.rel_path,
                    "oracle": sorted(oracle_set),
                    "py_gitleaks": sorted(py_set),
                }
            )

    assert mismatches == [], f"Enaible config parity mismatches:\n{json.dumps(mismatches, indent=2)}"


def test_real_repo_differential_parity_enaible_analyzers() -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None or not _ENAIBLE_CONFIG.is_file():
        pytest.skip("gitleaks binary or enaible-analyzers repo not available locally")

    scanner = create_scanner(config_path=_ENAIBLE_CONFIG, decode_depth=1)
    targets = [
        _ENAIBLE_ROOT / "src",
        _ENAIBLE_ROOT / "tests" / "fixtures",
        _ENAIBLE_ROOT / "tests",
    ]

    for target_dir in targets:
        if not target_dir.is_dir():
            continue

        oracle_items = _run_gitleaks_dir(binary, target_dir, config_path=_ENAIBLE_CONFIG)
        oracle_triples = {
            (_relativize(str(item["File"]), target_dir), int(item["StartLine"]), str(item["RuleID"]))
            for item in oracle_items
        }

        all_files = sorted(
            p
            for p in target_dir.rglob("*")
            if p.is_file()
            and "__pycache__" not in p.parts
            and ".pytest_cache" not in p.parts
        )
        t0 = time.perf_counter()
        py_findings = scanner.scan_files(all_files, root=target_dir)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        py_triples = {
            (f.file_path or "", f.start_line, f.rule_id)
            for f in py_findings
        }

        assert py_triples == oracle_triples, (
            f"Real-repo parity mismatch in {target_dir}:\n"
            f"  missing from py-gitleaks: {sorted(oracle_triples - py_triples)}\n"
            f"  extra in py-gitleaks:     {sorted(py_triples - oracle_triples)}"
        )
        assert elapsed_ms < 500.0, (
            f"Scanning {len(all_files)} files in {target_dir} took {elapsed_ms:.1f}ms (budget 500ms)"
        )
