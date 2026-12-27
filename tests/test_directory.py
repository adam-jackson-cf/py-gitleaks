"""Directory scanning policy and configuration/report integration tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from py_gitleaks.directory import (
    _read_gitignore,
    create_directory_scanner,
    resolve_catalog,
    scan_dir,
    scan_paths,
)
from test_gitleaks_parity import _assert_report_parity, _resolve_gitleaks_binary

_TOKEN = "SYNTHETIC_TOKEN_123456"
_CONFIG = '[[rules]]\nid = "synthetic"\ndescription = "Synthetic token"\nregex = "SYNTHETIC_TOKEN_[0-9]+"\n'


def _source(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    root.mkdir()
    (root / ".gitleaks.toml").write_text(_CONFIG, encoding="utf-8")
    return root


def test_nested_gitignore_negation_and_ignored_parent(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "nested").mkdir()
    (root / "excluded").mkdir()
    (root / ".gitignore").write_text("*.txt\n!nested/keep.txt\nexcluded/\n!excluded/keep.txt\n", encoding="utf-8")
    (root / "nested" / ".gitignore").write_text("!local.txt\nkeep.txt\n", encoding="utf-8")
    for name in ("drop.txt", "nested/drop.txt", "nested/keep.txt", "nested/local.txt", "excluded/keep.txt", "visible.py"):
        (root / name).write_text(_TOKEN, encoding="utf-8")
    assert {f.file_path for f in scan_dir(root)} == {"nested/local.txt", "visible.py"}


def test_gitignore_globstar_anchoring_escaping_and_directory_rules(tmp_path: Path) -> None:
    root = _source(tmp_path)
    for directory in ("a/b", "cache", "sub"):
        (root / directory).mkdir(parents=True)
    (root / ".gitignore").write_text(
        "**/drop?.txt\n/top.txt\ncache/\n\\#literal\n\\!literal\nspace\\ \nplain   \n",
        encoding="utf-8",
    )
    names = ["drop1.txt", "a/b/drop2.txt", "top.txt", "sub/top.txt", "cache/one", "#literal", "!literal", "plain", "a/b/keep.txt"]
    if sys.platform != "win32":
        names.append("space ")
    for name in names:
        (root / name).write_text(_TOKEN, encoding="utf-8")
    assert {f.file_path for f in scan_dir(root)} == {"sub/top.txt", "a/b/keep.txt"}
    rules = _read_gitignore(root)
    assert any(rule.matches(root / "space ", is_dir=False) for rule in rules)
    assert not any(rule.matches(root / "space", is_dir=False) for rule in rules)


def test_unignored_dependency_directory_is_scanned_and_symlinks_skipped(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "node_modules").mkdir()
    (root / "node_modules" / "token").write_text(_TOKEN, encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "token").write_text(_TOKEN, encoding="utf-8")
    try:
        (root / "link").symlink_to(root / "node_modules" / "token")
    except OSError:
        if sys.platform != "win32":
            raise
    assert [f.file_path for f in scan_dir(root)] == ["node_modules/token"]


def test_configuration_discovery_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _source(tmp_path)
    explicit = tmp_path / "explicit.toml"
    explicit.write_text(_CONFIG.replace("synthetic", "explicit"), encoding="utf-8")
    environment = tmp_path / "environment.toml"
    environment.write_text(_CONFIG.replace("synthetic", "environment"), encoding="utf-8")
    monkeypatch.setenv("GITLEAKS_CONFIG", str(environment))
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", _CONFIG.replace("synthetic", "inline"))
    assert resolve_catalog(root, explicit).rules[0].id == "explicit"
    assert resolve_catalog(root).rules[0].id == "environment"
    monkeypatch.delenv("GITLEAKS_CONFIG")
    assert resolve_catalog(root).rules[0].id == "inline"
    monkeypatch.delenv("GITLEAKS_CONFIG_TOML")
    assert resolve_catalog(root).rules[0].id == "synthetic"
    (root / ".gitleaks.toml").unlink()
    assert any(rule.id == "github-pat" for rule in resolve_catalog(root).rules)


def test_invalid_higher_priority_config_does_not_fall_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _source(tmp_path)
    monkeypatch.setenv("GITLEAKS_CONFIG", str(tmp_path / "missing.toml"))
    with pytest.raises(FileNotFoundError):
        scan_dir(root)


def test_directory_fingerprint_ignore_and_baseline(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "a.txt").write_text(_TOKEN, encoding="utf-8")
    (root / "b.txt").write_text(_TOKEN, encoding="utf-8")
    original = scan_dir(root)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps([original[0].to_gitleaks_dict(redact=False)]), encoding="utf-8")
    assert [f.file_path for f in scan_dir(root, baseline_path=baseline)] == ["b.txt"]
    (root / ".gitleaksignore").write_text("# Comment\nb.txt:synthetic:1\n", encoding="utf-8")
    assert scan_dir(root, baseline_path=baseline) == []


def test_baseline_checks_secret_not_just_fingerprint(tmp_path: Path) -> None:
    root = _source(tmp_path)
    target = root / "a.txt"
    target.write_text(_TOKEN, encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps([f.to_gitleaks_dict(redact=False) for f in scan_dir(root)]), encoding="utf-8")
    target.write_text("SYNTHETIC_TOKEN_987654", encoding="utf-8")
    assert [f.secret for f in scan_dir(root, baseline_path=baseline)] == ["SYNTHETIC_TOKEN_987654"]


def test_baseline_ignores_fingerprint_but_not_redacted_secret(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "a.txt").write_text(_TOKEN, encoding="utf-8")
    finding = scan_dir(root)[0]
    baseline = tmp_path / "baseline.json"
    item = finding.to_gitleaks_dict(redact=False)
    item["Fingerprint"] = "different"
    baseline.write_text(json.dumps([item]), encoding="utf-8")
    assert scan_dir(root, baseline_path=baseline) == []
    baseline.write_text(json.dumps([finding.to_gitleaks_dict()]), encoding="utf-8")
    assert [f.secret for f in scan_dir(root, baseline_path=baseline)] == [_TOKEN]


def test_size_limit_skips_whole_file_and_uses_decimal_megabytes(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "small.txt").write_text(_TOKEN, encoding="utf-8")
    (root / "large.txt").write_text(_TOKEN + "\n" + "x" * 1_020_000, encoding="utf-8")
    assert [f.file_path for f in scan_dir(root, max_target_megabytes=1)] == ["small.txt"]
    assert {f.file_path for f in scan_dir(root)} == {"small.txt", "large.txt"}


def test_active_config_is_not_scanned_even_when_regex_matches_itself(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / ".gitleaks.toml").write_text(
        '[[rules]]\nid="synthetic"\nregex="SYNTHETIC_TOKEN"\n',
        encoding="utf-8",
    )
    (root / "token.txt").write_text("SYNTHETIC_TOKEN", encoding="utf-8")
    assert [f.file_path for f in scan_dir(root)] == ["token.txt"]
    assert [f.file_path for f in scan_paths(
        [root / ".gitleaks.toml", root / "token.txt"],
    )] == [(root / "token.txt").as_posix()]


def test_baseline_inside_source_is_not_scanned(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / "token.txt").write_text(_TOKEN, encoding="utf-8")
    baseline = root / "baseline.json"
    baseline.write_text(
        json.dumps([finding.to_gitleaks_dict(redact=False) for finding in scan_dir(root)]),
        encoding="utf-8",
    )
    assert scan_dir(root, baseline_path=baseline) == []
    assert scan_paths([baseline], baseline_path=baseline) == []


def test_existing_scanner_retains_configuration(tmp_path: Path) -> None:
    root = _source(tmp_path)
    scanner = create_directory_scanner(root)
    (root / ".gitleaks.toml").write_text("", encoding="utf-8")
    (root / "a.txt").write_text(_TOKEN, encoding="utf-8")
    assert [f.rule_id for f in scan_dir(root, scanner=scanner)] == ["synthetic"]


def test_rule_selection_applied_before_detection(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / ".gitleaks.toml").write_text(_CONFIG + '\n[[rules]]\nid="second"\nregex="OTHER_TOKEN_[0-9]+"\n', encoding="utf-8")
    (root / "a.txt").write_text(_TOKEN + " OTHER_TOKEN_987654", encoding="utf-8")
    assert [f.rule_id for f in scan_dir(root, enable_rules=("second",))] == ["second"]
    with pytest.raises(ValueError, match="Unknown rule"):
        scan_dir(root, enable_rules=("missing",))


def test_global_and_path_allowlist_prunes_directory_nodes(tmp_path: Path) -> None:
    root = _source(tmp_path)
    (root / ".gitleaks.toml").write_text(
        '[allowlist]\ncondition="AND"\npaths=["^excluded$"]\n'
        'regexes=["will-not-match"]\n' + _CONFIG,
        encoding="utf-8",
    )
    (root / "excluded").mkdir()
    (root / "excluded" / "token.txt").write_text(_TOKEN, encoding="utf-8")
    (root / "visible.txt").write_text(_TOKEN, encoding="utf-8")
    assert [f.file_path for f in scan_dir(root)] == ["visible.txt"]


def test_existing_scanner_rule_selection_precedes_generic_deduplication(tmp_path: Path) -> None:
    root = _source(tmp_path)
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (root / ".gitleaks.toml").write_text("[extend]\nuseDefault=true\n", encoding="utf-8")
    (root / "token.txt").write_text(f'api_key = "{token}"', encoding="utf-8")
    scanner = create_directory_scanner(root)
    assert [f.rule_id for f in scan_dir(root, scanner=scanner)] == ["github-pat"]
    assert [f.rule_id for f in scan_dir(root, scanner=scanner, enable_rules=("generic-api-key",))] == ["generic-api-key"]


def test_live_oracle_baseline_and_fingerprint_ignore(tmp_path: Path) -> None:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks oracle unavailable")
    root = _source(tmp_path)
    (root / "a.txt").write_text(_TOKEN, encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    report = tmp_path / "report.json"
    command = [
        binary, "dir", ".", "--config", ".gitleaks.toml", "--no-banner",
        "--log-level", "error", "--report-format", "json", "--report-path", str(report),
    ]
    initial = subprocess.run(command, cwd=root, capture_output=True, check=False)
    assert initial.returncode == 1
    baseline.write_bytes(report.read_bytes())
    oracle_initial = json.loads(baseline.read_text(encoding="utf-8"))
    assert oracle_initial[0]["Fingerprint"] == "a.txt:synthetic:1"
    _assert_report_parity(oracle_initial, scan_dir(root), root)

    unchanged = subprocess.run(
        [*command, "--baseline-path", str(baseline)], cwd=root, capture_output=True, check=False,
    )
    assert unchanged.returncode == 0
    assert scan_dir(root, baseline_path=baseline) == []

    (root / "a.txt").write_text("SYNTHETIC_TOKEN_987654", encoding="utf-8")
    changed = subprocess.run(
        [*command, "--baseline-path", str(baseline)], cwd=root, capture_output=True, check=False,
    )
    assert changed.returncode == 1
    oracle_changed = json.loads(report.read_text(encoding="utf-8"))
    py_changed = scan_dir(root, baseline_path=baseline)
    assert [f.secret for f in py_changed] == ["SYNTHETIC_TOKEN_987654"]
    _assert_report_parity(oracle_changed, py_changed, root)

    (root / ".gitleaksignore").write_text("# Synthetic suppression\na.txt:synthetic:1\n", encoding="utf-8")
    ignored = subprocess.run(command, cwd=root, capture_output=True, check=False)
    assert ignored.returncode == 0
    assert scan_dir(root) == []
