"""Synthetic configuration behavior checked against the exact Gitleaks 8.30.1 CLI."""

from __future__ import annotations

import json
import subprocess
import warnings
from pathlib import Path
from typing import Any

import pytest

from py_gitleaks import create_scanner, load_toml_config, load_toml_config_text
from test_gitleaks_parity import _assert_report_parity, _resolve_gitleaks_binary

_RULE = """[[rules]]
id = "synthetic"
description = "Synthetic token"
regex = '''token=(SYNTH_[A-Z]+)'''
secretGroup = 1
"""
# Expected booleans are (rule/content scan, global directory-source prefilter).
_ALLOWLIST_CASES = [
    pytest.param('condition="AND"\npaths=[\'\\.bb$\']\nregexes=["SAFE"]', "token=SYNTH_SAFE", "sample.bb", (False, False), id="and-bb-both-match"),
    pytest.param('condition="AND"\npaths=[\'\\.bb$\']\nregexes=["SAFE"]', "token=SYNTH_REAL", "sample.bb", (True, False), id="and-bb-content-misses"),
    pytest.param('condition="AND"\npaths=[\'\\.bb$\']\nregexes=["SAFE"]', "token=SYNTH_SAFE", "sample.aa", (True, True), id="and-path-misses"),
    pytest.param('condition="&&"\npaths=[\'\\.bb$\']\nregexes=["SAFE"]', "token=SYNTH_SAFE", "sample.bb", (False, False), id="and-symbol-alias"),
    pytest.param('regexTarget="line"\nregexes=["# SAFE$"]', "token=SYNTH_REAL # SAFE", "sample.bb", (False, False), id="line-target"),
    pytest.param('regexTarget="match"\nregexes=["# SAFE$"]', "token=SYNTH_REAL # SAFE", "sample.bb", (True, True), id="match-excludes-line-suffix"),
    pytest.param('regexTarget="match"\nregexes=["^token="]', "token=SYNTH_REAL", "sample.bb", (False, False), id="match-target"),
    pytest.param('regexTarget="secret"\nregexes=["^token="]', "token=SYNTH_REAL", "sample.bb", (True, True), id="secret-excludes-match-prefix"),
    pytest.param('condition="AND"\ncommits=["ABCDEF"]\nregexes=["SYNTH"]', "token=SYNTH_REAL", "sample.bb", (True, True), id="and-commit-content"),
    pytest.param('condition="AND"\ncommits=["ABCDEF"]\npaths=[\'\\.bb$\']', "token=SYNTH_REAL", "sample.bb", (True, False), id="and-commit-path"),
    pytest.param('condition="OR"\ncommits=["ABCDEF"]\nregexes=["SYNTH"]', "token=SYNTH_REAL", "sample.bb", (False, False), id="or-commit-content"),
    pytest.param('condition="||"\ncommits=["ABCDEF"]\npaths=[\'\\.bb$\']', "token=SYNTH_REAL", "sample.bb", (False, False), id="or-commit-path"),
    pytest.param('commits=["ABCDEF"]', "token=SYNTH_REAL", "sample.bb", (True, True), id="commit-only"),
]


@pytest.fixture(scope="module")
def gitleaks_binary() -> str:
    binary = _resolve_gitleaks_binary()
    if binary is None:
        pytest.skip("Gitleaks 8.30.1 oracle is not installed")
    return binary


def _oracle(
    binary: str, config: Path, source: Path
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]]]:
    report = source.parent / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [
            binary, "dir", str(source), "--config", str(config),
            "--report-format", "json", "--report-path", str(report),
            "--exit-code", "0", "--no-banner", "--log-level", "error",
        ],
        cwd=config.parent,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result, json.loads(report.read_text()) if report.exists() else []


def _assert_parity(binary: str, config: Path, source: Path) -> list[dict[str, Any]]:
    result, expected = _oracle(binary, config, source)
    assert result.returncode == 0, result.stderr
    scanner = create_scanner(config_path=config, decode_depth=0)
    actual = scanner.scan_files(sorted(source.iterdir()), root=source)
    _assert_report_parity(expected, actual, source)
    return expected


def _fixture_files(tmp_path: Path, config: str, text: str, name: str = "sample.bb") -> tuple[Path, Path]:
    source = tmp_path / "source"
    source.mkdir()
    (source / name).write_text(text + "\n", encoding="utf-8")
    config_path = tmp_path / "custom.toml"
    config_path.write_text(config, encoding="utf-8")
    return config_path, source


@pytest.mark.parametrize("allowlist,text,name,detected", _ALLOWLIST_CASES)
@pytest.mark.parametrize("scope", ["global", "rule"])
def test_allowlist_content_conditions(
    allowlist: str, text: str, name: str, detected: tuple[bool, bool], scope: str
) -> None:
    table = "[[allowlists]]" if scope == "global" else "[[rules.allowlists]]"
    catalog = load_toml_config_text(_RULE + f"\n{table}\n" + allowlist)
    findings = create_scanner(catalog=catalog, decode_depth=0).scan(text, file_path=name)
    assert [f.rule_id for f in findings] == (["synthetic"] if detected[0] else [])


@pytest.mark.parametrize("allowlist,text,name,detected", _ALLOWLIST_CASES)
@pytest.mark.parametrize("scope", ["global", "rule"])
def test_live_allowlist_directory_conditions(
    tmp_path: Path, gitleaks_binary: str, allowlist: str, text: str, name: str,
    detected: tuple[bool, bool], scope: str,
) -> None:
    table = "[[allowlists]]" if scope == "global" else "[[rules.allowlists]]"
    config, source = _fixture_files(tmp_path, _RULE + f"\n{table}\n" + allowlist, text, name)
    findings = _assert_parity(gitleaks_binary, config, source)
    assert [f["RuleID"] for f in findings] == (["synthetic"] if detected[scope == "global"] else [])


def test_active_configuration_file_is_excluded(tmp_path: Path, gitleaks_binary: str) -> None:
    source = tmp_path / "source"
    source.mkdir()
    config = source / "gitleaks.toml"
    config.write_text(_RULE + "# token=SYNTH_CONFIG\n", encoding="utf-8")
    (source / "sample.bb").write_text("token=SYNTH_REAL\n", encoding="utf-8")
    assert load_toml_config(config).config_path == str(config.resolve())
    assert load_toml_config_text(_RULE).config_path is None
    assert [f["Secret"] for f in _assert_parity(gitleaks_binary, config, source)] == ["SYNTH_REAL"]


def test_target_rules_are_scoped_after_extension(tmp_path: Path, gitleaks_binary: str) -> None:
    base = tmp_path / "base.toml"
    base.write_text(_RULE + '\n[[rules]]\nid="other"\nregex="other=(SYNTH_[A-Z]+)"\nsecretGroup=1\n')
    config, source = _fixture_files(
        tmp_path,
        f'[extend]\npath={json.dumps(str(base))}\n'
        '[[allowlists]]\ntargetRules=["synthetic"]\npaths=[\'\\.bb$\']\n',
        "token=SYNTH_REAL other=SYNTH_OTHER",
    )
    catalog = load_toml_config(config)
    assert catalog.global_allowlists == ()
    assert [f["RuleID"] for f in _assert_parity(gitleaks_binary, config, source)] == ["other"]


def test_target_rules_and_condition_evaluates_both_path_and_regex(
    tmp_path: Path, gitleaks_binary: str
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "allow.bb").write_text("token=SYNTH_SAFE\n", encoding="utf-8")
    (source / "real.bb").write_text("token=SYNTH_REAL\n", encoding="utf-8")
    (source / "other.aa").write_text("token=SYNTH_SAFE\n", encoding="utf-8")
    config = tmp_path / "custom.toml"
    config.write_text(
        _RULE
        + '\n[[allowlists]]\ntargetRules=["synthetic"]\ncondition="AND"\n'
        + 'paths=[\'\\.bb$\']\nregexes=["SAFE"]\n',
        encoding="utf-8",
    )
    findings = _assert_parity(gitleaks_binary, config, source)
    assert sorted(Path(f["File"]).name for f in findings) == ["other.aa", "real.bb"]


def test_extended_targeted_allowlists_are_not_attached(
    tmp_path: Path, gitleaks_binary: str
) -> None:
    base = tmp_path / "base.toml"
    base.write_text(
        _RULE + '\n[[allowlists]]\ntargetRules=["synthetic"]\nregexes=["SYNTH"]\n'
    )
    config, source = _fixture_files(
        tmp_path, f'[extend]\npath={json.dumps(str(base))}\n', "token=SYNTH_DEMO"
    )
    # v8.30.1 only attaches targetRules from the outermost config.
    assert [f["RuleID"] for f in _assert_parity(gitleaks_binary, config, source)] == ["synthetic"]


def test_unknown_target_rule_is_rejected() -> None:
    with pytest.raises(ValueError, match="does not exist"):
        load_toml_config_text(_RULE + '\n[[allowlists]]\ntargetRules=["missing"]\nregexes=["SAFE"]')


def test_partial_overrides_preserve_and_append(tmp_path: Path, gitleaks_binary: str) -> None:
    base = tmp_path / "base.toml"
    base.write_text(
        '[[rules]]\nid="synthetic"\ndescription="Base description"\n'
        'regex="token=(SYNTH_([A-Z]+))"\nsecretGroup=2\nentropy=0.5\n'
        'path=\'\\.bb$\'\nkeywords=["TOKEN"]\ntags=["base","shared"]\n'
        '[[rules.allowlists]]\nstopwords=["BASEALLOW"]\n'
    )
    config, source = _fixture_files(
        tmp_path,
        f'[extend]\npath={json.dumps(str(base))}\n'
        '[[rules]]\nid="synthetic"\ndescription="Child description"\n'
        'keywords=["unrelated"]\ntags=["shared","child"]\n'
        '[[rules.allowlists]]\nstopwords=["CHILDALLOW"]\n',
        "token=SYNTH_DEMO\ntoken=SYNTH_BASEALLOW\ntoken=SYNTH_CHILDALLOW",
    )
    (source / "ignored.aa").write_text("token=SYNTH_DEMO\n")
    rule, = load_toml_config(config).rules
    assert rule.keywords == ("token", "unrelated")
    assert rule.tags == ("base", "shared", "shared", "child")
    assert rule.secret_group == 2
    assert rule.entropy == 0.5
    findings = _assert_parity(gitleaks_binary, config, source)
    assert [(f["Secret"], f["Description"], f["Tags"]) for f in findings] == [
        ("DEMO", "Child description", ["base", "shared", "shared", "child"])
    ]


def test_zero_overrides_do_not_clear_base_fields(
    tmp_path: Path, gitleaks_binary: str
) -> None:
    base = tmp_path / "base.toml"
    base.write_text(_RULE + 'entropy=1.5\npath=\'\\.bb$\'\nkeywords=["token"]\ntags=["base"]\n')
    config = tmp_path / "child.toml"
    config.write_text(
        f'[extend]\npath={json.dumps(str(base))}\n'
        '[[rules]]\nid="synthetic"\ndescription=""\nregex=""\npath=""\n'
        'entropy=0\nsecretGroup=0\nkeywords=[]\ntags=[]\n'
    )
    rule, = load_toml_config(config).rules
    base_rule, = load_toml_config(base).rules
    assert rule == base_rule
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.bb").write_text("token=SYNTH_DEMO\n")
    assert [f["RuleID"] for f in _assert_parity(gitleaks_binary, config, source)] == ["synthetic"]


def test_disabled_rules_only_remove_inherited_rules(tmp_path: Path, gitleaks_binary: str) -> None:
    base = tmp_path / "base.toml"
    base.write_text(_RULE + '\n[[rules]]\nid="redefined"\nregex="OLD"\n')
    config, source = _fixture_files(
        tmp_path,
        f'[extend]\npath={json.dumps(str(base))}\n'
        'disabledRules=["synthetic","redefined","local"]\n'
        '[[rules]]\nid="redefined"\nregex="NEW"\n'
        '[[rules]]\nid="local"\nregex="LOCAL"\n',
        "token=SYNTH_DEMO NEW LOCAL OLD",
    )
    assert {f["RuleID"] for f in _assert_parity(gitleaks_binary, config, source)} == {"redefined", "local"}


@pytest.mark.parametrize("cycle", [False, True], ids=["depth-limit", "cycle"])
def test_extension_depth_is_bounded_like_upstream(
    tmp_path: Path, gitleaks_binary: str, cycle: bool
) -> None:
    first = tmp_path / "first.toml"
    second = tmp_path / "second.toml"
    second.write_text(f'[extend]\npath={json.dumps(str(first if cycle else tmp_path / "missing.toml"))}\n' + _RULE)
    first.write_text(f'[extend]\npath={json.dumps(str(second))}\n')
    config, source = _fixture_files(tmp_path, f'[extend]\npath={json.dumps(str(first))}\n', "token=SYNTH_DEMO")
    assert [f["RuleID"] for f in _assert_parity(gitleaks_binary, config, source)] == ["synthetic"]


def test_relative_extensions_use_working_directory(
    tmp_path: Path, gitleaks_binary: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "base.toml").write_text(_RULE)
    nested = tmp_path / "nested"
    nested.mkdir()
    config, source = _fixture_files(nested, '[extend]\npath="base.toml"\n', "token=SYNTH_DEMO")
    monkeypatch.chdir(tmp_path)
    assert [f.rule_id for f in create_scanner(config_path=config).scan("token=SYNTH_DEMO")] == ["synthetic"]
    # The oracle helper's cwd is the nested directory, where the base is absent.
    result, _ = _oracle(gitleaks_binary, config, source)
    assert result.returncode != 0
    monkeypatch.chdir(nested)
    with pytest.raises(FileNotFoundError):
        load_toml_config(config)


@pytest.mark.parametrize("minimum,requires_newer", [
    ("8", False),
    ("v8.30", False),
    ("8.30.1-beta.2+build", False),
    ("8.30.1+build", False),
    ("8.30.1.0", False),
    ("8.9.9", False),
    ("8.100.0", True),
    ("999.0.0", True),
    ("999.0.0-alpha", True),
    ("8.30.1.2", True),
])
def test_min_version_accepts_valid_versions_including_future(
    tmp_path: Path, gitleaks_binary: str, minimum: str, requires_newer: bool
) -> None:
    config, source = _fixture_files(tmp_path, f'minVersion="{minimum}"\n' + _RULE, "token=SYNTH_DEMO")
    if requires_newer:
        with pytest.warns(RuntimeWarning, match="requires a newer Gitleaks version"):
            findings = _assert_parity(gitleaks_binary, config, source)
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            findings = _assert_parity(gitleaks_binary, config, source)
    assert [f["RuleID"] for f in findings] == ["synthetic"]


@pytest.mark.parametrize("minimum", ["invalid", " 8.30.1", "8.30.1-", "9223372036854775808.0.0"])
def test_min_version_rejects_malformed_versions(
    tmp_path: Path, gitleaks_binary: str, minimum: str
) -> None:
    config, source = _fixture_files(tmp_path, f'minVersion="{minimum}"\n' + _RULE, "token=SYNTH_DEMO")
    with pytest.raises(ValueError, match="minVersion"):
        load_toml_config(config)
    result, _ = _oracle(gitleaks_binary, config, source)
    assert result.returncode != 0


@pytest.mark.parametrize("allowlist", [
    'condition="XOR"\nregexes=["SAFE"]',
    'regexTarget="LINE"\nregexes=["SAFE"]',
    'description="empty allowlist"',
])
def test_invalid_allowlists_are_rejected(allowlist: str) -> None:
    with pytest.raises(ValueError):
        load_toml_config_text(_RULE + "\n[[rules.allowlists]]\n" + allowlist)


def test_legacy_and_modern_allowlists_cannot_be_combined() -> None:
    with pytest.raises(ValueError, match="cannot be used together"):
        load_toml_config_text(
            _RULE + '\n[rules.allowlist]\nregexes=["SAFE"]\n'
            '[[rules.allowlists]]\nregexes=["OTHER"]\n'
        )
