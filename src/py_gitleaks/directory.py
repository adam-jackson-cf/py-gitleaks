"""Zero-dependency directory traversal, configuration discovery and report filtering."""

from __future__ import annotations

import json
import os
import re
import struct
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from py_gitleaks.allowlist import (
    PreparedAllowlist,
    is_directory_path_allowed,
    prepare_allowlists,
)
from py_gitleaks.config_loader import load_toml_config, load_toml_config_text
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import PYTHON_REGEX_ADAPTER, CompiledCatalog, Finding, Scanner


def resolve_catalog(
    source: str | Path | None = None,
    config_path: str | Path | None = None,
) -> CompiledCatalog:
    """Resolve explicit config, environment config, source config, then defaults."""
    configured = config_path if config_path is not None else os.environ.get("GITLEAKS_CONFIG")
    if configured:
        return load_toml_config(configured)
    inline = os.environ.get("GITLEAKS_CONFIG_TOML")
    if inline:
        return load_toml_config_text(inline, config_dir=Path.cwd())
    root = Path(source) if source is not None else Path.cwd()
    if root.is_file():
        root = root.parent
    local = root / ".gitleaks.toml"
    return load_toml_config(local) if local.is_file() else DEFAULT_CATALOG


def create_directory_scanner(
    source: str | Path | None = None,
    *,
    config_path: str | Path | None = None,
    enable_rules: Sequence[str] = (),
    decode_depth: int = 5,
    ignore_gitleaks_allow: bool = False,
) -> Scanner:
    """Create a scanner using directory/CLI configuration discovery."""
    from py_gitleaks.engine import create_scanner

    catalog = resolve_catalog(source, config_path)
    if enable_rules:
        enabled = set(enable_rules)
        unknown = enabled.difference(rule.id for rule in catalog.rules)
        if unknown:
            raise ValueError(f"Unknown rule IDs: {', '.join(sorted(unknown))}")
        catalog = replace(catalog, rules=tuple(r for r in catalog.rules if r.id in enabled))
    return create_scanner(
        catalog=catalog,
        decode_depth=decode_depth,
        ignore_gitleaks_allow=ignore_gitleaks_allow,
    )


def _wildmatch(pattern: str) -> str:
    """Translate Git wildmatch (not fnmatch's slash-matching star) to regex."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            i += 1
            out.append(re.escape(pattern[i]))
        elif char == "*":
            end = i + 1
            while end < len(pattern) and pattern[end] == "*":
                end += 1
            if end - i >= 2 and (i == 0 or pattern[i - 1] == "/") and (
                end == len(pattern) or pattern[end] == "/"
            ):
                if end < len(pattern):
                    out.append("(?:.*/)?")
                    end += 1
                else:
                    out.append(".*")
            else:
                out.append("[^/]*")
            i = end - 1
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            end = i + 1
            if end < len(pattern) and pattern[end] in "!^":
                end += 1
            if end < len(pattern) and pattern[end] == "]":
                end += 1
            while end < len(pattern) and pattern[end] != "]":
                end += 1
            if end == len(pattern):
                out.append(r"\[")
            else:
                content = pattern[i + 1:end]
                if content.startswith("!"):
                    content = "^" + content[1:]
                elif content.startswith("^"):
                    content = "\\" + content
                out.append("(?!/)[" + content.replace("\\", "\\\\") + "]")
                i = end
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


@dataclass(frozen=True, slots=True)
class _IgnoreRule:
    base: Path
    regex: re.Pattern[str]
    negated: bool
    directory_only: bool

    def matches(self, path: Path, is_dir: bool) -> bool:
        if self.directory_only and not is_dir:
            return False
        return self.regex.fullmatch(path.relative_to(self.base).as_posix()) is not None


def _read_gitignore(directory: Path) -> tuple[_IgnoreRule, ...]:
    ignore_file = directory / ".gitignore"
    if not ignore_file.is_file():
        return ()
    rules: list[_IgnoreRule] = []
    for line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        # Only unescaped trailing spaces are insignificant.
        while line.endswith(" "):
            backslashes = len(line[:-1]) - len(line[:-1].rstrip("\\"))
            if backslashes % 2:
                break
            line = line[:-1]
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        directory_only = line.endswith("/")
        if directory_only:
            line = line[:-1]
        anchored = line.startswith("/")
        if anchored:
            line = line[1:]
        if not line:
            continue
        prefix = "(?:.*/)?" if not anchored and "/" not in line else ""
        rules.append(_IgnoreRule(directory, re.compile(prefix + _wildmatch(line)), negated, directory_only))
    return tuple(rules)


def iter_directory_files(
    source: str | Path,
    *,
    global_allowlists: Sequence[PreparedAllowlist] = (),
) -> Iterator[Path]:
    """Yield sorted regular files, honoring nested .gitignore and negation.

    Ignored directories are pruned, just as in Git: a child cannot be re-included
    until its parent directory is re-included. Symlinks and Git metadata are skipped.
    """
    root = Path(source)
    if not root.is_dir():
        raise FileNotFoundError(f"Path not found: {source}")

    def walk(directory: Path, inherited: tuple[_IgnoreRule, ...]) -> Iterator[Path]:
        rules = inherited + _read_gitignore(directory)
        for path in sorted(directory.iterdir()):
            if path.name == ".git" or path.is_symlink():
                continue
            is_dir = path.is_dir()
            if is_directory_path_allowed(path.relative_to(root).as_posix(), global_allowlists):
                continue
            ignored = False
            for rule in rules:
                if rule.matches(path, is_dir):
                    ignored = not rule.negated
            if ignored:
                continue
            if is_dir:
                yield from walk(path, rules)
            elif path.is_file():
                yield path

    yield from walk(root, ())


_BASELINE_DEFAULTS: dict[str, Any] = {
    "RuleID": "", "Description": "", "StartLine": 0, "EndLine": 0,
    "StartColumn": 0, "EndColumn": 0, "Match": "", "Secret": "", "File": "",
    "Commit": "", "Entropy": 0.0, "Author": "", "Email": "", "Date": "",
    "Message": "", "Tags": [],
}


def _baseline_identity(item: dict[str, Any]) -> tuple[Any, ...]:
    values: list[Any] = []
    for key, default in _BASELINE_DEFAULTS.items():
        value = item.get(key, default)
        if key == "Entropy":
            # Go stores finding entropy as float32, including JSON baselines.
            value = struct.unpack("f", struct.pack("f", float(value)))[0]
        elif key == "Tags":
            value = tuple(value or ())
        values.append(value)
    return tuple(values)


def filter_report_findings(
    findings: list[Finding],
    *,
    source: str | Path | None = None,
    baseline_path: str | Path | None = None,
    gitleaks_ignore_path: str | Path | None = None,
) -> list[Finding]:
    """Remove ignored fingerprints and findings identical to baseline report items."""
    root = Path(source) if source is not None else Path.cwd()
    if root.is_file():
        root = root.parent
    ignore = Path(gitleaks_ignore_path) if gitleaks_ignore_path is not None else root / ".gitleaksignore"
    if ignore.is_dir():
        ignore = ignore / ".gitleaksignore"
    fingerprints: set[str] = set()
    if ignore.is_file():
        fingerprints = {
            line.strip() for line in ignore.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
    baseline: set[tuple[Any, ...]] = set()
    if baseline_path is not None:
        items = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        if items is not None and (not isinstance(items, list) or any(not isinstance(i, dict) for i in items)):
            raise ValueError("Baseline must be a JSON array of findings")
        baseline = {_baseline_identity(item) for item in items or ()}
    if not fingerprints and not baseline:
        return findings
    return [
        finding for finding in findings
        if finding.fingerprint not in fingerprints
        and (not baseline or _baseline_identity(finding.to_gitleaks_dict(redact=False)) not in baseline)
    ]


def scan_paths(
    paths: Sequence[str | Path],
    *,
    scanner: Scanner | None = None,
    config_path: str | Path | None = None,
    enable_rules: Sequence[str] = (),
    baseline_path: str | Path | None = None,
    max_target_megabytes: float = 0,
    gitleaks_ignore_path: str | Path | None = None,
) -> list[Finding]:
    """Scan file/directory arguments using the same directory policy as scan_dir."""
    if max_target_megabytes < 0:
        raise ValueError("max_target_megabytes must be non-negative")
    findings: list[Finding] = []
    baseline_file = Path(baseline_path).resolve() if baseline_path is not None else None
    for raw in paths:
        target = Path(raw)
        if baseline_file is not None and target.resolve() == baseline_file:
            continue
        if target.is_dir():
            findings.extend(scan_dir(
                target, scanner=scanner, config_path=config_path, enable_rules=enable_rules,
                baseline_path=baseline_path, max_target_megabytes=max_target_megabytes,
                gitleaks_ignore_path=gitleaks_ignore_path,
            ))
        elif target.is_file():
            if max_target_megabytes and target.stat().st_size > max_target_megabytes * 1_000_000:
                continue
            active = scanner if scanner is not None else create_directory_scanner(
                target, config_path=config_path, enable_rules=enable_rules,
            )
            if active.catalog.config_path is not None and target.resolve() == Path(active.catalog.config_path):
                continue
            findings.extend(filter_report_findings(
                active.scan_file(target, max_input_chars=0), source=target,
                baseline_path=baseline_path, gitleaks_ignore_path=gitleaks_ignore_path,
            ))
        else:
            raise FileNotFoundError(f"Path not found: {raw}")
    return findings


def scan_dir(
    path: str | Path,
    *,
    scanner: Scanner | None = None,
    config_path: str | Path | None = None,
    enable_rules: Sequence[str] = (),
    baseline_path: str | Path | None = None,
    max_target_megabytes: float = 0,
    gitleaks_ignore_path: str | Path | None = None,
    decode_depth: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
) -> list[Finding]:
    """Scan a directory with gitignore-aware traversal and source-relative paths.

    An existing scanner retains its configured rules/options. Without one,
    configuration is discovered from the explicit path, environment and source.
    Zero max_target_megabytes means unlimited; positive limits use decimal MB.
    """
    if max_target_megabytes < 0:
        raise ValueError("max_target_megabytes must be non-negative")
    if scanner is not None and config_path is not None:
        raise ValueError("Pass scanner or config_path, not both")
    if scanner is not None and enable_rules:
        return scanner.scan_dir(
            path, enable_rules=enable_rules, baseline_path=baseline_path,
            max_target_megabytes=max_target_megabytes,
            gitleaks_ignore_path=gitleaks_ignore_path,
            decode_depth=decode_depth, ignore_gitleaks_allow=ignore_gitleaks_allow,
        )
    active = scanner if scanner is not None else create_directory_scanner(
        path, config_path=config_path, enable_rules=enable_rules,
        decode_depth=5 if decode_depth is None else decode_depth,
        ignore_gitleaks_allow=bool(ignore_gitleaks_allow),
    )
    root = Path(path)
    findings: list[Finding] = []
    limit = max_target_megabytes * 1_000_000
    precompiled = getattr(active, "_global_allowlists", None)
    global_allowlists = (
        precompiled
        if precompiled is not None
        else prepare_allowlists(active.catalog.global_allowlists, PYTHON_REGEX_ADAPTER)
    )
    excluded_files = {
        Path(candidate).resolve()
        for candidate in (baseline_path, active.catalog.config_path)
        if candidate is not None
    }
    for target in iter_directory_files(root, global_allowlists=global_allowlists):
        if excluded_files and target.resolve() in excluded_files:
            continue
        if limit and target.stat().st_size > limit:
            continue
        findings.extend(active.scan_file(
            target, display_path=target.relative_to(root).as_posix(), max_input_chars=0,
            decode_depth=decode_depth, ignore_gitleaks_allow=ignore_gitleaks_allow,
        ))
    return filter_report_findings(
        findings, source=path, baseline_path=baseline_path,
        gitleaks_ignore_path=gitleaks_ignore_path,
    )
