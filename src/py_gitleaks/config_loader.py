"""Runtime Gitleaks TOML configuration loader with ``[extend]`` support.

Uses Python stdlib ``tomllib`` and shares ``py_gitleaks.re2_compat`` with the
build-time rule compiler so custom rules use the same regex translation and
allowlist pipeline as the built-in catalog.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
import warnings
from dataclasses import replace
from itertools import zip_longest
from pathlib import Path
from typing import Any

from py_gitleaks.re2_compat import (
    apply_redos_hardening,
    hoist_leading_word_prefix_guarded,
    translate_re2_to_python,
)
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import (
    AllowlistCondition,
    CompiledAllowlist,
    CompiledCatalog,
    CompiledPattern,
    CompiledRule,
    RegexTarget,
    flags_to_re_int,
)

_MAX_EXTEND_DEPTH = 2
_MIN_VERSION = re.compile(
    r"v?([0-9]+(?:\.[0-9]+)*)(?:-[0-9A-Za-z~-]+(?:\.[0-9A-Za-z~-]+)*)?"
    r"(?:\+[0-9A-Za-z~-]+(?:\.[0-9A-Za-z~-]+)*)?"
)


def _compile_allowlist(raw: dict[str, Any]) -> CompiledAllowlist:
    raw_cond = str(raw.get("condition", "")).upper()
    if raw_cond not in ("", "OR", "||", "AND", "&&"):
        raise ValueError(f"unknown allowlist condition: {raw_cond!r}")
    condition: AllowlistCondition = "AND" if raw_cond in ("AND", "&&") else "OR"

    raw_target = str(raw.get("regexTarget", ""))
    if raw_target not in ("", "secret", "match", "line"):
        raise ValueError(f"unknown allowlist regexTarget: {raw_target!r}")
    regex_target: RegexTarget = "secret"
    if raw_target == "match":
        regex_target = "match"
    elif raw_target == "line":
        regex_target = "line"

    paths = tuple(translate_re2_to_python(str(p)) for p in raw.get("paths", ()))
    regexes = tuple(translate_re2_to_python(str(r)) for r in raw.get("regexes", ()))
    stopwords = tuple(dict.fromkeys(str(s).lower() for s in raw.get("stopwords", ())))
    commits = tuple(dict.fromkeys(str(c).strip().lower() for c in raw.get("commits", ())))
    if not (paths or regexes or stopwords or commits):
        raise ValueError("allowlist must contain commits, paths, regexes, or stopwords")
    return CompiledAllowlist(
        condition=condition,
        regex_target=regex_target,
        paths=paths,
        regexes=regexes,
        stopwords=stopwords,
        commits=commits,
        target_rules=tuple(str(r) for r in raw.get("targetRules", ())),
    )


def _raw_allowlists(raw: dict[str, Any]) -> list[dict[str, Any]]:
    legacy = raw.get("allowlist")
    modern = raw.get("allowlists", ())
    if isinstance(legacy, dict):
        if modern:
            raise ValueError("allowlist and allowlists cannot be used together")
        return [legacy]
    return [item for item in modern if isinstance(item, dict)]


def _compile_rule(raw_rule: dict[str, Any]) -> CompiledRule:
    rule_id = str(raw_rule.get("id", ""))
    raw_regex = raw_rule.get("regex")
    raw_path = raw_rule.get("path")

    regex: CompiledPattern | None = None
    leading_prefix_max = 0
    leading_prefix_guard: CompiledPattern | None = None
    if raw_regex:
        hardened = apply_redos_hardening(rule_id, str(raw_regex))
        translated = translate_re2_to_python(hardened)
        regex, leading_prefix_max, leading_prefix_guard = hoist_leading_word_prefix_guarded(
            translated, rule_id=rule_id
        )

    return CompiledRule(
        id=rule_id,
        description=str(raw_rule.get("description", "")),
        regex=regex,
        path=translate_re2_to_python(str(raw_path)) if raw_path else None,
        entropy=float(raw_rule.get("entropy", 0.0) or 0.0),
        secret_group=int(raw_rule.get("secretGroup", 0) or 0),
        keywords=tuple(str(k).lower() for k in raw_rule.get("keywords", ())),
        tags=tuple(str(t) for t in raw_rule.get("tags", ())),
        allowlists=tuple(_compile_allowlist(al) for al in _raw_allowlists(raw_rule)),
        leading_prefix_max=leading_prefix_max,
        leading_prefix_guard=leading_prefix_guard,
    )


def _merge_rule(base: CompiledRule, current: CompiledRule) -> CompiledRule:
    # Upstream treats zero/empty scalar values as unset, and appends list fields.
    return replace(
        base,
        description=current.description or base.description,
        regex=current.regex if current.regex is not None else base.regex,
        path=current.path if current.path is not None else base.path,
        entropy=current.entropy or base.entropy,
        secret_group=current.secret_group or base.secret_group,
        keywords=base.keywords + current.keywords,
        tags=base.tags + current.tags,
        allowlists=base.allowlists + current.allowlists,
        leading_prefix_max=(
            current.leading_prefix_max if current.regex is not None else base.leading_prefix_max
        ),
        leading_prefix_guard=(
            current.leading_prefix_guard
            if current.regex is not None
            else base.leading_prefix_guard
        ),
    )


def _validate_min_version(raw: Any) -> None:
    if not raw:
        return
    version = str(raw)
    match = _MIN_VERSION.fullmatch(version)
    if match is None:
        raise ValueError(f"invalid minVersion: {version!r}")
    required = tuple(int(part) for part in match[1].split("."))
    if any(part > 2**63 - 1 for part in required):
        raise ValueError(f"invalid minVersion: {version!r}")
    current = tuple(int(part) for part in DEFAULT_CATALOG.gitleaks_version.split("."))
    # The pinned current version is a stable release: a prerelease with the
    # same numeric version cannot require a newer release, and metadata is ignored.
    for required_part, current_part in zip_longest(required, current, fillvalue=0):
        if required_part == current_part:
            continue
        if required_part > current_part:
            warnings.warn(
                f"config requires a newer Gitleaks version: minVersion {version!r}, "
                f"current {DEFAULT_CATALOG.gitleaks_version}",
                RuntimeWarning,
                stacklevel=3,
            )
        break


def _load_text(
    toml_text: str,
    *,
    base_catalog: CompiledCatalog | None,
    config_dir: Path | None,
    depth: int,
) -> CompiledCatalog:
    sha256 = hashlib.sha256(toml_text.encode("utf-8")).hexdigest()
    parsed: dict[str, Any] = tomllib.loads(toml_text)
    _validate_min_version(parsed.get("minVersion"))

    extend = parsed.get("extend")
    resolved_base: CompiledCatalog | None = None
    disabled_rules: set[str] = set()
    if isinstance(extend, dict) and depth < _MAX_EXTEND_DEPTH:
        use_default = bool(extend.get("useDefault", False))
        extend_path = extend.get("path")
        if use_default and extend_path:
            raise ValueError("extend.path and extend.useDefault cannot both be set")
        disabled_rules = {str(r) for r in extend.get("disabledRules", ())}
        if use_default:
            resolved_base = base_catalog if base_catalog is not None else DEFAULT_CATALOG
        elif isinstance(extend_path, str) and extend_path:
            target = Path(extend_path)
            if not target.is_absolute() and config_dir is not None:
                target = config_dir / target
            resolved_base = _load_text(
                target.read_text(encoding="utf-8"),
                base_catalog=base_catalog,
                config_dir=config_dir,
                depth=depth + 1,
            )

    custom_global = tuple(_compile_allowlist(al) for al in _raw_allowlists(parsed))
    global_allowlists = tuple(al for al in custom_global if not al.target_rules)
    rules = {
        rule.id: rule
        for raw in parsed.get("rules", ())
        if isinstance(raw, dict)
        for rule in (_compile_rule(raw),)
    }

    version = DEFAULT_CATALOG.gitleaks_version
    if resolved_base is not None:
        for base in resolved_base.rules:
            # disabledRules disables inherited rules, never locally defined rules.
            if base.id in disabled_rules:
                continue
            current = rules.get(base.id)
            rules[base.id] = _merge_rule(base, current) if current is not None else base
        rules = dict(sorted(rules.items()))
        global_allowlists += resolved_base.global_allowlists
        version = resolved_base.gitleaks_version
        sha256 = hashlib.sha256(f"{resolved_base.config_sha256}:{sha256}".encode()).hexdigest()

    if depth == 0:
        for rule in rules.values():
            if not rule.id.strip():
                raise ValueError("rule id is missing or empty")
            if rule.regex is None and rule.path is None:
                raise ValueError(f"{rule.id}: both regex and path are empty")
            if rule.regex is not None:
                groups = re.compile(rule.regex.source, flags_to_re_int(rule.regex.flags)).groups
                if rule.secret_group > groups:
                    raise ValueError(f"{rule.id}: invalid regex secret group {rule.secret_group}")
        # Upstream attaches targeted global allowlists only at the outermost level.
        for allowlist in custom_global:
            for rule_id in allowlist.target_rules:
                if rule_id not in rules:
                    raise ValueError(f"allowlist target rule ID {rule_id!r} does not exist")
                rule = rules[rule_id]
                rules[rule_id] = replace(rule, allowlists=(*rule.allowlists, allowlist))

    return CompiledCatalog(
        gitleaks_version=version,
        config_sha256=sha256,
        global_allowlists=global_allowlists,
        rules=tuple(rules.values()),
    )


def load_toml_config_text(
    toml_text: str,
    *,
    base_catalog: CompiledCatalog | None = None,
    config_dir: Path | None = None,
) -> CompiledCatalog:
    """Compile TOML; relative extension paths use cwd unless ``config_dir`` is supplied."""
    return _load_text(toml_text, base_catalog=base_catalog, config_dir=config_dir, depth=0)


def load_toml_config(
    config_path: str | Path,
    *,
    base_catalog: CompiledCatalog | None = None,
) -> CompiledCatalog:
    """Load TOML with Gitleaks' two-level, cwd-relative ``[extend]`` semantics."""
    path = Path(config_path)
    return replace(
        load_toml_config_text(path.read_text(encoding="utf-8"), base_catalog=base_catalog),
        config_path=str(path.resolve()),
    )


load_config = load_toml_config
