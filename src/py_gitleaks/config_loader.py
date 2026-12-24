"""Runtime Gitleaks TOML configuration loader with ``[extend]`` support.

Uses Python stdlib ``tomllib`` and shares ``py_gitleaks.re2_compat`` with the
build-time rule compiler so custom rules (such as Enaible's
``basic-auth-credentials`` and ``secret-keyword``) go through the exact same
RE2 translation, ReDoS hardening, Aho-Corasick, entropy, and allowlist pipeline.
"""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

from py_gitleaks.re2_compat import (
    apply_redos_hardening,
    hoist_leading_word_prefix,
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
)


def _compile_allowlist(raw: dict[str, Any]) -> CompiledAllowlist:
    raw_cond = str(raw.get("condition", "OR")).upper()
    condition: AllowlistCondition = "AND" if raw_cond == "AND" else "OR"

    raw_target = str(raw.get("regexTarget", "secret")).lower()
    regex_target: RegexTarget
    if raw_target == "match":
        regex_target = "match"
    elif raw_target == "line":
        regex_target = "line"
    else:
        regex_target = "secret"

    paths = tuple(translate_re2_to_python(str(p)) for p in raw.get("paths", ()))
    regexes = tuple(translate_re2_to_python(str(r)) for r in raw.get("regexes", ()))
    stopwords = tuple(sorted({str(s).lower() for s in raw.get("stopwords", ()) if str(s)}))
    return CompiledAllowlist(
        condition=condition,
        regex_target=regex_target,
        paths=paths,
        regexes=regexes,
        stopwords=stopwords,
    )


def _compile_rule(raw_rule: dict[str, Any]) -> CompiledRule:
    rule_id = str(raw_rule["id"])
    description = str(raw_rule.get("description", rule_id))
    raw_regex = raw_rule.get("regex")
    raw_path = raw_rule.get("path")

    regex: CompiledPattern | None = None
    leading_prefix_max = 0
    if raw_regex:
        hardened = apply_redos_hardening(rule_id, str(raw_regex))
        translated = translate_re2_to_python(hardened)
        regex, leading_prefix_max = hoist_leading_word_prefix(translated, rule_id=rule_id)

    path_pat = translate_re2_to_python(str(raw_path)) if raw_path else None

    raw_allowlists: list[dict[str, Any]] = []
    if isinstance(raw_rule.get("allowlist"), dict):
        raw_allowlists.append(raw_rule["allowlist"])
    for item in raw_rule.get("allowlists", ()):
        if isinstance(item, dict):
            raw_allowlists.append(item)
    allowlists = tuple(_compile_allowlist(al) for al in raw_allowlists)

    keywords = tuple(
        sorted({str(k).lower() for k in raw_rule.get("keywords", ()) if str(k)})
    )
    entropy = float(raw_rule.get("entropy", 0.0) or 0.0)
    secret_group = int(raw_rule.get("secretGroup", 0) or 0)

    return CompiledRule(
        id=rule_id,
        description=description,
        regex=regex,
        path=path_pat,
        entropy=entropy,
        secret_group=secret_group,
        keywords=keywords,
        allowlists=allowlists,
        leading_prefix_max=leading_prefix_max,
    )


def load_toml_config_text(
    toml_text: str,
    *,
    base_catalog: CompiledCatalog | None = None,
    config_dir: Path | None = None,
) -> CompiledCatalog:
    """Compile a Gitleaks TOML string into a ``CompiledCatalog``."""
    sha256 = hashlib.sha256(toml_text.encode("utf-8")).hexdigest()
    parsed: dict[str, Any] = tomllib.loads(toml_text)

    extend = parsed.get("extend")
    resolved_base: CompiledCatalog | None = None
    disabled_rules: set[str] = set()

    if isinstance(extend, dict):
        use_default = bool(extend.get("useDefault", False))
        extend_path = extend.get("path")
        raw_disabled = extend.get("disabledRules") or ()
        disabled_rules = {str(r) for r in raw_disabled}

        if use_default:
            resolved_base = base_catalog if base_catalog is not None else DEFAULT_CATALOG
        elif isinstance(extend_path, str) and extend_path.strip():
            target = Path(extend_path)
            if not target.is_absolute() and config_dir is not None:
                target = (config_dir / target).resolve()
            resolved_base = load_toml_config(target, base_catalog=base_catalog)

    raw_global: list[dict[str, Any]] = []
    if isinstance(parsed.get("allowlist"), dict):
        raw_global.append(parsed["allowlist"])
    for item in parsed.get("allowlists", ()):
        if isinstance(item, dict):
            raw_global.append(item)
    custom_global = tuple(_compile_allowlist(al) for al in raw_global)

    custom_rules = [_compile_rule(r) for r in parsed.get("rules", ()) if isinstance(r, dict)]

    if resolved_base is not None:
        merged_global = resolved_base.global_allowlists + custom_global
        custom_by_id = {r.id: r for r in custom_rules}
        merged_rules: list[CompiledRule] = []
        seen_ids: set[str] = set()
        for base_rule in resolved_base.rules:
            if base_rule.id in disabled_rules:
                continue
            if base_rule.id in custom_by_id:
                merged_rules.append(custom_by_id[base_rule.id])
                seen_ids.add(base_rule.id)
            else:
                merged_rules.append(base_rule)
                seen_ids.add(base_rule.id)
        for rule in custom_rules:
            if rule.id in disabled_rules or rule.id in seen_ids:
                continue
            merged_rules.append(rule)
            seen_ids.add(rule.id)
        version = resolved_base.gitleaks_version
        combined_sha = hashlib.sha256(
            f"{resolved_base.config_sha256}:{sha256}".encode()
        ).hexdigest()
    else:
        merged_global = custom_global
        merged_rules = [r for r in custom_rules if r.id not in disabled_rules]
        version = DEFAULT_CATALOG.gitleaks_version
        combined_sha = sha256

    return CompiledCatalog(
        gitleaks_version=version,
        config_sha256=combined_sha,
        global_allowlists=merged_global,
        rules=tuple(merged_rules),
    )


def load_toml_config(
    config_path: str | Path,
    *,
    base_catalog: CompiledCatalog | None = None,
) -> CompiledCatalog:
    """Load and compile a Gitleaks TOML configuration file (supporting ``[extend]``)."""
    path = Path(config_path)
    toml_text = path.read_text(encoding="utf-8")
    return load_toml_config_text(
        toml_text,
        base_catalog=base_catalog,
        config_dir=path.resolve().parent,
    )


load_config = load_toml_config
