#!/usr/bin/env python3
"""Build-time compiler: translates vendored ``config/gitleaks.toml`` (MIT, v8.30.1)
into zero-dependency Python 3.12+ source (``src/py_gitleaks/rules_generated.py``).

Usage:
    uv run python scripts/compile_rules.py
    uv run python scripts/compile_rules.py --check
"""

from __future__ import annotations

import hashlib
import pprint
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from py_gitleaks.re2_compat import (  # noqa: E402
    apply_redos_hardening,
    hoist_leading_word_prefix_guarded,
    translate_re2_to_python,
)
from py_gitleaks.types import (  # noqa: E402
    AllowlistCondition,
    CompiledAllowlist,
    CompiledCatalog,
    CompiledPattern,
    CompiledRule,
    RegexTarget,
)

GITLEAKS_VERSION = "8.30.1"
CONFIG_PATH = ROOT / "config" / "gitleaks.toml"
OUTPUT_PATH = SRC_DIR / "py_gitleaks" / "rules_generated.py"


def compile_allowlist_dict(raw: dict[str, Any]) -> CompiledAllowlist:
    """Compile a raw TOML allowlist table into a ``CompiledAllowlist``."""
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


def _format_pattern(p: CompiledPattern) -> str:
    if p.flags:
        return f"CompiledPattern({p.source!r}, {p.flags!r})"
    return f"CompiledPattern({p.source!r})"


def _format_allowlist(al: CompiledAllowlist, indent: int = 8) -> str:
    pad = " " * indent
    inner = " " * (indent + 4)
    parts: list[str] = []
    if al.condition != "OR":
        parts.append(f"{inner}condition={al.condition!r},")
    if al.regex_target != "secret":
        parts.append(f"{inner}regex_target={al.regex_target!r},")
    if al.paths:
        items = "\n".join(f"{inner}    {_format_pattern(p)}," for p in al.paths)
        parts.append(f"{inner}paths=(\n{items}\n{inner}),")
    if al.regexes:
        items = "\n".join(f"{inner}    {_format_pattern(r)}," for r in al.regexes)
        parts.append(f"{inner}regexes=(\n{items}\n{inner}),")
    if al.stopwords:
        formatted_sw = pprint.pformat(al.stopwords, width=96, compact=True)
        indented_sw = "\n".join(
            f"{inner}    {line}" if idx > 0 else line
            for idx, line in enumerate(formatted_sw.splitlines())
        )
        parts.append(f"{inner}stopwords={indented_sw},")
    if not parts:
        return f"{pad}CompiledAllowlist()"
    body = "\n".join(parts)
    return f"{pad}CompiledAllowlist(\n{body}\n{pad})"


def _format_rule(rule: CompiledRule) -> str:
    lines: list[str] = [
        "        CompiledRule(",
        f"            id={rule.id!r},",
        f"            description={rule.description!r},",
    ]
    if rule.regex is not None:
        lines.append(f"            regex={_format_pattern(rule.regex)},")
    if rule.path is not None:
        lines.append(f"            path={_format_pattern(rule.path)},")
    if rule.entropy:
        lines.append(f"            entropy={rule.entropy!r},")
    if rule.secret_group:
        lines.append(f"            secret_group={rule.secret_group!r},")
    if rule.keywords:
        lines.append(f"            keywords={rule.keywords!r},")
    if rule.allowlists:
        lines.append("            allowlists=(")
        for al in rule.allowlists:
            lines.append(f"{_format_allowlist(al, indent=16)},")
        lines.append("            ),")
    if rule.leading_prefix_max:
        lines.append(f"            leading_prefix_max={rule.leading_prefix_max!r},")
    if rule.leading_prefix_guard is not None:
        lines.append(
            f"            leading_prefix_guard={_format_pattern(rule.leading_prefix_guard)},"
        )
    lines.append("        ),")
    return "\n".join(lines)


def compile_catalog(config_path: Path = CONFIG_PATH) -> tuple[str, CompiledCatalog, list[str]]:
    """Compile ``config/gitleaks.toml`` into Python source code and a ``CompiledCatalog``."""
    raw_bytes = config_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    parsed: dict[str, Any] = tomllib.loads(raw_bytes.decode("utf-8"))

    raw_global: list[dict[str, Any]] = []
    if isinstance(parsed.get("allowlist"), dict):
        raw_global.append(parsed["allowlist"])
    for item in parsed.get("allowlists", ()):
        if isinstance(item, dict):
            raw_global.append(item)
    global_allowlists = tuple(compile_allowlist_dict(al) for al in raw_global)

    rules: list[CompiledRule] = []
    path_only_ids: list[str] = []

    for raw_rule in parsed.get("rules", ()):
        rule_id = str(raw_rule["id"])
        description = str(raw_rule.get("description", rule_id))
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
        else:
            path_only_ids.append(rule_id)

        path_pat = translate_re2_to_python(str(raw_path)) if raw_path else None

        raw_allowlists: list[dict[str, Any]] = []
        if isinstance(raw_rule.get("allowlist"), dict):
            raw_allowlists.append(raw_rule["allowlist"])
        for item in raw_rule.get("allowlists", ()):
            if isinstance(item, dict):
                raw_allowlists.append(item)
        allowlists = tuple(compile_allowlist_dict(al) for al in raw_allowlists)

        keywords = tuple(
            sorted({str(k).lower() for k in raw_rule.get("keywords", ()) if str(k)})
        )
        entropy = float(raw_rule.get("entropy", 0.0) or 0.0)
        secret_group = int(raw_rule.get("secretGroup", 0) or 0)

        rules.append(
            CompiledRule(
                id=rule_id,
                description=description,
                regex=regex,
                path=path_pat,
                entropy=entropy,
                secret_group=secret_group,
                keywords=keywords,
                allowlists=allowlists,
                leading_prefix_max=leading_prefix_max,
                leading_prefix_guard=leading_prefix_guard,
            )
        )

    catalog = CompiledCatalog(
        gitleaks_version=GITLEAKS_VERSION,
        config_sha256=sha256,
        global_allowlists=global_allowlists,
        rules=tuple(rules),
    )

    content_count = sum(1 for r in rules if r.regex is not None)
    global_al_src = "\n".join(f"{_format_allowlist(al, indent=8)}," for al in global_allowlists)
    rules_src = "\n".join(_format_rule(r) for r in rules)

    code = (
        f'"""AUTO-GENERATED from config/gitleaks.toml (Gitleaks v{GITLEAKS_VERSION}, MIT License).\n'
        "\n"
        "Do not edit by hand — regenerate with ``uv run python scripts/compile_rules.py``.\n"
        "\n"
        f"Source SHA-256: {sha256}\n"
        f"Rules compiled: {len(rules)} total ({content_count} content, "
        f"{len(path_only_ids)} path-only: {', '.join(path_only_ids) or 'none'})\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        "from py_gitleaks.types import (\n"
        "    CompiledAllowlist,\n"
        "    CompiledCatalog,\n"
        "    CompiledPattern,\n"
        "    CompiledRule,\n"
        ")\n"
        "\n"
        "DEFAULT_CATALOG = CompiledCatalog(\n"
        f"    gitleaks_version={GITLEAKS_VERSION!r},\n"
        f"    config_sha256={sha256!r},\n"
        "    global_allowlists=(\n"
        f"{global_al_src}\n"
        "    ),\n"
        "    rules=(\n"
        f"{rules_src}\n"
        "    ),\n"
        ")\n"
    )
    return code, catalog, path_only_ids


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    check_only = "--check" in args

    code, catalog, path_only_ids = compile_catalog()
    content_count = sum(1 for r in catalog.rules if r.regex is not None)

    if check_only:
        if not OUTPUT_PATH.is_file():
            print(
                f"{OUTPUT_PATH.relative_to(ROOT)} does not exist; run: uv run python scripts/compile_rules.py",
                file=sys.stderr,
            )
            return 1
        existing = OUTPUT_PATH.read_text(encoding="utf-8")
        if existing != code:
            print(
                "src/py_gitleaks/rules_generated.py is out of date with config/gitleaks.toml; "
                "run: uv run python scripts/compile_rules.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"rules_generated.py up to date ({len(catalog.rules)} total: "
            f"{content_count} content, {len(path_only_ids)} path-only, "
            f"gitleaks v{GITLEAKS_VERSION}, sha256={catalog.config_sha256[:12]})"
        )
        return 0

    OUTPUT_PATH.write_text(code, encoding="utf-8")
    print(
        f"Compiled {len(catalog.rules)} Gitleaks v{GITLEAKS_VERSION} rules "
        f"({content_count} content, {len(path_only_ids)} path-only: "
        f"{', '.join(path_only_ids) or 'none'}) -> src/py_gitleaks/rules_generated.py"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
