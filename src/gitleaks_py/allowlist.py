"""Compiled allowlist evaluator matching Gitleaks ``config/allowlist.go`` and ``detect/detect.go``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from gitleaks_py.aho_corasick import AhoCorasick
from gitleaks_py.types import (
    AllowlistCondition,
    CompiledAllowlist,
    CompiledRegex,
    RegexAdapter,
    RegexTarget,
)


@dataclass(frozen=True, slots=True)
class PreparedAllowlist:
    """Runtime-compiled allowlist with pre-built regexes and stopword automaton."""

    condition: AllowlistCondition
    regex_target: RegexTarget
    paths: tuple[CompiledRegex, ...]
    regexes: tuple[CompiledRegex, ...]
    stopword_trie: AhoCorasick | None


def prepare_allowlists(
    raw: Sequence[CompiledAllowlist] | None,
    adapter: RegexAdapter,
) -> tuple[PreparedAllowlist, ...]:
    """Compile a sequence of ``CompiledAllowlist`` specs using ``adapter``."""
    if not raw:
        return ()
    prepared: list[PreparedAllowlist] = []
    for item in raw:
        prepared.append(
            PreparedAllowlist(
                condition="AND" if item.condition == "AND" else "OR",
                regex_target=item.regex_target,
                paths=tuple(adapter.compile(p.source, p.flags) for p in item.paths),
                regexes=tuple(adapter.compile(r.source, r.flags) for r in item.regexes),
                stopword_trie=AhoCorasick(item.stopwords) if item.stopwords else None,
            )
        )
    return tuple(prepared)


def _any_match(regexes: tuple[CompiledRegex, ...], value: str) -> bool:
    return any(regex.test(value) for regex in regexes)


def is_path_allowed(
    file_path: str | None,
    allowlists: Sequence[PreparedAllowlist],
) -> bool:
    """Return True if ``file_path`` alone satisfies an allowlist.

    Matches Gitleaks ``checkCommitOrPathAllowed``: applies to OR-condition
    allowlists with paths, or AND-condition allowlists whose ONLY criterion is paths.
    """
    if not file_path or not allowlists:
        return False
    for al in allowlists:
        if not al.paths:
            continue
        has_content_checks = bool(al.regexes) or al.stopword_trie is not None
        if al.condition == "AND" and has_content_checks:
            continue
        if _any_match(al.paths, file_path):
            return True
    return False


def is_finding_allowed(
    *,
    file_path: str | None,
    secret: str,
    match: str,
    line: str,
    allowlists: Sequence[PreparedAllowlist],
) -> bool:
    """Return True if a candidate finding is suppressed by any allowlist."""
    if not allowlists:
        return False
    lower_secret: str | None = None

    for al in allowlists:
        checks: list[bool] = []
        if al.paths:
            checks.append(bool(file_path and _any_match(al.paths, file_path)))
        if al.regexes:
            if al.regex_target == "line":
                target = line
            elif al.regex_target == "match":
                target = match
            else:
                target = secret
            checks.append(_any_match(al.regexes, target))
        if al.stopword_trie is not None:
            if lower_secret is None:
                lower_secret = secret.lower()
            checks.append(al.stopword_trie.contains_any(lower_secret))

        if not checks:
            continue
        if al.condition == "AND":
            if all(checks):
                return True
        elif any(checks):
            return True

    return False
