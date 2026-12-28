"""Core types, pluggable regex adapter protocol, and exposure-kind taxonomy for py-gitleaks."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

ExposureKind = Literal[
    "prefixed_key",
    "kv_secret",
    "pem_key",
    "jwt",
    "auth_header",
    "cli_basic_auth",
]

AllowlistCondition = Literal["AND", "OR"]
RegexTarget = Literal["secret", "match", "line"]
DecodeKind = Literal["base64", "percent", "hex", "unicode"]


@dataclass(frozen=True, slots=True)
class CompiledPattern:
    """Regex source + flags ready for compilation by a RegexAdapter."""

    source: str
    flags: str = ""


@dataclass(frozen=True, slots=True)
class CompiledAllowlist:
    """Compiled allowlist rule matching Gitleaks allowlist semantics."""

    condition: AllowlistCondition = "OR"
    regex_target: RegexTarget = "secret"
    paths: tuple[CompiledPattern, ...] = ()
    regexes: tuple[CompiledPattern, ...] = ()
    stopwords: tuple[str, ...] = ()
    commits: tuple[str, ...] = ()
    target_rules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Compiled Gitleaks detection rule (content rule or path-only rule)."""

    id: str
    description: str
    regex: CompiledPattern | None = None
    path: CompiledPattern | None = None
    entropy: float = 0.0
    secret_group: int = 0
    keywords: tuple[str, ...] = ()
    allowlists: tuple[CompiledAllowlist, ...] = ()
    leading_prefix_max: int = 0
    leading_prefix_guard: CompiledPattern | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CompiledCatalog:
    """Immutable compiled rule catalog (built-in or extended via TOML)."""

    gitleaks_version: str
    config_sha256: str
    global_allowlists: tuple[CompiledAllowlist, ...]
    rules: tuple[CompiledRule, ...]
    config_path: str | None = None


@dataclass(frozen=True, slots=True)
class RegexMatch:
    """Single match returned by a CompiledRegex."""

    index: int
    text: str
    groups: tuple[str | None, ...] = ()
    group_spans: tuple[tuple[int, int] | None, ...] | None = None


@runtime_checkable
class CompiledRegex(Protocol):
    """Compiled regular expression interface for pluggable regex engines."""

    def test(self, text: str) -> bool:
        """Return True if the pattern matches anywhere in ``text``."""
        ...

    def match_all(self, text: str) -> list[RegexMatch]:
        """Return all non-overlapping matches in ``text``."""
        ...


@runtime_checkable
class RegexAdapter(Protocol):
    """Factory protocol for compiling patterns (stdlib ``re`` or e.g. ``google-re2``)."""

    def compile(self, source: str, flags: str = "") -> CompiledRegex:
        """Compile ``source`` with Gitleaks/Python flag letters (e.g. ``'i'``, ``'m'``, ``'s'``)."""
        ...


@dataclass(frozen=True, slots=True)
class Finding:
    """Secret finding matching Gitleaks JSON report semantics and exact span offsets."""

    rule_id: str
    description: str
    file_path: str | None
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    start_offset: int
    end_offset: int
    secret_start: int
    secret_end: int
    secret: str
    match: str
    line: str
    entropy: float
    fingerprint: str
    exposure_kind: ExposureKind
    decoded_from: DecodeKind | None = None
    tags: tuple[str, ...] = ()

    def to_gitleaks_dict(self, *, redact: bool = True) -> dict[str, Any]:
        """Serialize to a Gitleaks JSON report item (redacted by default)."""
        if redact:
            redacted_secret = "REDACTED" if self.secret else ""
            redacted_match = (
                self.match.replace(self.secret, "REDACTED")
                if self.secret and self.secret in self.match
                else ("REDACTED" if self.match else "")
            )
        else:
            redacted_secret = self.secret
            redacted_match = self.match

        return {
            "RuleID": self.rule_id,
            "Description": self.description,
            "StartLine": self.start_line,
            "EndLine": self.end_line,
            "StartColumn": self.start_column,
            "EndColumn": self.end_column,
            "Match": redacted_match,
            "Secret": redacted_secret,
            "File": self.file_path or "",
            "Entropy": self.entropy,
            "Fingerprint": self.fingerprint,
            "Tags": list(self.tags),
        }


@dataclass(frozen=True, slots=True)
class RedactResult:
    """Result returned by ``redact()``."""

    text: str
    findings: tuple[Finding, ...]
    redacted: bool


@dataclass(frozen=True, slots=True)
class ScannerConfig:
    """Configuration options for ``create_scanner()``."""

    catalog: CompiledCatalog | None = None
    config_path: Path | str | None = None
    regex_adapter: RegexAdapter | None = None
    decode_depth: int = 5
    max_input_chars: int = 0
    enable_rules: tuple[str, ...] = ()
    ignore_gitleaks_allow: bool = False
    allowlist_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    filter_finding: Callable[[Finding], bool] | None = None


@runtime_checkable
class Scanner(Protocol):
    """Stateful compiled secret scanner."""

    @property
    def catalog(self) -> CompiledCatalog: ...

    def scan_dir(
        self,
        path: str | Path,
        *,
        enable_rules: Sequence[str] = (),
        baseline_path: str | Path | None = None,
        gitleaks_ignore_path: str | Path | None = None,
        max_target_megabytes: float = 0,
        decode_depth: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
    ) -> list[Finding]: ...

    def scan(
        self,
        text: str,
        *,
        file_path: str | None = None,
        decode_depth: int | None = None,
        max_input_chars: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
        allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
        filter_finding: Callable[[Finding], bool] | None = None,
    ) -> list[Finding]: ...

    def redact(
        self,
        text: str,
        *,
        replacement: str | Callable[[Finding], str] = "[REDACTED]",
        file_path: str | None = None,
        decode_depth: int | None = None,
        max_input_chars: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
        allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
        filter_finding: Callable[[Finding], bool] | None = None,
    ) -> RedactResult: ...

    def scan_file(
        self,
        path: str | Path,
        *,
        display_path: str | None = None,
        decode_depth: int | None = None,
        max_input_chars: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
        allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
        filter_finding: Callable[[Finding], bool] | None = None,
    ) -> list[Finding]: ...

    def scan_files(
        self,
        paths: Sequence[str | Path],
        *,
        root: str | Path | None = None,
        decode_depth: int | None = None,
        max_input_chars: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
        allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
        filter_finding: Callable[[Finding], bool] | None = None,
    ) -> list[Finding]: ...


_RULE_EXPOSURE_KIND_OVERRIDES: dict[str, ExposureKind] = {
    "private-key": "pem_key",
    "jwt": "jwt",
    "jwt-base64": "jwt",
    "bearer-auth-token": "auth_header",
    "curl-auth-header": "auth_header",
    "twitter-bearer-token": "auth_header",
    "curl-auth-user": "cli_basic_auth",
    "basic-auth-credentials": "cli_basic_auth",
    "generic-api-key": "kv_secret",
    "secret-keyword": "kv_secret",
    "hashicorp-tf-password": "kv_secret",
    "nuget-config-password": "kv_secret",
    "kubernetes-secret-yaml": "kv_secret",
}


def exposure_kind_for_rule(rule_id: str) -> ExposureKind:
    """Map a Gitleaks rule ID onto a canonical exposure-kind taxonomy."""
    exact = _RULE_EXPOSURE_KIND_OVERRIDES.get(rule_id)
    if exact is not None:
        return exact
    if "bearer" in rule_id or "auth-header" in rule_id:
        return "auth_header"
    if "password" in rule_id:
        return "kv_secret"
    return "prefixed_key"


def flags_to_re_int(flags: str) -> int:
    """Convert compact flag letters (``i``, ``m``, ``s``) into Python ``re`` flags."""
    result = re.ASCII
    if "i" in flags:
        result |= re.IGNORECASE
    if "m" in flags:
        result |= re.MULTILINE
    if "s" in flags:
        result |= re.DOTALL
    return result


class _PythonCompiledRegex:
    __slots__ = ("_pattern",)

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self._pattern = pattern

    def test(self, text: str) -> bool:
        return self._pattern.search(text) is not None

    def match_all(self, text: str) -> list[RegexMatch]:
        out: list[RegexMatch] = []
        for m in self._pattern.finditer(text):
            group_count = len(m.groups())
            if group_count:
                groups = m.groups()
                group_spans: tuple[tuple[int, int] | None, ...] = tuple(
                    m.span(i) if m.start(i) >= 0 else None
                    for i in range(1, group_count + 1)
                )
            else:
                groups = ()
                group_spans = ()
            out.append(
                RegexMatch(
                    index=m.start(),
                    text=m.group(0),
                    groups=groups,
                    group_spans=group_spans,
                )
            )
        return out


class PythonRegexAdapter:
    """Default zero-dependency Python stdlib ``re`` adapter (ASCII word/digit semantics)."""

    def compile(self, source: str, flags: str = "") -> CompiledRegex:
        if source.startswith("(?:)(?:)"):
            from py_gitleaks._linear_regex import LinearCurlRegex

            try:
                return LinearCurlRegex(source, flags)
            except ValueError:
                pass
        return _PythonCompiledRegex(re.compile(source, flags_to_re_int(flags)))


PYTHON_REGEX_ADAPTER: RegexAdapter = PythonRegexAdapter()
