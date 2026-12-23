"""Zero-dependency Gitleaks-equivalent content secret detector and redactor."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from gitleaks_py.aho_corasick import AhoCorasick
from gitleaks_py.allowlist import (
    PreparedAllowlist,
    is_finding_allowed,
    is_path_allowed,
    prepare_allowlists,
)
from gitleaks_py.config_loader import load_toml_config
from gitleaks_py.decode import extract_decoded_segments
from gitleaks_py.entropy import shannon_entropy
from gitleaks_py.rules_generated import DEFAULT_CATALOG
from gitleaks_py.types import (
    PYTHON_REGEX_ADAPTER,
    CompiledCatalog,
    CompiledRegex,
    DecodeKind,
    Finding,
    RedactResult,
    RegexAdapter,
    RegexMatch,
    Scanner,
    ScannerConfig,
    exposure_kind_for_rule,
)

_GITLEAKS_ALLOW_MARKER = "gitleaks:allow"
_BINARY_SNIFF_BYTES = 8192
_WORD_PREFIX_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)


@dataclass(frozen=True, slots=True)
class _PreparedRule:
    id: str
    description: str
    regex: CompiledRegex | None
    path: CompiledRegex | None
    entropy: float
    secret_group: int
    allowlists: tuple[PreparedAllowlist, ...]
    leading_prefix_max: int = 0


@dataclass(frozen=True, slots=True)
class _PassContext:
    file_path: str | None
    ignore_gitleaks_allow: bool
    allowlist_regexes: Sequence[re.Pattern[str]]
    filter_finding: Callable[[Finding], bool] | None
    decoded_from: DecodeKind | None
    orig_span: tuple[int, int] | None
    orig_line: str | None
    orig_text: str


class _LineIndex:
    """Lazy newline offset index for O(log L) line/column lookups."""

    __slots__ = ("_starts", "_text")

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: list[int] | None = None

    def _ensure(self) -> list[int]:
        if self._starts is None:
            starts = [0]
            pos = self._text.find("\n")
            while pos != -1:
                starts.append(pos + 1)
                pos = self._text.find("\n", pos + 1)
            self._starts = starts
        return self._starts

    def line_col(self, offset: int) -> tuple[int, int]:
        """Return 1-indexed ``(line, column)`` for character ``offset``."""
        starts = self._ensure()
        idx = bisect.bisect_right(starts, offset) - 1
        if idx < 0:
            idx = 0
        return idx + 1, (offset - starts[idx]) + 1

    def span_line_cols(self, start_offset: int, end_offset: int) -> tuple[int, int, int, int]:
        """Return 1-indexed ``(start_line, end_line, start_col, end_col)``."""
        start_line, start_col = self.line_col(start_offset)
        last_offset = max(start_offset, end_offset - 1)
        end_line, end_col = self.line_col(last_offset)
        return start_line, end_line, start_col, end_col

    def line_text_at(self, offset: int) -> str:
        """Return the single line containing ``offset`` (without trailing CR/LF)."""
        starts = self._ensure()
        idx = bisect.bisect_right(starts, offset) - 1
        if idx < 0:
            idx = 0
        line_start = starts[idx]
        line_end = starts[idx + 1] - 1 if idx + 1 < len(starts) else len(self._text)
        if line_end > line_start and self._text[line_end - 1] == "\r":
            line_end -= 1
        return self._text[line_start:line_end]


def _trim_match_newlines(raw: str) -> tuple[str, int]:
    start = 0
    end = len(raw)
    while start < end and raw[start] in ("\n", "\r"):
        start += 1
    while end > start and raw[end - 1] in ("\n", "\r"):
        end -= 1
    return raw[start:end], start


def _extract_secret(
    match: RegexMatch,
    trimmed_text: str,
    trimmed_start: int,
    secret_group: int,
) -> tuple[str, int, int]:
    secret = trimmed_text
    chosen_idx: int | None = None

    if match.groups:
        if secret_group > 0:
            idx = secret_group - 1
            if idx < len(match.groups):
                candidate = match.groups[idx]
                if candidate:
                    secret = candidate
                    chosen_idx = idx
        else:
            for idx, candidate in enumerate(match.groups):
                if candidate:
                    secret = candidate
                    chosen_idx = idx
                    break

    if (
        chosen_idx is not None
        and match.group_spans is not None
        and chosen_idx < len(match.group_spans)
        and match.group_spans[chosen_idx] is not None
    ):
        span = match.group_spans[chosen_idx]
        assert span is not None
        return secret, span[0], span[1]

    rel = trimmed_text.find(secret)
    secret_start = trimmed_start + rel if rel >= 0 else trimmed_start
    return secret, secret_start, secret_start + len(secret)


def _rule_priority(finding: Finding) -> int:
    if finding.rule_id == "generic-api-key":
        return 1
    return 2


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    if len(findings) <= 1:
        return list(findings)
    ordered = sorted(
        findings,
        key=lambda f: (
            f.secret_start,
            -_rule_priority(f),
            -(f.secret_end - f.secret_start),
            f.rule_id,
        ),
    )
    kept: list[Finding] = []
    for curr in ordered:
        is_dup = any(
            prev.secret_start == curr.secret_start
            and prev.secret_end == curr.secret_end
            and (
                prev.rule_id == curr.rule_id
                or _rule_priority(prev) > _rule_priority(curr)
            )
            for prev in kept
        )
        if not is_dup:
            kept.append(curr)
    return kept


def _matches_custom_allowlist(
    secret: str, regexes: Sequence[re.Pattern[str]]
) -> bool:
    return any(rx.search(secret) is not None for rx in regexes)


def _make_fingerprint(file_path: str | None, rule_id: str, start_line: int) -> str:
    if file_path:
        return f"{file_path}:{rule_id}:{start_line}"
    return f"{rule_id}:{start_line}"


def _is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data[:_BINARY_SNIFF_BYTES]


class _DefaultScanner:
    """Concrete compiled Gitleaks scanner implementation."""

    __slots__ = (
        "_allowlist_regexes",
        "_always_run_indices",
        "_catalog",
        "_decode_depth",
        "_filter_finding",
        "_global_allowlists",
        "_ignore_gitleaks_allow",
        "_keyword_rule_table",
        "_max_input_chars",
        "_path_only_rules",
        "_prefilter",
        "_prepared_rules",
    )

    def __init__(self, config: ScannerConfig) -> None:
        if config.catalog is not None:
            catalog = config.catalog
        elif config.config_path is not None:
            catalog = load_toml_config(config.config_path)
        else:
            catalog = DEFAULT_CATALOG

        adapter: RegexAdapter = (
            config.regex_adapter if config.regex_adapter is not None else PYTHON_REGEX_ADAPTER
        )

        self._catalog = catalog
        self._decode_depth = config.decode_depth
        self._max_input_chars = config.max_input_chars
        self._ignore_gitleaks_allow = config.ignore_gitleaks_allow
        self._allowlist_regexes = config.allowlist_regexes
        self._filter_finding = config.filter_finding
        self._global_allowlists = prepare_allowlists(catalog.global_allowlists, adapter)

        prepared_rules: list[_PreparedRule] = []
        path_only_rules: list[_PreparedRule] = []
        keyword_to_rules: dict[str, list[int]] = {}
        always_run_indices: list[int] = []

        for raw in catalog.rules:
            compiled_rule = _PreparedRule(
                id=raw.id,
                description=raw.description,
                regex=adapter.compile(raw.regex.source, raw.regex.flags)
                if raw.regex is not None
                else None,
                path=adapter.compile(raw.path.source, raw.path.flags)
                if raw.path is not None
                else None,
                entropy=raw.entropy,
                secret_group=raw.secret_group,
                allowlists=prepare_allowlists(raw.allowlists, adapter),
                leading_prefix_max=raw.leading_prefix_max,
            )
            if compiled_rule.regex is None:
                if compiled_rule.path is not None:
                    path_only_rules.append(compiled_rule)
                continue

            idx = len(prepared_rules)
            prepared_rules.append(compiled_rule)
            if not raw.keywords:
                always_run_indices.append(idx)
            else:
                for kw in raw.keywords:
                    bucket = keyword_to_rules.get(kw)
                    if bucket is None:
                        keyword_to_rules[kw] = [idx]
                    else:
                        bucket.append(idx)

        unique_keywords = list(keyword_to_rules.keys())
        self._prepared_rules = tuple(prepared_rules)
        self._path_only_rules = tuple(path_only_rules)
        self._always_run_indices = tuple(always_run_indices)
        self._keyword_rule_table = tuple(tuple(keyword_to_rules[k]) for k in unique_keywords)
        self._prefilter = AhoCorasick(unique_keywords)

    @property
    def catalog(self) -> CompiledCatalog:
        return self._catalog

    def _evaluate_path_only_rules(
        self,
        file_path: str | None,
        filter_finding: Callable[[Finding], bool] | None,
        out: list[Finding],
    ) -> None:
        if not file_path or not self._path_only_rules:
            return
        for rule in self._path_only_rules:
            if rule.path is None or not rule.path.test(file_path):
                continue
            if is_path_allowed(file_path, rule.allowlists):
                continue
            finding = Finding(
                rule_id=rule.id,
                description=rule.description,
                file_path=file_path,
                start_line=0,
                end_line=0,
                start_column=0,
                end_column=0,
                start_offset=0,
                end_offset=0,
                secret_start=0,
                secret_end=0,
                secret="",
                match=f"file detected: {file_path}",
                line="",
                entropy=0.0,
                fingerprint=_make_fingerprint(file_path, rule.id, 0),
                exposure_kind=exposure_kind_for_rule(rule.id),
                decoded_from=None,
            )
            if filter_finding is not None and not filter_finding(finding):
                continue
            out.append(finding)

    def _evaluate_rule(
        self,
        rule: _PreparedRule,
        text: str,
        line_index: _LineIndex,
        orig_line_index: _LineIndex,
        ctx: _PassContext,
        out: list[Finding],
    ) -> None:
        if rule.regex is None:
            return
        if rule.path is not None and (not ctx.file_path or not rule.path.test(ctx.file_path)):
            return
        if is_path_allowed(ctx.file_path, rule.allowlists):
            return

        matches = rule.regex.match_all(text)
        prev_end = 0
        for m in matches:
            trimmed, lead_trim = _trim_match_newlines(m.text)
            if not trimmed:
                continue
            start_offset = m.index + lead_trim
            end_offset = start_offset + len(trimmed)
            if rule.leading_prefix_max > 0 and lead_trim == 0:
                limit = max(prev_end, start_offset - rule.leading_prefix_max)
                ext = start_offset
                while ext > limit and text[ext - 1] in _WORD_PREFIX_CHARS:
                    ext -= 1
                if ext < start_offset:
                    start_offset = ext
                    trimmed = text[start_offset:end_offset]
            prev_end = end_offset
            line = ctx.orig_line if ctx.orig_line is not None else line_index.line_text_at(start_offset)

            if not ctx.ignore_gitleaks_allow and _GITLEAKS_ALLOW_MARKER in line:
                continue

            secret, secret_start, secret_end = _extract_secret(
                m, trimmed, start_offset, rule.secret_group
            )
            entropy = shannon_entropy(secret)
            if rule.entropy > 0.0 and entropy <= rule.entropy:
                continue

            if is_finding_allowed(
                file_path=ctx.file_path,
                secret=secret,
                match=trimmed,
                line=line,
                allowlists=self._global_allowlists,
            ):
                continue
            if is_finding_allowed(
                file_path=ctx.file_path,
                secret=secret,
                match=trimmed,
                line=line,
                allowlists=rule.allowlists,
            ):
                continue
            if ctx.allowlist_regexes and _matches_custom_allowlist(secret, ctx.allowlist_regexes):
                continue

            if ctx.orig_span is not None:
                final_start, final_end = ctx.orig_span
                final_secret_start, final_secret_end = ctx.orig_span
                start_line, end_line, start_col, end_col = orig_line_index.span_line_cols(
                    final_start, final_end
                )
            else:
                final_start = start_offset
                final_end = end_offset
                final_secret_start = secret_start
                final_secret_end = secret_end
                start_line, end_line, start_col, end_col = line_index.span_line_cols(
                    final_start, final_end
                )

            finding = Finding(
                rule_id=rule.id,
                description=rule.description,
                file_path=ctx.file_path,
                start_line=start_line,
                end_line=end_line,
                start_column=start_col,
                end_column=end_col,
                start_offset=final_start,
                end_offset=final_end,
                secret_start=final_secret_start,
                secret_end=final_secret_end,
                secret=secret,
                match=trimmed,
                line=line,
                entropy=entropy,
                fingerprint=_make_fingerprint(ctx.file_path, rule.id, start_line),
                exposure_kind=exposure_kind_for_rule(rule.id),
                decoded_from=ctx.decoded_from,
            )
            if ctx.filter_finding is not None and not ctx.filter_finding(finding):
                continue
            out.append(finding)

    def _scan_pass(
        self,
        text: str,
        orig_line_index: _LineIndex,
        ctx: _PassContext,
        out: list[Finding],
    ) -> None:
        if not text:
            return
        matched_kw_ids = self._prefilter.match_all_unique(text.lower())
        candidate_rules: set[int] = set(self._always_run_indices)
        for kw_id in matched_kw_ids:
            candidate_rules.update(self._keyword_rule_table[kw_id])
        if not candidate_rules:
            return
        line_index = orig_line_index if text is ctx.orig_text else _LineIndex(text)
        for rule_idx in sorted(candidate_rules):
            self._evaluate_rule(
                self._prepared_rules[rule_idx],
                text,
                line_index,
                orig_line_index,
                ctx,
                out,
            )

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
    ) -> list[Finding]:
        if is_path_allowed(file_path, self._global_allowlists):
            return []

        eff_filter = filter_finding if filter_finding is not None else self._filter_finding
        findings: list[Finding] = []
        self._evaluate_path_only_rules(file_path, eff_filter, findings)

        if not text:
            return findings

        eff_max_chars = (
            max_input_chars if max_input_chars is not None else self._max_input_chars
        )
        bounded_text = text[:eff_max_chars] if eff_max_chars > 0 and len(text) > eff_max_chars else text
        eff_decode_depth = decode_depth if decode_depth is not None else self._decode_depth
        eff_ignore_allow = (
            ignore_gitleaks_allow
            if ignore_gitleaks_allow is not None
            else self._ignore_gitleaks_allow
        )
        eff_allowlist_rx = (
            allowlist_regexes if allowlist_regexes is not None else self._allowlist_regexes
        )

        orig_line_index = _LineIndex(bounded_text)
        self._scan_pass(
            bounded_text,
            orig_line_index,
            _PassContext(
                file_path=file_path,
                ignore_gitleaks_allow=eff_ignore_allow,
                allowlist_regexes=eff_allowlist_rx,
                filter_finding=eff_filter,
                decoded_from=None,
                orig_span=None,
                orig_line=None,
                orig_text=bounded_text,
            ),
            findings,
        )

        if eff_decode_depth > 0:
            segments = extract_decoded_segments(bounded_text)
            for seg in segments:
                orig_line = orig_line_index.line_text_at(seg.orig_start)
                self._scan_pass(
                    seg.decoded,
                    orig_line_index,
                    _PassContext(
                        file_path=file_path,
                        ignore_gitleaks_allow=eff_ignore_allow,
                        allowlist_regexes=eff_allowlist_rx,
                        filter_finding=eff_filter,
                        decoded_from=seg.kind,
                        orig_span=(seg.orig_start, seg.orig_end),
                        orig_line=orig_line,
                        orig_text=bounded_text,
                    ),
                    findings,
                )

        return _deduplicate_findings(findings)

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
    ) -> RedactResult:
        findings = self.scan(
            text,
            file_path=file_path,
            decode_depth=decode_depth,
            max_input_chars=max_input_chars,
            ignore_gitleaks_allow=ignore_gitleaks_allow,
            allowlist_regexes=allowlist_regexes,
            filter_finding=filter_finding,
        )
        if not findings:
            return RedactResult(text=text, findings=(), redacted=False)

        spans: list[tuple[int, int, str]] = []
        for f in findings:
            if f.secret_end <= f.secret_start:
                continue
            val = replacement(f) if callable(replacement) else replacement
            spans.append((f.secret_start, f.secret_end, val))

        if not spans:
            return RedactResult(text=text, findings=tuple(findings), redacted=False)

        spans.sort(key=lambda s: (s[0], -s[1]))
        parts: list[str] = []
        cursor = 0
        for start, end, val in spans:
            if start < cursor:
                continue
            parts.append(text[cursor:start])
            parts.append(val)
            cursor = end
        parts.append(text[cursor:])
        result = "".join(parts)
        return RedactResult(text=result, findings=tuple(findings), redacted=result != text)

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
    ) -> list[Finding]:
        file_obj = Path(path)
        rel_path = display_path if display_path is not None else file_obj.as_posix()

        if is_path_allowed(rel_path, self._global_allowlists):
            return []

        eff_filter = filter_finding if filter_finding is not None else self._filter_finding
        if not file_obj.is_file():
            return []

        raw_bytes = file_obj.read_bytes()
        if _is_binary_bytes(raw_bytes):
            path_findings: list[Finding] = []
            self._evaluate_path_only_rules(rel_path, eff_filter, path_findings)
            return path_findings

        text = raw_bytes.decode("utf-8", errors="replace")
        # For file scans, do not silently truncate unless caller explicitly passed max_input_chars.
        file_max_chars = max_input_chars if max_input_chars is not None else 0
        return self.scan(
            text,
            file_path=rel_path,
            decode_depth=decode_depth,
            max_input_chars=file_max_chars,
            ignore_gitleaks_allow=ignore_gitleaks_allow,
            allowlist_regexes=allowlist_regexes,
            filter_finding=filter_finding,
        )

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
    ) -> list[Finding]:
        root_resolved = Path(root).resolve() if root is not None else None
        all_findings: list[Finding] = []
        for entry in paths:
            file_obj = Path(entry)
            display: str
            if root_resolved is not None:
                try:
                    display = file_obj.resolve().relative_to(root_resolved).as_posix()
                except ValueError:
                    display = file_obj.as_posix()
            else:
                display = file_obj.as_posix()

            all_findings.extend(
                self.scan_file(
                    file_obj,
                    display_path=display,
                    decode_depth=decode_depth,
                    max_input_chars=max_input_chars,
                    ignore_gitleaks_allow=ignore_gitleaks_allow,
                    allowlist_regexes=allowlist_regexes,
                    filter_finding=filter_finding,
                )
            )
        return all_findings


def create_scanner(
    config: ScannerConfig | None = None,
    *,
    config_path: str | Path | None = None,
    catalog: CompiledCatalog | None = None,
    regex_adapter: RegexAdapter | None = None,
    decode_depth: int | None = None,
    max_input_chars: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
    allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
    filter_finding: Callable[[Finding], bool] | None = None,
) -> Scanner:
    """Create a compiled Gitleaks scanner from a ``ScannerConfig`` or keyword options."""
    base = config if config is not None else ScannerConfig()
    merged = ScannerConfig(
        catalog=catalog if catalog is not None else base.catalog,
        config_path=config_path if config_path is not None else base.config_path,
        regex_adapter=regex_adapter if regex_adapter is not None else base.regex_adapter,
        decode_depth=decode_depth if decode_depth is not None else base.decode_depth,
        max_input_chars=max_input_chars if max_input_chars is not None else base.max_input_chars,
        ignore_gitleaks_allow=(
            ignore_gitleaks_allow
            if ignore_gitleaks_allow is not None
            else base.ignore_gitleaks_allow
        ),
        allowlist_regexes=(
            tuple(allowlist_regexes) if allowlist_regexes is not None else base.allowlist_regexes
        ),
        filter_finding=filter_finding if filter_finding is not None else base.filter_finding,
    )
    return _DefaultScanner(merged)


_default_scanner: Scanner | None = None


def _get_default_scanner() -> Scanner:
    global _default_scanner
    if _default_scanner is None:
        _default_scanner = create_scanner()
    return _default_scanner


def scan(
    text: str,
    *,
    file_path: str | None = None,
    decode_depth: int | None = None,
    max_input_chars: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
    allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
    filter_finding: Callable[[Finding], bool] | None = None,
) -> list[Finding]:
    """Scan ``text`` using the default compiled Gitleaks v8.30.1 scanner."""
    return _get_default_scanner().scan(
        text,
        file_path=file_path,
        decode_depth=decode_depth,
        max_input_chars=max_input_chars,
        ignore_gitleaks_allow=ignore_gitleaks_allow,
        allowlist_regexes=allowlist_regexes,
        filter_finding=filter_finding,
    )


def redact(
    text: str,
    *,
    replacement: str | Callable[[Finding], str] = "[REDACTED]",
    file_path: str | None = None,
    decode_depth: int | None = None,
    max_input_chars: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
    allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
    filter_finding: Callable[[Finding], bool] | None = None,
) -> RedactResult:
    """Scan and redact secrets in ``text`` while preserving surrounding syntax."""
    return _get_default_scanner().redact(
        text,
        replacement=replacement,
        file_path=file_path,
        decode_depth=decode_depth,
        max_input_chars=max_input_chars,
        ignore_gitleaks_allow=ignore_gitleaks_allow,
        allowlist_regexes=allowlist_regexes,
        filter_finding=filter_finding,
    )


def scan_file(
    path: str | Path,
    *,
    display_path: str | None = None,
    decode_depth: int | None = None,
    max_input_chars: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
    allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
    filter_finding: Callable[[Finding], bool] | None = None,
) -> list[Finding]:
    """Scan a single file on disk using the default compiled Gitleaks scanner."""
    return _get_default_scanner().scan_file(
        path,
        display_path=display_path,
        decode_depth=decode_depth,
        max_input_chars=max_input_chars,
        ignore_gitleaks_allow=ignore_gitleaks_allow,
        allowlist_regexes=allowlist_regexes,
        filter_finding=filter_finding,
    )


def scan_files(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    decode_depth: int | None = None,
    max_input_chars: int | None = None,
    ignore_gitleaks_allow: bool | None = None,
    allowlist_regexes: Sequence[re.Pattern[str]] | None = None,
    filter_finding: Callable[[Finding], bool] | None = None,
) -> list[Finding]:
    """Scan multiple files on disk using the default compiled Gitleaks scanner."""
    return _get_default_scanner().scan_files(
        paths,
        root=root,
        decode_depth=decode_depth,
        max_input_chars=max_input_chars,
        ignore_gitleaks_allow=ignore_gitleaks_allow,
        allowlist_regexes=allowlist_regexes,
        filter_finding=filter_finding,
    )
