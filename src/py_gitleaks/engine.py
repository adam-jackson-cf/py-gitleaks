"""Zero-dependency Gitleaks-equivalent content secret detector and redactor."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from py_gitleaks.aho_corasick import AhoCorasick
from py_gitleaks.allowlist import (
    PreparedAllowlist,
    is_directory_path_allowed,
    is_finding_allowed,
    is_path_allowed,
    prepare_allowlists,
)
from py_gitleaks.decode import extract_decoded_segments
from py_gitleaks.entropy import shannon_entropy
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import (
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
    leading_prefix_guard: CompiledRegex | None = None
    tags: tuple[str, ...] = ()
    needs_line_allowlist: bool = False


@dataclass(frozen=True, slots=True)
class _DecodedRange:
    encoded_start: int
    encoded_end: int
    decoded_start: int
    decoded_end: int
    original: tuple[int, int]
    kinds: frozenset[DecodeKind]
    predecessors: tuple[_DecodedRange, ...]


def _overlaps(segment: _DecodedRange, start: int, end: int) -> bool:
    return segment.decoded_start <= end and segment.decoded_end >= start


def _to_original(
    segments: tuple[_DecodedRange, ...], start: int, end: int
) -> tuple[int, int]:
    mapped: tuple[int, int] | None = None
    for segment in segments:
        if not _overlaps(segment, start, end):
            continue
        if segment.decoded_start <= start and end <= segment.decoded_end:
            return segment.original
        candidate = (
            segment.encoded_start + min(start - segment.decoded_start, 0),
            segment.encoded_end + max(end - segment.decoded_end, 0),
        )
        mapped = candidate if mapped is None else (
            min(mapped[0], candidate[0]), max(mapped[1], candidate[1])
        )
    if mapped is None:
        return start, end
    return _to_original(segments[0].predecessors, *mapped)


@dataclass(frozen=True, slots=True)
class _PassContext:
    file_path: str | None
    ignore_gitleaks_allow: bool
    has_allow_marker: bool
    allowlist_regexes: Sequence[re.Pattern[str]]
    filter_finding: Callable[[Finding], bool] | None
    segments: tuple[_DecodedRange, ...]
    depth: int
    orig_text: str


class _LineIndex:
    """Lazy newline offset index for O(log L) line/column lookups."""

    __slots__ = ("_ascii", "_starts", "_text")

    def __init__(self, text: str) -> None:
        self._text = text
        self._ascii = text.isascii()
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

    def span_line_cols(self, start_offset: int, end_offset: int) -> tuple[int, int, int, int]:
        """Return 1-indexed ``(start_line, end_line, start_col, end_col)``."""
        # Gitleaks columns count UTF-8 bytes from the preceding newline itself.
        starts = self._ensure()
        start_idx = bisect.bisect_right(starts, start_offset + 1) - 1
        start_idx = max(0, start_idx)
        previous = starts[start_idx] - 1 if start_idx else 0
        end_idx = bisect.bisect_left(starts, end_offset + 1) - 1
        end_idx = max(0, end_idx)
        end_previous = starts[end_idx] - 1 if end_idx else 0
        if self._ascii:
            start_col = start_offset - previous + 1
            end_col = end_offset - end_previous
        else:
            start_col = len(self._text[previous:start_offset].encode("utf-8")) + 1
            end_col = len(self._text[end_previous:end_offset].encode("utf-8"))
        # Upstream leaves the end column unset when a multiline match extends
        # beyond the final newline but starts on an earlier line.
        if len(starts) > 1 and start_idx < len(starts) - 1 and end_offset > starts[-1] - 1:
            end_idx, end_col = start_idx, 0
        return start_idx + 1, end_idx + 1, start_col, end_col


def _trim_match_newlines(raw: str) -> tuple[str, int]:
    start = 0
    end = len(raw)
    while start < end and raw[start] == "\n":
        start += 1
    while end > start and raw[end - 1] == "\n":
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


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Apply upstream generic-rule precedence without discarding decode passes."""
    specific_by_line: dict[int, list[str]] = {}
    for finding in findings:
        if "generic" not in finding.rule_id.lower():
            specific_by_line.setdefault(finding.start_line, []).append(finding.secret)
    return [
        finding
        for finding in findings
        if "generic" not in finding.rule_id.lower()
        or not any(
            finding.secret in secret
            for secret in specific_by_line.get(finding.start_line, ())
        )
    ]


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
        "_config",
        "_decode_depth",
        "_filter_finding",
        "_global_allowlists",
        "_global_needs_line_allowlist",
        "_ignore_gitleaks_allow",
        "_keyword_rule_table",
        "_max_input_chars",
        "_path_only_rules",
        "_prefilter",
        "_prepared_rules",
    )

    def __init__(self, config: ScannerConfig) -> None:
        from py_gitleaks.directory import resolve_catalog

        catalog = config.catalog if config.catalog is not None else resolve_catalog(
            config_path=config.config_path
        )
        self._config = replace(config, catalog=catalog)
        unknown_rules = set(config.enable_rules) - {rule.id for rule in catalog.rules}
        if unknown_rules:
            raise ValueError(f"Unknown rule IDs: {', '.join(sorted(unknown_rules))}")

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
        self._global_needs_line_allowlist = any(
            al.regexes and al.regex_target == "line" for al in self._global_allowlists
        )

        prepared_rules: list[_PreparedRule] = []
        path_only_rules: list[_PreparedRule] = []
        keyword_to_rules: dict[str, list[int]] = {}
        always_run_indices: list[int] = []

        for raw in catalog.rules:
            if config.enable_rules and raw.id not in config.enable_rules:
                continue
            rule_allowlists = prepare_allowlists(raw.allowlists, adapter)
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
                allowlists=rule_allowlists,
                leading_prefix_max=raw.leading_prefix_max,
                leading_prefix_guard=adapter.compile(
                    raw.leading_prefix_guard.source, raw.leading_prefix_guard.flags
                )
                if raw.leading_prefix_guard is not None
                else None,
                tags=raw.tags,
                needs_line_allowlist=any(
                    al.regexes and al.regex_target == "line" for al in rule_allowlists
                ),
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
        self._prefilter = AhoCorasick(unique_keywords, ascii_dfa=True)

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
                tags=rule.tags,
            )
            if filter_finding is not None and not filter_finding(finding):
                continue
            out.append(finding)

    def _evaluate_rule(
        self,
        rule: _PreparedRule,
        text: str,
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
        needs_line_for_allowlist = self._global_needs_line_allowlist or rule.needs_line_allowlist
        orig_text = ctx.orig_text
        orig_len = len(orig_text)
        cached_line_start = -2
        cached_line_end = -2
        cached_line = ""
        cached_has_allow = False

        def _get_orig_line(f_start: int, f_end: int) -> tuple[str, bool]:
            nonlocal cached_line_start, cached_line_end, cached_line, cached_has_allow
            if cached_line_start <= f_start and f_end <= cached_line_end:
                return cached_line, cached_has_allow
            nl_start = orig_text.rfind("\n", 0, f_start)
            nl_end = orig_text.find("\n", f_end)
            line_val = orig_text[max(0, nl_start) : nl_end if nl_end >= 0 else None]
            has_allow = ctx.has_allow_marker and (_GITLEAKS_ALLOW_MARKER in line_val)
            # Cache only single-line spans so any later match inside [start, end] shares the exact line.
            span_start = nl_start + 1
            span_end = nl_end if nl_end >= 0 else orig_len
            if "\n" not in orig_text[f_start:f_end]:
                cached_line_start = span_start
                cached_line_end = span_end
                cached_line = line_val
                cached_has_allow = has_allow
            return line_val, has_allow

        for m in matches:
            trimmed, lead_trim = _trim_match_newlines(m.text)
            if not trimmed:
                continue
            newlines_trimmed = len(trimmed) < len(m.text)
            start_offset = m.index + lead_trim
            end_offset = start_offset + len(trimmed)
            report_start = m.index
            if (
                rule.leading_prefix_max > 0
                and lead_trim == 0
                and (
                    rule.leading_prefix_guard is None
                    or rule.leading_prefix_guard.test(trimmed)
                )
            ):
                limit = max(prev_end, start_offset - rule.leading_prefix_max)
                ext = start_offset
                while ext > limit and text[ext - 1] in _WORD_PREFIX_CHARS:
                    ext -= 1
                if ext < start_offset:
                    start_offset = ext
                    report_start = ext
                    trimmed = text[start_offset:end_offset]
            prev_end = end_offset
            overlapping = tuple(
                segment for segment in ctx.segments
                if _overlaps(segment, start_offset, end_offset)
            )
            if ctx.segments and not overlapping:
                continue
            if overlapping:
                final_start, final_end = _to_original(overlapping, start_offset, end_offset)
                final_report_start, final_report_end = final_start, final_end
                final_secret_start, final_secret_end = final_start, final_end
                kinds = frozenset(kind for segment in overlapping for kind in segment.kinds)
                meta_tags = (
                    *(f"decoded:{kind}" for kind in ("percent", "unicode", "hex", "base64")
                      if kind in kinds),
                    f"decode-depth:{ctx.depth}",
                )
                kind_order: tuple[DecodeKind, ...] = ("base64", "percent", "hex", "unicode")
                decoded_from = next(kind for kind in kind_order if kind in kinds)
            else:
                final_start, final_end = start_offset, end_offset
                final_report_start, final_report_end = report_start, report_start + len(trimmed)
                kinds = frozenset()
                meta_tags = ()
                decoded_from = None

            if newlines_trimmed:
                # Match upstream detect/detect.go: re-run group extraction on the
                # newline-trimmed match so leading/trailing '\n' captured inside a
                # secret group cannot leak into Finding.secret.
                sub_matches = rule.regex.match_all(trimmed)
                if sub_matches:
                    sub = sub_matches[0]
                    sub_spans = (
                        tuple(
                            (s[0] + start_offset, s[1] + start_offset)
                            if s is not None
                            else None
                            for s in sub.group_spans
                        )
                        if sub.group_spans is not None
                        else None
                    )
                    sub_shifted = RegexMatch(
                        index=start_offset + sub.index,
                        text=sub.text,
                        groups=sub.groups,
                        group_spans=sub_spans,
                    )
                    secret, secret_start, secret_end = _extract_secret(
                        sub_shifted, trimmed, start_offset, rule.secret_group
                    )
                else:
                    secret, secret_start, secret_end = trimmed, start_offset, end_offset
            else:
                secret, secret_start, secret_end = _extract_secret(
                    m, trimmed, start_offset, rule.secret_group
                )
            entropy = shannon_entropy(secret)
            if rule.entropy > 0.0 and entropy <= rule.entropy:
                continue

            line: str | None = None
            if ctx.has_allow_marker:
                line, has_allow = _get_orig_line(final_start, final_end)
                if has_allow:
                    continue

            if needs_line_for_allowlist:
                if overlapping:
                    current_start = min(segment.decoded_start for segment in overlapping)
                    current_end = max(segment.decoded_end for segment in overlapping)
                    current_start = max(0, text.rfind("\n", 0, current_start + 1))
                    next_newline = text.find("\n", current_end)
                    current_line = text[current_start:next_newline if next_newline >= 0 else None]
                else:
                    if line is None:
                        line, _ = _get_orig_line(final_start, final_end)
                    current_line = line
            else:
                current_line = ""

            if self._global_allowlists and is_finding_allowed(
                file_path=ctx.file_path,
                secret=secret,
                match=trimmed,
                line=current_line,
                allowlists=self._global_allowlists,
            ):
                continue
            if rule.allowlists and is_finding_allowed(
                file_path=ctx.file_path,
                secret=secret,
                match=trimmed,
                line=current_line,
                allowlists=rule.allowlists,
            ):
                continue
            if ctx.allowlist_regexes and _matches_custom_allowlist(secret, ctx.allowlist_regexes):
                continue

            if line is None:
                line, _ = _get_orig_line(final_start, final_end)

            if not overlapping:
                final_secret_start, final_secret_end = secret_start, secret_end
            start_line, end_line, start_col, end_col = orig_line_index.span_line_cols(
                final_report_start, final_report_end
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
                decoded_from=decoded_from,
                tags=rule.tags + meta_tags,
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
        for rule_idx in sorted(candidate_rules):
            self._evaluate_rule(
                self._prepared_rules[rule_idx],
                text,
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
        if eff_max_chars > 0 and len(text) > eff_max_chars:
            raise ValueError("Input exceeds explicit max_input_chars limit")
        bounded_text = text
        eff_decode_depth = decode_depth if decode_depth is not None else self._decode_depth
        eff_ignore_allow = (
            ignore_gitleaks_allow
            if ignore_gitleaks_allow is not None
            else self._ignore_gitleaks_allow
        )
        eff_allowlist_rx = (
            allowlist_regexes if allowlist_regexes is not None else self._allowlist_regexes
        )

        has_allow_marker = (not eff_ignore_allow) and (_GITLEAKS_ALLOW_MARKER in bounded_text)
        orig_line_index = _LineIndex(bounded_text)
        self._scan_pass(
            bounded_text,
            orig_line_index,
            _PassContext(
                file_path=file_path,
                ignore_gitleaks_allow=eff_ignore_allow,
                has_allow_marker=has_allow_marker,
                allowlist_regexes=eff_allowlist_rx,
                filter_finding=eff_filter,
                segments=(),
                depth=0,
                orig_text=bounded_text,
            ),
            findings,
        )

        current_text = bounded_text
        predecessors: tuple[_DecodedRange, ...] = ()
        for depth in range(1, max(0, eff_decode_depth) + 1):
            decoded = extract_decoded_segments(current_text)
            if not decoded:
                break
            pieces: list[str] = []
            ranges: list[_DecodedRange] = []
            cursor = 0
            shift = 0
            for segment in decoded:
                pieces.append(current_text[cursor:segment.orig_start])
                pieces.append(segment.decoded)
                start = segment.orig_start + shift
                kinds = frozenset({segment.kind}).union(
                    kind for prior in predecessors
                    if _overlaps(prior, segment.orig_start, segment.orig_end)
                    for kind in prior.kinds
                )
                ranges.append(_DecodedRange(
                    encoded_start=segment.orig_start,
                    encoded_end=segment.orig_end,
                    decoded_start=start,
                    decoded_end=start + len(segment.decoded),
                    original=_to_original(predecessors, segment.orig_start, segment.orig_end),
                    kinds=kinds,
                    predecessors=predecessors,
                ))
                shift += len(segment.decoded) - (segment.orig_end - segment.orig_start)
                cursor = segment.orig_end
            pieces.append(current_text[cursor:])
            current_text = "".join(pieces)
            predecessors = tuple(ranges)
            self._scan_pass(
                current_text, orig_line_index,
                _PassContext(
                    file_path=file_path,
                    ignore_gitleaks_allow=eff_ignore_allow,
                    has_allow_marker=has_allow_marker,
                    allowlist_regexes=eff_allowlist_rx,
                    filter_finding=eff_filter,
                    segments=predecessors,
                    depth=depth,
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
        if self._catalog.config_path is not None and file_obj.resolve() == Path(self._catalog.config_path):
            return []
        rel_path = display_path if display_path is not None else file_obj.as_posix()

        if is_directory_path_allowed(rel_path, self._global_allowlists):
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


    def scan_dir(
        self,
        path: str | Path,
        *,
        enable_rules: Sequence[str] = (),
        baseline_path: str | Path | None = None,
        max_target_megabytes: float = 0,
        gitleaks_ignore_path: str | Path | None = None,
        decode_depth: int | None = None,
        ignore_gitleaks_allow: bool | None = None,
    ) -> list[Finding]:
        from py_gitleaks.directory import scan_dir

        scanner = create_scanner(replace(self._config, enable_rules=tuple(enable_rules))) if enable_rules else self
        return scan_dir(
            path,
            scanner=scanner,
            baseline_path=baseline_path,
            max_target_megabytes=max_target_megabytes,
            gitleaks_ignore_path=gitleaks_ignore_path,
            decode_depth=decode_depth,
            ignore_gitleaks_allow=ignore_gitleaks_allow,
        )


def create_scanner(
    config: ScannerConfig | None = None,
    *,
    config_path: str | Path | None = None,
    catalog: CompiledCatalog | None = None,
    enable_rules: Sequence[str] | None = None,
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
        enable_rules=tuple(enable_rules) if enable_rules is not None else base.enable_rules,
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
        _default_scanner = create_scanner(catalog=DEFAULT_CATALOG)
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
