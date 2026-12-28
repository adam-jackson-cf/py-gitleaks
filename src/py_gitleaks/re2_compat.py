"""RE2-to-Python ``re`` translation and compile-time ReDoS hardening.

Shared by both ``scripts/compile_rules.py`` (ahead-of-time catalog compilation)
and ``py_gitleaks.config_loader`` (runtime TOML extension loading).
"""

from __future__ import annotations

import re

from py_gitleaks.types import CompiledPattern, flags_to_re_int

_CURL_MULTILINE_WILDCARD = r"(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})"
_CURL_MULTILINE_ALT = r"(?:.*|.*(?:[\r\n]{1,2}.*){1,5})"
_LINEAR_CURL_MARKER = "(?:)(?:)"
_LINEAR_CURL_SUFFIX_MARKER = r"[ \t\n\r](?:-"
_GENERIC_API_KEY_ALT = (
    r"(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)"
)
_ATLASSIAN_BRANCH1_PREFIX = (
    r"(?:(?-i:ATLASSIAN|[Aa]tlassian)|(?-i:CONFLUENCE|[Cc]onfluence)|(?-i:JIRA|[Jj]ira))"
)
_ATLASSIAN_BRANCH2_SUFFIX = r'''|\b(ATATT3[A-Za-z0-9_\-=]{186})(?:[\x60'"\s;]|\\[nr]|$)'''

_DUP_PREFIX_RE = re.compile(
    r"\[\\w\.-\]\{0,50\}\?\(\?:(?:\(\?[imsU-]+\))?\[\\w\.-\]\{0,50\}\?"
)
_LEADING_WORD_PREFIX_RE = re.compile(r"^\[\\w\.-\]\{0,(\d+)\}\?")
_BARE_INLINE_FLAG_RE = re.compile(r"\(\?([imsU-]+)\)")
_SCOPED_INLINE_FLAG_RE = re.compile(r"\(\?([imsU-]+):")
_NAMED_GROUP_RE = re.compile(r"\(\?P(?:<[^>]+>|=[^)]+\))")
_QUANT_BRACE_RE = re.compile(r"\{\d+(?:,\d*)?\}")

_POSIX_CLASSES: dict[str, str] = {
    "[:alnum:]": "A-Za-z0-9",
    "[:alpha:]": "A-Za-z",
    "[:ascii:]": r"\x00-\x7f",
    "[:blank:]": " \t",
    "[:cntrl:]": r"\x00-\x1f\x7f",
    "[:digit:]": "0-9",
    "[:graph:]": "!-~",
    "[:lower:]": "a-z",
    "[:print:]": " -~",
    "[:punct:]": r"""!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~""",
    "[:space:]": r"\t\n\x0b\x0c\r ",
    "[:upper:]": "A-Z",
    "[:word:]": "0-9A-Za-z_",
    "[:xdigit:]": "0-9A-Fa-f",
}


def apply_redos_hardening(rule_id: str, pattern: str) -> str:
    """Apply compile-time ReDoS hardening for backtracking NFA regex engines."""
    out = _DUP_PREFIX_RE.sub(lambda _m: r"[\w.-]{0,100}?(?:", pattern)
    if (
        (
            rule_id == "curl-auth-header"
            and out.startswith(r"\bcurl\b" + _CURL_MULTILINE_WILDCARD + _LINEAR_CURL_SUFFIX_MARKER)
        )
        or (
            rule_id == "curl-auth-user"
            and out.startswith(r"\bcurl\b" + _CURL_MULTILINE_ALT + _LINEAR_CURL_SUFFIX_MARKER)
        )
    ):
        # Keep the original regex language, captures, and greediness. The
        # default adapter recognizes two empty noncapturing groups as its marker.
        # Unlike regex comments, these groups are valid in both Python and RE2.
        out = _LINEAR_CURL_MARKER + out
    return out


def _has_top_level_alternation(source: str) -> bool:
    """Return True if ``source`` contains an ungrouped ``|`` at paren depth 0."""
    depth = 0
    in_class = False
    class_len = 0
    class_negated = False
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            if in_class:
                class_len += 1
            continue
        if in_class:
            if ch == "^" and class_len == 0 and not class_negated:
                class_negated = True
            elif ch == "]" and class_len > 0:
                in_class = False
            else:
                class_len += 1
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_len = 0
            class_negated = False
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            return True
        i += 1
    return False


def hoist_leading_word_prefix_guarded(
    pattern: CompiledPattern,
    *,
    rule_id: str = "",
) -> tuple[CompiledPattern, int, CompiledPattern | None]:
    """Hoist leading ``[\\w.-]{0,N}?`` prefix, returning an optional branch guard."""
    m = _LEADING_WORD_PREFIX_RE.match(pattern.source)
    if m is None:
        return pattern, 0, None
    max_len = int(m.group(1))
    stripped = pattern.source[m.end() :]
    if not stripped:
        return pattern, 0, None
    guard: CompiledPattern | None = None
    if _has_top_level_alternation(stripped):
        if (
            rule_id == "atlassian-api-token"
            and stripped.startswith(_ATLASSIAN_BRANCH1_PREFIX)
            and stripped.endswith(_ATLASSIAN_BRANCH2_SUFFIX)
        ):
            guard = CompiledPattern(r"\A" + _ATLASSIAN_BRANCH1_PREFIX, pattern.flags)
        else:
            return pattern, 0, None
    if rule_id == "generic-api-key" and stripped.startswith(_GENERIC_API_KEY_ALT):
        # Enable CPython SRE_INFO_CHARSET fast-scan across the built-in 10-branch alternation.
        stripped = "(?=[ackpst])" + stripped
    re.compile(stripped, flags_to_re_int(pattern.flags))
    return CompiledPattern(source=stripped, flags=pattern.flags), max_len, guard


def hoist_leading_word_prefix(
    pattern: CompiledPattern,
    *,
    rule_id: str = "",
) -> tuple[CompiledPattern, int]:
    """Hoist an optional unanchored leading ``[\\w.-]{0,N}?`` prefix out of a pattern.

    In backtracking NFA engines (Python ``re``), an unanchored optional prefix
    ``[\\w.-]{0,50}?`` at the start of a rule forces the engine to re-test the
    following keyword alternation up to 50 times at every word character. Because
    the prefix is optional and capture-free, stripping it from the regex and
    extending matched spans leftwards by up to ``N`` ``[\\w.-]`` characters is
    mathematically equivalent while eliminating ~50x quadratic scanning overhead.
    """
    compiled, max_len, guard = hoist_leading_word_prefix_guarded(pattern, rule_id=rule_id)
    if guard is not None:
        return pattern, 0
    return compiled, max_len


def _expand_posix_in_class(content: str) -> str:
    for posix, replacement in _POSIX_CLASSES.items():
        if posix in content:
            content = content.replace(posix, replacement)
    return content


def _consume_escape(pattern: str, index: int) -> tuple[str, int]:
    """Consume a full escape sequence starting at ``pattern[index] == '\\\\'``."""
    n = len(pattern)
    if index + 1 >= n:
        return "\\", index + 1
    nxt = pattern[index + 1]
    if nxt == "z":
        return r"\Z", index + 2
    if nxt == "x" and index + 4 <= n:
        return pattern[index : index + 4], index + 4
    if nxt == "u" and index + 6 <= n:
        return pattern[index : index + 6], index + 6
    if nxt == "U" and index + 10 <= n:
        return pattern[index : index + 10], index + 10
    if nxt == "N" and index + 2 < n and pattern[index + 2] == "{":
        close = pattern.find("}", index + 3)
        if close != -1:
            return pattern[index : close + 1], close + 1
    return pattern[index : index + 2], index + 2


def _expand_char_class_case_insensitive(content: str) -> str:
    """Expand ASCII letters and ranges inside a character class for case-insensitive matching."""
    out: list[str] = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        if ch == "\\" and i + 1 < n:
            esc, i = _consume_escape(content, i)
            out.append(esc)
            continue
        if i + 2 < n and content[i + 1] == "-" and content[i + 2] != "]":
            start = ch
            end = content[i + 2]
            if "a" <= start <= "z" and "a" <= end <= "z":
                out.append(f"{start}-{end}{start.upper()}-{end.upper()}")
            elif "A" <= start <= "Z" and "A" <= end <= "Z":
                out.append(f"{start}-{end}{start.lower()}-{end.lower()}")
            else:
                out.append(f"{start}-{end}")
            i += 3
            continue
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            lo = ch.lower()
            hi = ch.upper()
            out.append(ch if lo == hi else f"{lo}{hi}")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _apply_flag_spec(
    state: tuple[bool, bool, bool, bool], spec: str
) -> tuple[bool, bool, bool, bool]:
    ci, ml, dotall, ungreedy = state
    neg = False
    for f in spec:
        if f == "-":
            neg = True
        elif f == "i":
            ci = not neg
        elif f == "m":
            ml = not neg
        elif f == "s":
            dotall = not neg
        elif f == "U":
            ungreedy = not neg
    return ci, ml, dotall, ungreedy


def _bare_negated_flags(pattern: str) -> set[str]:
    """Return flag letters turned off by any bare ``(?...-... )`` outside ``[...]``."""
    negated: set[str] = set()
    in_class = False
    class_len = 0
    class_negated = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            _, i = _consume_escape(pattern, i)
            if in_class:
                class_len += 1
            continue
        if in_class:
            if ch == "^" and class_len == 0 and not class_negated:
                class_negated = True
            elif ch == "]" and class_len > 0:
                in_class = False
            else:
                class_len += 1
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_len = 0
            class_negated = False
            i += 1
            continue
        if ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            bare_match = _BARE_INLINE_FLAG_RE.match(pattern, i)
            if bare_match is not None:
                spec = bare_match.group(1)
                if "-" in spec:
                    _, after = spec.split("-", 1)
                    negated.update(after)
                i = bare_match.end()
                continue
        i += 1
    return negated


def _filter_python_scoped_flags(spec: str, *, allowed: tuple[str, ...]) -> str:
    """Keep Python-supported scoped flags from ``allowed``."""
    pos: list[str] = []
    neg: list[str] = []
    in_neg = False
    for f in spec:
        if f == "-":
            in_neg = True
        elif f in allowed:
            if in_neg:
                neg.append(f)
            else:
                pos.append(f)
    if not pos and not neg:
        return ""
    return "".join(pos) + (f"-{''.join(neg)}" if neg else "")


def translate_re2_to_python(raw: str) -> CompiledPattern:
    """Translate an RE2 regex string into a validated Python 3.12+ ``CompiledPattern``."""
    pattern = raw.replace("(?s:.)", r"[\s\S]")

    # Hoist leading bare flags into Python global flags whenever no later bare
    # inline flag negates them. Python 3.12+ supports scoped `(?ims-ims:...)`.
    bare_negated = _bare_negated_flags(pattern)
    init_state: tuple[bool, bool, bool, bool] = (False, False, False, False)
    while (leading := _BARE_INLINE_FLAG_RE.match(pattern)) is not None:
        init_state = _apply_flag_spec(init_state, leading.group(1))
        pattern = pattern[leading.end() :]

    global_ci = init_state[0] and "i" not in bare_negated
    global_ml = init_state[1] and "m" not in bare_negated
    global_dotall = init_state[2] and "s" not in bare_negated

    out: list[str] = []
    # Each stack frame stores (ci, ml, dotall, ungreedy, native_ci, native_ml, native_dotall).
    group_stack: list[tuple[bool, bool, bool, bool, bool, bool, bool]] = [
        (
            init_state[0],
            init_state[1],
            init_state[2],
            init_state[3],
            global_ci,
            global_ml,
            global_dotall,
        )
    ]
    in_class = False
    class_buf: list[str] = []
    i = 0
    n = len(pattern)

    while i < n:
        ci, ml, dotall, ungreedy, native_ci, native_ml, native_dotall = group_stack[-1]
        ch = pattern[i]

        if in_class:
            if ch == "\\" and i + 1 < n:
                esc, i = _consume_escape(pattern, i)
                class_buf.append(esc)
                continue
            if ch == "[" and i + 1 < n and pattern[i + 1] == ":":
                close = pattern.find(":]", i + 2)
                if close != -1:
                    token = pattern[i : close + 2]
                    if token in _POSIX_CLASSES:
                        class_buf.append(_POSIX_CLASSES[token])
                        i = close + 2
                        continue
            if ch == "]" and class_buf and class_buf != ["^"]:
                raw_class = _expand_posix_in_class("".join(class_buf))
                expanded = (
                    _expand_char_class_case_insensitive(raw_class)
                    if ci and not native_ci
                    else raw_class
                )
                out.append(f"[{expanded}]")
                class_buf.clear()
                in_class = False
                i += 1
                continue
            class_buf.append(ch)
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            esc, i = _consume_escape(pattern, i)
            out.append(esc)
            continue

        if ch == "[":
            in_class = True
            class_buf.clear()
            i += 1
            continue

        if ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            named_match = _NAMED_GROUP_RE.match(pattern, i)
            if named_match is not None:
                token = named_match.group(0)
                out.append(token)
                if not token.endswith(")"):
                    group_stack.append(group_stack[-1])
                i = named_match.end()
                continue

            bare_match = _BARE_INLINE_FLAG_RE.match(pattern, i)
            if bare_match is not None:
                spec = bare_match.group(1)
                n_ci, n_ml, n_s, n_u = _apply_flag_spec((ci, ml, dotall, ungreedy), spec)
                group_stack[-1] = (n_ci, n_ml, n_s, n_u, native_ci, native_ml, native_dotall)
                i = bare_match.end()
                continue

            scoped_match = _SCOPED_INLINE_FLAG_RE.match(pattern, i)
            if scoped_match is not None:
                spec = scoped_match.group(1)
                n_ci, n_ml, n_s, n_u = _apply_flag_spec((ci, ml, dotall, ungreedy), spec)
                allowed_list: list[str] = []
                if global_ci and ci == native_ci:
                    allowed_list.append("i")
                if ml == native_ml:
                    allowed_list.append("m")
                if dotall == native_dotall:
                    allowed_list.append("s")
                native_flags = _filter_python_scoped_flags(spec, allowed=tuple(allowed_list))
                n_nat_ci, n_nat_ml, n_nat_s, _ = _apply_flag_spec(
                    (native_ci, native_ml, native_dotall, False), native_flags
                )
                group_stack.append((n_ci, n_ml, n_s, n_u, n_nat_ci, n_nat_ml, n_nat_s))
                out.append(f"(?{native_flags}:" if native_flags else "(?:")
                i = scoped_match.end()
                continue

            # Other group introducers ((?:, (?=, (?!, (?<=, (?<!) — consume prefix
            # so '?' is never mistaken for a quantifier under (?U).
            prefix_len = 3 if i + 2 < n and pattern[i + 2] in (":", "=", "!", "<") else 2
            if prefix_len == 3 and pattern[i + 2] == "<" and i + 3 < n and pattern[i + 3] in ("=", "!"):
                prefix_len = 4
            group_stack.append(group_stack[-1])
            out.append(pattern[i : i + prefix_len])
            i += prefix_len
            continue

        if ch == "(":
            group_stack.append(group_stack[-1])
            out.append("(")
            i += 1
            continue

        if ch == ")":
            if len(group_stack) > 1:
                group_stack.pop()
            out.append(")")
            i += 1
            continue

        if ungreedy and ch in ("*", "+", "?"):
            if i + 1 < n and pattern[i + 1] == "?":
                out.append(ch)
                i += 2
            else:
                out.append(ch + "?")
                i += 1
            continue

        if ungreedy and ch == "{":
            brace_match = _QUANT_BRACE_RE.match(pattern, i)
            if brace_match is not None:
                end_pos = brace_match.end()
                if end_pos < n and pattern[end_pos] == "?":
                    out.append(brace_match.group(0))
                    i = end_pos + 1
                else:
                    out.append(brace_match.group(0) + "?")
                    i = end_pos
                continue

        if ch == "." and dotall != native_dotall:
            out.append(r"[\s\S]" if dotall else r"[^\n]")
            i += 1
            continue

        if ch in ("^", "$") and ml != native_ml:
            out.append(f"(?m:{ch})" if ml else f"(?-m:{ch})")
            i += 1
            continue

        if ci and not native_ci and (("a" <= ch <= "z") or ("A" <= ch <= "Z")):
            out.append(f"[{ch.lower()}{ch.upper()}]")
        else:
            out.append(ch)
        i += 1

    flags = (
        ("i" if global_ci else "")
        + ("m" if global_ml else "")
        + ("s" if global_dotall else "")
    )
    source = "".join(out).replace(
        r"[\w.-]{0,50}?(?:[\w.-]{0,50}?",
        r"[\w.-]{0,100}?(?:",
    )

    # Validate eagerly so invalid translations fail immediately at compile/load time.
    re.compile(source, flags_to_re_int(flags))
    return CompiledPattern(source=source, flags=flags)
