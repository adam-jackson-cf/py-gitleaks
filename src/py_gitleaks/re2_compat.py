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

_DUP_PREFIX_RE = re.compile(
    r"\[\\w\.-\]\{0,50\}\?\(\?:(?:\(\?[imsU-]+\))?\[\\w\.-\]\{0,50\}\?"
)
_LEADING_WORD_PREFIX_RE = re.compile(r"^\[\\w\.-\]\{0,(\d+)\}\?")
_BARE_INLINE_FLAG_RE = re.compile(r"\(\?([imsU-]+)\)")
_SCOPED_INLINE_FLAG_RE = re.compile(r"\(\?([imsU-]+):")
_NAMED_GROUP_RE = re.compile(r"\(\?P(?:<[^>]+>|=[^)]+\))")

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
        (rule_id == "curl-auth-header" and _CURL_MULTILINE_WILDCARD in out)
        or (rule_id == "curl-auth-user" and _CURL_MULTILINE_ALT in out)
    ):
        # Keep the original regex language, captures, and greediness. The
        # default adapter recognizes two empty noncapturing groups as its marker.
        # Unlike regex comments, these groups are valid in both Python and RE2.
        out = _LINEAR_CURL_MARKER + out
    return out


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
    m = _LEADING_WORD_PREFIX_RE.match(pattern.source)
    if m is None:
        return pattern, 0
    max_len = int(m.group(1))
    stripped = pattern.source[m.end() :]
    if not stripped:
        return pattern, 0
    if rule_id == "generic-api-key" and stripped.startswith("(?:access|auth|"):
        # Enable CPython SRE_INFO_CHARSET fast-scan across the 10-branch alternation.
        stripped = "(?=[ackpst])" + stripped
    re.compile(stripped, flags_to_re_int(pattern.flags))
    return CompiledPattern(source=stripped, flags=pattern.flags), max_len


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


def _apply_flag_spec(current_ci: bool, spec: str) -> bool:
    next_ci = current_ci
    neg = False
    for f in spec:
        if f == "-":
            neg = True
        elif f == "i":
            next_ci = not neg
    return next_ci


def _filter_python_scoped_flags(spec: str, *, include_i: bool) -> str:
    """Keep Python-supported scoped flags (``s``, ``m``, and optionally ``i``)."""
    allowed = ("i", "s", "m") if include_i else ("s", "m")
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

    # Python 3.12+ natively supports scoped `(?-i:...)` inside a globally
    # case-insensitive pattern; only bare `(?-i)` requires manual expansion.
    global_ci = False
    has_bare_negate_i = re.search(r"\(\?-[a-z]*i\)", pattern) is not None
    if pattern.startswith("(?i)") and not has_bare_negate_i:
        global_ci = True
        pattern = pattern[4:]

    out: list[str] = []
    group_stack: list[bool] = [global_ci]
    in_class = False
    class_buf: list[str] = []
    i = 0
    n = len(pattern)

    while i < n:
        ci = group_stack[-1]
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
            if ch == "]" and class_buf:
                raw_class = _expand_posix_in_class("".join(class_buf))
                expanded = (
                    _expand_char_class_case_insensitive(raw_class)
                    if ci and not global_ci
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
                    group_stack.append(ci)
                i = named_match.end()
                continue

            bare_match = _BARE_INLINE_FLAG_RE.match(pattern, i)
            if bare_match is not None:
                spec = bare_match.group(1)
                group_stack[-1] = _apply_flag_spec(ci, spec)
                i = bare_match.end()
                continue

            scoped_match = _SCOPED_INLINE_FLAG_RE.match(pattern, i)
            if scoped_match is not None:
                spec = scoped_match.group(1)
                if global_ci:
                    # Keep native Python scoped flags (including (?-i:...)) for C fast-paths.
                    native_flags = _filter_python_scoped_flags(spec, include_i=True)
                    group_stack.append(_apply_flag_spec(ci, spec))
                    out.append(f"(?{native_flags}:" if native_flags else "(?:")
                else:
                    next_ci = _apply_flag_spec(ci, spec)
                    group_stack.append(next_ci)
                    other_flags = _filter_python_scoped_flags(spec, include_i=False)
                    out.append(f"(?{other_flags}:" if other_flags else "(?:")
                i = scoped_match.end()
                continue

        if ch == "(":
            group_stack.append(ci)
            out.append("(")
            i += 1
            continue

        if ch == ")":
            if len(group_stack) > 1:
                group_stack.pop()
            out.append(")")
            i += 1
            continue

        if ci and not global_ci and (("a" <= ch <= "z") or ("A" <= ch <= "Z")):
            out.append(f"[{ch.lower()}{ch.upper()}]")
        else:
            out.append(ch)
        i += 1

    flags = "i" if global_ci else ""
    source = "".join(out).replace(
        r"[\w.-]{0,50}?(?:[\w.-]{0,50}?",
        r"[\w.-]{0,100}?(?:",
    )

    # Validate eagerly so invalid translations fail immediately at compile/load time.
    re.compile(source, flags_to_re_int(flags))
    return CompiledPattern(source=source, flags=flags)
