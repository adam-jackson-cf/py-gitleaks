"""Ordered Thompson matcher for the two unbounded curl expressions.

The stdlib parser is used only to compile the fixed, translated catalog regex
subset. Unsupported operations fail at compile time rather than falling back to
backtracking. Each instruction is visited at most once per input position;
thread order preserves Python/RE2 leftmost-first and greedy/lazy captures.
"""

from __future__ import annotations

import re
from importlib import import_module
from typing import Any

from py_gitleaks.types import RegexMatch, flags_to_re_int

# These parser modules ship with every supported CPython (3.12+). Only their
# established regular-expression AST subset is consumed; unknown ops fail closed.
C = import_module("re._constants")
P = import_module("re._parser")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


class LinearCurlRegex:
    def __init__(self, source: str, flags: str) -> None:
        native_flags = flags_to_re_int(flags)
        parsed = P.parse(source, native_flags)
        if len(parsed) == 1 and parsed[0][0] is C.BRANCH:
            raise ValueError("top-level alternation is not supported in linear curl regex")
        self._groups = parsed.state.groups - 1
        self._code: list[tuple[str, Any, int, int]] = []
        self._entry = self._sequence(parsed, self._emit("match"), native_flags)
        self._starts = re.compile(r"\bcurl\b", native_flags)
        # C-accelerated rejection keeps the common no-credential path cheap.
        # This is only a necessary-condition filter: the VM still chooses the
        # exact full match, so overlapping suffix matches are never discarded.
        marker = r")[ \t\n\r](?:-"
        if marker not in source:
            raise ValueError("pattern does not match built-in linear curl shape")
        boundary = source.index(marker) + 1
        self._suffix = re.compile(source[boundary:], native_flags)

    def _emit(self, op: str, arg: Any = None, out: int = -1, other: int = -1) -> int:
        self._code.append((op, arg, out, other))
        return len(self._code) - 1

    def _sequence(self, sequence: Any, following: int, flags: int) -> int:
        for op, arg in reversed(sequence):
            if op is C.SUBPATTERN:
                group, add_flags, del_flags, body = arg
                scoped_flags = (flags | add_flags) & ~del_flags
                if group:
                    end = self._emit("save", 2 * group + 1, following)
                    following = self._emit("save", 2 * group, self._sequence(body, end, scoped_flags))
                else:
                    following = self._sequence(body, following, scoped_flags)
            elif op is C.BRANCH:
                alternatives = [self._sequence(body, following, flags) for body in arg[1]]
                following = alternatives[-1]
                for alternative in reversed(alternatives[:-1]):
                    following = self._emit("split", None, alternative, following)
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
                minimum, maximum, body = arg
                greedy = op is C.MAX_REPEAT
                if maximum == C.MAXREPEAT:
                    split = self._emit("split")
                    entry = self._sequence(body, split, flags)
                    self._code[split] = ("split", None, entry if greedy else following,
                                         following if greedy else entry)
                    following = split
                else:
                    for _ in range(maximum - minimum):
                        entry = self._sequence(body, following, flags)
                        following = self._emit("split", None, entry if greedy else following,
                                               following if greedy else entry)
                for _ in range(minimum):
                    following = self._sequence(body, following, flags)
            elif op is C.AT:
                if arg not in (C.AT_BOUNDARY, C.AT_NON_BOUNDARY, C.AT_END_STRING):
                    raise ValueError(f"unsupported assertion in linear curl regex: {arg}")
                following = self._emit("assert", arg, following)
            elif op in (C.LITERAL, C.NOT_LITERAL, C.IN, C.ANY):
                # Matching uses a table, not a regex call per VM thread.
                if op is C.ANY:
                    table = tuple(value != 10 or bool(flags & re.DOTALL) for value in range(128))
                    non_ascii = True
                elif op in (C.LITERAL, C.NOT_LITERAL):
                    if arg >= 128:
                        raise ValueError(f"non-ASCII literal in linear curl regex: {arg}")
                    table = tuple((value == arg) == (op is C.LITERAL) for value in range(128))
                    non_ascii = op is C.NOT_LITERAL
                else:
                    table = tuple(self._in_class(arg, value) for value in range(128))
                    non_ascii = bool(arg and arg[0][0] is C.NEGATE)
                if flags & re.IGNORECASE and op is not C.ANY:
                    negative = op is C.NOT_LITERAL or (
                        op is C.IN and bool(arg and arg[0][0] is C.NEGATE)
                    )
                    folded = list(table)
                    for upper in range(65, 91):
                        lower = upper + 32
                        accepts = (table[upper] and table[lower]) if negative else (
                            table[upper] or table[lower]
                        )
                        folded[upper] = folded[lower] = accepts
                    table = tuple(folded)
                following = self._emit("char", (table, non_ascii), following)
            else:
                raise ValueError(f"unsupported operation in linear curl regex: {op}")
        return following

    @staticmethod
    def _in_class(items: Any, value: int) -> bool:
        negate = bool(items and items[0][0] is C.NEGATE)
        found = False
        for op, arg in items:
            if op is C.NEGATE:
                continue
            if op is C.LITERAL:
                if arg >= 128:
                    raise ValueError(f"non-ASCII class literal in linear curl regex: {arg}")
                found |= value == arg
            elif op is C.RANGE:
                if arg[0] >= 128 or arg[1] >= 128:
                    raise ValueError(f"non-ASCII class range in linear curl regex: {arg}")
                found |= arg[0] <= value <= arg[1]
            elif op is C.CATEGORY:
                if arg is C.CATEGORY_WORD:
                    found |= chr(value) in _WORD
                elif arg is C.CATEGORY_SPACE:
                    found |= chr(value) in " \t\n\r\f\v"
                elif arg is C.CATEGORY_DIGIT:
                    found |= 48 <= value <= 57
                else:
                    raise ValueError(f"unsupported character category: {arg}")
            else:
                raise ValueError(f"unsupported character class: {op}")
        return found != negate

    def _search(self, text: str, start: int) -> RegexMatch | None:
        starts = self._starts.finditer(text, start)
        next_start = next(starts, None)
        if next_start is None:
            return None
        position = next_start.start()
        active: list[tuple[int, tuple[int, ...]]] = []
        best: tuple[tuple[int, ...], int] | None = None
        code = self._code
        size = len(text)
        while position <= size:
            if best is None and next_start is not None and position == next_start.start():
                active.append((self._entry, (position, -1) + (-1,) * (2 * self._groups)))
                next_start = next(starts, None)
            ready: list[tuple[int, tuple[int, ...]]] = []
            seen: set[int] = set()
            stack = list(reversed(active))
            while stack:
                pc, captures = stack.pop()
                if pc in seen:
                    continue
                seen.add(pc)
                op, arg, out, other = code[pc]
                if op == "split":
                    stack.append((other, captures))
                    stack.append((out, captures))
                elif op == "save":
                    stack.append((out, (*captures[:arg], position, *captures[arg + 1:])))
                elif op == "assert":
                    if arg is C.AT_END_STRING:
                        accepts = position == size
                    else:
                        left = position > 0 and text[position - 1] in _WORD
                        right = position < size and text[position] in _WORD
                        accepts = (left != right) == (arg is C.AT_BOUNDARY)
                    if accepts:
                        stack.append((out, captures))
                else:
                    ready.append((pc, captures))
            active = []
            value = ord(text[position]) if position < size else -1
            for pc, captures in ready:
                op, arg, out, _ = code[pc]
                if op == "match":
                    best = captures, position
                    break  # Lower-priority threads cannot improve this match.
                table, non_ascii = arg
                if value >= 0 and (table[value] if value < 128 else non_ascii):
                    active.append((out, captures))
            if not active:
                if best is not None:
                    captures, end = best
                    spans = tuple((captures[i], captures[i + 1]) if captures[i] >= 0 else None
                                  for i in range(2, len(captures), 2))
                    groups = tuple(text[span[0]:span[1]] if span is not None else None
                                   for span in spans)
                    return RegexMatch(captures[0], text[captures[0]:end], groups, spans)
                if next_start is None:
                    return None
                position = next_start.start()
            else:
                position += 1
        return None

    def test(self, text: str) -> bool:
        return self._suffix.search(text) is not None and self._search(text, 0) is not None

    def match_all(self, text: str) -> list[RegexMatch]:
        if self._suffix.search(text) is None:
            return []
        matches: list[RegexMatch] = []
        cursor = 0
        while (match := self._search(text, cursor)) is not None:
            matches.append(match)
            cursor = match.index + len(match.text)
        return matches
