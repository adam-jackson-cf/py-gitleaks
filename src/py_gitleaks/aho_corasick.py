"""Zero-dependency Aho-Corasick automaton for O(n) multi-pattern substring matching.

Used for both the 244-keyword rule prefilter and ~900-word stopword allowlists.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence


class AhoCorasick:
    """Compiled Aho-Corasick automaton over string patterns."""

    __slots__ = ("_ascii_dfa", "_fail", "_next", "_outputs", "pattern_count")

    def __init__(self, patterns: Sequence[str], *, ascii_dfa: bool = False) -> None:
        next_table: list[dict[str, int]] = [{}]
        fail_table: list[int] = [0]
        outputs_mut: list[list[int]] = [[]]

        self.pattern_count = len(patterns)

        for pattern_id, pattern in enumerate(patterns):
            if not pattern:
                continue
            state = 0
            for ch in pattern:
                nxt = next_table[state].get(ch)
                if nxt is None:
                    nxt = len(next_table)
                    next_table[state][ch] = nxt
                    next_table.append({})
                    fail_table.append(0)
                    outputs_mut.append([])
                state = nxt
            outputs_mut[state].append(pattern_id)

        dense = ascii_dfa and all(pattern.isascii() for pattern in patterns)
        row_by_state: dict[int, tuple[int, ...]] = {
            0: tuple(next_table[0].get(chr(value), 0) for value in range(128))
        } if dense else {}
        queue: deque[int] = deque()
        for child in next_table[0].values():
            fail_table[child] = 0
            queue.append(child)

        while queue:
            curr = queue.popleft()
            curr_fail = fail_table[curr]
            if dense:
                row = list(row_by_state[curr_fail])
                for char, target in next_table[curr].items():
                    row[ord(char)] = target
                row_by_state[curr] = tuple(row)
            for ch, child in next_table[curr].items():
                queue.append(child)
                fallback = curr_fail
                while fallback != 0 and ch not in next_table[fallback]:
                    fallback = fail_table[fallback]
                fail_target = next_table[fallback].get(ch, 0)
                fail_table[child] = fail_target
                fail_outputs = outputs_mut[fail_target]
                if fail_outputs:
                    outputs_mut[child].extend(fail_outputs)

        self._ascii_dfa: tuple[tuple[int, ...], ...] | None = (
            tuple(row_by_state[state] for state in range(len(next_table))) if dense else None
        )
        self._next: tuple[dict[str, int], ...] = tuple(next_table)
        self._fail: tuple[int, ...] = tuple(fail_table)
        self._outputs: tuple[tuple[int, ...], ...] = tuple(tuple(o) for o in outputs_mut)

    def match_all_unique(self, text: str) -> set[int]:
        """Return all distinct pattern indices matched anywhere in ``text``."""
        matched: set[int] = set()
        if self.pattern_count == 0 or not text:
            return matched
        nodes_out = self._outputs
        state = 0
        if self._ascii_dfa is not None:
            rows = self._ascii_dfa
            # Non-ASCII UTF-8 bytes reset an ASCII-only automaton, exactly as
            # non-ASCII codepoints do. The sparse path retains Unicode patterns.
            for value in text.encode("utf-8", errors="surrogatepass"):
                state = rows[state][value] if value < 128 else 0
                if state and nodes_out[state]:
                    matched.update(nodes_out[state])
            return matched
        nodes_next = self._next
        nodes_fail = self._fail
        for ch in text:
            nxt = nodes_next[state].get(ch)
            while nxt is None and state:
                state = nodes_fail[state]
                nxt = nodes_next[state].get(ch)
            state = 0 if nxt is None else nxt
            if nodes_out[state]:
                matched.update(nodes_out[state])
        return matched

    def contains_any(self, text: str) -> bool:
        """Early-exit O(n) check returning True as soon as any pattern matches."""
        if self.pattern_count == 0 or not text:
            return False
        nodes_next = self._next
        nodes_fail = self._fail
        nodes_out = self._outputs
        state = 0
        for ch in text:
            nxt = nodes_next[state].get(ch)
            while nxt is None and state != 0:
                state = nodes_fail[state]
                nxt = nodes_next[state].get(ch)
            state = 0 if nxt is None else nxt
            if nodes_out[state]:
                return True
        return False
