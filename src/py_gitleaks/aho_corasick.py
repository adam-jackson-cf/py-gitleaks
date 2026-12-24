"""Zero-dependency Aho-Corasick automaton for O(n) multi-pattern substring matching.

Used for both the 244-keyword rule prefilter and ~900-word stopword allowlists.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence


class AhoCorasick:
    """Compiled Aho-Corasick automaton over string patterns."""

    __slots__ = ("_fail", "_next", "_outputs", "pattern_count")

    def __init__(self, patterns: Sequence[str]) -> None:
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

        queue: deque[int] = deque()
        for child in next_table[0].values():
            fail_table[child] = 0
            queue.append(child)

        while queue:
            curr = queue.popleft()
            curr_fail = fail_table[curr]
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

        self._next: tuple[dict[str, int], ...] = tuple(next_table)
        self._fail: tuple[int, ...] = tuple(fail_table)
        self._outputs: tuple[tuple[int, ...], ...] = tuple(tuple(o) for o in outputs_mut)

    def match_all_unique(self, text: str) -> set[int]:
        """Return all distinct pattern indices matched anywhere in ``text``."""
        matched: set[int] = set()
        if self.pattern_count == 0 or not text:
            return matched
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
            out = nodes_out[state]
            if out:
                matched.update(out)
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
