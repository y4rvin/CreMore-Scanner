"""Bounded byte-range maps for decoded evidence; never contain secret values."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SourceMap:
    # output_start, output_end, source_start, source_end, linear
    runs: tuple[tuple[int, int, int, int, int], ...]
    parent: SourceMap | None = None

    def project(self, start, end):
        selected = []
        exact = True
        for left, right, origin, limit, linear in self.runs:
            if left >= end:
                break
            if start >= right:
                continue
            if linear:
                selected.append((origin + (max(start, left) - left) * linear,
                                 origin + (min(end, right) - left) * linear))
            else:
                selected.append((origin, limit))
                exact = False
        if not selected:
            return None, None, 'unmapped'
        left, right = min(x[0] for x in selected), max(x[1] for x in selected)
        if self.parent:
            left, right, kind = self.parent.project(left, right)
            exact = exact and kind == 'exact'
        return left, right, 'exact' if exact else 'encoded'


def substitute(data, pattern, replacement, *, max_changes=10000):
    """Apply a bounded local substitution, preserving unchanged source ranges."""
    chunks, runs, position, output = [], [], 0, 0
    for index, match in enumerate(pattern.finditer(data)):
        if index >= max_changes:
            raise ValueError('DECODE_TRANSFORM_LIMIT')
        if match.start() > position:
            part = data[position:match.start()]
            chunks.append(part)
            runs.append((output, output + len(part), position, match.start(), True))
            output += len(part)
        part = replacement(match)
        chunks.append(part)
        runs.append((output, output + len(part), match.start(), match.end(), part == match.group()))
        output += len(part)
        position = match.end()
    if position < len(data):
        chunks.append(data[position:])
        runs.append((output, output + len(data) - position, position, len(data), True))
    return b''.join(chunks), SourceMap(tuple(runs))
