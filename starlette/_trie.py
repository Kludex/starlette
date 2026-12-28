from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from starlette.convertors import Convertor, FloatConvertor, IntegerConvertor, StringConvertor, UUIDConvertor

# Convertors known to match exactly one non-empty path segment.
_SEGMENT_CONVERTORS = (StringConvertor, IntegerConvertor, FloatConvertor, UUIDConvertor)


class _Node:
    __slots__ = ("static", "param", "tail", "indices")

    def __init__(self) -> None:
        self.static: dict[str, _Node] = {}
        self.param: _Node | None = None
        self.tail: list[int] = []
        self.indices: list[int] = []


class RouteTrie:
    """Map paths to the indices of the patterns that may match them.

    Each edge is a static segment or a single-segment parameter. A pattern that
    stops fitting that shape becomes a `tail` of the last node it reached, which
    makes it a candidate for every path below that node.
    """

    def __init__(self) -> None:
        self._root = _Node()

    def add(self, index: int, path: str, convertors: Mapping[str, Convertor[Any]]) -> None:
        node = self._root
        for segment in path.lstrip("/").split("/"):
            if "{" not in segment:
                node = node.static.setdefault(segment, _Node())
                continue
            name = segment[1:-1].partition(":")[0]
            is_lone_param = segment[0] == "{" and segment[-1] == "}" and segment.count("{") == 1
            # Subclasses can widen the regex, so only the exact types are safe.
            if not is_lone_param or type(convertors.get(name)) not in _SEGMENT_CONVERTORS:
                node.tail.append(index)
                return
            if node.param is None:
                node.param = _Node()
            node = node.param
        node.indices.append(index)

    def add_fallback(self, index: int) -> None:
        self._root.tail.append(index)

    def match(self, path: str) -> list[int]:
        """Return the matching indices in insertion order."""
        matched = self._root.tail.copy()
        nodes = [self._root]
        for segment in path.lstrip("/").split("/"):
            children: list[_Node] = []
            for node in nodes:
                static = node.static.get(segment)
                if static is not None:
                    children.append(static)
                if segment and node.param is not None:
                    children.append(node.param)
            if not children:
                return sorted(matched)
            for child in children:
                matched.extend(child.tail)
            nodes = children
        for node in nodes:
            matched.extend(node.indices)
        return sorted(matched)
