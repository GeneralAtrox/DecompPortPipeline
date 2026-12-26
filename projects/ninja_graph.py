"""The build edges of a `build.ninja`: what is made of what, and with which variables."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_CONTINUED = re.compile(r"\$\r?\n[ \t]*")
_ESCAPE = re.compile(r"\$([$ :])")
_WORD = re.compile(r"(?:\$.|[^\s$])+")


@dataclass(frozen=True)
class Edge:
    """`inputs` are the explicit ones, which are `$in`. `output` is the first. `others` are the implicit inputs and
    those that only have to be there before."""

    rule: str
    output: str
    inputs: tuple[str, ...]
    variables: dict[str, str] = field(default_factory=dict)
    others: tuple[str, ...] = ()

    def words(self, name: str) -> list[str]:
        return self.variables.get(name, "").split()


def _plain(text: str) -> str:
    return _ESCAPE.sub(r"\1", text)


def _edge(head: str) -> tuple[Edge, list[str]]:
    """The edge of a `build` line, and all its outputs."""
    colon = re.search(r"(?<!\$):(?=\s)", head)
    if colon is None:
        raise ValueError(f"no build line: {head[:80]!r}")
    outputs = [_plain(word) for word in _WORD.findall(head[: colon.start()]) if word != "|"]
    rule, *words = _WORD.findall(head[colon.end() :])
    explicit = next((at for at, word in enumerate(words) if word in ("|", "||")), len(words))
    others = tuple(_plain(word) for word in words[explicit:] if word not in ("|", "||"))
    return Edge(rule, outputs[0], tuple(map(_plain, words[:explicit])), others=others), outputs


def edge_key(path: str) -> str:
    return path.replace("\\", "/").casefold()


def read_graph(text: str) -> dict[str, Edge]:
    """{output: its edge}, by `edge_key`. Variables are kept as they are written, but for `$$`."""
    edges: dict[str, Edge] = {}
    current: Edge | None = None
    for line in _CONTINUED.sub("", text).splitlines():
        if line.startswith("build "):
            current, outputs = _edge(line[len("build ") :])
            edges |= {edge_key(output): current for output in outputs}
        elif line.startswith("  ") and current is not None:
            name, _, value = line.partition("=")
            current.variables[name.strip()] = _plain(value.strip())
        elif line.strip():
            current = None
    return edges
