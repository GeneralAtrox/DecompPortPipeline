"""The variables of a bw1-decomp source: each one at file scope has an address in the game, and its comment says it.

One without a comment is either not matched to anything or was put there to move the others about. A static member of a
class has its address in the header of the class, so its definition alone proves nothing. Neither does a variable
whose `extern` in a header has the address.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path, PurePosixPath

from modes.lint_text import Finding, joined
from projects.bw1_mac_source import Decl, Source
from projects.bw1_mac_types import base_name

_RULE = "unannotated-data"
_SOURCES = frozenset({".c", ".cc", ".cpp", ".cxx"})
_COLON = re.compile(r"\b(BW1[WM]\w+):")
_EXTERN = re.compile(r"\bextern\b")
_STATIC = re.compile(r"\bstatic\b")
_WORDS = r"(?:static|const|unsigned|signed|int|short|long|char|bool|bool32_t|size_t|u?int\d+_t|enum|u?int|DWORD|WORD|BYTE)"
# `static const int kCount = 5;` is folded into the code that uses it and has no place of its own. One of another type
# has one, as `static const float` has: the code loads it from there.
_CONSTANT = re.compile(rf"(?=[^=]*\bconst\b)\s*(?:{_WORDS}\b[\s(]+)+\w+[\s)]*=(?!=)", re.ASCII)
# One number, whose value the text gives: nothing that takes a call or a variable to find it, and no array or pointer.
_VALUE = (r"(?:0[xX][\da-fA-F]++[uUlL]*+|\.?\d[\w.]*+(?:(?<=[eE])[+-]\d++[fFlL]?)?|'[^']*'|[-+*/%~|&^<>()\s]"
          r"|\b(?:true|false|[A-Z][A-Z\d_]+|k[A-Z]\w*|unsigned|int|float|double|char|short|long)\b)++")
_NUMBER = re.compile(rf"(?=[^=]*\bconst\b)(?:(?:{_WORDS}|float|double)\s+)+\w+\s*=(?!=){_VALUE}", re.ASCII)
# `static Point Centre(0.0f, 1.0f);`: a value stands where a function would have the type of a parameter.
_CONSTRUCTED = re.compile(r"\w\s*\(\s*(?:[-\"'&]|\.?\d)")


def is_variable(d: Decl) -> bool:
    return d.kind == "data" or d.kind == "function" and d.body is None and bool(_CONSTRUCTED.search(d.head))


def is_folded(d: Decl) -> bool:
    """Whether d is a constant that the compiler puts into the code, so that it has no place of its own."""
    return d.kind == "data" and bool(_CONSTANT.match(d.head))


def is_number(d: Decl) -> bool:
    """Whether d is one number that no other file sees: Mac's compiler folds those of `float` too."""
    return d.kind == "data" and bool(_NUMBER.fullmatch(d.head.strip()))


def _read(path: str, text: str) -> Source:
    return Source(path, _COLON.sub(r"\1 ", joined(text)))


def _suffix(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower()


def _class_of(d: Decl) -> str:
    """`Room` of `int Room::Count;`, which only a class or a namespace that a header opened can have. Empty for a
    variable of the file: `int ::Count;`, `Room::Kind Kind;`, and one inside of a namespace."""
    own = d.scope[len(d.within) :]
    return base_name(own[-1]) if own else ""


def _extern_declaration(d: Decl) -> bool:
    return bool(_EXTERN.search(d.head)) and not _STATIC.search(d.head) and "=" not in d.head


def unplaced(source: Source) -> Iterator[Decl]:
    """The variables that a source defines at file scope without an address comment above them."""
    for d in source.decls:
        if d.comments or d.template or d.in_class or not is_variable(d):
            continue  # what stands inside a class has its place there
        if not _extern_declaration(d) and not is_folded(d):
            yield d


@dataclass(frozen=True, kw_only=True)
class _DataFinding(Finding):
    external_name: str | None


def lint_bw1_data(text: str, path: str = "work.cpp") -> tuple[Finding, ...]:
    if _suffix(path) not in _SOURCES:
        return ()
    found = []
    for d in unplaced(_read(path, text)):
        if _class_of(d):
            found.append(Finding(_RULE, d.start, f"{d.qualified()}: its header has to have its address", "review"))
        else:
            external = None if _STATIC.search(d.head) else d.qualified()
            found.append(_DataFinding(_RULE, d.start, f"{d.qualified()}: no `// BW1W...` address comment above it", external_name=external))
    return tuple(found)


def check_wave_members(files: Mapping[str, str], added: Mapping[str, set[int]]) -> dict[str, tuple[Finding, ...]]:
    """A static member that a wave defines, where the wave's own header declares it without an address too."""
    bare: dict[tuple[str, str], str] = {}
    for path, text in files.items():
        if _suffix(path) not in _SOURCES:
            for d in _read(path, text).decls:
                if d.kind == "data" and d.scope and _STATIC.search(d.head) and not d.comments:
                    bare[base_name(d.scope[-1]), d.name] = path
    found = {}
    for path, text in files.items():
        if bare and _suffix(path) in _SOURCES:
            members = [(d, (_class_of(d), d.name)) for d in unplaced(_read(path, text)) if d.start in added.get(path, ())]
            found[path] = tuple(
                Finding(_RULE, d.start, f"{d.qualified()}: no address here, and none in {bare[member]}")
                for d, member in members if member in bare
            )  # fmt: skip
    return found


def placed_in_headers(root: Path) -> Callable[[Finding], bool]:
    """Whether a header of the project has the address of the variable that a finding speaks of."""
    return placed_in(
        (path.as_posix(), path.read_text(encoding="utf-8", errors="replace"))
        for path in sorted((root / "src").rglob("*.h"))
    )


def placed_in(headers: Iterable[tuple[str, str]]) -> Callable[[Finding], bool]:
    """Read the headers only when a new variable needs an address."""

    @cache
    def placed() -> frozenset[str]:
        found = set()
        for path, text in headers:
            if "extern" in text:
                for d in _read(path, text).decls:
                    if d.kind == "data" and d.comments and _extern_declaration(d):
                        found.add(d.qualified())
        return frozenset(found)

    return lambda finding: isinstance(finding, _DataFinding) and finding.external_name is not None and finding.external_name in placed()
