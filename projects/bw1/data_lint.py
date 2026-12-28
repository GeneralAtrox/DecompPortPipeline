"""The variables of a bw1-decomp source: each one at file scope has an address in the game, and its comment says it.

One without a comment is either not matched to anything or was put there to move the others about. A static member of a
class has its address in the header of the class, so its definition alone proves nothing. Neither does a variable
whose `extern` in a header has the address.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cache, cached_property
from pathlib import Path, PurePosixPath

from modes.lint_text import Finding, blanked, joined
from projects.bw1.layout import WINDOWS_BUILDS
from projects.bw1.mac_null import _PP, _eval_pp, guards_by_line, line_guards
from projects.bw1.mac_source import PP_END, Decl, Source
from projects.bw1.mac_types import Mangled, base_name, cpp_type, plain

_RULE = "unannotated-data"
_UNCOMMENTED_BUILDS = frozenset({"BW1W100", "BW1W110", "BW1W130"})
_SOURCES = frozenset({".c", ".cc", ".cpp", ".cxx"})
_COLON = re.compile(r"\b(BW1[WM]\w+):")
_EXTERN = re.compile(r"\bextern\b")
_STATIC = re.compile(r"\bstatic\b")
_DECLARATOR = re.compile(r"\b(\w+)\s*(?=[=({\[]|\Z)")
_WORDS = r"(?:static|const|unsigned|signed|int|short|long|char|bool|bool32_t|size_t|u?int\d+_t|enum|u?int|DWORD|WORD|BYTE)"
# `static const int kCount = 5;` is folded into the code that uses it and has no place of its own. One of another type
# has one, as `static const float` has: the code loads it from there.
_CONSTANT = re.compile(rf"(?=[^=]*\bconst\b)\s*(?:{_WORDS}\b[\s(]+)+\w+[\s)]*=(?!=)", re.ASCII)
# One number, whose value the text gives: nothing that takes a call or a variable to find it, and no array or pointer.
_VALUE = (r"(?:0[xX][\da-fA-F]++[uUlL]*+|\.?\d[\w.]*+(?:(?<=[eE])[+-]\d++[fFlL]?)?|'[^']*'|[-+*/%~|&^<>()\s]"
          r"|\b(?:true|false|[A-Z][A-Z\d_]+|k[A-Z]\w*|unsigned|int|float|double|char|short|long)\b)++")
_LITERAL = re.compile(_VALUE, re.ASCII)
_CALL = re.compile(r"\b(?!int\b|float\b|double\b|char\b|short\b|long\b)[A-Za-z_]\w*\s*\(")
_ADDRESS = re.compile(r"(?:0[xX])?[0-9A-Fa-f]{8}")
_NUMBER = re.compile(rf"(?=[^=]*\bconst\b)(?:(?:{_WORDS}|float|double)\s+)+\w+\s*=(?!=){_VALUE}", re.ASCII)


def _initializer(d: Decl) -> str | None:
    """Arguments after k or (k), excluding parentheses in attributes and function pointers."""
    name = re.escape(d.name)
    match = re.search(rf"(?:\b{name}|\(\s*{name}(?:\s*\))+)\s*\(", d.head)
    return d.head[match.end():].lstrip() if match else None


def is_variable(d: Decl) -> bool:
    if d.kind == "function" and d.body is None:
        # A value stands where a function would have the type of a parameter, as in k((3)).
        return bool(re.match(r"(?:\(\s*)*(?:[+\"'&-]|\.?\d)", _initializer(d) or ""))
    return d.kind == "data"


def is_folded(d: Decl) -> bool:
    """Whether d is a constant that the compiler puts into the code, so that it has no place of its own."""
    if d.kind != "data" or not (match := _CONSTANT.match(d.head)):
        return False
    value = d.head[match.end():].strip()
    return bool(value and _LITERAL.fullmatch(value) and not _CALL.search(value))


def is_number(d: Decl) -> bool:
    """Whether d is one number that no other file sees: Mac's compiler folds those of `float` too."""
    return d.kind == "data" and bool(_NUMBER.fullmatch(d.head.strip())) and not _CALL.search(d.head.partition("=")[2])


def _read(path: str, text: str) -> Source:
    return Source(path, _COLON.sub(r"\1 ", joined(text)))


def active_source(source: Source, build: str) -> Source:
    """Keep physical line numbers and address comments, including those before a version switch."""
    if build not in WINDOWS_BUILDS:
        return source
    text = joined(source.whole)
    if "#" not in text:
        return source if text == source.whole else Source(source.path, text)
    code = blanked(text)
    guards, _ = guards_by_line(code)
    guards = guards[1:]  # zero-based, like lines below
    version = WINDOWS_BUILDS.index(build)

    @cache
    def active(expr: str) -> bool | None:
        return _eval_pp(expr, version, windows=True)

    lines = text.split("\n")
    switches: list[list[int]] = []
    for i, line in enumerate(code.split("\n")):
        if directive := _PP.match(line):
            if directive[1].startswith("if"):
                switches.append([i])
            elif switches and directive[1] == "endif":
                # Keep unresolved boundaries so a comment cannot cross into a different possible arm.
                arms = switches.pop()
                if all(active(guards[n + 1][-1]) is not None for n in arms):
                    for n in (*arms, i):
                        lines[n] = ""
            elif switches:
                switches[-1].append(i)
        elif False in map(active, guards[i]):
            lines[i] = ""
    return source if lines == source.lines else Source(source.path, "\n".join(lines))


def _suffix(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower()


def _class_of(d: Decl) -> str:
    """`Room` of `int Room::Count;`, which only a class or a namespace that a header opened can have. Empty for a
    variable of the file: `int ::Count;`, `Room::Kind Kind;`, and one inside of a namespace."""
    own = d.scope[len(d.within) :]
    return base_name(own[-1]) if own else ""


def extern_declaration(d: Decl) -> bool:
    """A forward declaration has neither an assignment nor a direct initializer after its name."""
    return (bool(_EXTERN.search(d.head)) and not _STATIC.search(d.head)
            and "=" not in d.head and _initializer(d) is None)


def addressed(source: Source, d: Decl, *, active_only: bool = False) -> bool:
    # After build filtering, a remaining #endif can close an inactive address comment.
    return any(_ADDRESS.fullmatch(source.comments[line]["waddr"])
               and (not active_only or PP_END not in source.text[source.starts[line]:d.offset])
               for line in d.comments)


def _guard_in_build(guards: tuple[str, ...], build: str) -> bool | None:
    vals = [_eval_pp(expr, WINDOWS_BUILDS.index(build), windows=True) for expr in guards]
    return False if False in vals else (True if all(v is True for v in vals) else None)


def null_guarded_builds(source: Source, d: Decl, *, active_only: bool = False) -> tuple[str, ...]:
    """Windows builds where a `// BW1W120 null` variable compiles when `BW1W120` is guarded out.

    `tools/check_addr_comments.py` only permits `BW1W120` and `BW1WCI` tags, so a variable that only
    exists in another Windows build (such as `BW1W130`) must carry `// BW1W120 null` under its guard.
    """
    has_null = any(
        source.comments[line]["win"] == "BW1W120"
        and source.comments[line]["waddr"].lower() == "null"
        and (not active_only or PP_END not in source.text[source.starts[line]:d.offset])
        for line in d.comments
    )
    if not has_null:
        return ()
    guards = line_guards(source)[0][d.start]
    if _guard_in_build(guards, "BW1W120") is not False:
        return ()
    active = tuple(b for b in WINDOWS_BUILDS if b != "BW1W120" and _guard_in_build(guards, b) is True)
    return active if any(b in _UNCOMMENTED_BUILDS for b in active) else ()


def decl_identity(d: Decl) -> tuple[str, bool, bool]:
    return "::".join((*plain(d.scope), d.name)), bool(d.local), bool(d.anonymous)


def internal(d: Decl) -> bool:
    return d.anonymous or not d.in_class and bool(_STATIC.search(d.head))


def _header_const(d: Decl) -> bool:
    """Only the object's own const gives it internal linkage, never a pointee's or initializer's."""
    if d.c_linkage or d.template or d.scope != d.within or "const" not in d.head:
        return False
    name = _DECLARATOR.search(d.head)
    if not name or name[1] != d.name:
        return False
    # Stop before the name so direct initializers and array bounds aren't parsed as parameter types.
    prefix = d.head[:name.start()]
    if _EXTERN.search(prefix) or re.search(r"\b(?:inline|volatile)\b", prefix):
        return False
    try:
        return cpp_type(prefix).endswith(" const")
    except Mangled:
        return False


def unplaced(source: Source) -> Iterator[Decl]:
    """The variables that a source defines at file scope without an address comment above them."""
    for d in source.decls:
        if addressed(source, d) or d.template or d.in_class or not is_variable(d):
            continue  # what stands inside a class has its place there
        if not extern_declaration(d) and not is_folded(d):
            yield d


@dataclass(frozen=True, kw_only=True)
class _DataFinding(Finding):
    external_name: str | None
    path: str = ""
    guarded_builds: tuple[str, ...] = ()
    identity: tuple[str, bool, bool] | None = None


def lint_bw1_data(text: str, path: str = "work.cpp", *, require_members: bool = False) -> tuple[Finding, ...]:
    if _suffix(path) not in _SOURCES:
        return ()
    source = _read(path, text)
    found = []
    for d in unplaced(source):
        guarded = null_guarded_builds(source, d)
        ident = decl_identity(d)
        if not require_members and _class_of(d) and not internal(d):
            found.append(_DataFinding(_RULE, d.start, f"{d.qualified()}: its header has to have its address", "review",
                                      external_name=d.qualified(), path=path, guarded_builds=guarded, identity=ident))
        else:
            external = None if internal(d) else d.qualified()
            found.append(_DataFinding(_RULE, d.start, f"{d.qualified()}: no `// BW1W...` address comment above it",
                                      external_name=external, path=path, guarded_builds=guarded, identity=ident))
    return tuple(found)


def check_wave_members(files: Mapping[str, str], added: Mapping[str, set[int]]) -> dict[str, tuple[Finding, ...]]:
    """A static member that a wave defines, where the wave's own header declares it without an address too."""
    bare: dict[tuple[str, ...], str] = {}
    for path, text in files.items():
        if _suffix(path) not in _SOURCES:
            for d in _read(path, text).decls:
                if d.kind == "data" and d.in_class and _STATIC.search(d.head) and not d.comments:
                    bare[(*map(base_name, d.scope), d.name)] = path
    found = {}
    for path, text in files.items():
        if bare and _suffix(path) in _SOURCES:
            members = [(d, (*map(base_name, d.scope), d.name)) for d in unplaced(_read(path, text)) if d.start in added.get(path, ())]
            found[path] = tuple(
                Finding(_RULE, d.start, f"{d.qualified()}: no address here, and none in {bare[member]}")
                for d, member in members if member in bare and _class_of(d)
            )  # fmt: skip
    return found


def placed_in_headers(root: Path) -> HeaderPlaces:
    return header_places((root / "src", root / "include"))


def header_places(folders: Iterable[Path]) -> HeaderPlaces:
    """Whether a header of the project has the address of the variable that a finding speaks of."""
    return placed_in(
        (path.as_posix(), path.read_text(encoding="utf-8", errors="replace"))
        for folder in folders for path in sorted(folder.rglob("*"))
        if path.suffix.lower() in {".h", ".hh", ".hpp", ".hxx", ".inl"} and path.is_file()
    )


def _private_names(source: Source) -> set[str]:
    """An extern declaration gives a later const definition in the same scope external linkage."""
    private, external = set(), set()
    for d in source.decls:
        if d.local or d.in_class or not is_variable(d):
            continue
        if _EXTERN.search(d.head):
            external.add(d.qualified())
        elif _STATIC.search(d.head) or _header_const(d):
            private.add(d.qualified())
    return private - external


class HeaderPlaces:
    """Only external data and static class members share addresses across files."""

    def __init__(self, headers: Iterable[tuple[str, str]]):
        self.headers = headers

    def __call__(self, finding: Finding) -> bool:
        return isinstance(finding, _DataFinding) and finding.external_name is not None and finding.external_name in self.names

    @cached_property
    def _places(self) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
        """Read the header iterator once, retaining the unfiltered index under the empty key."""
        shared = set()
        private = {key: set() for key in ("", *WINDOWS_BUILDS)}
        for path, text in self.headers:
            if "static" in text or "const" in text or "extern" in text and ("BW1W" in text or "win1." in text):
                source = _read(path, text)
                for d in source.decls:
                    if d.kind == "data" and not internal(d) and addressed(source, d):
                        if extern_declaration(d) or d.in_class and _STATIC.search(d.head):
                            shared.add(d.qualified())
                if not any(not d.local and not d.in_class and is_variable(d) for d in source.decls):
                    continue
                names = _private_names(source)
                private[""].update(names)
                for build in WINDOWS_BUILDS:
                    active = active_source(source, build) if "#" in text else source
                    private[build].update(names if active is source else _private_names(active))
        return frozenset(shared), {key: frozenset(names) for key, names in private.items()}

    @property
    def names(self) -> frozenset[str]:
        return self._places[0]

    @property
    def internal_names(self) -> frozenset[str]:
        return self._places[1][""]

    def internal_for(self, build: str) -> frozenset[str]:
        return self._places[1].get(build, self.internal_names)


def placed_in(headers: Iterable[tuple[str, str]]) -> HeaderPlaces:
    return HeaderPlaces(headers)
