"""Cut a header tree down to the one small header that a unit of source needs.

The unit's own classes come complete. Whatever they hold by value or derive from is written in
full, down to every field and virtual slot; what they only point at is declared. Functions of the
other classes are named as far as the size limit allows, nearest first. The same tree and unit
always give the same text.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Collection, Mapping, Sequence

from core.cleanroom import assert_clean_room_path
from core.headers.index import HeaderTree
from core.headers.parse import Decl, preprocess
from core.headers.sources import HEADER_SUFFIXES, SOURCE_SUFFIXES, HeaderSources, read_text
from core.headers.lean_emit import EVERYTHING, SLOTS, VIRTUALS, Emitter
from core.headers.lean_text import KeptClass

LEAN_NAME = "lean_context.h"
MAX_LEAN_BYTES = 20 * 1024
_NOTE_BYTES = 600  # kept free for the list of what was left out
_METHOD = re.compile(r"(?<![\w:.>])(\w+)\s*::\s*(?:\w+\s*::\s*)*(?:~?\w+|operator[^\w(]*)\s*\([^;{}]*\{")
_WORD = re.compile(r"[A-Za-z_]\w*")


class UnitNotFound(LookupError):
    """No class, header or source file goes by that name."""


@dataclass(frozen=True)
class LeanContext:
    """A unit's header. `classes` are those written in full, the unit's own among them."""

    unit: str
    targets: tuple[str, ...]
    text: str
    tree_bytes: int  # size of the headers it was cut from
    classes: tuple[KeptClass, ...] = field(repr=False)
    files: tuple[Path, ...] = field(repr=False)  # the unit's own headers
    includes: tuple[str, ...] = ()  # what the unit's source file includes, as written there
    omitted: tuple[str, ...] = ()  # targets and mentioned classes that did not fit
    unresolved: tuple[str, ...] = ()  # no definition found; the text may not compile
    enumerators: tuple[str, ...] = ()  # those in the text that anyone may use
    enum_files: tuple[Path, ...] = field(default=(), repr=False)  # the headers that define them
    guessed: tuple[str, ...] = ()  # taken for a class because only pointers to it are used
    budget: int = MAX_LEAN_BYTES

    @property
    def size(self) -> int:
        return len(self.text.encode("utf-8"))

    @property
    def fits(self) -> bool:
        return self.size <= self.budget

    @property
    def reduction(self) -> float:
        return self.tree_bytes / self.size

    def write(self, folder: str | os.PathLike[str]) -> Path:
        path = assert_clean_room_path(folder) / LEAN_NAME
        path.write_bytes(self.text.encode("utf-8"))
        return path


@dataclass(frozen=True)
class _Unit:
    name: str
    targets: tuple[Decl, ...]
    files: tuple[Path, ...]
    words: tuple[str, ...] = ()  # identifiers of its source file, in order of appearance
    includes: tuple[str, ...] = ()  # of its source file


@dataclass(frozen=True)
class _Plan:
    """What one attempt at the text holds."""

    classes: tuple[Decl, ...]
    detail: Mapping[str, int]
    used: Collection[str] = ()  # functions
    enumerators: Collection[str] = ()

    def emitter(self, tree: HeaderTree) -> Emitter:
        emitter = Emitter(tree, detail=self.detail, used=self.used)
        for decl in self.classes:
            if decl.kind == "typedef":
                emitter.need(decl.names[0], True)
            elif decl.kind == "enum":
                emitter.need_enum(decl)
            else:
                emitter.whole(decl)
        for name in self.enumerators:
            emitter.constants(f"[{name}]")
        return emitter

    def with_detail(self, name: str, level: int) -> _Plan:
        return replace(self, detail={**self.detail, name: level})


def select_lean_context(
    headers: HeaderTree | HeaderSources | Sequence[str | os.PathLike[str]],
    target: str | Sequence[str],
    *,
    defines: Mapping[str, str] | None = None,
    budget: int = MAX_LEAN_BYTES,
) -> LeanContext:
    """`target` is a unit's name such as `Alignment`, the path of its source or header, or names
    of classes. `headers` may be a tree that was read before; `defines` are the build's macros.
    """
    if isinstance(headers, HeaderTree):
        tree = headers
    else:
        sources = headers if isinstance(headers, HeaderSources) else HeaderSources(headers)
        tree = HeaderTree(sources, defines)
    unit = _find_unit(tree, target)
    return _fit(tree, unit, budget)


def project_classes(tree: HeaderTree, names: Sequence[str]) -> LeanContext:
    """Some classes with all of their functions, and of the others only what those need. Nothing
    is weighed against a size limit, so this takes milliseconds."""
    unit = _find_unit(tree, list(names))
    plan = _Plan(unit.targets, {decl.qualified: EVERYTHING for decl in unit.targets})
    return _finish(tree, unit, plan, [], sys.maxsize)


# --- which classes a unit is about ------------------------------------------------------------


def _find_unit(tree: HeaderTree, target: str | Sequence[str]) -> _Unit:
    if not isinstance(target, str):
        tree.start_from([])
        targets = [tree.find_type(name) for name in target]
        if missing := [n for n, decl in zip(target, targets) if decl is None] or not targets:
            raise UnitNotFound(f"no type named {missing}" if targets else "no type is named")
        files = tuple(dict.fromkeys(Path(decl.file) for decl in targets))
        tree.start_from(files)
        return _Unit("+".join(target), tuple(tree.find_type(n) for n in target), files)
    header, source = _unit_files(tree, target)
    if header is None and source is None:
        return _find_unit(tree, [target])
    parsed = preprocess(read_text(source) if source else "", {}, lambda _: None)
    names = [name.strip("<>\"' ") for name in parsed.includes] if source else []
    read = [path for name in names if (path := tree.sources.find(name, source))]
    files = [header, *read] if header else read
    tree.start_from(files, read)
    written = list(dict.fromkeys(_METHOD.findall(parsed.code)))  # classes with functions here
    targets = [decl for name in written if (decl := tree.find_type(name))]
    if header:
        targets += [decl for decl in _all_types(tree) if decl.file == str(header)]
        targets.sort(key=lambda d: (d.file != str(header), d.name not in written))
    targets = [decl for decl in targets if decl.kind in ("type", "enum")]
    targets = list({id(decl): decl for decl in targets}.values())
    if not targets and source is None:
        raise UnitNotFound(f"{target} defines no class and no enum")
    name = (source or header).stem
    words = tuple(dict.fromkeys(_WORD.findall(parsed.code)))
    return _Unit(name, tuple(targets), tuple(files), words, tuple(parsed.includes))


def _all_types(tree: HeaderTree) -> list[Decl]:
    return list({id(decl): decl for found in tree.types.values() for decl in found}.values())


def _unit_files(tree: HeaderTree, target: str) -> tuple[Path | None, Path | None]:
    """The header and the source file that belong to `target`."""
    given = Path(target)
    is_header = given.suffix.lower() in HEADER_SUFFIXES
    if given.suffix and not is_header:  # a source file
        places = [given] if given.is_absolute() else [root / given for root in tree.sources.roots]
        source = next((path for path in places if path.is_file()), None)
        if source is None:
            raise UnitNotFound(f"no source file {target}")
        assert_clean_room_path(source)
        return tree.sources.find(f"{source.stem}.h", source), source
    header = tree.sources.find(target if is_header else f"{target}.h")
    if header is None:
        if is_header:
            raise UnitNotFound(f"no header {target}, or several")
        if tree.find_type(target):  # a class may be named like a unit elsewhere
            return None, None
        source = tree.sources.find_unit(target)
        return None, source and assert_clean_room_path(source)
    beside = (header.with_suffix(suffix) for suffix in SOURCE_SUFFIXES)
    return header, next((path for path in beside if path.is_file()), None)


# --- as much as fits --------------------------------------------------------------------------


def _fit(tree: HeaderTree, unit: _Unit, budget: int) -> LeanContext:
    limit = budget - _NOTE_BYTES

    def size(plan: _Plan) -> int:
        return len(plan.emitter(tree).render(unit.name).encode("utf-8"))

    plan, omitted = _own_classes(unit, size, limit)

    def try_out(better: _Plan) -> bool:
        nonlocal plan
        if size(better) > limit:
            return False
        plan = better
        return True

    own = [decl.qualified for decl in plan.classes if decl.kind == "type"]
    for name in own:
        try_out(plan.with_detail(name, EVERYTHING)) or try_out(plan.with_detail(name, VIRTUALS))
    try_out(replace(plan, enumerators=[w for w in unit.words if tree.find_enum_of(w)]))
    try_out(replace(plan, used=frozenset(unit.words)))
    for word in unit.words:
        decl = tree.find_type(word)
        if decl is None or Path(decl.file) not in tree.rank:  # the unit does not include it
            continue
        if decl.kind == "type" and not decl.template and decl not in plan.classes:
            if not try_out(replace(plan, classes=(*plan.classes, decl))):
                omitted.append(word)
    others = [kept.name for kept in reversed(plan.emitter(tree).kept) if kept.name not in own]
    for level in (VIRTUALS, EVERYTHING):
        for name in others:
            try_out(plan.with_detail(name, level))
    return _finish(tree, unit, plan, omitted, budget)


def _own_classes(
    unit: _Unit, size: Callable[[_Plan], int], limit: int
) -> tuple[_Plan, list[str]]:
    """All of the unit's classes, or as many of the first ones as fit. The first always counts."""
    detail = {decl.qualified: SLOTS for decl in unit.targets}
    plan, omitted = _Plan(unit.targets, detail), []
    if size(plan) <= limit:
        return plan, omitted
    plan = _Plan(unit.targets[:1], detail)
    for decl in unit.targets[1:]:
        better = _Plan((*plan.classes, decl), detail)
        if size(better) <= limit:
            plan = better
        else:
            omitted.append(decl.name)
    return plan, omitted


def _finish(
    tree: HeaderTree, unit: _Unit, plan: _Plan, omitted: list[str], budget: int
) -> LeanContext:
    emitter = plan.emitter(tree)
    unnamed = [kept.name for kept in emitter.kept if kept.dropped]
    title = [f"{unit.name}: every class here has the size, offsets and slots of the full headers."]
    if unnamed:
        title.append(f"Functions are missing in: {_shorten(unnamed)}.")
    if omitted:
        title.append(f"Left out for size: {_shorten(omitted)}.")
    targets = tuple(decl.name for decl in plan.classes[: len(unit.targets)] if decl in unit.targets)
    text = emitter.render("\n// ".join(title))
    outer = emitter.enumerators()
    return LeanContext(
        unit.name,
        targets,
        text,
        tree.sources.size,
        tuple(emitter.kept),
        unit.files,
        unit.includes,
        tuple(omitted),
        tuple(sorted(emitter.unresolved)),
        tuple(dict.fromkeys([*(name for name, _ in outer), *emitter.inner_enumerators])),
        tuple(dict.fromkeys(Path(decl.file) for _, decl in outer if decl.file)),
        tuple(sorted(emitter.guessed)),
        budget,
    )


def _shorten(names: Sequence[str], limit: int = 200) -> str:
    text = ", ".join(names)
    return text if len(text) <= limit else text[:limit].rpartition(",")[0] + f" and more ({len(names)})"
