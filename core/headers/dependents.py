"""Find the classes whose layout hangs on that of another one, and the headers they need."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable
from functools import lru_cache
from pathlib import Path

from core.headers.index import HeaderTree
from core.headers.members import Ref, base_names, type_refs
from core.headers.parse import Decl
from matching.multi_ver import CompileError

_WORD = re.compile(r"[A-Za-z_]\w*")
_QUOTED = re.compile(r"'(?:\w+::)*([A-Za-z_]\w*)'")
_PLACE = re.compile(r"(?:.*[\\/])?([\w.-]+)\(\d+\) ?: ")
_ERROR = re.compile(r"^.*\berror C\d+.*$", re.MULTILINE)


@lru_cache(maxsize=65536)  # the trees of all builds share most classes
def _words(text: str) -> frozenset[str]:
    return frozenset(_WORD.findall(text))


def find_dependents(tree: HeaderTree, names: Iterable[str]) -> list[Decl]:
    """Every class that derives from one of these or holds one by value, over any number of steps.
    One that only might, such as a template's argument, counts too. Those that no file of a compile
    can name beside each other are left out: see `header_overriders`."""
    users: dict[str, list[Decl]] = defaultdict(list)
    for decl in {id(d): d for found in tree.types.values() for d in found}.values():
        if decl.kind != "enum" and decl.names and tree.find_type(decl.names[0]) is decl:
            text = f"{decl.bases} {decl.inner}" if decl.kind == "type" else decl.source
            for word in _words(text):
                users[word].append(decl)
    pending, known, found = list(names), set(names), []
    while pending:
        name = pending.pop()
        for decl in users[name]:
            if decl.names[0] in known or not _depends(tree, decl, name):
                continue
            known.update(decl.names)
            pending += decl.names
            if decl.kind == "type" and not decl.template:
                found.append(decl)
    return sorted(found, key=lambda decl: (decl.file, decl.start))


def _depends(tree: HeaderTree, decl: Decl, name: str) -> bool:
    if decl.kind != "type":
        return _names_whole(type_refs(decl.source.strip()[len("typedef") :].strip(" ;")), name)
    if any(name in _WORD.findall(base) for base in base_names(decl.bases)):
        return True
    for member in tree.members(decl):
        if member.kind == "type" and member.decl.kind == "type":
            if _depends(tree, member.decl, name):
                return True
        elif member.kind in ("field", "typedef") and not member.is_static:
            text = member.text.removeprefix("typedef ")
            if name in text and _names_whole(type_refs(text), name):
                return True
    return False


def _names_whole(refs: Iterable[Ref], name: str) -> bool:
    return any(
        ref.is_whole and ref.name.rpartition("::")[2] == name
        or any(_names_whole(argument, name) for argument in ref.arguments)
        for ref in refs
    )


def _error_lines(error: CompileError) -> list[str]:
    return _ERROR.findall((error.output or str(error)).replace("\r", ""))


def missing_headers(tree: HeaderTree, error: CompileError, read: Collection[Path]) -> list[Path]:
    """The headers with what a compiler did not find, as far as they are not in `read`. Some
    headers only compile behind others that they don't include."""
    found = {}
    for line in _error_lines(error):
        for name in _QUOTED.findall(line):
            decl = tree.find_enum_of(name) or tree.find_type(name)
            if decl and Path(decl.file) not in read:
                found[Path(decl.file)] = None
    return list(found)


def blamed_headers(tree: HeaderTree, error: CompileError, asked: Collection[Path]) -> set[Path]:
    """Those of the `asked` headers that lead to a file with an error in it."""
    names = {m[1].lower() for line in _error_lines(error) if (m := _PLACE.match(line))}
    return {
        path for path in asked if any(p.name.lower() in names for p in tree.reached_from(path))
    }
