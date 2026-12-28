"""What the text of a header request may say: one plain declaration, and for `decl_count_window`
only such that no class and no name in the headers can come out otherwise because of it."""
from __future__ import annotations

import re

from core.cxx.c_phases import plain_text
from core.headers.index import HeaderTree
from core.headers.members import KEYWORDS
from core.headers.parse import Decl

_LINKAGE = re.compile(r'"C(?:\+\+)?"')
_ODD = re.compile(r"[#{}\\\"'`@$]|%:|<%|%>|//|/\*|\w*pragma\b", re.IGNORECASE)
_FORWARD = re.compile(r"(class|struct|union|enum)\s+([A-Za-z_]\w*)")
_EXTERN = re.compile(
    r'extern\b\s*(?:"C(?:\+\+)?"\s*)?(?P<type>[A-Za-z_][\w\s*&]*?[\s*&])(?P<name>[A-Za-z_]\w*)\s*'
    r"(?:\((?P<params>[\w\s*&,.\[\]]*)\)|(?:\[\s*\w*\s*\]\s*)*)"
)
_WORD = re.compile(r"[A-Za-z_]\w*")
_CALLING = {"__cdecl", "__stdcall", "__fastcall", "__int8", "__int16", "__int32", "__int64"}
# What makes more of an `extern` line than the declaration of a function or an object.
_NOT_PLAIN = frozenset(
    "alignas asm class enum explicit extern friend inline mutable namespace operator private "
    "protected public register sizeof static struct template this throw typedef typename union "
    "using virtual new delete dllimport dllexport naked".split()
)


class ChangeRefused(ValueError):
    """A request does not fit the headers."""


def declaration_text(proposed: str) -> str:
    """The declaration without comments and without its last `;`, as a compiler reads it."""
    text = plain_text(proposed).strip().rstrip(";").strip()
    if not text or _ODD.search(_LINKAGE.sub(" ", text)):
        raise ChangeRefused(f"{proposed!r} is not a declaration")
    return text


def refuse_unless_inert(text: str, tree: HeaderTree, before: Decl) -> None:
    """`text` is to stand before the class `before`. It may hold forward declarations of types, and
    `extern` functions and objects whose names the headers use for nothing else."""
    for part in filter(None, map(str.strip, text.split(";"))):
        if macro := next((word for word in _WORD.findall(part) if tree.find_macro(word)), None):
            raise ChangeRefused(f"{part!r} holds the macro {macro}")
        if forward := _FORWARD.fullmatch(part):
            _refuse_other_meaning(*forward.groups(), tree, before)
            continue
        plain = _EXTERN.fullmatch(part)
        words = set(_WORD.findall(f"{plain['type']} {plain['params'] or ''}")) if plain else set()
        odd = {w for w in words if w in _NOT_PLAIN or w.startswith("__") and w not in _CALLING}
        if not plain or odd or plain["name"] in KEYWORDS:
            raise ChangeRefused(
                f"{part!r} is neither a forward declaration nor a plain `extern` one"
            )
        if _is_used(tree, plain["name"]):  # it would hide a type or a constant of that name
            raise ChangeRefused(f"the headers use the name {plain['name']} already")


def _is_used(tree: HeaderTree, name: str) -> bool:
    word = re.compile(rf"\b{name}\b")
    return any(name in text and word.search(text) for text in tree.sources.texts.values())


def _refuse_other_meaning(key: str, name: str, tree: HeaderTree, before: Decl) -> None:
    """A name that is known may only be declared again as what it is, where it is."""
    if name in KEYWORDS:
        raise ChangeRefused(f"{name} is no name")
    known = [*tree.types.get(name, ()), *filter(None, [tree.forwards.get(name)])]
    if not known and not _is_used(tree, name):
        return
    is_same = all(
        d.kind != "typedef" and d.key == key and d.name == name and d.namespace == before.namespace
        and not d.template
        for d in known
    )  # fmt: skip
    if not known or not is_same:
        raise ChangeRefused(f"{key} {name} would be another type than the {name} of the headers")
