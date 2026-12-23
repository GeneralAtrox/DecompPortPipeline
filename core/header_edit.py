"""Put a `HeaderChangeRequest` into the text of a header, and say what the layout is then."""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from core.header_index import HeaderTree
from core.header_members import Member, members
from core.header_parse import Decl, closing_brace, squeeze
from core.lean_proof import Layout
from core.schema import HeaderChangeRequest

_PLACEHOLDER = re.compile(r"_*(?:field|unk|unknown|pad|padding|gap|dummy)_?\w*", re.IGNORECASE)
_LABELS = re.compile(r"(?:\s*(?:public|protected|private)\s*:(?!:))*\s*")


class ChangeRefused(ValueError):
    """A request does not fit the headers."""


@dataclass(frozen=True)
class Edit:
    """One header with its new text, and which sizes, offsets and slots that adds or removes."""

    path: Path
    text: str
    added: Layout = Layout({})
    removed: str = ""

    def after(self, before: Layout, is_same: bool) -> Layout:
        """The layout that has to come out. On a build whose class looks different to begin with
        (`is_same` is False) nothing is said about the new member, only about all others."""
        values = {name: n for name, n in before.values.items() if name != self.removed}
        slots = {name: n for name, n in before.slots.items() if name != self.removed}
        if is_same:
            values, slots = {**values, **self.added.values}, {**slots, **self.added.slots}
        return Layout(values, slots)


def edit_header(request: HeaderChangeRequest, tree: HeaderTree, layout: Layout) -> Edit:
    """`tree` and `layout` are those of the build that `byte_offset` was seen on."""
    name = request.target_type
    decl = tree.find_type(name)
    if decl is None or decl.kind != "type":
        raise ChangeRefused(f"no class {name} in the headers")
    text = request.proposed_c_decl.strip().rstrip(";").strip()
    if not text or "#" in text or text.count("{") != text.count("}"):
        raise ChangeRefused(f"{request.proposed_c_decl!r} is not a declaration")
    how = {
        "add_struct_field": _add_field,
        "fix_vtable_slot": _fix_slot,
        "decl_count_window": _add_declarations,
    }
    return how[request.kind](request, tree, decl, text, layout)


# --- fields -----------------------------------------------------------------------------------


def _add_field(
    request: HeaderChangeRequest, tree: HeaderTree, decl: Decl, text: str, layout: Layout
) -> Edit:
    """The first field goes to `byte_offset`: in the place of a placeholder that starts there, or
    into the hole before the next field."""
    wanted = int(request.byte_offset, 16)
    new = list(members(f"{text};", "struct", tree.find_macro))
    if not new or any(m.kind != "field" or m.is_static for m in new):
        raise ChangeRefused(f"{request.proposed_c_decl!r} declares no field")
    names = [name for member in new for name in member.names]
    prefix = f"offsetof({decl.name}, "
    offsets = {k[len(prefix) : -1]: v for k, v in layout.values.items() if k.startswith(prefix)}
    if known := [name for name in names if name in offsets and offsets[name] != wanted]:
        raise ChangeRefused(f"{decl.name} has a field {known[0]} already")
    removed = ""
    there = [name for name, offset in offsets.items() if offset == wanted]
    later = sorted((offset, name) for name, offset in offsets.items() if offset > wanted)
    if there:
        if not _PLACEHOLDER.fullmatch(there[0]):
            raise ChangeRefused(f"{decl.name}::{there[0]} is at {wanted:#x} already")
        start, end = _field_span(decl, there[0])
        removed = f"{prefix}{there[0]})"
    elif later:
        start = end = _field_span(decl, later[0][1])[0]
    else:
        start = end = _end_of_fields(tree, decl)
    added = Layout({f"{prefix}{names[0]})": wanted})
    filler = "" if there else "\n\t"
    return _edited(tree, decl, (start, end), f"{text};{filler}", added, removed)


def _field_span(decl: Decl, name: str) -> tuple[int, int]:
    declares = re.compile(rf"[\s*&]{name}\s*(?:\[[^\]]*\]\s*)*(?::\s*\w+\s*)?$")
    for start, end in _statements(decl.inner):
        text = decl.inner[start:end].rstrip("; \t\n")
        if declares.search(text):
            if "," in re.sub(r"<[^;]*>", "", text):
                raise ChangeRefused(f"{decl.name}::{name} is declared together with others")
            return start, end
    raise ChangeRefused(f"the declaration of {decl.name}::{name} was not found")


def _end_of_fields(tree: HeaderTree, decl: Decl) -> int:
    fields = [m.names[-1] for m in tree.members(decl) if m.kind == "field" and not m.is_static]
    return _field_span(decl, fields[-1])[1] if fields else len(decl.inner)


# --- virtual functions ------------------------------------------------------------------------


def _fix_slot(
    request: HeaderChangeRequest, tree: HeaderTree, decl: Decl, text: str, layout: Layout
) -> Edit:
    """Another declaration for the function whose slot is `byte_offset` bytes into the table."""
    offset = int(request.byte_offset, 16)
    new = list(members(f"{text};", "struct", tree.find_macro))
    if len(new) != 1 or new[0].kind != "method" or not new[0].is_virtual or "{" in text:
        raise ChangeRefused(f"{request.proposed_c_decl!r} declares no single virtual function")
    end = layout.slots.get(f"{decl.name}::<end>")
    own = [member for group in tree.virtuals(decl).groups.values() for member in group]
    slot = offset // 4 - ((end or 0) - len(own))
    if end is None or offset % 4 or not 0 <= slot < len(own):
        raise ChangeRefused(f"{decl.name} adds no virtual function at {offset:#x}")
    old = own[slot]
    start, stop = _method_span(tree, decl, old)
    body = decl.inner[start:stop].find("{")
    kept = f" {_raw(tree, decl)[start + body : stop]}" if body >= 0 else ";"
    is_overload = any(m.name == new[0].name for m in tree.members(decl) if m is not old)
    added = Layout({}, {} if is_overload else {f"{decl.name}::{new[0].name}": offset // 4})
    return _edited(tree, decl, (start, stop), text + kept, added, f"{decl.name}::{old.name}")


def _method_span(tree: HeaderTree, decl: Decl, member: Member) -> tuple[int, int]:
    for start, end in _statements(decl.inner):
        found = list(members(decl.inner[start:end], "struct", tree.find_macro))
        if len(found) == 1 and found[0].kind == "method" and found[0].signature == member.signature:
            return start, end
    raise ChangeRefused(f"the declaration of {decl.name}::{member.name} was not found")


# --- text -------------------------------------------------------------------------------------


def _add_declarations(
    request: HeaderChangeRequest, tree: HeaderTree, decl: Decl, text: str, layout: Layout
) -> Edit:
    """Declarations before the class, for compilers whose code depends on how many there are."""
    raw = tree.sources.texts[Path(decl.file)]
    start = decl.start + len(decl.text[decl.start :]) - len(decl.text[decl.start :].lstrip())
    return Edit(Path(decl.file), f"{raw[:start]}{text};\n{raw[start:]}")


def _statements(code: str) -> Iterator[tuple[int, int]]:
    """Where each member of a class body starts, behind any access label, and ends."""
    start = at = 0
    while at < len(code):
        if code[at] == "{":
            close = closing_brace(code, at)
            is_function = ")" in code[start:at] and "=" not in code[start:at]
            at = close
            if not is_function:
                at += 1
                continue
        elif code[at] != ";":
            at += 1
            continue
        yield start + _LABELS.match(code[start:]).end(), at + 1
        start = at = at + 1


def _raw(tree: HeaderTree, decl: Decl) -> str:
    """The class body with its comments; offsets are those of `decl.inner`."""
    return tree.sources.texts[Path(decl.file)][slice(*decl.body)]


def _edited(
    tree: HeaderTree, decl: Decl, span: tuple[int, int], new: str, added: Layout, removed: str
) -> Edit:
    raw = tree.sources.texts[Path(decl.file)]
    start, end = (decl.body[0] + at for at in span)
    return Edit(Path(decl.file), raw[:start] + new + raw[end:], added, removed)


def broken_overrides(before: HeaderTree, after: HeaderTree, name: str) -> list[str]:
    """Classes derived from `name` that have another number of virtual functions afterwards,
    because one of theirs overrides nothing any more or overrides something new."""
    found = []
    for derived in sorted(_derived_from(before, name)):
        old, new = before.find_type(derived), after.find_type(derived)
        if old and new and before.virtuals(old).count != after.virtuals(new).count:
            found.append(derived)
    return found


def _derived_from(tree: HeaderTree, name: str) -> set[str]:
    children: Mapping[str, set[str]] = {}
    for decls in tree.types.values():
        for decl in decls:
            for base in re.findall(r"\w+", squeeze(decl.bases)) if decl.kind == "type" else ():
                children.setdefault(base, set()).add(decl.name)
    found, pending = set(), [name]
    while pending:
        for child in children.get(pending.pop(), ()):
            if child not in found:
                found.add(child)
                pending.append(child)
    return found
