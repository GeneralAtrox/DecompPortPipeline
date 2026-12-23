"""Put a `HeaderChangeRequest` into the text of a header, and say what the layout is then."""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from core.header_index import HeaderTree
from core.header_members import Member, members
from core.header_parse import Decl, closing_brace
from core.lean_proof import Layout, field_expressions
from core.schema import HeaderChangeRequest
from core.type_facts import PURE, Fact

# Names that say no more than where a field is; `FieldOfView` is a real one.
_PLACEHOLDER = re.compile(
    r"(?:field|pad|unk)_0x[0-9a-fA-F]+|_pad[0-9]+|reserved_[0-9]+|field_[0-9]+"
)
_LABELS = re.compile(r"(?:\s*(?:public|protected|private)\s*:(?!:))*\s*")


class ChangeRefused(ValueError):
    """A request does not fit the headers."""


@dataclass(frozen=True)
class Edit:
    """One header with its new text, and what has to come out of that."""

    path: Path
    text: str
    target: str = ""  # the changed class
    removed: str = ""  # the field, or the function as the type records name it
    fields: Mapping[str, int | None] = field(default_factory=dict)  # new ones, with their offset
    function: str = ""  # the name of a new virtual one
    entry: Fact | None = None  # the place in the virtual table that it takes

    def after(self, before: Layout) -> Layout:
        """The layout that has to come out: nothing but the asked-for change, in no class. On a
        build whose class looks different to begin with, the place of the new member is open."""
        if self.function:
            return self._after_function(before)
        if not self.fields:
            return before
        gone = field_expressions(self.target, self.removed)
        values = {name: n for name, n in before.values.items() if name not in gone}
        types = before.types.with_fields(self.target, self.removed, self.fields)
        return replace(before, values=values, types=types)

    def _after_function(self, before: Layout) -> Layout:
        old = f"{self.target}::{self.removed.partition('(')[0]}"
        slots = {name: n for name, n in before.slots.items() if name != old}
        if self.entry.text != PURE:
            types = before.types.with_function(self.target, self.entry, self.function)
        else:
            types = before.types.with_pure_function(
                self.target, self.entry.at, self.removed, self.function
            )
        return replace(before, slots=slots, types=types)

    def on_other_layout(self) -> Edit:
        """The same edit for a build whose class is not that of the evidence."""
        return replace(self, fields=dict.fromkeys(self.fields))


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
    offsets = layout.types.fields(decl.qualified)  # private ones and bit fields too
    if known := [name for name in names if name in offsets and offsets[name] != wanted]:
        raise ChangeRefused(f"{decl.name} has a field {known[0]} already")
    removed = ""
    there = [name for name, offset in offsets.items() if offset == wanted]
    later = sorted((offset, name) for name, offset in offsets.items() if offset > wanted)
    if there:
        if named := [name for name in there if not _PLACEHOLDER.fullmatch(name)]:
            raise ChangeRefused(f"{decl.name}::{named[0]} is at {wanted:#x} already")
        start, end = _field_span(decl, there[0])
        removed = there[0]
    elif later:
        start = end = _field_span(decl, later[0][1])[0]
    else:
        start = end = _end_of_fields(tree, decl)
    fields = {name: None for name in names} | {names[0]: wanted}
    filler = "" if there else "\n\t"
    path, new_text = _edited(tree, decl, (start, end), f"{text};{filler}")
    return Edit(path, new_text, decl.qualified, removed, fields)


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
    members_ = (m for m in tree.members(decl) if m.kind == "field" and not m.is_static)
    fields = [member.names[-1] for member in members_ if member.names]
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
    name = new[0].name
    facts = layout.types.of(decl.qualified)
    end, entry = layout.slots.get(f"{decl.qualified}::<end>"), facts.get(f"vtable[{offset // 4}]")
    # The compiler fills the slots of overloaded functions from the last one to the first.
    own = [member for group in tree.virtuals(decl).groups.values() for member in reversed(group)]
    slot = offset // 4 - ((end or 0) - len(own))
    if end is None or entry is None or offset % 4 or not 0 <= slot < len(own):
        raise ChangeRefused(f"{decl.name} adds no virtual function at {offset:#x}")
    old = own[slot]
    if entry.text == PURE:
        removed = next((k for k, f in facts.items() if f.kind == "slot" and f.at == offset), "")
        is_overload = any(m.name == name for m in tree.members(decl) if m is not old)
        if is_overload or removed.partition("(")[0] != old.name:
            raise ChangeRefused(f"overloads of pure functions of {decl.name} can't be told apart")
    else:
        removed = old.name
        if not (re.fullmatch(r"\w+", name) and entry.text.startswith(f"?{old.name}@")):
            raise ChangeRefused(f"{decl.name} has {entry.text} at {offset:#x}, not {old.name}")
    start, stop = _method_span(tree, decl, old)
    body = decl.inner[start:stop].find("{")
    kept = f" {_raw(tree, decl)[start + body : stop]}" if body >= 0 else ";"
    path, new_text = _edited(tree, decl, (start, stop), text + kept)
    return Edit(path, new_text, decl.qualified, removed, function=name, entry=entry)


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
    tree: HeaderTree, decl: Decl, span: tuple[int, int], new: str
) -> tuple[Path, str]:
    raw = tree.sources.texts[Path(decl.file)]
    start, end = (decl.body[0] + at for at in span)
    return Path(decl.file), raw[:start] + new + raw[end:]
