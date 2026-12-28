"""A stand-in for a compiler that knows just enough C++ to lay out simple classes.

The checks of headers, snapshots and requests can so be tried where no compiler is. It takes the
flags of MSVC, writes and reads a PCH (the text of the headers), and writes a COFF object with the
constant table, the pointers to virtual functions, the virtual tables and the type records that
`lean_proof` asks for.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from core.headers.compile import HeaderCompiler
from core.headers.index import HeaderTree
from core.headers.mock_types import Laid, Placed, TypeWriter, virtual_table
from core.headers.parse import Decl, evaluate, split_commas
from core.headers.sources import HeaderSources, read_text
from matching.multi_ver import CompileError, Toolchain

_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include[ \t]*([<\"])([^>\"]+)[>\"].*$", re.MULTILINE)
_ASKED = re.compile(
    r"sizeof\((\w[\w:]*)\)|offsetof\((\w[\w:]*), (\w+)\)|sizeof\(\(\((\w[\w:]*)\*\)0\)->(\w+)\)"
)
_ENUMERATOR = re.compile(r"\(unsigned int\)\((\w[\w:]*)\)")
_BITS = re.compile(r"(.*?)\b(\w+)?\s*(?<!:):(?!:)\s*(\d+)")
_COPIED = re.compile(r"struct (dp_table_\d+) :")
_SHOWN = re.compile(r"struct dp_type_\d+ \{ (\w[\w:]*)\* it; \};")
_ASSERT = re.compile(r"(?:typedef char \w+\[\(|static_assert\()(.+?\)) == (\d+)[),]")
_SLOT = re.compile(r"void (dp_slot_of_\d+)\(\) \{ dp_sink\(0, &(\w[\w:]*)::(\w+)\); \}")
_SIZES = {"char": 1, "bool": 1, "short": 2, "wchar_t": 2, "int": 4, "long": 4, "float": 4, "enum": 4}
_SIZES |= {"double": 8, "__int64": 8}
_POINTER = 4


def mock_compiler(folder: Path, build_id: str, headers: Path, pch_header: str) -> HeaderCompiler:
    """The mock with the flags of a build whose headers are in `headers`."""
    binary = folder / "cl.exe"  # only its content is read, for the stamp
    if not binary.exists():
        binary.write_bytes(b"not a program")
    flags = ("/I", str(headers), f"/FI{pch_header}", f"/Yu{pch_header}", rf"/Fp{folder}\mock.pch")
    return HeaderCompiler(
        build_id, Toolchain((binary,)), (*flags, "/c", "{src}", "/Fo{obj}"), runner=run_mock
    )


def run_mock(job, source: bytes, folder: Path) -> Path:
    """In the place of `run_compiler`."""
    flags = [flag.replace("{tmp}", str(folder)) for flag in job.flags]
    given = {flag[:3]: flag[3:] for flag in flags if flag[:3] in ("/Yu", "/Yc", "/Fp", "/FI")}
    places = [folder] + [Path(b) for a, b in zip(flags, flags[1:]) if a == "/I"]
    (folder / job.source_name).write_bytes(source)
    text, seen = source.decode("utf-8"), set()
    if "/Yu" in given:
        pch = Path(given["/Fp"])
        if not pch.is_file():
            raise CompileError(f"{job.source_name}(1) : fatal error C1083: no PCH {pch}")
        names, _, before = pch.read_text(encoding="utf-8").partition("\n")
        seen = set(names.split("|"))
        text = f"{before}\n{_with_includes(text, places, seen)}"
    else:
        text = _with_includes(text, places, seen)
    if "/Yc" in given:
        Path(given["/Fp"]).write_text("|".join(sorted(seen)) + "\n" + text, encoding="utf-8")
    model = _Model.of(text)
    for number, line in enumerate(source.decode("utf-8").splitlines(), 1):
        for asked, value in _ASSERT.findall(line):
            if model.answer(asked) != int(value):
                told = "error C2118: negative subscript or subscript is too large"
                raise CompileError(f"exit code 2: {folder / job.source_name}({number}) : {told}")
    rows = re.search(r"_dp_layout\[\] = \{(.*?)\n\}", text, re.DOTALL)
    table = [model.answer(row) for row in split_commas(rows[1])] if rows else []
    slots = {name: (owner, model.slot(owner, f)) for name, owner, f in _SLOT.findall(text)}
    has_types = any(flag.startswith("/Z7") for flag in flags)
    path = folder / "work.obj"
    path.write_bytes(_object(table, slots, model.tables(text), model.types(text) if has_types else b""))
    return path


def _with_includes(text: str, places: list[Path], seen: set[str]) -> str:
    def expand(match: re.Match) -> str:
        name = match[2]
        path = next((p / name for p in places if (p / name).is_file()), None)
        if path is None:
            if match[1] == "<" or name == "stddef.h":
                return ""
            raise CompileError(f"fatal error C1083: Cannot open include file: '{name}'")
        if path.name in seen:  # every header has a guard
            return ""
        seen.add(path.name)
        return _with_includes(read_text(path), places, seen)

    return _INCLUDE.sub(expand, text)


@dataclass
class _Model:
    """Sizes and offsets as MSVC lays classes out: no virtual bases, no classes in classes."""

    tree: HeaderTree
    known: dict[str, Laid] = field(default_factory=dict)

    @classmethod
    def of(cls, text: str) -> _Model:
        return cls(HeaderTree(HeaderSources(()).with_changes({Path("tu.h"): text})))

    def answer(self, asked: str) -> int:
        if named := _ENUMERATOR.fullmatch(asked.strip()):
            return self._enumerator(named[1]) & 0xFFFFFFFF
        whole, _, less = asked.partition(" - ")
        if less:
            return self.answer(whole) - self.answer(less)
        match = _ASKED.fullmatch(asked.strip())
        if match[1]:
            return self.layout(match[1]).size
        owner, name = match[2] or match[4], match[3] or match[5]
        found = self._find_field(owner, name)
        if found is None:
            raise CompileError(f"error C2039: '{name}' : is not a member of '{owner}'")
        return found[0] if match[2] else found[1]

    def _enumerator(self, name: str) -> int:
        owner, _, last = name.rpartition("::")
        decl = self.tree.find_type(owner.rpartition("::")[2]) if owner else None
        inner = [m.decl for m in self.tree.members(decl) if m.decl] if decl else []
        values = [self.tree.enum_values(one).get(last) for one in inner if one.kind == "enum"]
        value = next((v for v in values if v is not None), self.tree.value(last))
        if value is None:
            raise CompileError(f"error C2065: '{name}' : undeclared identifier")
        return value

    def _find_field(self, owner: str, name: str) -> tuple[int, int] | None:
        laid = self.layout(owner)
        for one in laid.fields:
            if one.name == name:
                return one.offset, one.size
        for base, start in laid.bases:
            if found := self._find_field(base, name):
                return start + found[0], found[1]
        return None

    def _class(self, name: str) -> Decl:
        decl = self.tree.find_type(name.rpartition("::")[2])
        if decl is None or decl.kind != "type":
            raise CompileError(f"error C2027: use of undefined type '{name}'")
        return decl

    def layout(self, name: str) -> Laid:
        if name not in self.known:
            self.known[name] = self._lay_out(self._class(name))
        return self.known[name]

    def _lay_out(self, decl: Decl) -> Laid:
        pack, bases = decl.pack or 8, self.tree.bases(decl)
        size, align, fields, places = 0, 1, [], []
        unit, used = 0, 0  # of the bit fields that share their bytes
        if self.tree.has_virtuals(decl) and not any(map(self.tree.has_virtuals, bases)):
            size = align = _POINTER

        def place(room: int, wants: int) -> int:
            nonlocal size, align
            wants = min(wants, pack)
            start = -(-size // wants) * wants
            size, align = start + room, max(align, wants)
            return start

        for base in bases:
            inner = self.layout(base.name)
            places.append((base.name, place(inner.size, inner.align)))
        for member in self.tree.members(decl):
            if not member.is_layout:
                continue
            if bits := _BITS.fullmatch(member.text):
                room, wants = self._room(bits[1])
                width = int(bits[3])
                if room != unit or used + width > 8 * room:
                    place(room, wants)
                    unit, used = room, 0
                if bits[2]:
                    one = Placed(bits[2], member.access, size - unit, unit, bits[1], used, width)
                    fields.append(one)
                used += width
                continue
            unit = used = 0
            for one in split_commas(member.text):
                room, wants = self._room(one)
                text = re.sub(rf"\b{member.name}\b", "", one)
                fields.append(Placed(member.name, member.access, place(room, wants), room, text))
        size = -(-max(size, 1) // align) * align
        return Laid(size, align, tuple(fields), tuple(places))

    def _room(self, text: str) -> tuple[int, int]:
        count = 1
        for dimension in re.findall(r"\[([^\]]*)\]", text):
            count *= evaluate(dimension, self.tree.value)
        if "*" in text or "&" in text:
            return _POINTER * count, _POINTER
        kind = re.sub(r"\[.*|\b(?:const|unsigned|signed)\b", "", text).split()[0]
        if kind in _SIZES:
            return _SIZES[kind] * count, _SIZES[kind]
        decl = self.tree.find_type(kind)
        if decl is not None and decl.kind == "typedef":
            size, align = self._room(re.sub(r"^\s*typedef\s+", "", decl.source))
        elif decl is not None and decl.kind == "enum":
            size = align = _SIZES["enum"]
        else:
            size, align = self.layout(kind).size, self.layout(kind).align
        return size * count, align

    def slot(self, owner: str, name: str) -> int:
        """Of a virtual function in the table, or -1 for another function."""
        table = virtual_table(self.tree, self._class(owner))
        return next((n for n, slot in enumerate(table) if slot.signature[0] == name), -1)

    def tables(self, text: str) -> dict[str, list[str]]:
        """What each place of the tables refers to that the source makes the compiler write."""
        return {
            name: [slot.target for slot in virtual_table(self.tree, self._class(name))]
            for name in _COPIED.findall(text)
        }

    def types(self, text: str) -> bytes:
        asked = [name for name in _SHOWN.findall(text) if self.layout(name)]
        for index, _ in enumerate(asked):
            self.layout(f"dp_type_{index}")
        writer = TypeWriter(self.tree, self.known)
        for index, name in enumerate(asked):
            writer.define(name)
            writer.define(f"dp_type_{index}")
        return writer.section()


# --- the object -------------------------------------------------------------------------------


def _thunk(owner: str, slot: int) -> str:
    """The name of the code that a pointer to a virtual function holds."""
    offset = 4 * slot
    if 1 <= offset <= 10:
        return f"??_9{owner}@@$B{offset - 1}AE"
    digits = "".join(chr(ord("A") + int(d, 16)) for d in f"{offset:x}")
    return f"??_9{owner}@@$B{digits}@AE"


def _object(
    table: list[int], slots: dict[str, tuple[str, int]], tables: dict[str, list[str]], types: bytes
) -> bytes:
    """A COFF object: the table in `.rdata`, four bytes of code for each function, a section for
    each virtual table, and the type records."""
    sections = [
        (b".rdata", 0x40300040, struct.pack(f"<{len(table)}I", *table) or bytes(4), []),
        (b".text", 0x60300020, bytes(4 * max(len(slots), 1)), []),
    ]
    symbols = [("__dp_layout", 0, 1, 0, 2)]

    def refer(relocs: list[bytes], at: int, name: str) -> None:
        relocs.append(struct.pack("<IIH", at, len(symbols), 6))
        symbols.append((name, 0, 0, 0x20, 2))

    for index, (name, (owner, slot)) in enumerate(slots.items()):
        symbols.append((f"_{name}", 4 * index, 2, 0x20, 2))
        if slot >= 0:
            refer(sections[1][3], 4 * index, _thunk(owner, slot))
    for name, targets in tables.items():
        relocs: list[bytes] = []
        sections.append((b".rdata", 0x40300040, bytes(4 * len(targets)) or bytes(4), relocs))
        symbols.append((f"??_7{name}@@6B@", 0, len(sections), 0, 2))
        for index, target in enumerate(targets):
            refer(relocs, 4 * index, target)
    if types:
        sections.append((b".debug$T", 0x42100040, types, []))
    rows, body = b"", b""
    at = 20 + 40 * len(sections)
    for name, flags, data, relocs in sections:
        start = at + len(body)
        body += data + b"".join(relocs)
        rows += struct.pack(
            "<8sIIIIIIHHI", name, 0, 0, len(data), start, start + len(data) if relocs else 0, 0,
            len(relocs), 0, flags,
        )  # fmt: skip
    head = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, at + len(body), len(symbols), 0, 0)
    strings, listed = b"", b""
    for name, value, section, kind, storage in symbols:
        listed += struct.pack("<II", 0, 4 + len(strings))
        listed += struct.pack("<IhHBB", value, section, kind, storage, 0)
        strings += name.encode("ascii") + b"\0"
    return head + rows + body + listed + struct.pack("<I", 4 + len(strings)) + strings
