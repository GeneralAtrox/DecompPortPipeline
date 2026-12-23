"""A stand-in for a compiler that knows just enough C++ to lay out simple classes.

The checks of headers, snapshots and requests can so be tried where no compiler is. It takes the
flags of MSVC, writes and reads a PCH (the text of the headers), and writes a COFF object with the
constant table and the pointers to virtual functions that `lean_proof` asks for.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from core.header_compile import HeaderCompiler
from core.header_index import HeaderTree
from core.header_parse import Decl, evaluate, split_commas
from core.header_sources import HeaderSources, read_text
from matching.multi_ver import CompileError, Toolchain

_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include[ \t]*([<\"])([^>\"]+)[>\"].*$", re.MULTILINE)
_ASKED = re.compile(r"sizeof\((\w[\w:]*)\)|offsetof\((\w[\w:]*), (\w+)\)")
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
    path = folder / "work.obj"
    path.write_bytes(_object(table, slots))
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
    """Sizes and offsets as MSVC lays classes out: no bit fields, no virtual bases."""

    tree: HeaderTree
    known: dict[str, tuple[int, int, dict[str, int]]] = field(default_factory=dict)

    @classmethod
    def of(cls, text: str) -> _Model:
        return cls(HeaderTree(HeaderSources(()).with_changes({Path("tu.h"): text})))

    def answer(self, asked: str) -> int:
        match = _ASKED.fullmatch(asked.strip())
        size, _, offsets = self.layout(match[1] or match[2])
        if match[1]:
            return size
        if match[3] not in offsets:
            raise CompileError(f"error C2039: '{match[3]}' : is not a member of '{match[2]}'")
        return offsets[match[3]]

    def _class(self, name: str) -> Decl:
        decl = self.tree.find_type(name)
        if decl is None or decl.kind != "type":
            raise CompileError(f"error C2027: use of undefined type '{name}'")
        return decl

    def layout(self, name: str) -> tuple[int, int, dict[str, int]]:
        """Size, alignment and offsets."""
        if name not in self.known:
            decl = self._class(name)
            pack, bases = decl.pack or 8, self.tree.bases(decl)
            size, align, offsets = 0, 1, {}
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
                start = place(inner[0], inner[1])
                offsets |= {field: start + offset for field, offset in inner[2].items()}
            for member in self.tree.members(decl):
                if member.is_layout:
                    for one in split_commas(member.text):
                        offsets[member.names[0]] = place(*self._room(one))
            size = -(-max(size, 1) // align) * align
            self.known[name] = size, align, offsets
        return self.known[name]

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
            size, align, _ = self.layout(kind)
        return size * count, align

    def slot(self, owner: str, name: str) -> int:
        """Of a virtual function in the table, or -1 for another function."""
        decl = self._class(owner)
        bases = self.tree.bases(decl)
        first = self._slots(bases[0]) if bases else 0
        for group, found in self.tree.virtuals(decl).groups.items():
            if group == name:
                return first
            first += len(found)
        return self.slot(bases[0].name, name) if bases else -1

    def _slots(self, decl: Decl) -> int:
        bases = self.tree.bases(decl)
        return (self._slots(bases[0]) if bases else 0) + self.tree.virtuals(decl).count


# --- the object -------------------------------------------------------------------------------


def _thunk(owner: str, slot: int) -> str:
    """The name of the code that a pointer to a virtual function holds."""
    offset = 4 * slot
    if 1 <= offset <= 10:
        return f"??_9{owner}@@$B{offset - 1}AE"
    digits = "".join(chr(ord("A") + int(d, 16)) for d in f"{offset:x}")
    return f"??_9{owner}@@$B{digits}@AE"


def _object(table: list[int], slots: dict[str, tuple[str, int]]) -> bytes:
    """A COFF object with the table in `.rdata` and four bytes of code for each function."""
    data = struct.pack(f"<{len(table)}I", *table) or bytes(4)
    code = bytes(4 * max(len(slots), 1))
    symbols = [("__dp_layout", 0, 1, 0, 2)]
    relocs = b""
    for index, (name, (owner, slot)) in enumerate(slots.items()):
        symbols.append((f"_{name}", 4 * index, 2, 0x20, 2))
        if slot >= 0:
            relocs += struct.pack("<IIH", 4 * index, len(symbols), 6)
            symbols.append((_thunk(owner, slot), 0, 0, 0x20, 2))
    data_at = 20 + 2 * 40
    code_at = data_at + len(data)
    relocs_at = code_at + len(code)
    count = len(relocs) // 10
    head = struct.pack("<HHIIIHH", 0x14C, 2, 0, relocs_at + len(relocs), len(symbols), 0, 0)
    row = "<8sIIIIIIHHI"
    head += struct.pack(row, b".rdata", 0, 0, len(data), data_at, 0, 0, 0, 0, 0x40300040)
    head += struct.pack(
        row, b".text", 0, 0, len(code), code_at, relocs_at, 0, count, 0, 0x60300020
    )  # fmt: skip
    strings, rows = b"", b""
    for name, value, section, kind, storage in symbols:
        rows += struct.pack("<II", 0, 4 + len(strings))
        rows += struct.pack("<IhHBB", value, section, kind, storage, 0)
        strings += name.encode("ascii") + b"\0"
    return head + data + code + relocs + rows + struct.pack("<I", 4 + len(strings)) + strings
