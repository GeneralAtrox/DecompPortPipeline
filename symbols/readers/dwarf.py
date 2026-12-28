"""DWARF 2 to 4 through pyelftools, the ELF symbol table, and a fallback for DWARF 5.

DWARF 5 is not decoded here. `zword` (or `llvm-dwarfdump`) is asked for function names, and the
symbol table fills in the rest. Both only parse the file; neither runs it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from symbols.readers.debug_model import (
    Collector, DebugField, DebugFormatError, DebugLocal, DebugSymbol, DebugType,
)  # fmt: skip

DEFAULT_ZWORD = r"C:\Tools\zword\bin\zword-v0.2.3-x86_64-pc-windows-msvc\zword.exe"
_ZWORD_PAGE, _ZWORD_PAGES = 256, 80
_TOOL_TIMEOUT = 120
_KINDS = {
    "DW_TAG_structure_type": "struct", "DW_TAG_class_type": "class",
    "DW_TAG_union_type": "union", "DW_TAG_enumeration_type": "enum",
    "DW_TAG_typedef": "typedef",
}  # fmt: skip
_QUALIFIERS = {
    "DW_TAG_const_type": "const ", "DW_TAG_volatile_type": "volatile ",
    "DW_TAG_restrict_type": "",
}  # fmt: skip
_SUFFIXES = {
    "DW_TAG_pointer_type": " *", "DW_TAG_reference_type": " &",
    "DW_TAG_rvalue_reference_type": " &&",
}  # fmt: skip
_SCOPES = ("DW_TAG_namespace", "DW_TAG_structure_type", "DW_TAG_class_type")


def cu_versions(section: bytes, little: bool) -> list[int]:
    """The DWARF version of every compile unit, from the unit headers alone."""
    order, at, found = "<" if little else ">", 0, []
    while at + 6 <= len(section):
        (length,) = struct.unpack_from(f"{order}I", section, at)
        header = 4
        if length == 0xFFFFFFFF:
            (length,) = struct.unpack_from(f"{order}Q", section, at + 4)
            header = 12
        if not length:
            break
        if at + header + length > len(section):
            raise DebugFormatError(f"compile unit at {at:#x} runs past .debug_info")
        found.append(struct.unpack_from(f"{order}H", section, at + header)[0])
        at += header + length
    return found


def _text(value) -> str:
    return value.decode("utf-8", "surrogateescape") if isinstance(value, bytes) else str(value)


def _leb(data: list[int], at: int, signed: bool) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[at]
        value |= (byte & 0x7F) << shift
        at, shift = at + 1, shift + 7
        if not byte & 0x80:
            break
    if signed and byte & 0x40:
        value -= 1 << shift
    return value, at


def _attr(die, name: str, depth: int = 0):
    """An attribute of this entry, or of the declaration or abstract instance it completes."""
    if name in die.attributes:
        return die.attributes[name].value
    for link in ("DW_AT_specification", "DW_AT_abstract_origin"):
        if link in die.attributes and depth < 4:
            return _attr(die.get_DIE_from_attribute(link), name, depth + 1)
    return None


def _qualified(die) -> str:
    for link in ("DW_AT_specification", "DW_AT_abstract_origin"):
        if link in die.attributes:
            die = die.get_DIE_from_attribute(link)
    name = _attr(die, "DW_AT_name")
    if name is None:
        return ""
    parts, parent = [_text(name)], die.get_parent()
    while parent is not None and parent.tag in _SCOPES:
        outer = parent.attributes.get("DW_AT_name")
        parts.append(_text(outer.value) if outer else "(anonymous)")
        parent = parent.get_parent()
    return "::".join(reversed(parts))


def _type_of(die, depth: int = 0) -> tuple[str, int]:
    """The C name and size of the type that `die` refers to."""
    if "DW_AT_type" not in die.attributes or depth > 16:
        return "void", 0
    return _type(die.get_DIE_from_attribute("DW_AT_type"), depth + 1)


def _type(die, depth: int) -> tuple[str, int]:
    size = _attr(die, "DW_AT_byte_size")
    if die.tag in _SUFFIXES:
        name = _type_of(die, depth)[0] + _SUFFIXES[die.tag]
        return name, size or die.cu["address_size"]
    if die.tag in _QUALIFIERS:
        name, inner = _type_of(die, depth)
        return _QUALIFIERS[die.tag] + name, inner
    if die.tag == "DW_TAG_array_type":
        name, each = _type_of(die, depth)
        total, bounds = 1, ""
        for child in die.iter_children():
            count = _attr(child, "DW_AT_count")
            upper = _attr(child, "DW_AT_upper_bound")
            if count is None and isinstance(upper, int):
                count = upper + 1
            bounds += f"[{'' if count is None else count}]"
            total *= count if isinstance(count, int) else 0
        return name + bounds, size or each * total
    if die.tag == "DW_TAG_subroutine_type":
        return "function", 0
    name = _qualified(die) or f"anon_{die.offset:x}"
    if size is None and die.tag == "DW_TAG_typedef":
        size = _type_of(die, depth)[1]
    return name, size or 0


def _location(value) -> tuple[str, int]:
    """(storage, offset or register) of a one-operation location expression."""
    if not isinstance(value, list) or not value:
        return "unknown", 0  # a location list, or optimised away
    op = value[0]
    if op == 0x91 or 0x70 <= op <= 0x8F:  # fbreg, breg0..31
        return "stack", _leb(value, 1, True)[0]
    if 0x50 <= op <= 0x6F:
        return "reg", op - 0x50
    if op == 0x90:
        return "reg", _leb(value, 1, False)[0]
    if op == 0x03:
        return "static", int.from_bytes(bytes(value[1:9]), "little")
    return "unknown", 0


class _Unit:
    def __init__(self, info, cu, found: Collector, little: bool) -> None:
        self.found, self.little = found, little
        top = cu.get_top_DIE()
        self.name = _text(_attr(top, "DW_AT_name") or b"")
        program = info.line_program_for_CU(cu)
        self.files = program["file_entry"] if program else []
        found.unit(self.name)

    def source(self, die) -> str:
        index = _attr(die, "DW_AT_decl_file")
        if not index or not 0 < index <= len(self.files):
            return self.name
        return _text(self.files[index - 1].name)

    def walk(self, top) -> None:
        pending = [top]
        while pending:
            for die in pending.pop().iter_children():
                if die.tag == "DW_TAG_subprogram":
                    self.function(die)
                elif die.tag == "DW_TAG_variable":
                    self.variable(die)
                elif die.tag in _KINDS:
                    self.type(die)
                if die.has_children and die.tag != "DW_TAG_subprogram":
                    pending.append(die)

    def function(self, die) -> None:
        low = die.attributes.get("DW_AT_low_pc")
        if low is None:
            return
        high = die.attributes.get("DW_AT_high_pc")
        size = 0
        if high is not None:
            size = high.value - (low.value if high.form == "DW_FORM_addr" else 0)
        linkage = _attr(die, "DW_AT_linkage_name") or _attr(die, "DW_AT_MIPS_linkage_name")
        self.found.symbol(
            DebugSymbol(
                _text(linkage) if linkage else _qualified(die), low.value, size, "func",
                ".text", self.name, tuple(self.locals(die)), self.source(die),
                _attr(die, "DW_AT_decl_line") or 0,
            )  # fmt: skip
        )

    def locals(self, function):
        pending = [function]
        while pending:
            for die in pending.pop().iter_children():
                parameter = die.tag == "DW_TAG_formal_parameter"
                if parameter or die.tag == "DW_TAG_variable":
                    name = _attr(die, "DW_AT_name")
                    if name is None:
                        continue
                    storage, offset = _location(_attr(die, "DW_AT_location"))
                    if storage == "static":
                        continue
                    type_name, size = self.type_of_variable(die)
                    if parameter and storage != "reg":
                        storage = "param"
                    yield DebugLocal(_text(name), type_name, offset, size, storage)
                elif die.tag == "DW_TAG_lexical_block":
                    pending.append(die)

    def type_of_variable(self, die) -> tuple[str, int]:
        if "DW_AT_type" not in die.attributes and "DW_AT_abstract_origin" in die.attributes:
            die = die.get_DIE_from_attribute("DW_AT_abstract_origin")
        return _type_of(die)

    def variable(self, die) -> None:
        storage, address = _location(_attr(die, "DW_AT_location"))
        if storage != "static":
            return
        _, size = self.type_of_variable(die)
        self.found.symbol(
            DebugSymbol(_qualified(die), address, size, "data", ".data", self.name, (),
                        self.source(die), _attr(die, "DW_AT_decl_line") or 0)  # fmt: skip
        )

    def type(self, die) -> None:
        name = _qualified(die)
        if not name or "DW_AT_declaration" in die.attributes:
            return
        kind = _KINDS[die.tag]
        fields, enums, bases = [], [], []
        if kind == "typedef":
            target, size = _type_of(die)
            fields.append(DebugField("", target, 0, size))
        else:
            size = _attr(die, "DW_AT_byte_size") or 0
            for child in die.iter_children():
                if child.tag == "DW_TAG_enumerator":
                    value = _attr(child, "DW_AT_const_value")
                    enums.append((_text(_attr(child, "DW_AT_name")), value))
                elif child.tag in ("DW_TAG_member", "DW_TAG_inheritance"):
                    offset = _attr(child, "DW_AT_data_member_location")
                    if isinstance(offset, list):  # DW_OP_plus_uconst
                        offset = _leb(offset, 1, False)[0] if offset[:1] == [0x23] else -1
                    if offset is None:
                        if kind != "union" and child.tag == "DW_TAG_member":
                            continue  # a static member
                        offset = 0
                    type_name, width = _type_of(child)
                    if child.tag == "DW_TAG_inheritance":
                        bases.append(DebugField(type_name, type_name, offset, width))
                    else:
                        member = _text(_attr(child, "DW_AT_name") or b"")
                        fields.append(DebugField(member, type_name, offset, width))
        self.found.type(
            DebugType(name, kind, size, tuple(fields), tuple(enums), tuple(bases))
        )


def read_dwarf(elf: ELFFile, found: Collector) -> None:
    """Every unit of DWARF 2 to 4."""
    info = elf.get_dwarf_info()
    for cu in info.iter_CUs():
        _Unit(info, cu, found, elf.little_endian).walk(cu.get_top_DIE())


def add_symtab(elf: ELFFile, found: Collector) -> int:
    """Functions and objects of `.symtab` (or `.dynsym`) at addresses nothing else described."""
    table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
    if table is None or table["sh_type"] == "SHT_NOBITS" or not table["sh_size"]:
        return 0
    known = {s.va for s in found.symbols.values()}
    thumb = elf["e_machine"] == "EM_ARM"
    names = [s.name for s in elf.iter_sections()]
    added = 0
    for symbol in table.iter_symbols():
        kind = symbol["st_info"]["type"]
        section = symbol["st_shndx"]
        if kind not in ("STT_FUNC", "STT_OBJECT") or not symbol.name:
            continue
        if not isinstance(section, int) or section >= len(names):
            continue
        va = symbol["st_value"] & ~1 if thumb and kind == "STT_FUNC" else symbol["st_value"]
        if va in known:
            continue
        found.symbol(
            DebugSymbol(symbol.name, va, symbol["st_size"],
                        "func" if kind == "STT_FUNC" else "data", names[section])  # fmt: skip
        )
        added += 1
    return added


def _zword_functions(zword: str, path: Path, found: Collector) -> bool:
    offset = 0
    with short_temp_dir(f"zword:{path}") as temp:
        for _ in range(_ZWORD_PAGES):
            command = [
                zword, "preview-function-inventory", str(path), "--named-only",
                "--limit", str(_ZWORD_PAGE), "--offset", str(offset),
                "--store", str(Path(temp) / "store"),
            ]  # fmt: skip
            done = SandboxExec.run(
                command, capture_output=True, timeout=compiler_timeout(_TOOL_TIMEOUT)
            )
            if done.returncode:
                found.warn(f"zword failed: {_text(done.stdout or done.stderr)[-200:].strip()}")
                return False
            rows = json.loads(done.stdout)["functions"]
            for row in rows:
                va = int(row["address"], 16)
                found.symbol(
                    DebugSymbol(row["name"], va, row.get("size") or 0, "func", ".text")
                )
            offset += len(rows)
            if len(rows) < _ZWORD_PAGE:
                return True
    found.warn(f"zword inventory cut off after {offset} functions")
    return True


def _dwarfdump_functions(tool: str, path: Path, found: Collector) -> bool:
    done = SandboxExec.run(
        [tool, "--debug-info", str(path)], capture_output=True, timeout=compiler_timeout(_TOOL_TIMEOUT)
    )
    if done.returncode:
        found.warn(f"llvm-dwarfdump failed with exit {done.returncode}")
        return False
    for entry in re.split(r"\n0x[0-9a-f]+:\s+", _text(done.stdout)):
        if not entry.startswith("DW_TAG_subprogram"):
            continue
        name = re.search(r'DW_AT_(?:linkage_)?name\s+\("(.*?)"\)', entry)
        low = re.search(r"DW_AT_low_pc\s+\(0x([0-9a-f]+)\)", entry)
        high = re.search(r"DW_AT_high_pc\s+\(0x([0-9a-f]+)\)", entry)
        if name and low:
            va = int(low[1], 16)
            size = int(high[1], 16) - va if high else 0
            found.symbol(DebugSymbol(name[1], va, size, "func", ".text"))
    return True


def dwarf5_fallback(
    path: Path, found: Collector, zword_path: str | None, dwarfdump_path: str | None
) -> None:
    """Names from an outside parser. None means the usual tool; an empty path means none."""
    zword = DEFAULT_ZWORD if zword_path is None else zword_path
    dump = shutil.which("llvm-dwarfdump") if dwarfdump_path is None else dwarfdump_path
    found.warn("DWARF 5 is not decoded here: names only, no types or locals")
    for tool, run in ((zword, _zword_functions), (dump, _dwarfdump_functions)):
        if not tool or not os.path.isfile(tool):
            continue
        try:
            if run(os.fspath(tool), path, found):
                return
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError) as error:
            found.warn(f"DWARF 5 fallback tool failed: {error}")
    found.warn("no DWARF 5 tool answered: symbol table only")
