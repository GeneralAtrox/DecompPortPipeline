"""Recover individual VC71 library bodies from installed header instantiations.

The generated unit is a probe. Only the named function and its explicit
bindings are compared. Other emitted COMDATs carry no claim of a match.
"""
from dataclasses import dataclass
from struct import pack_into, unpack_from


@dataclass(frozen=True)
class TemplateProbe:
    family: str
    source: str
    options: tuple


def _types():
    yield "Record*", ""
    for t in ("unsigned", "int", "unsigned char", "short", "double", "float"):
        yield t, ""
    for words in (*range(1, 17), 18, 20, 24, 27, 28, 32, 36, 40, 48, 64):
        yield "Record", (
            f"struct Record {{ int data[{words}];\n"
            "    bool operator<(const Record&) const;\n"
            "    bool operator==(const Record&) const;\n};\n"
        )


def _units():
    for typ, decl in _types():
        if typ == "Record*":
            decl = "struct Record;\n"
        for header in ("vector", "list", "deque"):
            yield header, (f"#include <{header}>\n{decl}"
                           f"template class std::{header}<{typ}>;\n")
        if typ == "Record":
            continue
        for header in ("map", "set"):
            args = typ + (", Record*" if header == "map" else "")
            yield header, f"#include <{header}>\nstruct Record;\ntemplate class std::{header}<{args}>;\n"
        for pred in ("bool (*compare)(Value, Value)", "Compare compare"):
            yield "sort", f"""#include <algorithm>
struct Record;
typedef {typ} Value;
struct Compare {{ bool operator()(Value, Value) const; }};
void instantiate(Value *first, Value *last, {pred}) {{
    std::sort(first, last, compare);
}}
"""
    for typ in ("char", "wchar_t"):
        yield "string", f"#include <string>\ntemplate class std::basic_string<{typ}>;\n"
    for words in (1, 2, 3, 4, 5, 6, 7, 8, 12, 16):
        decl = (f"struct Record {{ int data[{words}];\n"
                "    Record(); Record(const Record&); ~Record();\n"
                "    Record& operator=(const Record&);\n"
                "    bool operator<(const Record&) const;\n"
                "    bool operator==(const Record&) const;\n};\n")
        for header in ("vector", "list"):
            yield header, f"#include <{header}>\n{decl}template class std::{header}<Record>;\n"
        yield "sort", f"""#include <algorithm>
struct Record {{ int data[{words}]; }};
typedef bool (*Comparator)(const Record&, const Record&);
void instantiate(Record *first, Record *last, Comparator compare) {{
    std::sort(first, last, compare);
}}
"""
    for key in ("unsigned", "int", "Record*"):
        for value in ("int", "Record*", "Record"):
            yield "tree", f"""#include <map>
struct Record {{ int data[2]; }};
typedef {key} Key;
typedef {value} Value;
typedef std::allocator<std::pair<const Key, Value> > Alloc;
template class std::_Tree<std::_Tmap_traits<Key, Value, std::less<Key>, Alloc, false> >;
"""


def template_probes():
    # VC71 can emit explicit length throws without local recovery blocks.
    explicit = ("#define _HAS_EXCEPTIONS 0\n#include <xstddef>\n"
                "#undef _THROW\n#define _THROW(x,y) throw x(y)\n")
    for family, source in _units():
        for prefix in ("", explicit) if family not in ("sort", "string") else ("",):
            for opts in ((), ("/Gr",)):
                yield TemplateProbe(family, prefix + source, opts)


@dataclass(frozen=True)
class TemplateBody:
    name: str
    code: bytes
    sites: tuple

    def bind(self, address, reference, entries, instructions):
        """Recover bindings only at decoded direct near transfers."""
        if len(reference) != len(self.code) or address not in entries:
            raise ValueError("extent")
        branches, starts, local = {}, set(), set()
        offsets = {off for off, _ in self.sites}
        pc = address
        for ins in instructions:
            if ins.address != pc or not ins.size or bytes(ins.bytes) != reference[pc-address:pc-address+ins.size]:
                raise ValueError("instruction extent")
            starts.add(pc)
            pc += ins.size
            if ins.mnemonic in ("call", "jmp") and ins.size == 5 and ins.bytes[0] in (232, 233):
                branches[ins.address-address+1] = ins.operands[0].imm & 0xffffffff
            if (ins.mnemonic == "call" or ins.mnemonic.startswith("j")) and ins.operands[0].type == 2:
                if ins.address-address+1 not in offsets:
                    if ins.mnemonic == "call":
                        raise ValueError("unbound direct call")
                    local.add(ins.operands[0].imm & 0xffffffff)
        if pc != address + len(reference):
            raise ValueError("incomplete decode")
        if not local <= starts:
            raise ValueError("invalid internal branch")
        bindings = {}
        for offset, name in self.sites:
            target = branches.get(offset)
            if target not in entries or (name == self.name) != (target == address):
                raise ValueError("invalid destination")
            if target != bindings.setdefault(name, target):
                raise ValueError("inconsistent binding")
        if self.link(address, bindings) != reference:
            raise ValueError("linked mismatch")
        return bindings

    def link(self, address, bindings):
        if not 0 <= address <= 0xffffffff or any(not 0 <= a <= 0xffffffff for a in bindings.values()):
            raise ValueError("address outside x86 range")
        if set(bindings) != {name for _, name in self.sites}:
            raise ValueError("binding set")
        code = bytearray(self.code)
        end = 0
        for offset, name in self.sites:
            if (offset <= end or offset+4 > len(code) or code[offset-1] not in (232, 233)
                    or unpack_from("<I", code, offset)[0] or not name):
                raise ValueError("invalid direct relocation")
            pack_into("<I", code, offset, (bindings[name]-address-offset-4) & 0xffffffff)
            end = offset + 4
        return bytes(code)


def template_bodies(unit):
    """Select external, full-section x86 functions with direct rel32 sites only."""
    if unit.arch != "x86_32" or unit.format_name != "coff":
        raise ValueError("expected x86 COFF")
    sections = {s.index: s for s in unit.sections if s.name == ".text"}
    for sym in unit.symbols:
        sec = sections.get(sym.section_index)
        if (sec is None or sym.offset or not sym.is_function or not sym.is_comdat
                or sym.storage_class != "external" or sym.size != len(sec.data)
                or "@std@@" not in sym.name or not sym.name.startswith("?")):
            continue
        rels = unit.relocs_by_section.get(sec.index, ())
        if any(r.kind != "IMAGE_REL_I386_REL32" or r.addend or r.is_local
               or r.target_kind not in ("defined", "extern") for r in rels):
            continue
        sites = tuple(sorted((r.offset, r.target_name) for r in rels))
        if len(sec.data)-4*len(sites) < 20:
            continue
        yield TemplateBody(sym.name, sec.data, sites)


def record_strides(instructions):
    """Possible array scales from three-operand x86 immediate multiplies."""
    for ins in instructions:
        if ins.mnemonic != "imul" or len(ins.operands) != 3:
            continue
        scale = ins.operands[2]
        if scale.type == 2 and 1 < scale.imm <= 4096:
            yield scale.imm


def record_probes(strides):
    """Explore VC71 vector and sort code for observed element widths."""
    for size in sorted(set(strides)):
        if type(size) is not int or not 1 < size <= 4096:
            raise ValueError("invalid record size")
        unit, count = ("int", size // 4) if size % 4 == 0 else ("char", size)
        decl = f"struct Record {{ {unit} data[{count}];\n"
        methods = ("    bool operator<(const Record&) const;\n"
                   "    bool operator==(const Record&) const;\n};\n")
        lifetime = ("    Record(); Record(const Record&); ~Record();\n"
                    "    Record& operator=(const Record&);\n")
        for opts in ((), ("/Gr",)):
            for special in ("", lifetime):
                source = ("#include <vector>\n" + decl + special + methods
                          + "template class std::vector<Record>;\n")
                yield TemplateProbe("vector", source, opts)
            for compare in ("bool (*cmp)(const Record&, const Record&)", "Compare cmp"):
                source = ("#include <algorithm>\n" + decl + "};\n"
                          "struct Compare { bool operator()(const Record&, const Record&) const; };\n"
                          f"void instantiate(Record *first, Record *last, {compare}) {{\n"
                          "    std::sort(first, last, cmp);\n}\n")
                yield TemplateProbe("sort", source, opts)


def loop_strides(instructions):
    """Propose record widths from register advances inside backward branches."""
    if not instructions:
        return
    starts = {i.address for i in instructions}
    end = {}
    for i in instructions:
        if i.mnemonic.startswith("j") and i.operands[0].type == 2:
            dst = i.operands[0].imm
            if dst in starts and dst < i.address:
                end[dst] = max(end.get(dst, 0), i.address)
    stop = -1
    for i in instructions:
        stop = max(stop, end.get(i.address, -1))
        if i.address >= stop or i.mnemonic not in ("add", "sub"):
            continue
        reg, amount = i.operands
        if (reg.type == 1 and reg.size == 4 and i.reg_name(reg.reg) != "esp"
                and amount.type == 2 and 1 < abs(amount.imm) <= 4096):
            yield abs(amount.imm)
