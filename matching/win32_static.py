"""VC71 function-local static registration and its compiler-generated destructor."""
import struct

from formats.coff_object import parse_coff_object


GUARD = "?$S1@?1??run@@9@4IA"
OBJECT = "?obj@?1??run@@9@4UItem@@A"
CLEANUP = "_$E2"
GET = "?get@Name@@QAEHXZ"
CTOR = "??0Base@@QAE@HH@Z"
DTOR = "??1Base@@QAE@XZ"
SOURCE = """struct Name { int get(); };
extern "C" Name name;
struct Base {
    void *table;
    char pad;
    unsigned char bits;
    char rest[34];
    Base(int, int);
    ~Base();
};
extern "C" char table;
struct Item : Base {
    Item() : Base(name.get(), 0) {
        bits |= 32;
        table = &::table;
    }
};
extern "C" Item *run() {
    static Item obj;
    return &obj;
}
"""
_MAIN = {7: GUARD, 15: GUARD, 22: "_name", 27: GET, 33: OBJECT,
         38: CTOR, 44: OBJECT, 50: CLEANUP, 56: OBJECT, 60: "_table",
         65: "_atexit", 73: OBJECT}
_EXIT = {1: OBJECT, 6: DTOR}


def identify(s, cleanup):
    """Extract addresses only. Both complete bodies must subsequently match."""
    if " ".join(i.mnemonic for i in s) != (
            "mov test jne or push mov call push mov call or push mov call add mov ret"):
        return
    if any(s[k].operands[0].type != 2 for k in (2, 6, 9, 11, 13)):
        return
    if any(len(s[k].operands) != 2 or s[k].operands[1].type != 2 for k in (5, 8, 12, 15)):
        return
    if s[1].operands[0].type != 3 or s[2].operands[0].imm != s[15].address:
        return
    obj = s[8].operands[1].imm
    guard = s[1].operands[0].mem.disp
    if min(obj, guard) <= 0 or obj % 4 or guard % 4 or not (obj+40 <= guard or guard+4 <= obj):
        return
    helper = s[11].operands[0].imm
    code = cleanup(helper)
    if not code or len(code) != 10 or code[0] != 0xb9 or code[5] != 0xe9:
        return
    if struct.unpack_from("<I", code, 1)[0] != obj:
        return
    return {GUARD: guard, OBJECT: obj, CLEANUP: helper,
            "_name": s[5].operands[1].imm, GET: s[6].operands[0].imm,
            CTOR: s[9].operands[0].imm, "_table": s[12].operands[1].imm,
            "_atexit": s[13].operands[0].imm,
            DTOR: (helper + 10 + struct.unpack_from("<i", code, 6)[0]) & 0xffffffff}


def link_pair(raw, address, targets):
    """Check symbol storage, complete relocation layout and both linked sections."""
    unit = parse_coff_object(raw)
    sections = {s.index: s for s in unit.sections}
    if targets.keys() != set(_MAIN.values()) | set(_EXIT.values()):
        raise ValueError("incomplete bindings")
    local = {}
    for key, size in [("_run", 78), (CLEANUP, 10), (OBJECT, 40), (GUARD, 4)]:
        sym = unit.symbol(key)
        sec = sections.get(sym.section_index)
        if not sec or sym.offset or sec.size != size or not sec.is_comdat:
            raise ValueError("unexpected static layout")
        if key in (OBJECT, GUARD):
            if not sec.bss or sec.readonly or sec.executable or unit.relocs_by_section.get(sec.index):
                raise ValueError("unexpected static storage")
        elif not sec.executable or len(sec.data) != size:
            raise ValueError("unexpected code")
        local[key] = sec
    if len({s.index for s in local.values()}) != 4:
        raise ValueError("shared sections")
    result = []
    for key, start, layout in [("_run", address, _MAIN), (CLEANUP, targets[CLEANUP], _EXIT)]:
        section = local[key]
        buf = bytearray(section.data)
        sites = unit.relocs_by_section.get(section.index, ())
        if len(sites) != len(layout) or {r.offset: r.target_name for r in sites} != layout:
            raise ValueError("unexpected relocation layout")
        for r in sites:
            name = r.target_name
            sym = unit.symbol(name)
            if sym.offset or (name not in local and sym.section_index is not None):
                raise ValueError("unexpected local definition")
            off = r.offset
            rel = name in (GET, CTOR, "_atexit", DTOR)
            kind = "IMAGE_REL_I386_REL32" if rel else "IMAGE_REL_I386_DIR32"
            if r.kind != kind or r.addend != (5 if off == 44 else 0):
                raise ValueError("unexpected relocation")
            if rel and buf[off-1] != (0xe9 if name == DTOR else 0xe8):
                raise ValueError("unexpected transfer")
            value = targets[name] + r.addend - (start + off + 4 if rel else 0)
            struct.pack_into("<I", buf, off, value & 0xffffffff)
        result.append(bytes(buf))
    return tuple(result)
