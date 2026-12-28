"""Recover VC71 field transfers. Require a complete linked comparison."""
from dataclasses import dataclass

from matching.win32_dispatch import _field

_BASE = "?base@Self@@QAEXPAUIO@@@Z"
_READ = "?read@IO@@QAEXPAXH@Z"
_WRITE = "?write@IO@@QAEXPAXH@Z"
_REF = "?reference@IO@@QAEXPAX@Z"


@dataclass(frozen=True)
class Transfer:
    offset: int
    width: int
    reference: bool = False
    mask: int = 0
    inverted: bool = False
    stamp_slots: int = 0


def source(fields):
    """Keep the order of operations independent of the physical layout."""
    end = max(f.offset + f.width for f in fields)
    if end > 1048576 or any(f.offset < 0 or f.width < 1 for f in fields):
        raise ValueError("invalid field span")
    lines = [
        "struct IO {",
        "    int mode;",
        "    void write(void *, int);",
        "    void read(void *, int);",
        "    void reference(void *);",
        "    void transfer(void *p, int size) {",
        "        if (!mode) write(p, size);",
        "        else read(p, size);",
        "    }",
        "};",
        "struct Self {",
        f"    unsigned char storage[{end}];",
        "    void base(IO *);",
        "    void run(IO *);",
        "};",
        "void Self::run(IO *io) {",
        "    base(io);",
    ]
    for f in fields:
        if f.stamp_slots:
            lines[:0] = ['extern "C" {', '    __declspec(dllimport) unsigned long __stdcall GetTickCount();',
                         f'    extern unsigned cursor, times[{f.stamp_slots}];', '}']
            lines.extend(["    if (io->mode != 1) {", f"        storage[{f.offset}] = (unsigned char)cursor;",
                          "        times[cursor] = GetTickCount();",
                          f"        cursor = (cursor + 1) & {f.stamp_slots-1};", "    }"])
        line = "    "
        if f.mask:
            op = "!" if f.inverted else ""
            line += f"if ({op}(storage[{fields[0].offset}] & {f.mask})) "
        if f.reference:
            line += f"io->reference(storage + {f.offset});"
        else:
            line += f"io->transfer(storage + {f.offset}, {f.width});"
        lines.append(line)
    return "\n".join(lines + ["}", ""])


def _bind(bindings, name, call):
    if call.mnemonic != "call" or call.operands[0].type != 2:
        return False
    addr = call.operands[0].imm
    return addr and bindings.setdefault(name, addr) == addr


def _shape(s, j, shape):
    tokens = shape.split()
    return [i.mnemonic for i in s[j:j+len(tokens)]] == tokens


def _reference(s, j, bindings):
    if not _shape(s, j, "lea push mov call"):
        return
    off = _field(s[j], 1, "edi")
    if off is not None and _bind(bindings, _REF, s[j+3]):
        return Transfer(off, 4, True)


def _suffix(s, j, bindings, epilogue):
    """A final reference transfer can be duplicated after the mode branch."""
    start = j
    extra = None
    if _shape(s, j, "add push mov call"):
        if (not s[j].op_str.startswith("edi, ") or s[j].operands[1].type != 2
                or not _bind(bindings, _REF, s[j+3])):
            return
        extra = Transfer(s[j].operands[1].imm, 4, True)
        j += 4
    if not _shape(s, j, epilogue):
        return
    j += len(epilogue.split())
    if j >= len(s) or not _bind(bindings, _READ, s[j]):
        return
    if [i.op_str for i in s[start:j]] != [i.op_str for i in s[j+1:]]:
        return
    return j, extra


def _stamp(s, imports, bindings):
    if not _shape(s, 0, "cmp je mov mov call mov mov add and mov cmp lea"):
        return
    if (s[0].op_str != "dword ptr [esi], 1" or s[1].operands[0].imm != s[10].address
            or s[7].op_str != "ecx, 1" or s[8].operands[1].type != 2):
        return
    slots = s[8].operands[1].imm + 1
    if not 2 <= slots <= 65536 or slots & (slots-1):
        return
    def address(op):
        if op.type == 3 and not op.mem.base and not op.mem.index and not op.mem.segment:
            return op.mem.disp & 0xffffffff
    cursor, tick = address(s[2].operands[1]), address(s[4].operands[0])
    if (not tick or not cursor or imports.get(tick) != ("kernel32.dll", "GetTickCount")
            or cursor != address(s[5].operands[1]) or cursor != address(s[9].operands[0])):
        return
    table = s[6].operands[0]
    if (table.type != 3 or table.mem.base or table.mem.segment or table.mem.scale != 4
            or s[6].reg_name(table.mem.index) != "ecx" or s[3].operands[0].type != 3
            or s[3].operands[0].mem.disp != s[11].operands[1].mem.disp):
        return
    bindings.update(_cursor=cursor, _times=table.mem.disp & 0xffffffff)
    bindings["__imp__GetTickCount@0"] = tick
    return slots


def transfer_sequence(s, imports=None):
    """Parse repeated mode branches, common joins and duplicated returns."""
    if len(s) < 12 or s[-1].mnemonic != "ret" or s[-1].op_str != "4":
        return
    masked = s[0].op_str == "ebx"
    j = int(masked)
    if not _shape(s, j, "push mov push push mov call") or s[j+4].op_str != "edi, ecx":
        return
    bindings = {}
    if not _bind(bindings, _BASE, s[j+5]):
        return
    j += 6
    fields = []
    epilogue = "pop pop pop ret" if masked else "pop pop ret"
    while j < len(s):
        ref = _reference(s, j, bindings)
        if ref:
            fields.append(ref)
            j += 4
            continue
        mask, inverted = 0, False
        if masked and s[j].mnemonic == "test":
            if (not fields or fields[0].width != 1 or s[j].operands[1].type != 2
                    or not s[j].op_str.startswith("byte ptr [ebx], ")
                    or s[j+1].mnemonic not in ("je", "jne")):
                return
            mask, inverted = s[j].operands[1].imm, s[j+1].mnemonic == "jne"
            j += 2
        slots = 0
        if _shape(s, j, "cmp je"):
            if not imports or "_cursor" in bindings:
                return
            slots = _stamp(s[j:], imports, bindings)
            if not slots:
                return
            j += 10
        if not _shape(s, j, "cmp lea push mov push jne call"):
            return
        if (s[j].op_str != "dword ptr [esi], 0" or s[j+2].operands[0].type != 2
                or not _bind(bindings, _WRITE, s[j+6])):
            return
        op = s[j+1].operands[1]
        if (op.type != 3 or op.mem.index or op.mem.segment
                or s[j+1].reg_name(op.mem.base) != "edi"):
            return
        off, width = op.mem.disp, s[j+2].operands[0].imm
        if not (0 < width <= 65536 and 0 <= off <= 1048576-width):
            return
        fields.append(Transfer(off, width, False, mask, inverted, slots))
        if _shape(s, j+7, "jmp call"):
            if (j+9 >= len(s) or not _bind(bindings, _READ, s[j+8])
                    or s[j+7].operands[0].imm != s[j+9].address
                    or s[j+5].operands[0].imm != s[j+8].address):
                return
            j += 9
            continue
        suffix = _suffix(s, j+7, bindings, epilogue)
        if not suffix or s[j+5].operands[0].imm != s[suffix[0]].address:
            return
        if suffix[1]:
            fields.append(suffix[1])
        if len(fields) > 350 or any(f.offset < 0 or f.offset+f.width > 1048576 for f in fields):
            return
        return fields, bindings


def reference_helper(s):
    shape = ("sub push mov cmp je mov push mov test je push call push mov call add push lea push mov mov "
             "call push lea push mov call pop pop add ret push lea push mov mov call pop pop add ret "
             "push lea push mov call cmp jne mov mov pop add ret push lea push mov call mov test je push "
             "call mov push mov call add cmp je mov pop add ret mov mov pop add ret")
    if " ".join(i.mnemonic for i in s) != shape:
        return
    bindings = {}
    for name, sites in (("_identify", [11]), ("_version", [14, 66]), ("_find", [62]),
                        (_WRITE.replace("@IO@", "@Self@"), [21, 26, 36]),
                        (_READ.replace("@IO@", "@Self@"), [45, 57])):
        if not all(_bind(bindings, name, s[j]) for j in sites):
            return
    if s[46].operands[1].type != 2 or s[46].operands[1].imm != -1 or s[3].op_str != "dword ptr [esi], 1":
        return
    return _REFERENCE_SOURCE, bindings


_REFERENCE_SOURCE = '''extern "C" {
    int identify(void *);
    int version(void *);
    void *find(int);
}
struct Self {
    int mode;
    void write(void *, int);
    void read(void *, int);
    void run(void **);
};
void Self::run(void **obj) {
    if (mode != 1) {
        void *p = *obj;
        if (p) {
            int id = identify(p);
            int tag = version(p);
            write(&id, 4);
            write(&tag, 4);
        } else {
            int none = -1;
            write(&none, 4);
        }
    } else {
        int id, tag;
        read(&id, 4);
        if (id == -1) { *obj = 0; return; }
        read(&tag, 4);
        if (id) {
            *obj = find(id);
            if (version(*obj) != tag) *obj = 0;
        } else *obj = 0;
    }
}
'''
