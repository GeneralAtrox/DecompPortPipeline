"""VC71 branchless conditional values produced by NEG and SBB."""
from matching.win32_dispatch import _field, _pad, _table
from matching.win32_guarded_calls import _absolute


def _signed(x):
    return ((x + 0x80000000) & 0xffffffff) - 0x80000000


def _choices(tail):
    """Reconstruct the two integer values from a zero or all-ones mask."""
    mask, base = -1, 0
    if tail and tail[0].mnemonic == "and":
        reg, value = tail[0].operands
        if value.type != 2 or reg.type != 1 or tail[0].op_str.split(",")[0] not in ("al", "eax"):
            return
        mask = value.imm
        if reg.size == 1:
            mask |= ~255
        tail = tail[1:]
    if tail and tail[0].mnemonic == "add":
        if not tail[0].op_str.startswith("eax, ") or tail[0].operands[1].type != 2:
            return
        base = tail[0].operands[1].imm
        tail = tail[1:]
    if not tail:
        return _signed(mask+base), _signed(base)


def _predicate(head, typ, cleanup):
    """Return declarations, entry signature, test expression and bindings."""
    shape = " ".join(i.mnemonic for i in head)
    if shape in ("mov call", "mov mov call") and head[-1].operands[0].type == 3:
        slot = _field(head[-1], 0, "eax")
        if slot is None or slot > 4096 or head[-2].op_str != "eax, dword ptr [ecx]" or cleanup:
            return
        table = _table({slot//4: f"{typ} check()"})
        if len(head) == 2:
            decl = table.replace("struct Target", "struct Self").replace("};", "int run(); };")
            return decl, "int Self::run()", "check()", {}
        if head[0].op_str == "ecx, dword ptr [esp + 4]":
            return table, 'extern "C" int run(Target *p)', "p->check()", {}
        offset = _field(head[0], 1, "ecx")
        if offset is not None and head[0].op_str.startswith("ecx, "):
            decl = table + f"struct Self {{ {_pad(offset)}Target *p; int run(); }};\n"
            return decl, "int Self::run()", "p->check()", {}
    if shape == "mov" and not cleanup and typ == "int":
        off = _field(head[0], 1, "ecx")
        if off is not None and head[0].op_str.startswith("eax, "):
            decl = f"struct Self {{ {_pad(off)}int field; int run(); }};\n"
            return decl, "int Self::run()", "field", {}
    if (shape == "mov mov push push call add" and not cleanup and typ == "int"
            and [i.op_str for i in head[:4]] == ["eax, dword ptr [esp + 8]",
                                                 "ecx, dword ptr [esp + 4]", "eax", "ecx"]
            and head[4].operands[0].type == 2 and head[5].op_str == "esp, 8"):
        return ('extern "C" int test(int, int);\n', 'extern "C" int run(int a, int b)',
                "test(a, b)", {"_test": head[4].operands[0].imm})
    if shape == "call" and head[0].operands[0].type == 2 and cleanup in ("", "4"):
        args = "int" if cleanup else ""
        decl = f"struct Self {{ {typ} check(); int run({args}); }};\n"
        symbol = "?check@Self@@QAE" + ("H" if typ == "int" else "_N") + "XZ"
        return decl, f"int Self::run({args})", "check()", {symbol: head[0].operands[0].imm}


def conditional_value(s):
    if len(s) < 4 or s[-1].mnemonic != "ret":
        return
    j = next((i for i, ins in enumerate(s) if ins.mnemonic == "neg"), None)
    if not j or j+2 >= len(s) or s[j].op_str not in ("al", "eax"):
        return
    if s[j+1].mnemonic != "sbb" or s[j+1].op_str != "eax, eax":
        return
    tail = s[j+2:-1]
    typ = "int" if s[j].op_str == "eax" else "bool"
    if (j == 1 and s[0].mnemonic == "mov" and typ == "int" and not s[-1].operands
            and len(tail) == 1 and tail[0].mnemonic == "and" and tail[0].op_str.startswith("eax, ")):
        off = _field(s[0], 1, "ecx")
        if off is not None and s[0].op_str.startswith("eax, ") and tail[0].op_str == "eax, ecx":
            src = (f"struct Self {{ {_pad(off)}int field; Self *run(); }};\n"
                   "Self *Self::run() { return field ? this : 0; }\n")
            yield "select_self", src, {}, {}, ()
            return
        a, b = _absolute(s[0], 1), _absolute(tail[0], 1)
        if a and b and abs(a-b) >= 4 and s[0].op_str.startswith("eax, "):
            src = ('extern "C" int cond, val;\n'
                   'extern "C" int run() { return cond ? val : 0; }\n')
            yield "select_data", src, {"_cond": a, "_val": b}, {"_cond": (0,), "_val": (0,)}, ()
            return
    options = _choices(tail)
    if not options:
        return
    head = s[:j]
    compare = ""
    if head[-1].mnemonic == "sub" and head[-1].op_str.startswith("eax, ") and typ == "int":
        if head[-1].operands[1].type != 2:
            return
        compare = f" != {head[-1].operands[1].imm}"
        head = head[:-1]
    pred = _predicate(head, typ, s[-1].op_str)
    if pred:
        decl, signature, test, targets = pred
        yes, no = options
        offsets = {}
        if 0x400000 <= yes <= 0x7fffffff and not no:
            decl = 'extern "C" char value;\n' + decl
            targets["_value"] = yes
            offsets["_value"] = (0,)
            yes = "(int)&value"
        src = f"{decl}{signature} {{ return {test}{compare} ? {yes} : {no}; }}\n"
        yield "select_value", src, targets, offsets, ()
