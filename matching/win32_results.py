"""Compose VC71 guarded result expressions. Require a linked byte comparison."""
from matching.win32_dispatch import _field, _pad, _table
from matching.win32_records import _absolute, _index, _selector

_FALL = "?fallback@Self@@QAEHH@Z"


def _result(s, j, bindings):
    """The first push survives a thiscall and supplies cdecl argument two."""
    part = s[j:j+5]
    if [i.mnemonic for i in part] != ["push", "call", "push", "call", "add"]:
        return
    if (any(part[k].operands[0].type != 2 for k in (0, 1, 3))
            or part[2].op_str != "eax" or part[4].op_str != "esp, 8"):
        return
    for name, k in (("?get@Self@@QAEHXZ", 1), ("_combine", 3)):
        addr = part[k].operands[0].imm
        if bindings.setdefault(name, addr) != addr:
            return
    return f"combine(get(), {part[0].operands[0].imm})"


def _normalize(s):
    # Discard register preservation and receiver restores for expression parsing.
    return [i for i in s if not (
        (i.mnemonic in ("pop", "push") and i.op_str in ("edi", "esi"))
        or (i.mnemonic == "mov" and i.op_str in ("esi, ecx", "ecx, esi")))]


def _argument(i):
    if i.mnemonic == "test" and i.op_str == "eax, eax":
        return "arg == 0"
    if (i.mnemonic == "cmp" and i.operands[1].type == 2
            and i.op_str.split(",")[0] in ("eax", "edi", "dword ptr [esp + 4]")):
        return f"arg == {i.operands[1].imm}"


def _virtual(s, j, slots, table, tg):
    if j+4 > len(s) or s[j].mnemonic != "mov" or s[j+1].mnemonic != "call":
        return
    reg = s[j].op_str.split(",")[0]
    slot = _field(s[j+1], 0, reg)
    if slot is None or slot > 4096 or _field(s[j], 1, "esi") != 0:
        return
    slot //= 4
    pred = f"test{slot}()"
    k = j+2
    if s[k].mnemonic == "test" and s[k].op_str == "eax, eax":
        decl = "int " + pred
        k += 1
    elif table and [i.mnemonic for i in s[k:k+5]] == ["mov", "movzx", "imul", "lea", "cmp"]:
        addr, off = _absolute(s[k], 1), _selector(s, k+1)
        if (not addr or off is None or not table.end <= off < 0x1000000
                or _index(s[k+2], s[k+3]) != (table.offset, table.stride)
                or tg.setdefault("_root", addr) != addr):
            return
        decl = "Record *" + pred
        record = "&root->items[root->index]"
        reg = s[k+3].op_str.split(",")[0]
        if s[k+4].op_str == f"{reg}, eax":
            pred = f"({record} == {pred})"
        elif s[k+4].op_str == f"eax, {reg}":
            pred = f"({pred} == {record})"
        else:
            return
        k += 5
    else:
        return
    if k >= len(s) or s[k].mnemonic not in ("je", "jne") or slots.setdefault(slot, decl) != decl:
        return
    negate = (s[k].mnemonic == "jne") == decl.startswith("int")
    return ("!" if negate else "") + pred, k+1


def guarded_results(insns, table=None):
    """Build ordered guards and result arms, followed by a zero or delegated default."""
    if not any(i.mnemonic == "add" and i.op_str == "esp, 8" for i in insns):
        return
    starts = {i.address for i in insns}
    if any(i.operands[0].imm not in starts or i.operands[0].imm <= i.address
           for i in insns if i.mnemonic in ("je", "jne")):
        return
    s = _normalize(insns)
    j, n = 0, len(s)
    slots, tg, body, tails = {}, {}, [], ()
    if n < 8:
        return
    if s[0].mnemonic == "call" and s[0].operands[0].type == 2 and s[1].op_str == "eax, eax":
        if s[1].mnemonic != "test" or s[2].mnemonic != "jne" or s[3].mnemonic != "ret":
            return
        tg["?ready@Self@@QAEHXZ"] = s[0].operands[0].imm
        body.append("if (!ready()) return 0;")
        j = 4
    cached = s[j].mnemonic == "xor" and s[j].op_str == "eax, eax"
    if cached:
        body.append("int result = 0;")
        j += 1
    if s[j].mnemonic == "mov" and s[j].op_str in ("eax, dword ptr [esp + 4]", "edi, dword ptr [esp + 0xc]"):
        j += 1
    field = None
    arms = 0
    while j+2 < n and (cond := _argument(s[j])) and s[j+1].mnemonic == "jne":
        arms += 1
        j += 2
        guards = [cond]
        while part := _virtual(s, j, slots, table, tg):
            pred, j = part
            guards.append(pred)
        if j+1 < n and s[j].mnemonic == "cmp" and s[j].operands[1].type == 2:
            field = _field(s[j], 0, "esi")
            if field is None or field < 4 or s[j+1].mnemonic not in ("je", "jne"):
                return
            op = "==" if s[j+1].mnemonic == "jne" else "!="
            guards.append(f"field {op} {s[j].operands[1].imm}")
            j += 2
        expr = _result(s, j, tg)
        if not expr:
            return
        j += 5
        if j+6 < n and s[j].mnemonic == "ret" and (other := _result(s, j+1, tg)):
            last = guards.pop()
            if not guards:
                return
            expr = f"{{ if ({last}) return {expr}; return {other}; }}"
            j += 6
        elif j+1 < n and s[j].mnemonic == "test" and s[j+1].mnemonic == "jne":
            expr = f"{{ int r = {expr}; if (r) return r; }}"
            j += 2
            body.append(f"if ({' && '.join(guards)}) {expr}")
            break
        elif cached:
            expr = "result = " + expr + ";"
        else:
            expr = "return " + expr + ";"
        if j >= n or s[j].mnemonic != "ret" or s[j].op_str != "4":
            return
        body.append(f"if ({' && '.join(guards)}) {expr}")
        j += 1
    if not arms:
        return
    rest = " ".join(i.mnemonic for i in s[j:])
    if cached and not rest:
        body.append("return result;")
    elif rest == "xor ret" and s[j].op_str == "eax, eax":
        body.append("return 0;")
    elif rest in ("mov jmp", "call ret"):
        tail = rest == "mov jmp"
        call = s[-1 if tail else -2]
        if call.operands[0].type != 2:
            return
        tg[_FALL] = call.operands[0].imm
        tails = (_FALL,) if tail else ()
        body.append("return fallback(arg);")
    else:
        return
    decl = 'extern "C" int combine(int, int);\n'
    offsets = {}
    if "_root" in tg:
        selectors = {_selector(insns, k) for k, i in enumerate(insns) if i.mnemonic == "movzx"}
        if len(selectors) != 1:
            return
        decl += table.record() + f"struct Root {{ {table.fields(selectors.pop())} }};\n"
        decl += 'extern "C" Root *root;\n'
        offsets["_root"] = (0,)
    cls = _table(slots).replace("Target", "Self")[:-3] if slots else "struct Self {\n"
    if field is not None:
        cls += _pad(field - (4 if slots else 0)) + "int field;\n"
    cls += "int ready(); int get(); int fallback(int); int run(int);\n};\n"
    src = decl + cls + "int Self::run(int arg) {\n    " + "\n    ".join(body) + "\n}\n"
    return "result", src, tg, offsets, tails


def filtered_actions(s, table):
    """Compose a conditional pre-call and member visits with the record filter."""
    from matching.win32_records import _filter_parts

    prefix = "cmp push mov je call mov call mov push lea call test je mov call"
    extra = "cmp push push mov mov je push call mov push call mov push lea call test je mov push call"
    mid = "mov cmp jbe xor cmp sete imul lea test je mov cmp je cmp je cmp jne"
    shape = " ".join(i.mnemonic for i in s)
    arg = shape == f"{extra} {mid} mov push call pop pop ret"
    if not arg and shape != f"{prefix} {mid} mov pop jmp pop ret":
        return
    j = 20 if arg else 15
    if _index(s[j+6], s[j+7]) != (table.offset, table.stride):
        return
    parts = _filter_parts(s[j:], table, "esi")
    flag = _absolute(s[0], 0)
    if not parts or not flag or s[0].operands[1].type != 2 or s[0].operands[1].imm:
        return
    root, field, decl, guard = parts
    pre, last, visit, first, group, check = (7, 8, 10, 11, 13, 14) if arg else (4, 5, 6, 7, 9, 10)
    a, b, c, d = (_field(s[k], 1, "esi") for k in (first, j+17, group, last))
    if (None in (a, b, c, d) or not a+4 <= b <= c-4 < field-4 or field+4 > d
            or _field(s[check+3], 1, "esi") != a):
        return
    if any(s[k].operands[0].type != 2 for k in (pre, visit, check, j-1, j+19)):
        return
    dest = s[visit].operands[0].imm
    if any(s[k].operands[0].imm != dest for k in (j-1, j+19)):
        return
    sig, param, use = ("int", "int x", "x") if arg else ("", "", "")
    src = (decl + 'extern "C" int flag;\n'
           f"struct Item {{ void visit({sig}); }};\nstruct Group {{ int check(Item*); }};\n"
           f"struct Self {{ {_pad(a)}Item *first; {_pad(b-a-4, 'gap')}Item *second; "
           f"{_pad(c-b-4, 'space')}Group group; {_pad(field-c-1, 'rest')}int type; "
           f"{_pad(d-field-4, 'after')}Item *last; void pre({sig}); void run({sig}); }};\n"
           f"void Self::run({param}) {{\n    if (flag) pre({use});\n    last->visit({use});\n"
           f"    if (group.check(first)) first->visit({use});\n"
           f"{guard}second->visit({use});\n    }}\n}}\n")
    suffix = "H@Z" if arg else "XZ"
    action = "?visit@Item@@QAEX" + suffix
    tg = {"_root": root, "_flag": flag, action: dest, "?pre@Self@@QAEX"+suffix: s[pre].operands[0].imm,
          "?check@Group@@QAEHPAUItem@@@Z": s[check].operands[0].imm}
    tails = () if arg else ((action, s[j+19].address - s[0].address),)
    return "actions", src, tg, {"_root": (0,), "_flag": (0,)}, tails
