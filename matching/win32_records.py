"""Infer fixed-stride tables from VC71 bounds checks and indexed LEAs.

Layout agreement is a source hypothesis. Verify each emitted body separately.
"""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _pad, _table
from matching.win32_guarded_calls import _absolute


@dataclass(frozen=True)
class RecordTable:
    offset: int
    stride: int
    count: int

    @property
    def end(self):
        return self.offset + self.stride*self.count

    def fields(self, selector=None, secondary=False):
        text = f"{_pad(self.offset)}Record items[{self.count}];"
        if selector is not None:
            if not self.end <= selector < 0x1000000:
                raise ValueError("selector overlaps table or exceeds layout limit")
            gap = _pad(selector-self.end, "gap")
            extra = ", sub" if secondary else ""
            text += f" {gap}unsigned char index{extra};"
        return text

    def record(self, method=""):
        return f"struct Record {{ char storage[{self.stride}]; {method} }};\n"


def _index(mul, lea):
    if mul.mnemonic != "imul" or len(mul.operands) != 3 or lea.mnemonic != "lea":
        return
    reg, src, step = mul.operands
    addr = lea.operands[1]
    if (reg.type != 1 or src.type != 1 or reg.reg != src.reg or step.type != 2
            or addr.type != 3 or addr.mem.segment or addr.mem.scale != 1
            or not addr.mem.base or not addr.mem.index or addr.mem.index == addr.mem.base
            or reg.reg not in (addr.mem.base, addr.mem.index)):
        return
    if 0 <= addr.mem.disp <= 0x100000 and 1 <= step.imm <= 0x100000:
        return addr.mem.disp, step.imm


def bounded_layout(s):
    """Recover a count from an unsigned branch around a null return."""
    shape = " ".join(i.mnemonic for i in s)
    if shape not in ("mov cmp jb xor ret imul lea ret", "mov cmp jb xor ret movzx imul lea ret",
                     "mov cmp jb xor ret movzx imul lea mov jmp"):
        return
    if (s[0].op_str != "eax, dword ptr [esp + 4]" or s[1].operands[1].type != 2
            or not s[1].op_str.startswith("eax, ") or s[2].operands[0].imm != s[5].address
            or s[3].op_str != "eax, eax" or s[4].op_str != "4"):
        return
    j = 5 if s[5].mnemonic == "imul" else 6
    layout = _index(s[j], s[j+1])
    if not layout:
        return
    addr = s[j+1].operands[1].mem
    src = s[j].reg_name(s[j].operands[0].reg)
    dest = "eax" if s[-1].mnemonic == "ret" else "ecx"
    if (src == "ecx" or "ecx" not in (s[j].reg_name(addr.base), s[j].reg_name(addr.index))
            or not s[j+1].op_str.startswith(dest + ", ")
            or (j == 5 and src != "eax")
            or (j == 6 and not s[5].op_str.startswith(src + ", byte ptr [eax + "))
            or (dest == "eax" and s[-1].op_str != "4")):
        return
    count = s[1].operands[1].imm
    if layout and 1 <= count <= 65536 and layout[0]+layout[1]*count < 0x1000000:
        return RecordTable(*layout, count)


def _bounded(s, table):
    bindings, offsets, tails = {}, {}, ()
    index, typ, method = "i", "Record *", ""
    if s[5].mnemonic == "movzx":
        order = s[5].operands[1]
        if (order.type != 3 or order.size != 1 or order.mem.index or order.mem.segment
                or s[5].reg_name(order.mem.base) != "eax" or not order.mem.disp):
            return
        bindings["_order"] = order.mem.disp & 0xffffffff
        offsets["_order"] = (0,)
        index = "order[i]"
    action = f"return &items[{index}];"
    if s[-1].mnemonic == "jmp":
        if s[-1].operands[0].type != 2:
            return
        typ, method = "Result *", "Result *get(int);"
        tails = ("?get@Record@@QAEPAUResult@@H@Z",)
        bindings[tails[0]] = s[-1].operands[0].imm
        action = f"Record *p = &items[{index}];\n    return p->get(i);"
    order_decl = f'extern "C" unsigned char order[{table.count}];\n' if offsets else ""
    src = ("struct Result;\n" + table.record(method) + order_decl
           + f"struct Self {{ {table.fields()} {typ}run(unsigned); }};\n"
           + f"{typ}Self::run(unsigned i) {{\n    if (i >= {table.count}) return 0;\n    {action}\n}}\n")
    return "bounded", src, bindings, offsets, tails


def _selector(s, j):
    i = s[j]
    if i.mnemonic != "movzx":
        return
    op = i.operands[1]
    if op.type == 3 and op.size == 1 and op.mem.base and not op.mem.index and not op.mem.segment:
        return op.mem.disp


def _receiver(s, shape, decl, expr, tg, offsets):
    if shape == "mov movzx imul lea xor cmp sete mov ret":
        src = (decl + "struct Self { int run(); };\n"
               f"int Self::run() {{ return (void*)this == &{expr}; }}\n")
    elif shape == "mov movzx imul lea cmp jne fld ret fld ret":
        tg["_empty"] = _absolute(s[8], 0)
        offsets["_empty"] = (0,)
        src = (decl + 'extern "C" float empty;\nstruct Self { float run(int, float); };\n'
               f"float Self::run(int, float x) {{\n    if ((void*)this == &{expr}) return x;\n"
               "    return empty;\n}\n")
    elif shape == "mov call mov movzx imul lea xor cmp sete mov ret":
        slot = _field(s[1], 0, "eax")
        if slot is None or slot > 4096:
            return
        cls = _table({slot//4: "Record *get()"}).replace("Target", "Self")
        src = decl + cls.replace("};", "    int run(int);\n};")
        src += f"int Self::run(int) {{ return &{expr} == get(); }}\n"
    elif shape == "mov mov test je mov jmp mov test jne mov movzx imul lea ret":
        slot = _field(s[5], 0, "eax")
        a, b = _field(s[1], 1, "eax"), _field(s[6], 1, "eax")
        if None in (a, b, slot) or slot > 4096 or b < a+4:
            return
        src = (decl + _table({slot//4: "Record *get()"})
               + f"struct Self {{ {_pad(a)}Target *p; {_pad(b-a-4, 'gap')}Record *q; Record *run(); }};\n"
               + "Record *Self::run() {\n    Target *obj = p;\n    if (obj) return obj->get();\n"
               + f"    if (q) return q;\n    return &{expr};\n}}\n")
    else:
        return
    if all(tg.values()):
        return "receiver", src, tg, offsets, ()


def _stream(s, shape, table, root, expr, tg, offsets):
    pair = shape == "push mov push lea push call lea push mov mov call push mov movzx imul push lea call pop pop ret"
    if not pair and shape != "push mov lea push call push mov movzx imul lea call mov push push call pop ret":
        return
    if any(i.operands[0].type != 2 for i in s if i.mnemonic == "call"):
        return
    stream = _absolute(s[1], 1)
    if not stream or _absolute(s[8 if pair else 11], 1) != stream:
        return
    tg["_stream"] = stream
    offsets["_stream"] = (0,)
    tg["?read@Stream@@QAEHPAH@Z"] = s[5 if pair else 4].operands[0].imm
    if pair:
        if s[10].operands[0].imm != s[5].operands[0].imm:
            return
        tg["?act@Record@@QAEHHH@Z"] = s[17].operands[0].imm
        method = "int act(int, int);"
        body = f"int b = stream->read(&out);\n    {expr}.act(a, b);"
    else:
        if s[12].operands[0].type != 2:
            return
        tg["?get@Record@@QAEHH@Z"] = s[10].operands[0].imm
        tg["?write@Stream@@QAEXHH@Z"] = s[14].operands[0].imm
        method = "int get(int);"
        body = f"int b = {expr}.get(a);\n    stream->write(b, {s[12].operands[0].imm});"
    src = (table.record(method) + root + "struct Stream { int read(int*); void write(int, int); };\n"
           'extern "C" Stream *stream;\nextern "C" void run() {\n    int out;\n'
           f"    int a = stream->read(&out);\n    {body}\n}}\n")
    return "stream", src, tg, offsets, ()


def _filter_parts(s, table, receiver):
    root = _absolute(s[0], 1)
    mode, index = (s[k].operands[0] for k in (1, 4))
    field = _field(s[10], 1, receiver)
    if not root or field is None or table.count < 2:
        return
    for op, width in ((mode, 4), (index, 1)):
        if (op.type != 3 or op.size != width or op.mem.segment or op.mem.index
                or s[0].reg_name(op.mem.base) != "eax"):
            return
    a, b = mode.mem.disp, index.mem.disp
    if a % 4 or not table.end <= a <= b-4 < 0x1000000:
        return
    values = [s[k].operands[1] for k in (1, 11, 13, 15)]
    if any(op.type != 2 for op in values) or s[-1].op_str not in ("", "4"):
        return
    cond = " || ".join(f"type == {op.imm}" for op in values[1:])
    decl = (table.record() + f"struct Root {{ {table.fields()} {_pad(a-table.end, 'gap')}unsigned mode; "
            f"{_pad(b-a-4, 'after')}unsigned char index; }};\n" + 'extern "C" Root *root;\n')
    guard = (f"    if (root->mode > {values[0].imm}) {{\n"
             "        Record *p = &root->items[!root->index];\n"
             f"        if (p && ({cond})) ")
    return root, field, decl, guard


def _filtered(s, table):
    parts = _filter_parts(s, table, "ecx")
    if not parts:
        return
    root, field, decl, guard = parts
    args = "int" if s[-1].op_str else ""
    src = (decl + f"struct Self {{ {_pad(field)}int type; int run({args}); }};\n"
           f"int Self::run({args}) {{\n{guard}return 1;\n    }}\n    return 0;\n}}\n")
    return "filtered", src, {"_root": root}, {"_root": (0,)}, ()


def _member(s, table):
    addr, off = _absolute(s[0], 1), _selector(s, 1)
    op = s[3].operands[1]
    inner = _field(s[6], 1, "eax")
    if (not addr or off is None or not table.end <= off < 0x1000000 or inner is None
            or not s[2].op_str.startswith("ecx, ecx, ") or s[2].operands[2].type != 2
            or s[2].operands[2].imm != table.stride or op.type != 3 or op.size != 4
            or op.mem.scale != 1 or op.mem.segment or table.stride % 4 or table.offset % 4
            or {s[3].reg_name(k) for k in (op.mem.base, op.mem.index)} != {"eax", "ecx"}
            or any(s[k].operands[0].type != 2 for k in (10, 18))):
        return
    member = op.mem.disp - table.offset
    if member % 4 or not 0 <= member <= table.stride-4:
        return
    src = (f"struct Obj;\nstruct Record {{ {_pad(member)}Obj *p; {_pad(table.stride-member-4, 'tail')}}};\n"
           f"struct Root {{ {table.fields(off)} }};\n" + 'extern "C" Root *root;\n'
           "struct Action { void set(int); };\nstruct Inner { Action *find(int); };\n"
           f"struct Obj {{ {_pad(inner)}Inner *inner; }};\n"
           'extern "C" void run(int arg, unsigned char flag) {\n'
           "    Obj *p = root->items[root->index].p;\n    if (p) {\n        Inner *i = p->inner;\n"
           "        Action *a = i->find(arg);\n        if (a) a->set(!flag);\n    }\n}\n")
    tg = {"_root": addr, "?find@Inner@@QAEPAUAction@@H@Z": s[10].operands[0].imm,
          "?set@Action@@QAEXH@Z": s[18].operands[0].imm}
    return "member", src, tg, {"_root": (0,)}, ()


def _checked(s, table):
    addr, off = _absolute(s[0], 1), _selector(s, 4)
    slot, field = _field(s[9], 0, "edx"), _field(s[16], 0, "edi")
    if (not addr or None in (off, slot, field) or not table.end <= off < 0x1000000
            or slot > 4096 or s[13].operands[0].type != 2):
        return
    src = (table.record() + f"struct Root {{ {table.fields(off)} }};\n" + 'extern "C" Root *root;\n'
           + _table({slot//4: "Record *get()"})
           + f"struct Self {{ {_pad(field)}int field; int check(); int run(Target*); }};\n"
           "int Self::run(Target *o) {\n    Record *p = &root->items[root->index];\n"
           "    if (o->get() == p && !check()) return field == 0;\n    return 0;\n}\n")
    tg = {"_root": addr, "?check@Self@@QAEHXZ": s[13].operands[0].imm}
    return "checked", src, tg, {"_root": (0,)}, ()


def indexed_records(s, table):
    """Apply a bounded layout only to uses with matching stride and base."""
    if table is None:
        return
    if bounded_layout(s) == table:
        return _bounded(s, table)
    shape = " ".join(i.mnemonic for i in s)
    mul = [j for j, i in enumerate(s) if i.mnemonic == "imul"]
    if len(mul) != 1:
        return
    j = mul[0]
    if shape == "mov movzx imul mov test je mov mov push mov call test je xor cmp sete push mov call ret":
        return _member(s, table)
    if not any(_index(s[j], i) == (table.offset, table.stride) for i in s[j+1:j+3]):
        return
    if shape == "mov cmp jbe xor cmp sete imul lea test je mov cmp je cmp je cmp jne mov ret xor ret":
        return _filtered(s, table)
    if shape == ("mov push push mov movzx imul lea mov mov call cmp jne mov call test jne "
                 "cmp pop sete pop ret pop xor pop ret"):
        return _checked(s, table)
    fields = table.fields()
    if shape == "mov mov imul lea mov jmp":
        addr = _absolute(s[1], 1)
        if not addr or s[0].op_str != "eax, dword ptr [esp + 0x10]" or s[-1].operands[0].type != 2:
            return
        src = (table.record() + f"struct Root {{ {fields} }};\n" + 'extern "C" Root *root;\n'
               'extern "C" int forward(int, int, int, Record*);\n'
               'extern "C" int run(int a, int b, int c, int i) {\n'
               '    return forward(a, b, c, &root->items[i]);\n}\n')
        return "forward", src, {"_root": addr, "_forward": s[-1].operands[0].imm}, {"_root": (0,)}, ("_forward",)
    secondary = shape in ("movzx movzx imul push lea call mov ret", "mov movzx movzx imul push lea call mov ret")
    pos = j - 1 - int(secondary)
    if pos < 0:
        return
    off = _selector(s, pos)
    if off is None or not table.end <= off < 0x1000000:
        return
    fields = table.fields(off, secondary)
    tg, offsets = {}, {}
    root = f"struct Root {{ {fields} }};\n" + 'extern "C" Root *root;\n'
    expr = "root->items[root->index]"
    if pos:
        if s[pos-1].mnemonic != "mov" or not _absolute(s[pos-1], 1):
            return
        tg["_root"] = _absolute(s[pos-1], 1)
        offsets["_root"] = (0,)
    if secondary:
        field = _field(s[-2], 1, "eax")
        if _selector(s, pos+1) != off+1 or field is None or s[-3].operands[0].type != 2:
            return
        tg["?get@Record@@QAEPAUResult@@H@Z"] = s[-3].operands[0].imm
        src = f"struct Result {{ {_pad(field)}int value; }};\n" + table.record("Result *get(int);")
        if pos:
            src += root + 'extern "C" int run() { return ' + expr + '.get(root->sub)->value; }\n'
        else:
            src += f"struct Self {{ {fields} int run(); }};\nint Self::run() {{ return items[index].get(sub)->value; }}\n"
        return "secondary", src, tg, offsets, ()
    if pos:
        return (_receiver(s, shape, table.record()+root, expr, tg, offsets)
                or _stream(s, shape, table, root, expr, tg, offsets))
