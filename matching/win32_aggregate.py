"""Source hypotheses for VC71 intrusive lists, aggregate transfers and predicates.

Only a subsequent full COFF link and comparison can accept a candidate.
"""


def _pad(offset):
    return f"char pad[{offset}]; " if offset else ""


def _offset(ins, index, base):
    op = ins.operands[index]
    if (op.type == 3 and ins.reg_name(op.mem.base) == base and not op.mem.index
            and not op.mem.segment and 0 <= op.mem.disp <= 0x100000):
        return op.mem.disp


def _unlink(s):
    offset = _offset(s[5], 1, "esi")
    if offset is None or offset % 4:
        return
    if any(_offset(s[i], j, reg) != offset for i, j, reg in (
            (8, 0, "esi"), (-14, 1, "eax"), (-6, 1, "esi"),
            (-5, 0, "eax"), (-3, 0, "esi"))):
        return
    return "unlink", f"""struct Node {{ {_pad(offset)}Node *next; }};
struct Self {{ Node *head; unsigned count; void run(Node *); }};
void Self::run(Node *item) {{
    if (head == item) {{
        head = item->next;
        --count;
        item->next = 0;
        return;
    }}
    for (Node *p = head; p; p = p->next) {{
        if (p->next == item) {{
            p->next = item->next;
            --count;
            item->next = 0;
            return;
        }}
    }}
}}
""", {}


def _member(kind, words, offset, cleanup=4):
    if offset is None or offset % 4 or not 0 <= offset <= 0x100000:
        return
    if kind == "store":
        sig, body = "void", "value = *src;"
        arg = "const T *src"
    else:
        if cleanup not in (4, 8, 12):
            return
        # One word is the hidden result pointer. Other stack words are opaque.
        arg = ", ".join(["unsigned"] * (cleanup // 4 - 1))
        sig, body = "T", "return value;"
    return kind, f"""struct T {{ unsigned words[{words}]; }};
struct Self {{ {_pad(offset)}T value; {sig} run({arg}); }};
{sig} Self::run({arg}) {{ {body} }}
""", {}


def _range(s, m):
    counts = [i.operands[1].imm for i in s if i.mnemonic == "mov"
              and i.op_str.startswith("ecx, ") and i.operands[1].type == 2]
    if len(counts) != 1 or not 1 <= counts[0] <= 65536:
        return
    words = counts[0]
    if m == "push mov push lea mov rep movsd pop pop ret":
        return _member("store", words, _offset(s[3], 1, "ecx"))
    if not m.endswith("jne pop pop pop ret"):
        return
    if not any(i.mnemonic in ("add", "sub") and i.operands[1].type == 2
               and i.operands[1].imm == words*4 for i in s):
        return
    arg = "T *last"
    result = "T *"
    suffix = "return dst;"
    if m.startswith("mov mov cmp je push mov push push"):
        kind, result, suffix = "fill", "void", ""
        body = "while (first != last) *first++ = *dst;"
    elif m.startswith("mov mov push mov cmp je push push sub sub"):
        kind, body = "backward", "while (first != last) *--dst = *--last;"
    elif m.startswith("mov test jbe push mov push mov mov push test"):
        kind, arg, result, suffix = "fill_n", "unsigned count", "void", ""
        body = "while (count > 0) { if (first) *first = *dst; ++first; --count; }"
    elif m.startswith("mov mov push mov cmp je push"):
        guard = "if (dst) " if "test je" in m else ""
        kind = "checked_copy" if guard else "copy"
        body = "while (first != last) { " + guard + "*dst = *first; ++first; ++dst; }"
    else:
        return
    if s[-1].op_str not in ("", "0xc"):
        return
    head = 'extern "C" '
    params = f"T *first, {arg}, T *dst"
    if s[-1].op_str:
        head = f"struct Self {{ {result} run({params}); }};\n{result} Self::"
    else:
        head += result + " "
    return kind, f"""struct T {{ unsigned words[{words}]; }};
{head}run({params}) {{
    {body}
    {suffix or "// No return value."}
}}
""", {}


def aggregate_operation(s):
    """Return kind, source and required bindings for one decoded function."""
    if not s or s[-1].mnemonic != "ret":
        return
    m = " ".join(i.mnemonic for i in s)
    if m.startswith("mov push mov cmp jne mov add mov mov pop ret test je"):
        if m.split("test je ", 1)[1].removeprefix("lea ") == (
                "mov cmp je mov test jne pop ret mov mov add mov pop ret"):
            return _unlink(s)
    if m.count("rep movsd") == 1:
        return _range(s, m)
    for n in range(2, 9):
        if m == "mov add push " + "mov "*(2*n+1) + "pop ret":
            if s[1].op_str.startswith("ecx, ") and s[1].operands[1].type == 2:
                if s[-1].operands:
                    return _member("fetch", n, s[1].operands[1].imm, s[-1].operands[0].imm)
    if m == "mov mov mov call neg sbb and add ret":
        outer = _offset(s[1], 1, "eax")
        inner = _offset(s[2], 1, "ecx")
        if (outer is None or inner is None or outer % 4 or inner % 4
                or s[3].operands[0].type != 2 or s[4].op_str != "eax"
                or s[6].op_str != "al, 0xfe" or s[7].op_str != "eax, 2"):
            return
        return "predicate", f"""struct C {{ int test(); }};
struct B {{ {_pad(inner)}C *c; }};
struct A {{ {_pad(outer)}B *b; }};
extern "C" int run(A *a) {{ return a->b->c->test() ? 0 : 2; }}
""", {"?test@C@@QAEHXZ": s[3].operands[0].imm}
