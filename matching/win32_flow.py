"""MSVC x86 translation candidates. Acceptance still requires object comparison."""


def virtual_tail(seq):
    """Recognize a chain of this-pointer loads ending in a virtual dispatch.

    A tail jump can forward unspecified stack arguments. This describes only
    the dispatch, and does not establish the original method signature.
    """
    if len(seq) < 2 or any(a.address + a.size != b.address for a, b in zip(seq, seq[1:])):
        return None
    offsets = []
    for i in seq[:-1]:
        if i.mnemonic != "mov" or len(i.operands) != 2:
            return None
        dst, src = i.operands
        if dst.type != 1 or src.type != 3 or dst.size != 4 or src.size != 4:
            return None
        mem = src.mem
        if mem.index or mem.segment or i.reg_name(mem.base) != "ecx":
            return None
        reg = i.reg_name(dst.reg)
        if i is seq[-2]:
            if reg not in ("eax", "edx") or mem.disp:
                return None
        elif reg == "ecx":
            offsets.append(mem.disp)
        else:
            return None
    jump = seq[-1]
    if jump.mnemonic != "jmp" or len(jump.operands) != 1:
        return None
    op = jump.operands[0]
    if op.type != 3 or op.size != 4 or op.mem.index or op.mem.segment:
        return None
    if jump.reg_name(op.mem.base) != reg or op.mem.disp % 4 or not 0 <= op.mem.disp < 4096:
        return None
    return tuple(offsets), op.mem.disp // 4


def render_tail(dispatch):
    """Emit a VC7-compatible forwarding candidate with an opaque return word."""
    offsets, slot = dispatch
    lines = ["typedef unsigned int U;", "struct Target {"]
    for start in range(0, slot, 8):
        lines.append("  " + " ".join(f"virtual void pad{i}();" for i in range(start, min(start + 8, slot))))
    lines.extend(["  virtual U invoke();", "};", "struct Self { U run(); };",
                  "U Self::run() {", "  char *p = (char *)this;"])
    lines.extend(f"  p = *(char **)(p + ({offset}));" for offset in offsets)
    lines.extend(["  return ((Target *)p)->invoke();", "}"])
    return "\n".join(lines) + "\n"


def saved_floors(seq):
    """Lower depth bounds inside straight-line, balanced nonvolatile saves.

    Do not infer through branches, stack pivots, or multiple saves of one
    register. An unknown call cannot consume a live saved register slot.
    """
    if not seq or seq[-1].mnemonic != "ret":
        return {}
    for i in seq[:-1]:
        if i.mnemonic.startswith(("j", "loop", "ret")) or i.mnemonic in ("leave", "enter"):
            return {}
        if i.op_str.startswith("esp,") and i.mnemonic not in ("add", "sub"):
            return {}
    floors = {}
    depth = 0
    for k, i in enumerate(seq):
        if i.mnemonic == "sub" and i.op_str.startswith("esp,"):
            if i.operands[1].type != 2 or not 0 <= i.operands[1].imm <= 1024:
                break
            depth += i.operands[1].imm
        elif i.mnemonic == "push" and i.operands[0].size == 4:
            depth += 4
            if i.op_str not in ("esi", "edi", "ebx", "ebp"):
                continue
            events = [j for j in seq if j.op_str == i.op_str and j.mnemonic in ("push", "pop")]
            if len(events) != 2 or events[1].mnemonic != "pop" or events[0] is not i:
                continue
            for j in seq[k + 1:]:
                floors[j.address] = depth
                if j is events[1]:
                    break
        elif i.mnemonic in ("pop", "call") or i.op_str.startswith("esp,"):
            break
    return floors


def member_chain(seq):
    """Infer an ordered set of subobject calls in a VC7 EH frame.

    The candidate is useful only when the compiler also reproduces the unwind
    graph. No exception registration, state stores or unwinding are elided
    from the subsequent comparison.
    """
    calls = []
    offset = 0
    for i in seq:
        if i.mnemonic == "lea" and i.op_str.startswith("ecx,"):
            mem = i.operands[1].mem
            if mem.index or mem.segment or i.reg_name(mem.base) != "esi":
                return None
            offset = mem.disp
        elif i.mnemonic == "mov" and i.op_str == "ecx, esi":
            offset = 0
        elif i.mnemonic == "call":
            if i.operands[0].type != 2 or offset is None or offset < 0:
                return None
            calls.append((offset, i.operands[0].imm))
            offset = None
        elif i.mnemonic.startswith(("j", "loop")):
            return None
    if len(calls) < 2:
        return None
    offsets = [off for off, _ in calls]
    if len(set(offsets)) != len(offsets):
        return None
    descending = offsets[0] > offsets[-1]
    if offsets != sorted(offsets, reverse=descending):
        return None
    return descending, tuple(sorted(calls))


def render_members(chain):
    """Emit a constructor or destructor with implicitly managed member lifetimes."""
    descending, calls = chain
    lines = []
    fields = []
    cursor = 0
    for index, (offset, _) in enumerate(calls):
        if offset > cursor:
            fields.append(f"  char gap{index}[{offset - cursor}];")
        name = f"Part{index}"
        lines.append(f"struct {name} {{ {name}(); ~{name}(); }};")
        fields.append(f"  {name} part{index};")
        cursor = offset + 1
    method = "~Owner" if descending else "Owner"
    lines.extend(["struct Owner {", *fields, f"  {method}();", "};", f"Owner::{method}() {{}}"])
    return "\n".join(lines) + "\n"


def forwarding_variants(seq):
    """Recognize a guarded, adjusted or stack-supplied virtual receiver."""
    if len(seq) < 3 or any(a.address + a.size != b.address for a, b in zip(seq, seq[1:])):
        return
    first = seq[0]
    if first.mnemonic == "cmp" and seq[1].mnemonic == "je" and seq[-1].mnemonic == "ret":
        zero = seq[-2].mnemonic == "xor" and seq[-2].op_str == "eax, eax"
        stop = -2 if zero else -1
        if seq[-1].operands or seq[1].operands[0].imm != seq[stop].address:
            return
        a, b = first.operands
        if a.type != 3 or b.type != 2 or b.imm or a.mem.segment or a.mem.index:
            return
        if first.reg_name(a.mem.base) != "ecx" or a.size not in (1, 4):
            return
        dispatch = virtual_tail(seq[2:stop])
        if dispatch:
            src = render_tail(dispatch)
            typ = "unsigned char" if a.size == 1 else "U"
            guard = f"  if (!*({typ} *)(p + ({a.mem.disp}))) return"
            if not zero:
                src = src.replace("U run()", "void run()").replace("U Self::", "void Self::")
                src = src.replace("virtual U invoke()", "virtual void invoke()")
            yield src.replace("  char *p = (char *)this;", "  char *p = (char *)this;\n" +
                              guard + (" 0;" if zero else ";"))
        return
    dispatch = virtual_tail(seq[1:])
    if not dispatch:
        return
    src = render_tail(dispatch)
    if first.mnemonic == "add" and first.op_str.startswith("ecx,") and first.operands[1].type == 2:
        yield src.replace("(char *)this;", f"(char *)this + ({first.operands[1].imm});")
    if first.mnemonic == "mov" and first.op_str == "ecx, dword ptr [esp + 4]":
        src = src.replace("struct Self { U run(); };\nU Self::run() {\n  char *p = (char *)this;",
                          'extern "C" U run(char *p) {')
        yield src
        yield src.replace("U run(", "U __stdcall run(").replace("U invoke();", "U invoke(char *);").replace(
            "->invoke();", "->invoke(p);")


def pushed_arguments(seq, edges):
    """Propose cleanup sizes for indirect calls from local outgoing pushes.

    This is a search heuristic for ambiguous sites only. Nested outgoing
    arguments can invalidate it, so retain the stack solver and byte check.
    """
    targets = {d for i in seq if i.mnemonic.startswith("j") for d in edges[i.address]}
    saved = {"esi", "edi", "ebp", "ebx"}
    restores = {i.op_str for i in seq if i.mnemonic == "pop"}
    seen = set()
    slots = 0
    result = {}
    for i in seq:
        if i.address in targets:
            slots = 0
        if i.mnemonic == "push" and i.operands[0].size == 4:
            r = i.op_str
            if r in saved and r in restores and r not in seen:
                seen.add(r)
            else:
                slots += 1
        elif i.mnemonic == "call":
            if i.operands[0].type != 2 and slots <= 32:
                result[i.address] = 4 * slots
            slots = 0
        elif i.mnemonic.startswith("j") or i.mnemonic == "pop" or i.op_str.startswith("esp,"):
            slots = 0
    return result


def cleanup_words(following):
    """Count consecutive dead ECX pops or an immediate stack adjustment.

    Permit intervening register operations but stop at the next control-flow
    boundary or stack change. Only use alongside the ESP solver.
    """
    words = 0
    for i in following:
        if i.mnemonic == "pop" and i.op_str == "ecx":
            words += 1
        elif i.mnemonic == "add" and i.op_str.startswith("esp,"):
            n = i.operands[1]
            if n.type == 2 and 0 < n.imm <= 1024 and n.imm % 4 == 0:
                words += n.imm // 4
            break
        elif (words or i.mnemonic in ("call", "push", "pop", "ret", "leave", "enter")
              or i.mnemonic.startswith(("j", "loop")) or i.op_str.startswith("esp,")):
            break
    return words



def local_guard(seq):
    """Suggest a scoped temporary around one member call, VC7 x86."""
    calls = [k for k, op in enumerate(seq) if op.mnemonic == "call"]
    if len(calls) != 3 or any(seq[k].operands[0].type != 2 for k in calls):
        return None
    first, body, last = calls
    if first < 2 or seq[first - 2].mnemonic != "push" or seq[first - 2].operands[0].type != 2:
        return None
    if seq[first - 1].op_str != "ecx, [esp + 8]" or seq[-1].mnemonic != "ret":
        return None
    pop = seq[-1].operands[0].imm if seq[-1].operands else 0
    if pop not in (0, 4) or any(i.mnemonic.startswith("j") for i in seq):
        return None
    members = [i for i in seq[first + 1:body] if i.mnemonic == "lea" and i.op_str.startswith("ecx,")]
    if len(members) != 1:
        return None
    mem = members[0].operands[1].mem
    if members[0].reg_name(mem.base) != "esi" or mem.index or mem.segment or mem.disp <= 0:
        return None
    if not any(i.op_str == "ecx, [esp + 4]" for i in seq[body + 1:last]):
        return None
    result = any(i.op_str == "esi, eax" for i in seq[body + 1:last])
    ret = "int" if result else "void"
    arg = "int x" if pop else ""
    value = "x" if pop else ""
    source = (
        "extern char input;\n"
        "struct Guard { char buf[8]; Guard(char *); ~Guard(); };\n"
        f"struct Child {{ {ret} work({arg}); }};\n"
        f"struct Owner {{ char space[{mem.disp}]; Child item; {ret} run({arg}); }};\n"
        f"{ret} Owner::run({arg}) {{ Guard g(&input); return item.work({value}); }}\n"
    )
    work = "?work@Child@@QAE" + ("H" if result else "X") + ("H@Z" if pop else "XZ")
    return source, {
        "?input@@3DA": seq[first - 2].operands[0].imm,
        "??0Guard@@QAE@PAD@Z": seq[first].operands[0].imm,
        work: seq[body].operands[0].imm,
        "??1Guard@@QAE@XZ": seq[last].operands[0].imm,
    }


def alignment_gap(data):
    """VC7 x86 padding in an unreachable gap between decoded blocks only."""
    if not 0 < len(data) <= 15:
        return False
    while data:
        for pattern in _PADDING:
            if data.startswith(pattern):
                data = data[len(pattern):]
                break
        else:
            return False
    return True


_PADDING = tuple(bytes.fromhex(x) for x in (
    "90", "cc", "8bff", "8d4900", "8d642400", "8d9b00000000", "8da42400000000",
))


def guarded_tail(seq):
    """Recover a guarded virtual forwarder including callee-popped arguments.

    A compare in memory followed by a reload needs two separate accesses.
    A TEST of the loaded receiver needs one. The guard's RET supplies the
    byte count, but only recompilation can validate the candidate ABI.
    """
    if len(seq) < 5 or seq[-1].mnemonic != "ret":
        return None
    if any(a.address + a.size != b.address for a, b in zip(seq, seq[1:])):
        return None
    cleanup = seq[-1].operands[0].imm if seq[-1].operands else 0
    if cleanup % 4 or not 0 <= cleanup <= 128:
        return None
    result = "void"
    stop = len(seq) - 1
    if seq[-2].mnemonic == "xor":
        result = {"eax, eax": "U", "al, al": "unsigned char"}.get(seq[-2].op_str)
        if not result:
            return None
        stop -= 1
    load = seq[0].mnemonic == "mov"
    branch = 2 if load else 1
    if seq[branch].mnemonic != "je" or seq[branch].operands[0].imm != seq[stop].address:
        return None
    head = seq[0]
    if load:
        if seq[1].mnemonic != "test" or seq[1].op_str != "ecx, ecx":
            return None
        dst, field = head.operands
        if dst.type != 1 or head.reg_name(dst.reg) != "ecx" or field.size != 4:
            return None
    elif head.mnemonic == "cmp":
        field, zero = head.operands
        if zero.type != 2 or zero.imm or field.size not in (1, 4):
            return None
    else:
        return None
    if field.type != 3 or field.mem.index or field.mem.segment:
        return None
    base = head.reg_name(field.mem.base)
    offset = field.mem.disp
    if base == "ecx":
        ptr = f"(p + ({offset}))"
    elif not base and load:
        ptr = "&g_%08x" % (offset & 0xFFFFFFFF)
    else:
        return None
    dispatch = virtual_tail(seq[branch + 1:stop])
    if dispatch is None:
        return None
    src = render_tail(dispatch)
    args = [f"a{i}" for i in range(cleanup // 4)]
    params = ", ".join("U " + x for x in args)
    src = src.replace("U run()", f"{result} run({params})")
    src = src.replace("U Self::run()", f"{result} Self::run({params})")
    src = src.replace("U invoke()", f"{result} invoke({params})")
    src = src.replace("->invoke();", "->invoke(" + ", ".join(args) + ");")
    if load:
        guard = f"  p = *(char **){ptr};\n  if (!p) return"
        if not base:
            src = 'extern "C" unsigned int ' + ptr[1:] + ';\n' + src
    else:
        typ = "U" if field.size == 4 else "unsigned char"
        guard = f"  if (!*(volatile {typ} *){ptr}) return"
    init = "  char *p = (char *)this;"
    return src.replace(init, init + "\n" + guard + (";" if result == "void" else " 0;"))
