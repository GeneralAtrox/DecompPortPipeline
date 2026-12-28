"""VC71 allocation and initialization candidates. Always verify the linked body."""
import struct

from formats.coff_object import parse_coff_object


def guarded_zero(flag, size, alloc, init, release):
    """Render guarded allocation where the compiler chooses how to clear memory."""
    if not 0 < size <= 0x7fffffff:
        raise ValueError("invalid allocation size")
    source = f"""extern "C" void *memset(void *, int, unsigned);
extern "C" unsigned char guard;
struct Item {{ void init(int); }};
extern "C" Item *allocate(unsigned);
extern "C" void release(Item *);
extern "C" void run() {{
  if (!guard) {{
    guard=1;
    Item *p=allocate({size});
    memset(p,0,{size});
    p->init(1);
    release(p);
  }}
}}
"""
    return source, {"_guard": flag, "_allocate": alloc, "?init@Item@@QAEXH@Z": init,
                    "_release": release}


def factory(size, calls, head=None, member=None, clears=(), floats=(), *, order=None):
    """Infer a placement path and a fresh allocation with the same temporary."""
    if not 4 <= size <= 0x7fffffff or size % 4 or len(calls) not in (5, 6, 7, 8):
        raise ValueError("unexpected allocation shape")
    custom = len(calls) % 2 == 0
    path = calls[int(custom):]
    mid = len(path) // 2
    if path[:mid] != path[mid + 1:]:
        raise ValueError("different construction paths")
    targets = {"??0Arg@@QAE@XZ": path[0], "??1Arg@@QAE@XZ": path[mid - 1]}
    if custom:
        alloc = ["  static void *operator new(unsigned);",
                 "  static void *operator new(unsigned,void *);"]
        targets["??2Obj@@SAPAXIPAX@Z"] = calls[0]
        targets["??2Obj@@SAPAXI@Z"] = path[mid]
    else:
        alloc = ["  static void *operator new(unsigned n) { return ::operator new(n); }",
                 "  static void *operator new(unsigned,void *p) { return p; }"]
        targets["??2@YAPAXI@Z"] = path[mid]
    if head is None and (mid != 3 or clears or member is not None):
        raise ValueError("missing header")
    if head is not None and not 0 <= head <= 0xffffffff:
        raise ValueError("invalid header")
    if not set(floats).issubset(clears) or (clears and (
            len(set(clears)) != len(clears) or member is not None
            or any(not 4 <= off < size or off % 4 for off in clears))):
        raise ValueError("invalid trailing fields")
    lines = ["struct Arg { Arg(); ~Arg(); };"]
    inherited = mid == 3 and head is not None and member is None
    base = ": Base" if inherited else ""
    if member is not None:
        if mid != 3 or not 4 <= member < size:
            raise ValueError("invalid member")
        lines.append(f"struct Part {{ char data[{size-member}]; Part(); }};")
        targets["??0Part@@QAE@XZ"] = path[1]
    extent = member or min(clears, default=size)
    fields = "unsigned head;" + (f" char pad[{extent-4}];" if extent > 4 else "")
    if order is not None:
        if order not in ("first", "last") or not clears or head is None:
            raise ValueError("ordered header needs trailing stores")
        lines.insert(0, 'extern "C" unsigned header[];')
        targets["_header"] = head
        fields = fields.replace("unsigned head;", "unsigned *volatile head;")
    if inherited:
        lines.append("struct Base { " + fields + " Base(const Arg&); };")
        targets["??0Base@@QAE@ABUArg@@@Z"] = path[1]
    lines.extend([f"struct Obj{base} {{", *alloc])
    if not inherited:
        lines.append("  " + fields)
    if member is not None:
        lines.append("  Part part;")
    if head is None:
        lines.append("  Obj(const Arg&);")
        targets["??0Obj@@QAE@ABUArg@@@Z"] = path[1]
    else:
        cursor = extent
        for off in sorted(clears):
            if cursor < off:
                lines.append(f"  char gap{cursor}[{off-cursor}];")
            kind = "float" if off in floats else "unsigned"
            if order == "last" or (order == "first" and off == extent):
                kind = "volatile " + kind
            lines.append(f"  {kind} m{off};")
            cursor = off + 4
        if clears and cursor < size:
            lines.append(f"  char tail[{size-cursor}];")
        init = ": Base(a)" if inherited else ""
        lines.append(f"  Obj(const Arg &a){init} {{")
        stores = [f"    m{off}=0;" for off in clears]
        header = "    head=header;" if order else f"    head={head:#x}u;"
        stores.insert(len(stores) if order == "last" else 0, header)
        lines.extend(stores)
        lines.append("  }")
    lines.extend(["};", "struct Self { Obj *run(void *p); };",
                  "Obj *Self::run(void *p) {",
                  "  if (p) { new(p) Obj(Arg()); return (Obj*)p; }",
                  "  return new Obj(Arg());", "}"])
    return "\n".join(lines) + "\n", targets


def allocation_candidate(seq, *, ordered=False):
    """Infer bindings from direct calls and require both paths to agree."""
    if len(seq) < 5 or seq[-1].mnemonic != "ret":
        return None
    calls, sizes, heads, offsets, clears = [], [], [], [], []
    floats = []
    for i in seq:
        if i.mnemonic == "call":
            if i.operands[0].type != 2:
                return None
            calls.append(i.operands[0].imm)
        elif i.mnemonic == "push" and i.operands[0].type == 2:
            sizes.append(i.operands[0].imm)
        elif i.mnemonic == "mov" and i.op_str.startswith("dword ptr [esi], 0x"):
            heads.append(i.operands[1].imm)
        elif i.mnemonic == "lea" and i.op_str.startswith("ecx, [esi + "):
            offsets.append(i.operands[1].mem.disp)
        elif (i.mnemonic == "mov" and i.op_str.startswith("dword ptr [esi + ")
              and i.op_str.endswith((", edi", ", 0"))):
            clears.append(i.operands[0].mem.disp)
        elif (i.mnemonic == "movss" and i.op_str.startswith("dword ptr [esi + ")
              and i.op_str.endswith(", xmm0")):
            clears.append(i.operands[0].mem.disp)
            floats.append(clears[-1])
    if (seq[0].mnemonic == "cmp" and seq[0].op_str.startswith("byte ptr [0x")
            and seq[1].mnemonic == "jne" and len(calls) == 3
            and len(sizes) == 2 and sizes[1] == 1):
        return guarded_zero(seq[0].operands[0].mem.disp, sizes[0], *calls)
    if (seq[-1].op_str != "4" or not any(i.op_str == "bl, 2" for i in seq)
            or len(sizes) != 1 + (len(calls) % 2 == 0) or len(set(sizes)) != 1):
        return None
    for values in (heads, offsets, clears, floats):
        split = len(values) // 2
        if values[:split] != values[split:]:
            return None
    if len(heads) > 2 or len(offsets) > 2:
        return None
    order = None
    if ordered:
        # Require identical header placement in both allocation paths.
        stores = [i.operands[0].mem.disp for i in seq if i.mnemonic in ("mov", "movss")
                  and i.op_str.startswith("dword ptr [esi")]
        half = len(stores)//2
        if (not clears or len(heads) != 2 or stores[:half] != stores[half:]
                or half != len(clears)//2 + 1 or 0 not in (stores[0], stores[half-1])):
            return None
        order = "first" if stores[0] == 0 else "last"
    return factory(sizes[0], calls, heads[0] if heads else None,
                   offsets[0] if offsets else None, clears[:len(clears)//2], floats[:len(floats)//2],
                   order=order)


def link_body(raw, address, targets, *, data_offsets=None, tails=(), literals=None, helpers=None):
    """Resolve external references. Tail entries are names or (name, opcode offset)."""
    helpers = helpers or {}
    verified_helpers = set()
    pending = {t for t in tails if isinstance(t, tuple)}
    if data_offsets is None:
        data_offsets = {"_guard": (0,)}
    literals = {} if literals is None else literals
    unit = parse_coff_object(raw)
    entries = [s for s in unit.symbols if s.section_index and
               (s.name in ("_run", "@run@8") or s.name.startswith("?run@Self@@"))]
    if len(entries) != 1 or entries[0].offset:
        raise ValueError("ambiguous entry")
    idx = entries[0].section_index
    section = next(s for s in unit.sections if s.index == idx)
    if section.name != ".text":
        raise ValueError("unexpected code section")
    buf = bytearray(section.data)
    used, occupied, checked = set(), set(), set()
    for r in unit.relocs_by_section.get(idx, ()):
        off = r.offset
        if (not 0 <= off <= len(buf)-4 or occupied.intersection(range(off, off+4))
                or r.addend != struct.unpack_from("<I", buf, off)[0]):
            raise ValueError("invalid relocation")
        occupied.update(range(off, off+4))
        sym = unit.symbol(r.target_name)
        if sym.offset or sym.name not in targets:
            raise ValueError("unbound reference")
        dest = targets[sym.name]
        if sym.name in literals:
            literal = next((s for s in unit.sections if s.index == sym.section_index), None)
            if (not sym.name.startswith("??_C@_0") or literal is None or literal.name != ".rdata"
                    or not literal.readonly or literal.executable or not literal.is_comdat
                    or unit.relocs_by_section.get(literal.index) or r.addend
                    or r.kind != "IMAGE_REL_I386_DIR32" or literal.data != literals[sym.name]
                    or not literal.data.endswith(b"\0") or b"\0" in literal.data[:-1]):
                raise ValueError("invalid string literal")
            checked.add(sym.name)
        elif sym.name in helpers:
            # A local COMDAT helper needs independent address and full-body evidence.
            expected, code = helpers[sym.name]
            helper = next((s for s in unit.sections if s.index == sym.section_index), None)
            if (helper is None or helper.index == idx or not helper.executable
                    or not sym.is_function or not sym.is_comdat or not code
                    or sym.size != len(code) or helper.data != code or expected != dest
                    or unit.relocs_by_section.get(helper.index)
                    or r.kind != "IMAGE_REL_I386_REL32" or r.addend):
                raise ValueError("invalid local helper")
            verified_helpers.add(sym.name)
        elif sym.section_index is not None and not (
                sym == entries[0] and dest == address and sym.name not in tails
                and r.kind == "IMAGE_REL_I386_REL32"):
            raise ValueError("invalid recursive reference")
        if not 0 < dest <= 0xffffffff:
            raise ValueError("invalid target")
        if r.kind == "IMAGE_REL_I386_REL32":
            site = (sym.name, off-1)
            opcode = 0xe9 if sym.name in tails or site in pending else 0xe8
            if site in pending:
                if sym.section_index is not None:
                    raise ValueError("invalid recursive reference")
                pending.remove(site)
            if not off or buf[off-1] != opcode or sym.name in data_offsets or r.addend:
                raise ValueError("unexpected call")
            dest -= address + off + 4
        elif (r.kind == "IMAGE_REL_I386_DIR32"
              and r.addend in data_offsets.get(sym.name, ()) and dest + r.addend <= 0xffffffff):
            dest += r.addend
        else:
            raise ValueError("unexpected data reference")
        struct.pack_into("<I", buf, off, dest & 0xffffffff)
        used.add(sym.name)
    if pending or verified_helpers != set(helpers) or used != set(targets) or checked != set(literals):
        raise ValueError("unused binding")
    return bytes(buf)
