"""VC7 x86 single-state unwind verification for an inline stack object."""
import struct

from formats.coff_object import parse_coff_object


def link_guarded_object(raw, bases, targets, handler, info):
    """Link the function, its cleanup, handler, metadata and inline destructor.

    The input object can also define an out-of-line copy of its inlined
    constructor. Only sections reached by the function are admitted here.
    """
    unit = parse_coff_object(raw)
    sections = {s.index: s for s in unit.sections}
    entry = [s for s in unit.symbols if s.name.startswith(("?run@Self@@", "??1Self@@")) and s.section_index]
    dtor = unit.symbol("??1Temp@@QAE@XZ")
    if len(entry) != 1 or entry[0].offset or dtor.offset:
        raise ValueError("unexpected function layout")
    owners = {entry[0].section_index: "body", dtor.section_index: "destructor"}
    for name in (".text$x", ".xdata$x"):
        matches = [s.index for s in unit.sections if s.name == name]
        if len(matches) != 1:
            raise ValueError("ambiguous EH section")
        owners[matches[0]] = name
    if len(owners) != 4 or set(bases) != set(owners.values()):
        raise ValueError("incomplete section layout")
    linked = {}
    used = set()
    for idx, name in owners.items():
        buf = bytearray(sections[idx].data)
        occupied = set()
        for site in unit.relocs_by_section.get(idx, ()):
            off = site.offset
            if off < 0 or off + 4 > len(buf) or occupied.intersection(range(off, off + 4)):
                raise ValueError("invalid relocation span")
            occupied.update(range(off, off + 4))
            sym = unit.symbol(site.target_name)
            if sym.section_index is None:
                addr = targets[sym.name]
                used.add(sym.name)
            else:
                addr = bases[owners[sym.section_index]] + sym.offset
                if sym.name.startswith("__ehhandler") and addr != handler:
                    raise ValueError("wrong EH handler")
            if site.addend or struct.unpack_from("<i", buf, off)[0]:
                raise ValueError("unexpected addend")
            if site.kind == "IMAGE_REL_I386_REL32":
                addr -= bases[name] + off + 4
            elif site.kind != "IMAGE_REL_I386_DIR32":
                raise ValueError("unsupported relocation")
            struct.pack_into("<I", buf, off, addr & 0xffffffff)
        linked[name] = bytes(buf)
    if used != set(targets):
        raise ValueError("unused binding")
    if (bases[".text$x"] + len(linked[".text$x"]) != handler + 10
            or bases[".xdata$x"] + len(linked[".xdata$x"]) != info + 28):
        raise ValueError("wrong EH extent")
    return linked


def member_destructor(offsets, first_word, base_word):
    """Render descending cleanup calls as reverse member destruction.

    A distinct external destructor per field allows each unwind edge to be
    checked against the corresponding ordinary call, even for repeated types.
    """
    if not offsets or not all(0 <= n <= 0xffffffff for n in (first_word, base_word)):
        raise ValueError("missing members or invalid header")
    lines = ["typedef unsigned U;",
             f"struct Temp {{ volatile U head; ~Temp() {{ head={base_word:#x}u; }} }};"]
    fields = []
    cursor = 4
    for j, offset in enumerate(reversed(offsets)):
        if not cursor <= offset <= 65536:
            raise ValueError("invalid member order")
        if offset > cursor:
            fields.append(f" char gap{j}[{offset - cursor}];")
        lines.append(f"struct Part{j} {{ ~Part{j}(); }};")
        fields.append(f" Part{j} child{j};")
        cursor = offset + 1
    lines.extend(["struct Self: Temp {", *fields, " ~Self();", "};",
                  f"Self::~Self() {{ head={first_word:#x}u; }}"])
    return "\n".join(lines) + "\n"
