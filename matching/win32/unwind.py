"""VC7 x86 unwind verification for local objects and member lifetimes."""
import struct

from formats.coff_object import parse_coff_object


def link_guarded_object(raw, bases, targets, handler, info):
    """Link the function, its cleanup, handler, metadata and inline destructor.

    The input object can also define an out-of-line copy of its inlined
    constructor. Only sections reached by the function are admitted here.
    """
    return _link(raw, bases, targets, handler, info, ("Temp",))


def link_external_cleanup(raw, bases, targets, handler, info):
    """Require the unwind thunk to reference an external Part destructor."""
    return _link(raw, bases, targets, handler, info, ())


def link_temporaries(raw, bases, targets, handler, info, count):
    """Verify both inline destructor copies for nested temporary objects."""
    if count not in (1, 2):
        raise ValueError("invalid temporary count")
    return _link(raw, bases, targets, handler, info, ("Part", "Wrap")[:count])


def link_new_cleanup(raw, bases, targets, handler, info):
    """Link a scalar new expression with an external exception-only delete."""
    custom = "??2Part@@SAPAXI@Z" in targets
    alloc = "??2Part@@SAPAXI@Z" if custom else "??2@YAPAXI@Z"
    release = "??3Part@@SAXPAX@Z" if custom else "??3@YAXPAX@Z"
    if {k for k in targets if k.startswith(("??2", "??3"))} != {alloc, release}:
        raise ValueError("inconsistent allocation operators")
    return _link(raw, bases, targets, handler, info, (), release)


def link_base_member(raw, bases, targets, handler, info):
    """Require both an inline base destructor and an external member destructor."""
    return _link(raw, bases, targets, handler, info, ("Temp",), mixed=True)


def link_throw(raw, bases, targets, handler, info):
    """Include the throw descriptor and all three catchable types and RTTI records."""
    return _link(raw, bases, targets, handler, info, (), throwing=True)


def _throw_sections(unit, sections, entry):
    extra = {}
    queue = [entry]
    while queue:
        parent = queue.pop()
        for r in unit.relocs_by_section.get(parent, ()):
            name = r.target_name
            if not name.startswith(("__TI3?", "__CT", "??_R0?")):
                continue
            symbol = unit.symbol(name)
            idx = symbol.section_index
            expected = ".data" if name.startswith("??_R0?") else ".xdata$x"
            if (not idx or idx in extra or symbol.offset or sections[idx].name != expected
                    or r.kind != "IMAGE_REL_I386_DIR32"):
                raise ValueError("invalid throw dependency")
            extra[idx] = name
            queue.append(idx)
    if len(extra) != 8 or any(sum(n.startswith(prefix) for n in extra.values()) != count
                              for prefix, count in (("__TI3?", 1), ("__CTA3?", 1),
                                                    ("__CT?", 3), ("??_R0?", 3))):
        raise ValueError("incomplete catchable type graph")
    return extra


def _link(raw, bases, targets, handler, info, inline, external="??1Part@@QAE@XZ",
          mixed=False, throwing=False):
    unit = parse_coff_object(raw)
    sections = {s.index: s for s in unit.sections}
    prefixes = ("?run@Self@@", "??1Self@@", "??0Self@@")
    entry = [s for s in unit.symbols if s.name.startswith(prefixes) and s.section_index]
    if len(entry) != 1 or entry[0].offset:
        raise ValueError("unexpected function layout")
    owners = {entry[0].section_index: "body"}
    required = set()
    for index, cls in enumerate(inline or (None,)):
        dtor = unit.symbol(f"??1{cls}@@QAE@XZ" if cls else external)
        if dtor.offset or bool(dtor.section_index) != bool(inline):
            raise ValueError("unexpected function layout")
        required.add(dtor.name)
        if inline:
            owners[dtor.section_index] = "destructor" if not index else "outer_destructor"
    if mixed:
        member = unit.symbol(external)
        if member.offset or member.section_index:
            raise ValueError("member destructor must be external")
        required.add(member.name)
    parent = entry[0].section_index
    for name in (".text$x", ".xdata$x"):
        # Inlined member functions can also emit separate EH graphs.
        reachable = {unit.symbol(r.target_name).section_index
                     for r in unit.relocs_by_section.get(parent, ())}
        matches = [s.index for s in unit.sections if s.name == name and s.index in reachable]
        if len(matches) != 1:
            raise ValueError("ambiguous EH section")
        parent = matches[0]
        owners[parent] = name
    if throwing:
        owners.update(_throw_sections(unit, sections, entry[0].section_index))
    if len(owners) != 3 + len(inline) + 8*throwing or set(bases) != set(owners.values()):
        raise ValueError("incomplete section layout")
    linked = {}
    used = set()
    cleanup = set()
    for idx, name in owners.items():
        buf = bytearray(sections[idx].data)
        occupied = set()
        for site in unit.relocs_by_section.get(idx, ()):
            off = site.offset
            if off < 0 or off + 4 > len(buf) or occupied.intersection(range(off, off + 4)):
                raise ValueError("invalid relocation span")
            occupied.update(range(off, off + 4))
            sym = unit.symbol(site.target_name)
            if (name == ".text$x" and sym.name in required
                    and site.kind == "IMAGE_REL_I386_REL32" and bases[name] + off < handler):
                cleanup.add(sym.name)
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
    if used != set(targets) or cleanup != required:
        raise ValueError("unused binding or missing cleanup")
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


def owner_method(destroy, offset, header=None, argument=False, nested=False):
    """Render one managed subobject plus a call on the enclosing object.

    The nested form puts the header write before entry into the inner
    destructor. The resulting state transition must match in both the
    normal instruction stream and the compiler's cleanup graph.
    """
    if offset and not 4 <= offset <= 65536:
        raise ValueError("invalid member displacement")
    if header is not None and not 0 <= header <= 0xffffffff:
        raise ValueError("invalid header value")
    if destroy and argument or nested and (not destroy or header is None):
        raise ValueError("invalid lifetime operation")
    if header is not None and not destroy and not offset:
        raise ValueError("header overlaps base")
    owner = "Inner" if nested else "Self"
    base = "" if offset else ": Part"
    part_head = "unsigned head; " if not offset and header is not None else ""
    lines = [f"struct Part {{ {part_head}Part(); ~Part(); }};"]
    fields = []
    store = "" if header is None else f"head={header:#x}u;"
    if offset:
        if store and not destroy:
            lines.append(f"struct Header {{ unsigned head; Header() {{ {store} }} }};")
            fields.append("Header header;")
            store = ""
        else:
            fields.append("unsigned head;")
        if offset > 4:
            fields.append(f"char gap[{offset - 4}];")
        fields.append("Part child;")
    name = ("~" if destroy else "") + owner
    param = "unsigned a" if argument else ""
    call = "act(a);" if argument else "act();"
    lines.append(f"struct {owner}{base} {{")
    lines.extend(f"  {field}" for field in fields)
    lines.extend([f"  {name}({param});", f"  void act({param});", "};"])
    body = call if nested or not store else f"{store} {call}"
    lines.append(f"{owner}::{name}({param}) {{ {body} }}")
    if nested:
        lines.extend(["struct Self : Inner { ~Self(); };", f"Self::~Self() {{ {store} }}"])
    return "\n".join(lines) + "\n"


def wrapped_member(destroy, first, second, third, final, cleanup):
    """Emit a header pair and a nested member with its own header at +12."""
    if not all(0 <= x <= 0xffffffff for x in (first, second, third, final, cleanup)):
        raise ValueError("invalid header value")
    if destroy and final != cleanup:
        raise ValueError("inconsistent base cleanup")
    lines = ["typedef unsigned U;", "struct Temp {"]
    if destroy:
        lines.append("  volatile U head;")
    else:
        lines.extend(["  U head, second, gap;",
                      f"  Temp() {{ head={first:#x}u; second={second:#x}u; }}"])
    lines.extend([f"  ~Temp() {{ head={cleanup:#x}u; }}", "};",
                  "struct Part { Part(); ~Part(); };",
                  "struct Wrap {", "  U third;", "  Part child;"])
    if destroy:
        lines.extend([f"  ~Wrap() {{ third={third:#x}u; }}", "};",
                      "struct Self: Temp { volatile U second; U gap; Wrap wrap; ~Self(); };",
                      f"Self::~Self() {{ head={first:#x}u; second={second:#x}u; }}"])
    else:
        lines.extend([f"  Wrap(): third({third:#x}u) {{}}", "};",
                      "struct Self: Temp { Wrap wrap; Self(); };",
                      f"Self::Self() {{ second={final:#x}u; }}"])
    return "\n".join(lines) + "\n"
