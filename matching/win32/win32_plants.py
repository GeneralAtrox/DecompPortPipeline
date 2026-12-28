"""Win32 callers whose own bytes cannot distinguish a bad exception frame or a short vtable."""
from __future__ import annotations

import struct

from core.schema import RelocSite
from formats.base import SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from matching.fast_verify import verify_object_against_target
from matching.linked_target import LinkedTarget
from modes.mode_b.object import BlockerProvenance, ObjectPair, judge_mode_b
from symbols.readers.debug_fixtures import CODE_VA, DATA_VA, image, msvc_rtti_program

ARCH = "x86_32"
HANDLER = "__ehhandler$_f"
TABLE = "??_7Foo@@6B@"
SECONDARY = "??_7Foo@@6BBase@@@"
FIRST, SECOND = "_first", "_second"
EH_FAULTS = ("predecessor", "cleanup", "handler", "association", "replaceable code", "replaceable data")
EH_SIZES = ((CODE_VA + 0x25, HANDLER, 10), (DATA_VA, "_states", 16))
SLOT_FAULTS = {"short": (FIRST,), "swapped": (SECOND, FIRST), "duplicate": (FIRST, FIRST)}
_PATHS = ("object", "linked", "Mode B")
_PUSH = b"\x68\0\0\0\0\xc3"


def _pointer(offset, name):
    return RelocSite(offset, "IMAGE_REL_I386_DIR32", "defined", name)


def _jump(offset, name):
    return RelocSite(offset, "IMAGE_REL_I386_REL32", "extern", name)


def eh_object(fault="", *, shared=False, handler=HANDLER, rdata=False):
    """The stub loads FuncInfo, which points back to two states and their cleanup funclet."""
    stub = (b"\xb9" if fault == "handler" else b"\xb8") + bytes(4) + b"\xe9" + bytes(4)
    text = b"\xe9" + bytes(4) + stub
    data = struct.pack("<iIiI7I", -1, 0, -1 if fault == "predecessor" else 0, 0,
                       0x19930520, 2, 0, 0, 0, 0, 0)
    owner = None if shared else 1
    data_owner = 4 if fault == "association" else owner
    loose_code, loose_data = fault == "replaceable code", fault == "replaceable data"
    # In the split layout neither FuncInfo nor its state table has an EH name or section.
    info_name, state_index = (".rdata", 5) if rdata else (".xdata$x", 3)
    info_offset = 0 if rdata else 16
    info = data[16:] if rdata else data
    sections = (
        SectionView(1, ".text", 0, 6, 0, _PUSH, True, True, is_comdat=True),
        SectionView(2, ".text$x", 0, len(text), 0, text, True, True,
                    is_comdat=not shared, associated_with=None if loose_code else owner,
                    is_replaceable=loose_code),
        SectionView(3, info_name, 0, len(info), 0, info, readonly=True,
                    is_comdat=not shared, associated_with=None if loose_data else data_owner,
                    is_replaceable=loose_data),
        SectionView(4, ".text", 0, 6, 0, _PUSH, True, True, is_comdat=True),
    )
    symbols = (
        SymbolDef("_f", ".text", 1, 0, 0, 6, "external", True),
        SymbolDef("_g", ".text", 4, 0, 0, 6, "external", True),
        SymbolDef(handler, ".text$x", 2, 5, 5, 5 if fault == "short handler" else 10, "static", True),
        SymbolDef("_cleanup", ".text$x", 2, 0, 0, 5, "static", True),
        SymbolDef("_info", info_name, 3, info_offset, info_offset, 28, "static"),
        SymbolDef("_states", info_name, state_index, 0, 0, 8 if fault == "short states" else 16, "static"),
        *(SymbolDef(n, None, None, 0, 0, 0, "undefined") for n in ("_destroy", "_bad", "_runtime")),
    )
    sites = {
        1: (_pointer(1, handler),), 4: (_pointer(1, handler),),
        2: (_jump(1, "_bad" if fault == "cleanup" else "_destroy"),
            _pointer(6, "_info"), _jump(11, "_runtime")),
        3: (_pointer(info_offset + 8, "_states"),),
    }
    if rdata:
        loose = fault == "replaceable states"
        sections += (SectionView(5, ".rdata", 0, 16, 0, data[:16], readonly=True,
                                 is_comdat=not shared, associated_with=None if loose else owner,
                                 is_replaceable=loose),)
    sites[state_index] = (_pointer(12, "_cleanup"), *sites.get(state_index, ()))
    if fault == "extern handler":
        undefined = SymbolDef(handler, None, None, 0, 0, 0, "undefined")
        sites = {1: (RelocSite(1, "IMAGE_REL_I386_DIR32", "extern", handler),)}
        sections, symbols = sections[:1], (symbols[0], undefined)
    return ObjectUnit("coff", ARCH, "little", sections, symbols, sites, "plant")


def eh_linked(sizes=()):
    # Both callers push the same folded stub. Its cleanup jumps to a different external body.
    stub = CODE_VA + 0x25
    call = b"\x68" + struct.pack("<I", stub) + b"\xc3"
    code = (call * 2).ljust(0x20, b"\xcc") + b"\xe9" + struct.pack("<i", 0x40 - 0x25)
    code += b"\xb8" + struct.pack("<I", DATA_VA + 16) + b"\xe9" + struct.pack("<i", 0x50 - 0x2f)
    data = struct.pack("<iIiI7I", -1, 0, 0, CODE_VA + 0x20, 0x19930520, 2, DATA_VA, 0, 0, 0, 0)
    names = {HANDLER: stub, "_runtime": CODE_VA + 0x50, "_destroy": CODE_VA + 0x40}
    return LinkedTarget(image(code.ljust(0x51, b"\xc3"), data), names, sizes=sizes)


def mode_b(target, compiled, names=("_f",)):
    pairs = [ObjectPair(target.slice_symbol(n), compiled.slice_symbol(n)) for n in names]
    blocker = BlockerProvenance("link_order", "a.obj", "object_order", ("a.obj after b.obj",))
    return judge_mode_b("a.obj", pairs, {"plant": frozenset(names)}, blocker, lambda _: False)


def eh_results(fault="", shared=False, *, rdata=False):
    target = eh_object(shared=shared, rdata=rdata)
    compiled = eh_object(fault, shared=shared, rdata=rdata)
    names = ("_f", "_g") if shared else ("_f",)
    linked = eh_linked(EH_SIZES if rdata else ())
    objects = [verify_object_against_target(target, compiled, n) for n in names]
    images = [verify_object_against_target(linked, compiled, n, va=CODE_VA + 6 * i, size=6)
              for i, n in enumerate(names)]
    verdict = mode_b(target, compiled, names)
    return (all(r.verified for r in objects), all(r.verified for r in images), verdict.accepted)


def table_object(slots=(FIRST, SECOND), name=TABLE):
    size = 4 * len(slots)
    sections = (SectionView(1, ".text", 0, 6, 0, _PUSH, True, True),
                SectionView(2, ".rdata", 0, size, 0, bytes(size), readonly=True))
    symbols = (SymbolDef("_f", ".text", 1, 0, 0, 6, "external", True),
               SymbolDef(name, ".rdata", 2, 0, 0, size, "external"),
               *(SymbolDef(n, None, None, 0, 0, 0, "undefined") for n in (FIRST, SECOND)))
    sites = {1: (_pointer(1, name),), 2: tuple(_pointer(4 * i, n) for i, n in enumerate(slots))}
    return ObjectUnit("coff", ARCH, "little", sections, symbols, sites)


def table_target(*, sizes=(8,), rtti=False, name=TABLE, secondary=False):
    data = msvc_rtti_program().sections[1].data if rtti else bytes(0x80) + struct.pack(
        "<II", CODE_VA, CODE_VA + 4)
    table = DATA_VA + 0x80
    if secondary:
        data = bytearray(data)
        struct.pack_into("<I", data, 0x24, 8)  # subobject displacement
        struct.pack_into("<I", data, 0x48, 2)
        struct.pack_into("<I", data, 0x54, DATA_VA + 0x90)
        struct.pack_into("<I", data, 0x64, 1)
        struct.pack_into("<IIiiiI", data, 0x90, DATA_VA + 0xB0, 0, 8, -1, 0, 0)
        data[0xB8:0xC3] = b".?AVBase@@\0"
        data = bytes(data)
    code = b"\xc3" * 8 + b"\x68" + struct.pack("<I", table) + b"\xc3"
    names = {name: table, FIRST: CODE_VA, SECOND: CODE_VA + 4}
    return LinkedTarget(image(code, data), names, sizes=[(table, name, n) for n in sizes])


def table_result(target, compiled):
    return verify_object_against_target(target, compiled, "_f", va=CODE_VA + 8, size=6)


def win32_faults():
    for fault in ("replaceable states", "short states"):
        for path, accepted in zip(_PATHS, eh_results(fault, rdata=True)):
            yield ARCH, f"EH .rdata {fault} ({path})", not accepted
    for fault in EH_FAULTS:
        for path, accepted in zip(_PATHS, eh_results(fault)):
            yield ARCH, f"EH {fault} ({path})", not accepted
    for fault in ("extern handler", "short handler", "short states"):
        target = eh_linked(() if fault == "extern handler" else EH_SIZES)
        report = verify_object_against_target(target, eh_object(fault), "_f", va=CODE_VA, size=6)
        yield ARCH, f"EH {fault} (linked)", not report.exact_relocs
    for sizes in ((4,), (4, 12)):
        target = table_target(sizes=sizes, rtti=True)
        report = table_result(target, table_object((FIRST,)))
        complete = table_result(target, table_object())
        yield ARCH, f"short vtable (RTTI with sizes {sizes})", not report.exact_relocs and complete.verified
    for slots in ((FIRST, SECOND, FIRST), (SECOND, FIRST, FIRST)):
        report = table_result(table_target(sizes=()), table_object(slots))
        yield ARCH, f"unreadable vtable ({slots})", not report.exact_relocs
    for evidence, target in (("size", table_target()), ("RTTI", table_target(sizes=(), rtti=True))):
        for fault, slots in SLOT_FAULTS.items():
            report = table_result(target, table_object(slots))
            yield ARCH, f"vtable {fault} ({evidence})", not report.exact_relocs
    other = "??_7Foo@@6BOther@@@"
    wrong = table_result(table_target(sizes=(), rtti=True, name=other, secondary=True),
                         table_object(name=other))
    yield ARCH, "wrong vtable owner", not wrong.exact_relocs


def win32_controls():
    return {
        "owned EH": all(eh_results()),
        "shared EH": all(eh_results(shared=True)),
        "split .rdata EH": all(eh_results(rdata=True)),
        **{f"complete RTTI vtable with sizes {sizes}":
           table_result(table_target(sizes=sizes, rtti=True), table_object()).verified
           for sizes in ((4,), (4, 12))},
        "sized vtable": table_result(table_target(), table_object()).verified,
        "RTTI vtable": table_result(table_target(sizes=(), rtti=True), table_object()).verified,
        "secondary vtable": table_result(table_target(sizes=(), rtti=True, name=SECONDARY, secondary=True),
                                         table_object(name=SECONDARY)).verified,
    }
