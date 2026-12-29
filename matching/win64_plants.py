"""Independent COFF candidates and linked AMD64 bytes for the verification gate."""
from dataclasses import replace
from struct import pack

from core.schema import RelocSite
from formats.base import FormatError, SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from formats.win64_pdata import Win64PeImage, parse_pdata
from matching.fast_verify import LinkedTarget, verify_object_against_target
from matching.msvc_sym import msvc_cpp_keys

BASE = 0x140000000
TEXT = BASE + 0x1000
RVA = "IMAGE_REL_AMD64_ADDR32NB"
REL = "IMAGE_REL_AMD64_REL32"
ROW = pack("<III", 0x1000, 0x1004, 0x3000)


def section(index, name, va, data):
    return SectionView(index, name, va, len(data), 0, data, executable=name == ".text", readonly=True)


def candidate(code, refs=(), extra=(), symbols=(), nested=None):
    fn = SymbolDef("f", ".text", 1, 0, 0, len(code), "external", is_function=True)
    return ObjectUnit("coff", "x86_64", "little", (section(1, ".text", 0, code), *extra),
                      (fn, *symbols), {1: refs, **(nested or {})})


def image(code, *extra):
    return Win64PeImage("pe", "x86_64", "little", (section(1, ".text", TEXT, code), *extra),
                        base_va=BASE)


def bounded(rows=ROW, unwind=b"\x01\0\0\0"):
    target = image(bytes.fromhex("31 c0 c3 90 cc cc c3 cc"),
                   section(2, ".pdata", BASE + 0x2000, rows),
                   section(3, ".xdata", BASE + 0x3000, unwind))
    return replace(target, pdata=parse_pdata(target, 0x2000, len(rows), 0x4000))


def switch(delta=0):
    # lea rdx,[rip+table]; mov eax,[rdx+rcx*4]; sub rdx,2000h; add rax,rdx; jmp rax
    suffix = bytes.fromhex("8b048a 4881ea00200000 4801d0 ffe0 31c0c390 31c0ffc0c3")
    obj = candidate(b"\x48\x8d\x15" + bytes(4) + suffix, (RelocSite(3, REL, "const", "$table"),),
                    (section(2, ".rdata", 0, bytes(8)),),
                    (SymbolDef("$table", ".rdata", 2, 0, 0, 8, "static"),),
                    {2: (RelocSite(0, RVA, "function", "f", 22), RelocSite(4, RVA, "function", "f", 26))})
    table = section(2, ".rdata", BASE + 0x2000, pack("<II", 0x1016 + delta, 0x101A))
    code = b"\x48\x8d\x15" + pack("<i", 0x1000 - 7) + suffix
    return verify_object_against_target(image(code, table), obj, "f", va=TEXT, size=len(code))


def rip(tail, wrong=False, delta=0):
    # An ordinary cmp has a 1, 2 or 4 byte immediate. For REL32_3 and _5 the
    # assembler can compensate the difference with a signed relocation addend.
    prefix, imm = {1: (b"\x83\x3d", 1), 2: (b"\x66\x81\x3d", 2)}.get(tail, (b"\x81\x3d", 4))
    suffix = (7).to_bytes(imm, "little") + b"\xc3"
    site = RelocSite(len(prefix), REL if wrong else f"{REL}_{tail}", "extern", "global", tail - imm)
    obj = candidate(prefix + pack("<i", site.addend) + suffix, (site,),
                    symbols=(SymbolDef("global", None, None, 0, 0, 0, "undefined"),))
    code = prefix + pack("<i", 4096 - len(prefix) - 4 - imm + delta) + suffix
    target = LinkedTarget(image(code, section(2, ".rdata", TEXT + 4096, bytes(8))), {"global": TEXT + 4096})
    return verify_object_against_target(target, obj, "f", va=TEXT, size=len(code))


def win64_faults():
    yield "AMD64 switch case RVA +4", not switch(4).verified
    yield "AMD64 REL32 instead of REL32_4", not rip(4, wrong=True).verified
    yield "AMD64 RIP global +4", not rip(4, delta=4).verified
    for name, rows in (("truncated", ROW[:-1]), ("reversed", pack("<III", 0x1004, 0x1000, 0x3000)),
                       ("forged", pack("<III", 0x1000, 0x1100, 0x3000)), ("overlap", ROW + ROW)):
        try:
            bounded(rows)
        except FormatError:
            yield f"AMD64 pdata {name}", True
        else:
            yield f"AMD64 pdata {name}", False
    plain, const = (set(msvc_cpp_keys(f"?f@C@@QE{cv}AXH@Z")) for cv in "AB")
    yield "AMD64 this const collision", bool(plain and const and plain.isdisjoint(const))


def win64_controls():
    exact = verify_object_against_target(bounded(), candidate(bytes.fromhex("31c0c390")), "f", va=TEXT)
    return {"AMD64 switch": switch().verified, "AMD64 pdata": exact.verified,
            **{f"AMD64 REL32_{n}": rip(n).verified for n in range(1, 6)}}
