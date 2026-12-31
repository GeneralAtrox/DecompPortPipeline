"""Emit storage only for named, attributable, relocation-free TU contributions."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass

from core.cleanroom import assert_clean_room_path
from formats import FormatError
from matching.linked_target import LinkedTarget

from .model import ProvenTu

_KEYWORDS = frozenset("""
alignas alignof and and_eq asm auto bitand bitor bool break case catch char char8_t char16_t
char32_t class compl concept const consteval constexpr constinit const_cast continue co_await
co_return co_yield decltype default delete do double dynamic_cast else enum explicit export
extern false float for friend goto if inline int long mutable namespace new noexcept not not_eq
nullptr operator or or_eq private protected public register reinterpret_cast requires restrict
return short signed sizeof static static_assert static_cast struct switch template this thread_local
throw true try typedef typeid typename union unsigned using virtual void volatile wchar_t while
xor xor_eq _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn _Static_assert
_Thread_local _BitInt _Decimal32 _Decimal64 _Decimal128 typeof typeof_unqual __asm __cdecl
__declspec __fastcall __stdcall __int8 __int16 __int32 __int64 __inline __forceinline
""".split())
_BSS = {".bss", ".sbss", ".sbss2"}
_DATA = {".data", ".rdata", ".rodata", ".sdata", ".sdata2"}
_TYPES = {1: "unsigned char", 2: "short", 4: "int", 8: "long long"}
_LINKAGE = '#ifdef __cplusplus\nextern "C"\n#endif\n'


@dataclass(frozen=True)
class DataSynthResult:
    code: str
    synthesized: tuple[str, ...]
    refused: tuple[str, ...]

    def for_job(self, job):
        """Resolve the portable linkage guard before applying source lint."""
        return self.code.replace(_LINKAGE, "" if c_mode(job) else 'extern "C" ')


def c_mode(job):
    c_mode = job.source_name.endswith(".c")
    for i, flag in enumerate(job.flags):
        if i and job.flags[i-1] == "-x":
            flag = "-x" + flag
        if flag in ("/TC", "-TC", "-xc", "/TP", "-TP", "-xc++"):
            c_mode = flag in ("/TC", "-TC", "-xc")
    return c_mode


def _identifier(symbol, coff):
    if symbol.startswith(("_Z", "__Z", "__imp_")):
        return None
    if coff:
        symbol = symbol.removeprefix("_")
    if (symbol in _KEYWORDS or symbol.startswith(("_Z", "__Z", "__imp_"))
            or not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", symbol)):
        return None
    return symbol


def _plain_bytes(item, target, tu, bss):
    image = target.image
    for owner in (image, target):
        lookup = getattr(owner, "fixups_in", None)
        if lookup and lookup(item.va, item.size):
            return None
    if bss:
        return b""
    raw = image.read_va(item.va, item.size)
    if len(raw) != item.size:
        return None
    width = 8 if "_64" in image.arch else 4
    # Packed arrays can contain unaligned pointers. Include symbols supplied separately
    # to LinkedTarget, even when their addresses fall outside the mapped sections.
    for offset in range(len(raw) - width + 1):
        value = int.from_bytes(raw[offset:offset + width], image.endianness)
        if (value in target._name_at or value in target._sizes_at or tu.owns_va(value)
                or (value and value == tu.image_base)
                or any(s.va <= value < s.va + s.size for s in image.sections)
                or any(start <= value < start + size for start, size in target._sections.values())):
            return None
    return raw


def _definition(item, name, raw, endian, scalar, arrays):
    readonly = item.readonly or item.section in {".rodata", ".rdata", ".sdata2"}
    prefix = "static " if item.is_static else _LINKAGE
    if readonly:
        prefix += "const "
    if scalar:
        value = int.from_bytes(raw, endian, signed=item.size > 1) if raw else 0
        suffix = "LL" if item.size == 8 else ""
        literal = f"{value}{suffix}"
        if value == -(1 << (8 * item.size - 1)):
            literal = f"({value + 1}{suffix} - 1)"
        return f"{prefix}{_TYPES[item.size]} {name} = {literal};"
    if arrays:
        values = ", ".join(map(str, raw)) if raw else "0"
        return f"{prefix}unsigned char {name}[{item.size}] = {{{values}}};"
    return None


def synthesize_tu_data(proven_tu: ProvenTu, linked_target: LinkedTarget, *,
                       allow_bss: bool = True, allow_scalar: bool = True,
                       allow_raw_bytes: bool = True,
                       shared_constants: Collection[str] = ()) -> DataSynthResult:
    if not isinstance(proven_tu, ProvenTu):
        raise ValueError("expected a ProvenTu")
    assert_clean_room_path(proven_tu.source_artifact)
    image = linked_target.image
    if image.arch != proven_tu.arch:
        raise ValueError("architecture mismatch")
    coff = image.arch == "x86_32" and image.format_name in {"pe", "coff", "pe_coff", "xbe", "flat"}
    shared = frozenset(shared_constants)
    items = sorted(proven_tu.data_items, key=lambda i: (i.section, i.va, i.name))
    names = Counter(_identifier(i.name, coff) for i in (*items, *proven_tu.functions))
    lines, accepted, refused = [], [], []
    starts = {}
    for span in proven_tu.sections:
        if span.end_va > span.start_va:
            starts[span.section] = min(span.start_va, starts.get(span.section, span.start_va))
    ends = starts.copy()
    for index, item in enumerate(items):
        # Recurring cross-TU constants/initializers belong in a shared header, never local .cpp storage.
        if item.name in shared or (item.name.removeprefix("_") in shared if coff else False):
            refused.append(item.name)
            continue
        # No declaration accounts for a gap. A byte array gives no evidence of the
        # alignment required by subsequent storage in the same compiled section.
        offset = item.va - starts.get(item.section, item.va)
        scalar = allow_scalar and item.size in _TYPES and offset % item.size == 0
        last = index + 1 == len(items) or items[index + 1].section != item.section
        name = _identifier(item.name, coff)
        bss = item.bss or item.section in _BSS
        raw = None
        if name and names[name] == 1 and item.size and item.va == ends.get(item.section):
            if (bss and allow_bss) or (not bss and item.section in _DATA):
                try:
                    raw = _plain_bytes(item, linked_target, proven_tu, bss)
                except (FormatError, ValueError, OSError):
                    pass
        code = None if raw is None else _definition(
            item, name, raw, image.endianness, scalar, allow_raw_bytes and last)
        if code:
            lines.append(code + "\n")
            accepted.append(item.name)
            ends[item.section] = item.va + item.size
        else:
            refused.append(item.name)
    return DataSynthResult("".join(lines), tuple(accepted), tuple(refused))
