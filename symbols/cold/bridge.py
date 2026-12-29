"""Conservative x86 skeletons and independently decodable staged field proposals."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

from core.cleanroom import assert_clean_room_input, assert_clean_room_path
from core.filelock import atomic_write_bytes
from core.headers.access_decode import decode_access
from core.headers.index import HeaderTree
from core.headers.sources import HeaderSources
from core.schema import ChangeEvidence, HeaderChangeRequest
from matching.variant_compile import check_source
from symbols.cold.emit import emit_cold_header, identifiers
from symbols.cold.layout import SIZES
from symbols.cold.model import ColdClass, ColdField, ColdProgram, samples
from symbols.cold.types import recover_cold_program


@dataclass(frozen=True)
class ColdSeedResult:
    path: Path | None = None
    classes: tuple[ColdClass, ...] = ()
    program: ColdProgram | None = None


def _eligible(one, image):
    if not one.size or one.size_source != "alloc":
        return False
    if any(at < 0 or at % 4 or at + 4 > one.size for at in one.vptrs):
        return False
    if not one.tables:
        return one.has_rtti
    primary = [t for t in one.tables if t.offset == 0]
    if not one.has_rtti and len(one.tables) != 1:
        return False
    if len(primary) != 1 or len({t.offset for t in one.tables}) != len(one.tables):
        return False
    for table in one.tables:
        if (not table.slots or table.class_name != one.name or table.offset < 0
                or table.offset % 4 or table.offset + 4 > one.size):
            return False
        owners = [s for s in image.sections if s.va <= table.va < s.va + s.size]
        if len(owners) != 1:
            return False
        section, = owners
        at = table.va - section.va
        if (section.name != ".rdata" or not section.readonly or section.executable
                or at + 4 * len(table.slots) > len(section.data)
                or int.from_bytes(section.data[at:at + 4], "little") != table.slots[0]):
            return False
    return True


def _guarded(one, minimum):
    """Vote on original accesses, including kinds and overlaps discarded by resolve_fields."""
    counts, witnesses = Counter(), {}
    by_byte = defaultdict(set)
    for field in one.observations or one.fields:
        if not field.size:
            continue
        key = field.offset, field.size, field.type_name
        counts[key] += field.seen
        witnesses[key] = samples(witnesses.get(key, ()), getattr(field, "witnesses", ()))
        for pos in range(field.offset, field.end):
            by_byte[pos].add(key)
    reserved = {pos for at in (*one.vptrs, *(t.offset for t in one.tables))
                for pos in range(at, at + 4)}
    accepted = {}
    for field in one.fields:
        at, size, name = field.offset, field.size, field.type_name
        if (not size or SIZES.get(name) != size or field.indexed or at < 0 or at % size
                or one.size_source == "alloc" and field.end > one.size):
            continue
        span = range(at, field.end)
        if not reserved.isdisjoint(span):
            continue
        key = at, size, name
        rivals = set().union(*(by_byte[pos] for pos in span)) - {key}
        proof = tuple(pair for pair in getattr(field, "witnesses", ())
                      if pair in witnesses.get(key, ()))
        if (counts[key] < 3 * sum(counts[r] for r in rivals)
                or len({fn for fn, _ in proof}) < max(minimum, 2 if rivals else 1)):
            continue
        accepted[at] = ColdField(at, size, name, counts[key], False, proof)
    # Preserve observed bytes as editable padding, including trailing conflicts.
    pads = set(by_byte) - reserved
    for field in accepted.values():
        pads.difference_update(range(field.offset, field.end))
    for at in sorted(pads):
        if at < 0 or at - 1 in pads or at >= one.size:
            continue
        end = at + 1
        while end in pads and end < one.size:
            end += 1
        accepted[at] = ColdField(at, end - at, "object")
    return tuple(accepted[pos] for pos in sorted(accepted))


def seed_cold_headers(image, out_dir, *, build_id, min_callers=2, header_roots=()) -> ColdSeedResult:
    if image.arch != "x86_32":
        return ColdSeedResult()
    folder = assert_clean_room_input(Path(out_dir), ".")
    path = assert_clean_room_path(folder / "cold_seed.h")
    program = recover_cold_program(image)
    roots = [assert_clean_room_input(Path(root), ".") for root in header_roots]
    if folder.is_dir() and folder not in roots:
        roots.append(folder)
    existing = HeaderTree(HeaderSources(roots))
    names = identifiers(program.classes)
    kept = []
    for one in program.classes:
        name = names[one.name]
        if not name.isascii():
            continue
        if any(Path(d.file) != path for d in existing.types.get(name, ())):
            continue
        # A flat declaration cannot silently merge vtables or impose an inferred base size.
        if _eligible(one, image):
            kept.append(replace(one, name=name, bases=(), fields=_guarded(one, min_callers)))
        elif one.has_rtti and one.size_source == "access":
            kept.append(replace(one, name=name, bases=(), fields=()))
    if not kept:
        return ColdSeedResult(program=program)
    header = emit_cold_header(kept, placeholder_compatible=True)
    check_source(header)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(path, header.encode("ascii"))
    return ColdSeedResult(path, tuple(kept), program)


def cold_header_requests(program, image, *, build_id, existing_types: HeaderTree,
                         wave_id) -> list[HeaderChangeRequest]:
    if image.arch != "x86_32":
        return []
    requests = []
    names = identifiers(program.classes)
    for one in program.classes:
        name = names[one.name]
        decl = existing_types.find_type(name)
        if not decl or decl.kind != "type":
            continue
        existing = {"".join(m.text.split()) for m in existing_types.members(decl) if m.kind == "field"}
        for field in _guarded(one, 2):
            if field.type_name == "object":
                continue
            offset = f"0x{field.offset:02x}"
            proposed = f"{field.type_name} field_{offset}"
            if "".join(proposed.split()) in existing:
                continue
            evidence = {}
            for fn, va in field.witnesses:
                access = decode_access(image, va)
                if access and (access.displacement, access.width) == (field.offset, field.size):
                    evidence[va] = fn, ChangeEvidence(build_id, hex(va), access.insn)
            if not evidence:
                continue
            fn = next(iter(evidence.values()))[0]
            function = next((s.name for s in image.symbols if s.va == fn and s.name), f"FUN_{fn:x}")
            requests.append(HeaderChangeRequest(
                f"cold-{build_id}-{wave_id}-{name}-{offset}", Path(decl.file).stem,
                function, "add_struct_field", name, proposed,
                tuple(entry for owner, entry in evidence.values() if owner == fn), offset,
            ))
    return requests
