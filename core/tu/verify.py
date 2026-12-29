"""Conjunctive linked verification of an entire attributed translation unit."""
from __future__ import annotations

import copy
import re
import shutil
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Sequence

from core.cleanroom import assert_clean_room_path
from core.worker.sandbox_guard import source_escape
from symbols.win32_vtable import Win32Tables
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.wave.lint_gate import check_source_lint
from core.worker.expansion import expansion_refusal
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.fast_verify import verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.msvc_sym import lookup_symbol_vas, msvc_cpp_keys
from matching.multi_ver import CompileError, CompileJob

from .inputs import check_inputs
from .layout import associated, check_layout, metadata, output_name, storage_pairs
from .win64 import check_unwind
from .model import ProvenanceError, ProvenTu, TuFunction


@dataclass(frozen=True)
class TuSymbolVerdict:
    name: str
    kind: str
    va: int
    size: int
    verified: bool
    exact_bytes: bool
    exact_relocs: bool
    match_ratio: float
    reason: str = ""


@dataclass(frozen=True)
class TuVerifyReport:
    unit_id: str
    provenance: str
    arch: str
    verified: bool
    functions: tuple[TuSymbolVerdict, ...]
    data_items: tuple[TuSymbolVerdict, ...]
    extra_symbols: tuple[str, ...]
    missing_symbols: tuple[str, ...]
    policy_reason: str | None = None
    lint_hits: int = 0
    reasons: tuple[str, ...] = ()


_THUNK = re.compile(r"(?:_\$E\d+|\?\?__[EF].+)")
_BSS = {".bss", ".sbss", ".sbss2"}
_STARTUP = (".crt$x", ".ctors", ".dtors", ".init_array", ".fini_array", ".preinit_array")
_LITERAL = re.compile(r"^(?:\$SG|__real@|__xmm@|\?\?_C@|\.L|@\d+$)")


def _startup(name):
    return name in (".init", ".fini") or name.lower().startswith(_STARTUP)


def _definitions(unit):
    sections = {s.index: s for s in unit.sections}
    for sym in unit.symbols:
        if sym.section_index is None or sym.storage_class in ("section", "label"):
            continue
        section = sections[sym.section_index]
        if not section.name.startswith((".debug", ".zdebug", ".stab")):
            yield sym, section


def _bind(tu, target, unit, reasons):
    """Resolve once, then pin internal relocation targets without changing the caller's index."""
    exact, aliases = defaultdict(list), defaultdict(list)
    commons = [(s, None) for s in unit.symbols if s.storage_class == "common"]
    for sym, section in (*_definitions(unit), *commons):
        exact[sym.name].append((sym, section))
        keys = list(msvc_cpp_keys(sym.name))
        if unit.arch == "x86_32" and not sym.name.startswith("?"):
            keys.append(sym.name[1:] if sym.name.startswith("_") else "_" + sym.name)
        for key in keys:
            aliases[key].append((sym, section))
    bound = {}
    linked = copy.copy(target)
    linked._vas_of = target._vas_of.copy()
    linked._name_at = target._name_at.copy()
    for item in (*tu.functions, *tu.data_items):
        found = exact.get(item.name) or aliases.get(item.name, [])
        if len(found) != 1:
            if found:
                reasons.append(f"ambiguous definition of {item.name}")
            continue
        sym, section = found[0]
        if sym.name in bound:
            reasons.append(f"definition reused: {sym.name}")
            continue
        bound[sym.name] = (item, sym, section)
        names = {sym.name, item.name, *msvc_cpp_keys(sym.name)}
        if unit.arch == "x86_32" and not sym.name.startswith("?"):
            names.add(sym.name[1:] if sym.name.startswith("_") else "_" + sym.name)
        for name in names:
            known = lookup_symbol_vas(target._vas_of, name)
            if known and item.va not in known:
                reasons.append(f"{name} not at proven VA {item.va:#x}")
            for va in linked._vas_of.get(name, ()):
                if va != item.va and linked._name_at.get(va) == name:
                    del linked._name_at[va]
            linked._vas_of[name] = {item.va}
        linked._name_at[item.va] = sym.name
    linked._named = sorted(linked._name_at) if linked._inferred else []
    linked._tables = Win32Tables(linked.image, linked._name_at) if unit.arch == "x86_32" else None
    return linked, bound


def _refs(unit, sym, size):
    return {r.target_name for r in unit.relocs_by_section.get(sym.section_index, ())
            if sym.offset <= r.offset < sym.offset + size}


def _thunk_owned(tu, unit, linked, roots):
    thunks = {}
    for sym, section in _definitions(unit):
        if sym.storage_class != "static" or not section.executable or not _THUNK.fullmatch(sym.name):
            continue
        vas = lookup_symbol_vas(linked._vas_of, sym.name)
        if not vas:
            spans = [s for s in tu.sections if s.section == section.name]
            if len(spans) == 1 and spans[0].end_va - spans[0].start_va == section.size:
                vas = (spans[0].start_va + sym.offset,)
        if vas and all(tu.owns_va(va) for va in vas):
            thunks[sym.name] = sym
    reached, todo = set(), list(roots & thunks.keys())
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            sym = thunks[name]
            todo.extend(_refs(unit, sym, sym.size) & thunks.keys())
    return reached


def _audit(tu, unit, bound, linked, checked):
    extras = {s.name for s in unit.symbols if s.storage_class == "common"
              and s.name not in bound and not s.is_weak}
    calls, refs, code = set(), set(), set()
    for item, sym, section in bound.values():
        names = _refs(unit, sym, item.size)
        refs.update(names)
        if isinstance(item, TuFunction):
            calls.update(names)
            code.add(sym.section_index)
    roots = calls.copy()
    for s in unit.sections:
        if s.size and _startup(s.name):
            if s.index not in checked:
                extras.add(s.name)
            else:
                roots.update(r.target_name for r in unit.relocs_by_section.get(s.index, ()))
    thunks = _thunk_owned(tu, unit, linked, roots)
    for section in unit.sections:
        if associated(unit, section, code):
            checked.add(section.index)
    for sym, section in _definitions(unit):
        if sym.name in bound:
            continue
        if _THUNK.fullmatch(sym.name):
            allowed = sym.name in thunks
            if allowed:
                checked.add(section.index)
        elif metadata(unit, section):
            allowed = not sym.is_function
        elif associated(unit, section, code):
            allowed = sym.storage_class == "static"
        elif section.name.startswith((".pdata", ".xdata")) and section.index in checked and unit.arch == "x86_64":
            prefix = "$pdata$" if section.name.startswith(".pdata") else "$unwind$"
            allowed = sym.storage_class == "static" and sym.name.startswith(prefix) and not sym.is_function
        elif _startup(section.name):
            allowed = section.index in checked and not any(i.section == section.name for i in tu.data_items)
        elif section.name in (".text$x", ".text$y"):
            allowed = (sym.storage_class == "static" and section.executable and
                       (section.associated_with in code or sym.name in calls))
            if allowed:
                checked.add(section.index)
        elif _LITERAL.match(sym.name):
            allowed = (not sym.is_function and not section.executable and
                       (sym.name in refs or section.index in checked and
                        0 <= sym.offset < sym.offset + sym.size <= section.size))
        else:
            allowed = section.is_replaceable or sym.is_weak
        if not allowed:
            extras.add(sym.name)
    return tuple(sorted(extras))


def _totals(tu, unit, linked, bound, reasons, unwind):
    """Check anonymous storage as well as named items. Only verified spans can own helpers."""
    checked = set(unwind)
    placed = {sym.section_index for _, sym, _ in bound.values()}
    code = {f.section for f in tu.functions}
    names = {s.section for s in tu.sections} | {output_name(tu, s.name) for s in unit.sections} | {".bss"}
    for name in sorted(names):
        spans = [s for s in tu.sections if s.section == name and s.start_va < s.end_va]
        sections = [s for s in unit.sections if output_name(tu, s.name) == name and s.size
                    and s.index not in unwind]
        bss = name in _BSS or name.startswith(".tbss") or any(s.bss for s in spans)
        strict = bss or any(_startup(s.name) for s in sections) or _startup(name) or name.startswith((".tls", ".tdata"))
        if not strict:
            if tu.provenance == "linker_map" or name in code or any(s.executable for s in spans):
                continue
            if not spans and not name.startswith((".data", ".rdata", ".rodata", ".sdata")):
                continue
            sections = [s for s in sections if not s.is_comdat or s.index in placed]
        if any(s.executable for s in sections) and not _startup(name):
            reasons.append(f"executable data section {name}")
        if bss and any(s.data.strip(b"\0") or unit.relocs_by_section.get(s.index) for s in sections):
            reasons.append(f"initialized storage in {name}")
        expected = sum(s.end_va - s.start_va for s in spans)
        actual = sum(s.size for s in sections)
        if name == ".bss":
            actual += sum(s.size for s in unit.symbols if s.storage_class == "common")
        if expected != actual:
            reasons.append(f"{name} section size {actual} != {expected}")
            continue
        if not actual or bss:
            continue
        pairs = storage_pairs(sections, spans, bound)
        if not pairs:
            if sum(i.size for i in tu.data_items if i.section == name) != actual:
                reasons.append(f"ambiguous placement in {name}")
            continue
        for section, span in pairs:
            symbol = SymbolDef(f"<span:{section.index}>", name, section.index, 0, 0, section.size, "static")
            candidate = replace(unit, symbols=(*unit.symbols, symbol))
            try:
                report = verify_object_against_target(
                    linked, candidate, symbol.name, va=span.start_va, size=section.size,
                )
                if not report.verified or report.target_size != section.size:
                    reasons.append(f"bytes or relocations differ in {name}")
                else:
                    checked.add(section.index)
            except (ValueError, KeyError, IndexError) as error:
                reasons.append(f"{name}: {error}")
    return checked


def _padded(unit, sym, section, size):
    start, end = sym.offset + size, sym.offset + sym.size
    if unit.format_name != "coff" or not 0 <= sym.offset < start < end <= section.size:
        return False
    # COFF readers may omit alignment. Infer at most the next object's natural alignment.
    alignments = {section.alignment}
    for other in unit.symbols:
        if other.section_index == section.index and other.offset == end and other.size:
            alignments.add(min(other.size & -other.size, 16))
    return (any(a > 1 and end == start + (-start % a) for a in alignments)
            and not any(section.read(start, end-start))
            and not any(start <= r.offset < end for r in unit.relocs_by_section.get(section.index, ())))


def _judge(tu, item, binding, linked, unit, sides):
    function = isinstance(item, TuFunction)
    bss = not function and (item.bss or item.section in _BSS or item.section.startswith(".tbss"))
    key = item.name, "function" if function else "data", item.va, item.size

    def fail(reason):
        return TuSymbolVerdict(*key, False, False, False, 0., reason)

    if not binding:
        return fail("missing definition")
    _, sym, section = binding
    if sym.storage_class == "common":
        if not bss or item.section != ".bss" or sym.size != item.size:
            return fail("wrong common storage or size")
        return TuSymbolVerdict(*key, True, True, True, 1.)
    if section.executable != function or (not function and sym.is_function):
        return fail("wrong symbol kind")
    if not function and (section.bss != bss or output_name(tu, section.name) != item.section):
        return fail("wrong data section")
    if not function and not bss and sym.size > item.size and _padded(unit, sym, section, item.size):
        unit = replace(unit, symbols=tuple(replace(s, size=item.size) if s is sym else s for s in unit.symbols))
        sym = unit.symbol(sym.name)
    if sym.size != item.size or sym.offset < 0 or sym.offset + sym.size > section.size:
        return fail(f"wrong extent in {section.name} (size {sym.size})")
    if bss or not item.size:
        if any(sym.offset <= r.offset < sym.offset + sym.size
               for r in unit.relocs_by_section.get(section.index, ())):
            return fail("relocation in uninitialized storage")
        return TuSymbolVerdict(*key, True, True, True, 1.)
    try:
        result = verify_object_against_target(
            linked, unit, sym.name, va=item.va, size=item.size, sides=sides,
        )
    except (ValueError, KeyError, IndexError) as error:
        return fail(str(error))
    if result.target_size != item.size or result.compiled_size != item.size:
        return fail("linked or compiled extent differs from proof")
    ok = result.verified and result.exact_bytes and result.exact_relocs
    reason = "" if ok else ", ".join(result.reloc_mismatches) or "byte mismatch"
    return TuSymbolVerdict(*key, ok, result.exact_bytes, result.exact_relocs, result.match_ratio, reason)


def _source_audit(source, job, policy, headers, root, unit, bound):
    if why := source_escape(source) or policy_refusal(source, policy):
        return why
    check_inputs(job, source, headers)
    with short_temp_dir("tu", root) as folder:
        for path in job.support_files:
            shutil.copyfile(assert_clean_room_path(path), folder / path.name)
        for text in job.sealed_files:
            text.write(folder)
        return expansion_refusal(job, source, folder, policy, headers=headers,
                                 unit=unit, targets=tuple(bound))


def verify_tu_object(
    proven_tu: ProvenTu,
    linked_target: LinkedTarget,
    compiled_unit: ObjectUnit,
    *,
    source: bytes | None = None,
    job: CompileJob | None = None,
    policy: SourcePolicy = STRICT,
    headers: Sequence[Path] = (),
    temp_root: str = DEFAULT_SHORT_ROOT,
    indexed: bool = False,
    review_lint: bool = False,
) -> TuVerifyReport:
    """Require every byte and reference, all definitions and all requested source gates."""
    tu, unit = proven_tu, compiled_unit
    if not isinstance(tu, ProvenTu):
        raise ProvenanceError("expected a ProvenTu")
    if not tu.arch == linked_target.image.arch == unit.arch:
        return TuVerifyReport(tu.unit_id, tu.provenance, tu.arch, False, (), (), (), (),
                              reasons=("architecture mismatch",))
    reasons = []
    linked, bound = _bind(tu, linked_target, unit, reasons)
    by_item = {entry[0]: entry for entry in bound.values()}
    try:
        storage, unwind = check_unwind(tu, linked.image, unit, bound)
    except (ValueError, KeyError, IndexError) as error:
        reasons.append(f"Win64 unwind mismatch: {error}")
        storage, unwind = tu, set()
    checked = _totals(storage, unit, linked, bound, reasons, unwind)
    extras = _audit(tu, unit, bound, linked, checked)
    check_layout(storage, unit, bound, checked, reasons)
    missing = tuple(i.name for i in (*tu.functions, *tu.data_items) if i not in by_item)
    if extras:
        reasons.append("unmapped definitions: " + ", ".join(extras))
    sides = {} if indexed else None

    def judge(items):
        return tuple(_judge(tu, i, by_item.get(i), linked, unit, sides) for i in items)

    functions, data = judge(tu.ordered_functions), judge(tu.data_items)
    reasons.extend(f"{v.name}: {v.reason}" for v in (*functions, *data) if not v.verified)
    refusal, hits = None, 0
    if source is not None and job is not None:
        try:
            refusal = _source_audit(source, job, policy, headers, temp_root, unit, bound)
        except (CompileError, ValueError, OSError) as error:
            refusal = f"source audit failed: {error}"
        if refusal:
            reasons.append(refusal)
    if source is not None and review_lint:
        hits = len(check_source_lint(source.decode("utf-8", "surrogateescape")))
        if hits:
            reasons.append(f"review lint: {hits} hits")
    return TuVerifyReport(tu.unit_id, tu.provenance, tu.arch, not reasons, functions, data,
                          extras, missing, refusal, hits, tuple(reasons))
