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
from core.cxx.source_definitions import (
    _clean, _special, _without_target, blanked, code_readings, definitions, has_name,
    is_public, marked, symbol_names,
)
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.wave.lint_gate import check_source_lint
from core.worker.expansion import _expanded, _Places, expansion_refusal
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.fast_verify import verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.msvc_sym import lookup_symbol_vas, msvc_cpp_keys
from matching.multi_ver import CompileError, CompileJob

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
        for name in {sym.name, item.name}:
            known = lookup_symbol_vas(target._vas_of, name)
            if known and item.va not in known:
                reasons.append(f"{name} not at proven VA {item.va:#x}")
            linked._vas_of[name] = {item.va}
        linked._name_at[item.va] = sym.name
    return linked, bound


def _thunk_owned(unit, name, bound):
    callers = []
    for index, sites in unit.relocs_by_section.items():
        for site in sites:
            if site.target_name == name:
                callers.append(any(
                    sym.section_index == index and sym.offset <= site.offset < sym.offset + sym.size
                    for item, sym, _ in bound.values()
                ))
    return bool(callers) and all(callers)


def _audit(tu, unit, bound):
    extras = {s.name for s in unit.symbols if s.storage_class == "common"
              and s.name not in bound and not s.is_weak}
    startup = {s.section for s in tu.sections if _startup(s.section)}
    for s in unit.sections:
        if s.size and _startup(s.name) and s.name not in startup:
            extras.add(s.name)  # even a section with only a relocation and no named object
    for sym, section in _definitions(unit):
        if sym.name in bound:
            continue
        if _startup(section.name):
            if section.name not in startup or any(i.section == section.name for i in tu.data_items):
                extras.add(sym.name)
            continue
        if section.is_replaceable or sym.is_weak:
            continue
        if section.name in (".text$x", ".text$y"):
            continue
        if _LITERAL.match(sym.name) and not sym.is_function:
            continue
        if (sym.storage_class == "static" and re.fullmatch(r"_\$E\d+", sym.name)
                and _thunk_owned(unit, sym.name, bound)):
            continue
        extras.add(sym.name)
    return tuple(sorted(extras))


def _totals(tu, unit, reasons):
    for name in {s.section for s in tu.sections if s.bss or s.section in _BSS or _startup(s.section)}:
        expected = sum(s.end_va - s.start_va for s in tu.sections if s.section == name)
        actual = sum(s.size for s in unit.sections if s.name == name)
        if name == ".bss":
            actual += sum(s.size for s in unit.symbols if s.storage_class == "common")
        if expected != actual:
            reasons.append(f"{name} section size {actual} != {expected}")


def _startup_bytes(tu, unit, linked, reasons):
    """A linker may leave an initializer array with no symbols at all. Check the
    entire array, including anonymous slots. Never guess between multiple arrays."""
    for name in sorted({s.section for s in tu.sections if _startup(s.section)}):
        spans = [s for s in tu.sections if s.section == name and s.start_va < s.end_va]
        sections = [s for s in unit.sections if s.name == name and s.size]
        if not spans or not sections:
            continue  # totals checked separately
        if len(spans) != 1 or len(sections) != 1:
            covered = sum(i.size for i in tu.data_items if i.section == name)
            if covered != sum(s.size for s in sections):
                reasons.append(f"ambiguous startup placement in {name}")
            continue
        span, section = spans[0], sections[0]
        size = span.end_va - span.start_va
        if size != section.size:
            continue
        symbol = SymbolDef(f"<startup:{section.index}>", name, section.index, 0, 0, size, "static")
        candidate = replace(unit, symbols=(*unit.symbols, symbol))
        try:
            report = verify_object_against_target(linked, candidate, symbol.name, va=span.start_va, size=size)
            if not report.verified or report.target_size != size:
                reasons.append(f"startup bytes or relocations differ in {name}")
        except (ValueError, KeyError, IndexError) as error:
            reasons.append(f"{name}: {error}")


def _judge(item, binding, linked, unit, sides):
    function = isinstance(item, TuFunction)
    bss = not function and (item.bss or item.section in _BSS)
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
    if not function and (section.bss != bss or section.name != item.section):
        return fail("wrong data section")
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
    if why := policy_refusal(source, policy):
        return why
    with short_temp_dir("tu", root) as folder:
        for path in job.support_files:
            shutil.copyfile(assert_clean_room_path(path), folder / path.name)
        for text in job.sealed_files:
            text.write(folder)
        # expansion_refusal's optional object audit admits only one function. Apply the
        # same definition scanner to all allowed names, consuming each at most once.
        if why := expansion_refusal(job, source, folder, policy, headers=headers):
            return why
        parts = _clean(_expanded(job, source, folder, _Places(job, folder, headers)))
    for code in code_readings(b"\n".join(text for own, text in parts if own)):
        if special := next(_special(code), None):
            return special[0]
    for code in marked(parts):
        remaining = [d for d in definitions(blanked(code)) if d.is_own]
        for name, (item, _, _) in bound.items():
            names = symbol_names(name)
            if isinstance(item, TuFunction):
                remaining = _without_target(remaining, names, is_public(unit, name))
            else:
                for d in remaining:
                    if has_name([d], names, False):
                        remaining.remove(d)
                        break
        if remaining:
            return f"unauthorized source definition: {remaining[0].path}"
    return None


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
    extras = _audit(tu, unit, bound)
    _totals(tu, unit, reasons)
    _startup_bytes(tu, unit, linked, reasons)
    missing = tuple(i.name for i in (*tu.functions, *tu.data_items) if i not in by_item)
    if extras:
        reasons.append("unmapped definitions: " + ", ".join(extras))
    sides = {} if indexed else None

    def judge(items):
        return tuple(_judge(i, by_item.get(i), linked, unit, sides) for i in items)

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
