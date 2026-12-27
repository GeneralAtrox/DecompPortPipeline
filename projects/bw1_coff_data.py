"""Check the writable definitions a BW1 compiler actually emitted, including optimized and local statics."""
from __future__ import annotations

import re
from pathlib import Path

from formats import FormatError, ObjectUnit, load_object
from modes.lint_text import Finding
from projects.bw1_data_lint import HeaderPlaces, addressed, extern_declaration, internal, is_variable
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_mac_source import Source
from projects.bw1_mac_symbols import MsvcName
from projects.bw1_mac_types import Mangled

# MSVC RTTI descriptors and pooled string literals are not source variables.
_GENERATED = re.compile(r"^_?\?\?_(?:R[0-4]|C@)")
_LOCAL = re.compile(r"^\?(\w+)@\?(?:[0-9]|[A-P]+@)\?\?(.+)")
_ANONYMOUS = re.compile(r"@\?A(?:0x)?[0-9a-fA-F]+@")
_C_LOCAL = re.compile(r"^_?(\w+)\$\d+$")


def _identity(raw: str) -> tuple[str, bool, bool]:
    """Qualified source name, block scope, anonymous namespace. Keep unreadable names for the refusal."""
    raw = re.sub(r"#\d+$", "", raw)
    if raw.startswith("_?"):
        raw = raw[1:]
    # An encoded block number like ?AB@ can also look like an anonymous namespace.
    local = _LOCAL.match(raw)
    if local:
        raw = "?" + local[2]
    anonymous = bool(_ANONYMOUS.search(raw))
    raw = _ANONYMOUS.sub("@", raw)
    try:
        if local:
            owner = MsvcName(raw)
            return "::".join((*owner.scope, owner.name, local[1])), True, anonymous
        if local := _C_LOCAL.fullmatch(raw):
            return local[1], True, anonymous
        name = MsvcName(raw)
        return "::".join((*name.scope, name.name)), False, anonymous
    except Mangled:
        return raw, False, anonymous


def coff_findings(unit: ObjectUnit, source: Source, headers: HeaderPlaces) -> tuple[Finding, ...]:
    """Even an integral constant needs a placement when the COFF symbol table proves it has a slot."""
    if unit.format_name != "coff":
        raise FormatError("expected a BW1 COFF object")
    found = []
    used = set()
    for symbol in unit.symbols:
        section = (symbol.section or "").partition("$")[0]
        if section not in (".data", ".bss") or symbol.storage_class not in ("static", "external"):
            continue
        if _GENERATED.match(symbol.name):
            continue
        name, local, anonymous = _identity(symbol.name)
        private = local or anonymous or symbol.storage_class == "static"
        candidates = [d for d in source.declared.get(name.split("::")[-1], ()) if is_variable(d)
                      and not extern_declaration(d)
                      and (d.qualified() == name or "::" not in name and private and internal(d))
                      and (not local or d.local) and (not anonymous or d.anonymous)]
        # VC6 also emits plain _Name for a static. Never borrow a global annotation for a hidden local.
        if private:
            candidates = [d for d in candidates if internal(d)]
        definitions = [d for d in candidates if not d.in_class]
        if len(definitions) > 1:
            found.append(Finding("unplaced-coff-data", definitions[1].start,
                                 f"{unit.build_id} {symbol.section} {symbol.name}: multiple definitions"))
            continue
        if candidates and all(addressed(source, d) for d in candidates):
            if placed := next((d for d in candidates if d not in used), None):
                used.add(placed)
                continue
        if not private and not any(internal(d) for d in candidates) and name in headers.names:
            continue
        line = candidates[0].start if candidates else 1
        found.append(Finding("unplaced-coff-data", line, f"{unit.build_id} {symbol.section} {symbol.name}: no explicit BW1 address"))
    return tuple(found)


def built_findings(root: Path, path: str, text: str, headers: HeaderPlaces) -> tuple[Finding, ...]:
    """Inspect available working-tree objects only. A revision must never borrow the checkout's build."""
    source = None
    found = []
    for build in WINDOWS_BUILDS:
        for suffix in (".o", ".obj"):
            file = (root / "build" / build / path).with_suffix(suffix)
            if file.is_file():
                source = source or Source(path, text)
                try:
                    found.extend(coff_findings(load_object(file, build), source, headers))
                except (FormatError, OSError) as error:
                    found.append(Finding("unreadable-coff", 1, f"{file}: {error}"))
    return tuple(found)
