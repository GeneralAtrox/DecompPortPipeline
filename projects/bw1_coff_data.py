"""Check the writable definitions a BW1 compiler actually emitted, including optimized and local statics."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator
from dataclasses import replace
from difflib import SequenceMatcher
from functools import cache
from pathlib import Path

from formats import FormatError, ObjectUnit, load_object
from modes.lint_text import Finding, blanked, joined
from projects.bw1_data_lint import HeaderPlaces, addressed, extern_declaration, internal, is_variable
from projects.bw1_layout import WINDOWS_BUILDS, read_symbols
from projects.bw1_mac_null import _PP, _eval_pp, guards_by_line
from projects.bw1_mac_source import Source
from projects.bw1_mac_symbols import MsvcName
from projects.bw1_mac_types import Mangled

# RTTI, pooled strings and MSVC initialization guards (including label-objects' hex spelling).
_BLOCK = r"@\?(?:[0-9]|[A-P]+@)\?\?"
_GENERATED = re.compile(rf"^_?(?:\?\?_(?:R[0-4]|C@)|\$S(?:[0-9]+|_[0-9a-fA-F]+)\Z|\?\$S[0-9]+{_BLOCK})")
_LOCAL = re.compile(rf"^\?(\w+){_BLOCK}(.+)")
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


def _active(source: Source, build: str) -> Source:
    """Keep physical line numbers and address comments, including those before a version switch."""
    if build not in WINDOWS_BUILDS or "#" not in source.whole:
        return source
    text = joined(source.whole)
    code = blanked(text)
    guards, _ = guards_by_line(code)
    guards = guards[1:]  # zero-based, like lines below
    version = WINDOWS_BUILDS.index(build)

    @cache
    def active(expr: str) -> bool | None:
        return _eval_pp(expr, version, windows=True)

    lines = text.split("\n")
    switches: list[list[int]] = []
    for i, line in enumerate(code.split("\n")):
        if directive := _PP.match(line):
            if directive[1].startswith("if"):
                switches.append([i])
            elif switches and directive[1] == "endif":
                # Keep unresolved boundaries so a comment cannot cross into a different possible arm.
                arms = switches.pop()
                if all(active(guards[n + 1][-1]) is not None for n in arms):
                    for n in (*arms, i):
                        lines[n] = ""
            elif switches:
                switches[-1].append(i)
        elif False in map(active, guards[i]):
            lines[i] = ""
    return source if lines == source.lines else Source(source.path, "\n".join(lines))


def coff_findings(unit: ObjectUnit, source: Source, headers: HeaderPlaces,
                  versioned_symbols: Collection[str] | None = None) -> tuple[Finding, ...]:
    """Even an integral constant needs a placement when the COFF symbol table proves it has a slot."""
    return tuple(one for one, _ in _checks(unit, source, headers, versioned_symbols))


def _checks(unit: ObjectUnit, source: Source, headers: HeaderPlaces,
            versioned_symbols: Collection[str] | None) -> Iterator[tuple[Finding, tuple[int, ...]]]:
    """Pair a refusal with its declaration lines. An unlocated symbol has no baseline evidence."""
    if unit.format_name != "coff":
        raise FormatError("expected a BW1 COFF object")
    source = _active(source, unit.build_id)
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
            if (not candidates and not local and name in headers.internal_names
                    and (versioned_symbols is None or symbol.name in versioned_symbols)):
                continue
            candidates = [d for d in candidates if internal(d)]
        definitions = [d for d in candidates if not d.in_class]
        lines = tuple(n for d in candidates for n in range(d.start, d.head_end + 1))
        if len(definitions) > 1:
            yield Finding("unplaced-coff-data", definitions[1].start,
                          f"{unit.build_id} {symbol.section} {symbol.name}: multiple definitions"), lines
            continue
        if candidates and all(addressed(source, d) for d in candidates):
            if placed := next((d for d in candidates if d not in used), None):
                used.add(placed)
                continue
        if not private and not any(internal(d) for d in candidates) and name in headers.names:
            continue
        line = candidates[0].start if candidates else 1
        yield Finding("unplaced-coff-data", line, f"{unit.build_id} {symbol.section} {symbol.name}: no explicit BW1 address"), lines


def built_findings(root: Path, path: str, text: str, headers: HeaderPlaces, *, before: str | None = None,
                   symbols: Callable[[Path, str], Collection[str]] = read_symbols) -> tuple[Finding, ...]:
    """Inspect available working-tree objects only. A revision must never borrow the checkout's build."""
    source = old = None
    unchanged = {}
    found = []
    for build in WINDOWS_BUILDS:
        for suffix in (".o", ".obj"):
            file = (root / "build" / build / path).with_suffix(suffix)
            if not file.is_file():
                continue
            if source is None:
                source = Source(path, text)
                if before is not None:
                    old = Source(path, before)
                    blocks = SequenceMatcher(None, old.lines, source.lines).get_matching_blocks()
                    unchanged = {b + i: a + i for a, b, size in blocks for i in range(1, size + 1)}
            try:
                unit = load_object(file, build)
                names = symbols(root, build) if (root / "config" / build / "symbols.txt").is_file() else None
                checks = list(_checks(unit, source, headers, names))
                # Match the same refusal on the same declarations, even if edits shifted their lines.
                prior = set()
                if old and checks:
                    prior = {(one.text, lines) for one, lines in _checks(unit, old, headers, names) if lines}
                for one, lines in checks:
                    if (one.text, tuple(unchanged.get(n) for n in lines)) in prior:
                        one = replace(one, severity="review")
                    found.append(one)
            except (FormatError, OSError) as error:
                found.append(Finding("unreadable-coff", 1, f"{file}: {error}"))
    return tuple(found)
