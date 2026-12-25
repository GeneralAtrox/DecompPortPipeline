"""What an Xbox 360 program says about how it was built: the compilers and how much each of them
made, the unwind records, the register save routines, vector instructions and jump tables. Then
which of the compilers on this machine, with which flags, give code with the same habits.

The program is only read. No word of its code or data gets into the report.
"""
from __future__ import annotations

import hashlib
import json
import struct
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from arch import get_adapter
from arch.ppc_vmx128 import is_vector, is_vmx128
from compilers.catalogue import CATALOGUE
from compilers.rich import xenon_objects
from compilers.x360_matrix import Anchor, FlagResult
from compilers.x360_traits import census_of
from formats.coff_ppc import ARCH
from formats.xbox_xbe_xex import XexMetadata
from formats.xenon_pe import XenonImage
from matching.x360_code_map import map_code
from modes.mode_b_object import BlockerProvenance

REPORT, DOCUMENT = "COMPILER_PROBE.md", "probe_report.json"
_BEST = 12


@dataclass(frozen=True)
class TargetLook:
    """What is known of one function that somebody wants to match."""

    va: int
    size: int
    has_record: bool
    prolog_bytes: int
    has_handler: bool
    vector_words: int
    vmx128_words: int
    undecoded: int
    tables: int
    unresolved: int  # jumps whose table was not worked out
    build: str  # "ordinary", "ltcg", or "either" where the program has units of both kinds


def read_anchor_file(path: str | Path, game: str = "") -> tuple[list[tuple[int, int]], list[Anchor]]:
    """([(address, size or 0)], functions whose source is given). Two forms are understood: a batch
    list `{"games": {name: {"targets": [{"address": ...}]}}}`, of which `game` picks one, and
    `{"anchors": [{"va": ..., "size": ..., "name": ..., "source": path, "headers": {name: path}}]}`."""
    path = Path(path)
    document = json.loads(path.read_text(encoding="utf-8"))
    if "games" in document:
        games = document["games"]
        if game not in games:
            raise ValueError(f"{path}: say which game with --game: {', '.join(games)}")
        rows = games[game]["targets"]
        return [(int(row["address"], 16), int(row.get("size") or 0)) for row in rows], []
    targets, anchors = [], []
    for row in document["anchors"]:
        va, size = int(str(row["va"]), 16), int(row.get("size") or 0)
        targets.append((va, size))
        if "source" in row:
            # As bytes, since `read_text` would replace a carriage return that the lint refuses.
            text = (path.parent / row["source"]).read_bytes().decode("utf-8", "replace")
            headers = {
                name: (path.parent / own).read_bytes().decode("utf-8", "replace")
                for name, own in (row.get("headers") or {}).items()
            }
            anchors.append(Anchor(row["name"], va, size, text, headers, Path(row["source"]).name))
    return targets, anchors


def function_size(image: XenonImage, va: int) -> int:
    """The size of a function: from its record, or up to where the code that starts there ends."""
    entry = image.pdata.at(va)
    if entry:
        return entry.function_bytes
    after = next((begin for begin in image.pdata.begins if begin > va), None)
    section = image.section_at(va)
    limit = min(after or section.va + section.size, section.va + section.size, va + 0x10000)
    if image.pdata.covering(va):
        raise ValueError(f"{va:#x} is inside another function")
    found = map_code(image.read_va, va, limit - va)
    # Code of the next function without a record is not reached from this one.
    reached = found.offsets(1) + [r.stop - 4 for r in found.table_ranges]
    return max(reached) + 4


def look_at(image: XenonImage, va: int, size: int, build: str) -> TargetLook:
    size = size or function_size(image, va)
    found = map_code(image.read_va, va, size)
    words = [word for _, word in found.code_words()]
    code = struct.pack(f">{len(words)}I", *words)
    views = get_adapter(ARCH).disasm(code)
    entry = image.pdata.at(va)
    return TargetLook(
        va, size, entry is not None,
        entry.prolog_bytes if entry else 0, bool(entry and entry.exception_flag),
        sum(map(is_vector, words)), sum(map(is_vmx128, words)),
        sum(view.mnemonic.startswith(".") for view in views),
        len(found.tables), len(found.unresolved), build,
    )  # fmt: skip


def opcode_census(image: XenonImage) -> dict[str, int]:
    """Vector instructions in all executable sections. Tables lie between the functions there, but
    none of their addresses reads as a vector instruction."""
    counts: Counter[int] = Counter()
    for section in image.sections:
        if section.executable:
            whole = len(section.data) // 4
            counts.update(struct.unpack(f">{whole}I", section.data[: whole * 4]))
    found = Counter({"op4": 0, "op5": 0, "op6": 0, "op31": 0, "vmx128": 0, "undecoded": 0})
    for word, count in counts.items():
        opcode = word >> 26
        if is_vector(word):
            found[f"op{opcode}"] += count
            found["vmx128"] += count * is_vmx128(word)
        elif opcode in (4, 5, 6):
            found["undecoded"] += count
    return dict(found)


def compiler_gaps(unit: str, rows: Sequence, installed: Iterable[str]) -> list[BlockerProvenance]:
    """The compilers of a program that are not on this machine."""
    total, here = sum(row.plain + row.ltcg for row in rows), set(installed)
    return [
        BlockerProvenance(
            "compiler_gap", unit, row.compiler_id,
            (f"rich header: compiler: {row.compiler_id} made {row.plain + row.ltcg} of {total} "
             f"C and C++ objects, {row.ltcg} of them with /GL",),
        )
        for row in rows
        if row.compiler_id in CATALOGUE and row.compiler_id not in here
    ]  # fmt: skip


def probe_program(
    data: bytes,
    image: XenonImage,
    unit: str,
    targets: Sequence[tuple[int, int]] = (),
    metadata: XexMetadata | None = None,
    installed: Iterable[str] = (),
) -> dict:
    """All that can be said without compiling anything."""
    started = time.perf_counter()
    rows, pdata = xenon_objects(data), image.pdata
    plain, ltcg = sum(row.plain for row in rows), sum(row.ltcg for row in rows)
    build = "either" if plain and ltcg else "ltcg" if ltcg else "ordinary" if plain else "unknown"
    census = census_of(image)
    document = {
        "unit": unit,
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_base": f"{image.header_base:#x}",
        "effective_image_base": f"{image.effective_image_base:#x}",
        "sections": [
            {"name": s.name, "va": f"{s.va:#x}", "size": s.size, "code": s.executable} for s in image.sections
        ],
        "compilers": [
            {**asdict(row), "installed": row.compiler_id in set(installed)} for row in rows
        ],
        "libraries": [
            {"name": row.name, "version": f"{row.major}.{row.minor}.{row.build}"}
            for row in (metadata.static_libraries if metadata else ())
        ],
        "unwind": {
            "records": len(pdata), "with_handler": pdata.exception_count,
            "save_routines": len(pdata.sleds), "save_labels": len(image.millicode),
        },
        "vectors": opcode_census(image),
        "habits": census.traits(),
        "tables": {
            "functions": census.functions, "by_entry_size": {str(k): v for k, v in sorted(census.tables.items())},
            "not_worked_out": census.unresolved,
        },
        "targets": [asdict(look_at(image, va, size, build)) for va, size in targets],
        "gaps": [gap.to_json() for gap in compiler_gaps(unit, rows, installed)],
        "flags": [],
        "missing_compilers": {},
    }  # fmt: skip
    document["seconds"] = round(time.perf_counter() - started, 3)
    return document


def add_flags(document: dict, results: Sequence[FlagResult], missing: Mapping[str, str]) -> None:
    document["flags"] = [asdict(result) for result in results]
    document["missing_compilers"] = dict(missing)


def _table(head: Sequence[str], rows: Iterable[Sequence]) -> list[str]:
    lines = [f"| {' | '.join(head)} |", "|" + " --- |" * len(head)]
    return [*lines, *(f"| {' | '.join(map(str, row))} |" for row in rows), ""]


def report_text(document: dict) -> str:
    unwind, vectors = document["unwind"], document["vectors"]
    lines = [f"# Compiler probe: {document['unit']}", "", f"SHA-256 `{document['sha256']}`", ""]
    lines += [f"Image base {document['effective_image_base']} (the header says {document['header_base']})", ""]
    lines += ["## Compilers in the Rich header", ""]
    lines += _table(
        ("Compiler", "Ordinary objects", "/GL objects", "Installed"),
        [(f"`{r['compiler_id']}`", r["plain"], r["ltcg"], "yes" if r["installed"] else "no")
         for r in document["compilers"]],
    )  # fmt: skip
    if document["libraries"]:
        lines += ["## Libraries and tools that the .xex lists", ""]
        lines += [", ".join(f"{row['name']} {row['version']}" for row in document["libraries"]), ""]
    lines += ["## Code", ""]
    lines += _table(("What", "Count"), [
        ("Unwind records", unwind["records"]), ("with an exception handler", unwind["with_handler"]),
        ("Register save routines", f"{unwind['save_routines']} with {unwind['save_labels']} entries"),
        ("Vector instructions", sum(vectors[name] for name in ("op4", "op5", "op6", "op31"))),
        ("only on Xenon (VMX128)", vectors["vmx128"]), ("not decoded", vectors["undecoded"]),
        *((f"Jump tables with entries of {size}", count)
          for size, count in document["tables"]["by_entry_size"].items()),
    ])  # fmt: skip
    lines += [f"Tables and habits are from {document['tables']['functions']} functions.", ""]
    lines += _table(("Habit", "Value"), document["habits"].items())
    if document["targets"]:
        lines += ["## Functions that are wanted", ""]
        lines += _table(
            ("Address", "Size", "Record", "Prolog", "Vector", "VMX128", "Undecoded", "Tables", "Build"),
            [(f"{t['va']:#x}", t["size"], "yes" if t["has_record"] else "leaf", t["prolog_bytes"],
              t["vector_words"], t["vmx128_words"], t["undecoded"], t["tables"], t["build"])
             for t in document["targets"]],
        )  # fmt: skip
    for gap in document["gaps"]:
        lines += [f"**Missing compiler** `{gap['reason']}`: {'; '.join(gap['evidence'])}", ""]
    if document["flags"]:
        lines += ["## Flags, best first", ""]
        lines += _table(
            ("Compiler", "Flags", "Exact", "Habits that differ"),
            [(f"`{r['compiler_id']}`", f"`{' '.join(r['flags'])}`", len(r["matched"]),
              r["error"] or ", ".join(r["disagreements"]) or "none") for r in document["flags"][:_BEST]],
        )  # fmt: skip
        lines += ["Habits only rule flags out. Exact functions decide.", ""]
    return "\n".join(lines).rstrip() + "\n"


def write_reports(folder: str | Path, document: dict) -> tuple[Path, Path]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    data, text = folder / DOCUMENT, folder / REPORT
    data.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    text.write_text(report_text(document), encoding="utf-8", newline="\n")
    return data, text
