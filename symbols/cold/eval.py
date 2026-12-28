"""Scores what `cold_types` finds in a stripped program against the program's own PDB.

`python -m symbols.cold.eval game.exe game.pdb` prints one table. The synthesizer gets the
executable's bytes only; the PDB is opened after it has finished, to judge its answer.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

import pefile

from core.cleanroom import assert_clean_room_path
from core.stamp import short_temp_dir
from formats import load_binary
from symbols.cold.emit import check_program
from symbols.cold.model import ColdClass, ColdProgram
from symbols.cold.truth import Truth, class_of_descriptor, class_of_table
from symbols.cold.types import recover_cold_program
from symbols.readers.debug_readers import read_debug_file

_CATEGORY = {
    "float": "float", "double": "double", "uint8_t": "1", "uint16_t": "2", "uint32_t": "4",
    "void*": "4",
}  # fmt: skip


@dataclass(frozen=True)
class Score:
    right: int
    total: int

    @property
    def share(self) -> float:
        return self.right / self.total if self.total else 0.0

    def __str__(self) -> str:
        return f"{100 * self.share:5.1f}% ({self.right}/{self.total})" if self.total else "    -"


def _score(answers: Iterable[bool]) -> Score:
    answers = list(answers)
    return Score(sum(answers), len(answers))


def load_stripped(path: str | Path):
    """The program as the synthesizer sees it: without symbols, whatever the file has."""
    return dataclasses.replace(load_binary(assert_clean_room_path(Path(path))), symbols=())


def match_classes(program: ColdProgram, truth: Truth) -> dict[str, str]:
    """Which class of the PDB a recovered one is: by its RTTI name, else by its vtable's address."""
    found = {}
    for one in program.classes:
        names = [one.name]
        for table in one.tables:
            if table.va in truth.tables and table.offset == 0:
                names.append(class_of_table(truth.tables[table.va]))
        if one.name.startswith(".?A"):
            names.append(class_of_descriptor(one.name))
        if name := next((name for name in names if name in truth.types), None):
            found[one.name] = name
    return found


def _ancestors(truth: Truth, name: str, at: int = 0, depth: int = 0) -> set[tuple[str, int]]:
    found = set()
    for base in truth.types[name].base_types if name in truth.types and depth < 32 else ():
        found |= {(base.name, at + base.offset)}
        found |= _ancestors(truth, base.name, at + base.offset, depth + 1)
    return found


def _score_bases(classes, matched: Mapping[str, str], truth: Truth) -> dict[str, Score]:
    direct, any_depth = [], []
    recovered = set()
    for one in classes:
        for base, offset in one.bases:
            if one.name not in matched or base not in matched:
                continue
            edge = (matched[base], offset)
            recovered.add((matched[one.name], *edge))
            record = truth.types[matched[one.name]]
            direct.append(edge in {(b.name, b.offset) for b in record.base_types})
            any_depth.append(edge in _ancestors(truth, matched[one.name]))
    polymorphic = set(matched.values())
    wanted = [(name, base.name, base.offset) for name in polymorphic
              for base in truth.types[name].base_types if base.name in polymorphic]  # fmt: skip
    return {
        "inheritance, direct base": _score(direct),
        "inheritance, any ancestor": _score(any_depth),
        "inheritance recall": _score(edge in recovered for edge in wanted),
    }


def _score_layouts(classes: list[ColdClass], matched: Mapping[str, str], truth: Truth) -> dict[str, Score]:
    sizes = {"alloc": [], "access": []}
    place, own, strict, kinds, recall, per_kind = [], [], [], [], [], {}
    chance = [0, 0]  # words of these objects at which something begins, and all of them
    for one in classes:
        true_size = truth.types[matched[one.name]].size
        sizes[one.size_source].append(one.size - true_size)
        layout = truth.layout(matched[one.name])
        if layout is None or not one.fields:
            continue
        inherited = [range(b.offset, b.offset + b.size) for b in truth.types[matched[one.name]].base_types]
        chance[0] += sum(at % 4 == 0 for at in layout.places)
        chance[1] += true_size // 4
        for field in one.fields:
            is_right = field.offset in layout.places
            place.append(is_right)
            if not any(field.offset in part for part in inherited):
                own.append(is_right)
            strict.append(field.offset in layout.direct)
            wanted = layout.places[field.offset] if is_right else ()
            if wanted and field.type_name in _CATEGORY:
                kinds.append(_CATEGORY[field.type_name] in wanted)
                per_kind.setdefault(field.type_name, []).append(kinds[-1])
        seen = {field.offset for field in one.fields}
        recall += [
            at in seen or size > 8 and any(at <= offset < at + size for offset in seen)
            for at, size in layout.leaves.items()
        ]
    every = sizes["alloc"] + sizes["access"]
    found = {
        "sizeof exact, from new": _score(d == 0 for d in sizes["alloc"]),
        "sizeof within 4, from new": _score(abs(d) <= 4 for d in sizes["alloc"]),
        "sizeof exact, from accesses": _score(d == 0 for d in sizes["access"]),
        "sizeof exact, all": _score(d == 0 for d in every),
        "sizeof within 4, all": _score(abs(d) <= 4 for d in every),
        "field offset precision": _score(place),
        "  not inherited": _score(own),
        "  any word, by chance": Score(*chance),
        "field offset, direct members": _score(strict),
        "field recall": _score(recall),
        "field type accuracy": _score(kinds),
    }
    return found | {f"  type {name}": _score(answers) for name, answers in sorted(per_kind.items())}


def _score_signatures(program: ColdProgram, truth: Truth) -> dict[str, Score]:
    pairs = [(program.signatures[va], one) for va, one in truth.signatures.items()
             if va in program.signatures]  # fmt: skip
    found = {
        "functions found": _score(va in program.signatures for va in truth.functions),
        "calling convention": _score(cold.convention == one.convention for cold, one in pairs),
        "stack argument bytes": _score(
            cold.stack_bytes == one.stack_bytes for cold, one in pairs if one.stack_bytes is not None
        ),
        "return category": _score(cold.returns == one.returns for cold, one in pairs if one.returns),
    }
    for name in ("__thiscall", "__cdecl", "__stdcall", "__fastcall"):
        found[f"  true {name}"] = _score(c.convention == name for c, o in pairs if o.convention == name)
    return found


def score_program(program: ColdProgram, truth: Truth) -> dict[str, Score]:
    matched = match_classes(program, truth)
    classes = [one for one in program.classes if one.name in matched]
    named = [one for one in program.classes if one.has_rtti]
    tables = [table for one in program.classes for table in one.tables]
    slots = {slot for table in tables for slot in table.slots}
    scores = {
        "RTTI classes in the PDB": _score(one.name in matched for one in named),
        "/GR- classes in the PDB": _score(
            one.name in matched for one in program.classes if not one.has_rtti
        ),
        "vtable address precision": _score(table.va in truth.tables for table in tables),
        "vtable address recall": _score(
            va in {table.va for table in tables} for va in truth.tables
        ),
        "vtable slot precision": _score(slot in truth.functions for slot in slots),
    }
    return (
        scores | _score_bases(program.classes, matched, truth)
        | _score_layouts(classes, matched, truth) | _score_signatures(program, truth)
    )  # fmt: skip


def evaluate_against_pdb(exe_path: str | Path, pdb_path: str | Path) -> tuple[ColdProgram, dict[str, Score]]:
    """The recovered program and its scores. The PDB is not opened before recovery is done."""
    program = recover_cold_program(load_stripped(exe_path))
    with pefile.PE(str(exe_path), fast_load=True) as pe:
        base_va = pe.OPTIONAL_HEADER.ImageBase  # a PDB has addresses from the image's base
    return program, score_program(program, Truth(read_debug_file(Path(pdb_path)), base_va))


def summary_of(program: ColdProgram) -> dict[str, float]:
    classes = program.classes
    return {
        "seconds": round(program.seconds, 2),
        "classes": len(classes),
        "classes with RTTI": sum(one.has_rtti for one in classes),
        "vtables": sum(len(one.tables) for one in classes),
        "vtable slots": sum(len(table.slots) for one in classes for table in one.tables),
        "base edges": sum(len(one.bases) for one in classes),
        "fields": sum(len(one.fields) for one in classes),
        "classes with fields": sum(bool(one.fields) for one in classes),
        "sizes from new": sum(one.size_source == "alloc" for one in classes),
        "signatures": len(program.signatures),
    }


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m symbols.cold.eval", description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("pdb", type=Path, nargs="?", help="without one, only counts are shown")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--compiler", type=Path, help="a cl.exe of Visual C++ 6 to compile the header")
    options = parser.parse_args(arguments)
    if options.pdb:
        program, scores = evaluate_against_pdb(options.exe, options.pdb)
    else:
        program, scores = recover_cold_program(load_stripped(options.exe)), {}
    counts, errors = summary_of(program), 0
    if options.compiler:
        with short_temp_dir(f"cold header {options.exe.resolve()}") as folder:
            errors, first, parts = check_program(program, options.compiler, folder)
        counts |= {f"header: {name}": count for name, count in parts.items()}
        counts |= {"header: compiler errors": errors}
        print(*first, sep="\n", end="\n" if first else "")
    if options.json:
        rows = {name: [score.right, score.total] for name, score in scores.items()}
        print(json.dumps({"counts": counts, "scores": rows}, indent=2))
        return int(errors > 0)
    for name, value in (*counts.items(), *scores.items()):
        print(f"{name:<32}{value}")
    return int(errors > 0)


if __name__ == "__main__":
    raise SystemExit(main())
