"""Poisoned examples that no dossier may show, and sound ones that it must.

Each plant is first a match that is shown. Then one thing is done to it, and it must be gone both for
an index that is already open and for one that is opened afterwards. Nothing is compiled or run.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from core.cleanroom import MARKER, CleanRoomViolation
from core.filelock import atomic_write_bytes, read_json, write_json
from core.wave.idiom_index import Features, IdiomIndex, Subject
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path, record_entry
from core.wave.orch_types import LedgerEntry
from core.onboard.prepare_neighbors import Neighbors
from core.onboard.prepare_types import Evidence, Types
from core.run_scope import own_key
from core.schema import FastVerifyResult
from core.stamp import short_temp_dir
from core.wave.verdict_memo import VerdictMemo
from matching.dossier import MAX_DOSSIER_BYTES, MAX_IDIOM_BYTES, DossierInput, build_dossier
from symbols.plant_report import PlantReport, judge_plants

WANTED, MATCH = "?Draw@Tower@@QAEXXZ", "?Turn@Mill@@QAEXM@Z"  # in Tower.cpp and in Mill.cpp
TWIN = "?Hide@Tower@@QAEXXZ"  # of the same unit as the first
BUILDS = ("V1", "V2")
OWN = "void Tower::Leave() { if (First == this) { First = Next; } Count(-1); }"  # its class is long
SHOWN = "Matrix.RotateY(angle);"
SOURCE = f"void Mill::Turn(float angle)\n{{\n    {SHOWN}\n}}\n"
TWIN_SOURCE = "void Tower::Hide()\n{\n    IsShown = false;\n}\n"
UNITS = {WANTED: "Tower.cpp", TWIN: "Tower.cpp", MATCH: "Mill.cpp"}
SHARED = Features(("LHMatrix",), ("LHMatrix::SetInverse",), ("float",))
HEADER = """#define CLAMP(x, lo, hi) \\
    if (x < lo) { x = lo; } else if (x > hi) { x = hi; }
struct LHMatrix
{
    float _11, _12, _13; /* 0x0 */
    float _31, _32, _33; /* 0xc */
    // turns it
    void RotateY(float angle)
    {
        float c = cos(angle);
        if (c)
        {
            _11 *= c;
            _31 *= c;
        }
    }
    void SetInverse();
};
"""
TOWER = (
    "class Tower\n{\npublic:\n    static Tower* First;\n    Tower* Next; /* 0x0 */\n"
    + "".join(f"    int Floor{number}; /* {4 * number:#x} */\n" for number in range(1, 80))
    + "    void Draw();\n    static void Count(int by);\n    int Top() { return Floor79; }\n"
    "    void Leave()\n    {\n        if (First == this)\n        {\n            First = Next;\n        }\n"
    "        Count(-1);\n    }\n};\n"
)


def _subject(name: str) -> Subject | None:
    return Subject(UNITS[name], frozenset(BUILDS), lambda: SHARED, "msvc6.5_sp5")


@dataclass
class Bench:
    """A workspace with one match, and the headers that count in it."""

    root: Path
    wave: str = "headers-1"
    subject: Callable[[str], Subject | None] = _subject
    target_builds: int = 2

    def match(self, name: str = MATCH, source: str = SOURCE, builds: tuple[str, ...] = BUILDS, **facts) -> None:
        """What a wave writes down; its keys cover the headers, as those of a real one."""
        path, digest = MatchedSources(self.root).save(name, source.encode())
        keys = {b: hashlib.sha256(f"{b} {self.wave} {source}".encode()).hexdigest() for b in builds}
        for build, key in keys.items():
            result = FastVerifyResult(build, name, True, True, True, 1.0, 9, 9)
            VerdictMemo(self.root / "state" / "verdicts").record(key, result)
        entry = LedgerEntry(
            "MATCHED_6C", 1.0, builds, closed_by="worker", matched_source_path=path,
            source_sha256=digest, verdict_keys=keys, header_wave_id=self.wave,
        )  # fmt: skip
        self.entry = replace(entry, **facts)
        record_entry(self.root, name, self.entry, digest)

    def open(self) -> IdiomIndex:
        index = IdiomIndex(self.root, self.wave)
        index.refresh(self.subject, self.target_builds)
        return index

    def dossier(self, index: IdiomIndex) -> str:
        found = Neighbors(self.root, UNITS, index).of(WANTED, SHARED)
        return build_dossier(DossierInput(WANTED, {"V1": 0x401000}, neighbors=found)).markdown


def _survives(root: Path, spoil: Callable[[Bench], object], name: str = MATCH) -> bool:
    """Whether the example is still shown after `spoil`. A bench that never showed it proves nothing,
    so that counts as well."""
    source, shown = (SOURCE, SHOWN) if name == MATCH else (TWIN_SOURCE, "IsShown = false;")
    bench = Bench(root)
    bench.open()
    bench.match(name, source)
    index = bench.open()
    if shown not in bench.dossier(index):
        return True
    spoil(bench)
    return any(shown in bench.dossier(one) for one in (index, bench.open()) if one.header_wave_id == bench.wave)


def _is_admitted(root: Path, bench: Bench, *args, **facts) -> bool:
    """Whether a match that was poisoned from the start is indexed or shown."""
    bench.open()
    bench.match(*args, **facts)
    index = bench.open()
    return bool(index.content.entries) or SHOWN in bench.dossier(index)


def _is_missed(root: Path, source: str, why: str) -> bool:
    """Whether the source is admitted, or refused for another reason than the one it was made for."""
    bench = Bench(root)
    return _is_admitted(root, bench, MATCH, source) or why not in bench.open().refused.get(MATCH, "")


# --- what may be done to a match ----------------------------------------------------------------


def _newer_headers(bench: Bench) -> None:
    bench.wave = "headers-2"


def _forget_verdict(bench: Bench) -> None:
    key = bench.entry.verdict_keys["V2"]
    VerdictMemo(bench.root / "state" / "verdicts").record(
        key, FastVerifyResult("V2", MATCH, False, False, False, 0.5, 9, 9)
    )


def _tamper(bench: Bench) -> None:
    path = bench.root / bench.entry.matched_source_path
    atomic_write_bytes(path, path.read_bytes().replace(b"{\n", b"{\n    Poison();\n"))


def _refute(bench: Bench) -> None:
    record_entry(bench.root, MATCH, LedgerEntry("UNMATCHED"), bench.entry.source_sha256)


def _borrow_verdict(bench: Bench) -> None:
    """A PASS that is remembered, but of another function."""
    other = hashlib.sha256(b"another").hexdigest()
    result = FastVerifyResult("V1", "?Other@@YAXXZ", True, True, True, 1.0, 9, 9)
    VerdictMemo(bench.root / "state" / "verdicts").record(other, result)
    keys = {build: other for build in BUILDS}
    record_entry(bench.root, MATCH, replace(bench.entry, verdict_keys=keys))


SPOILS: Mapping[str, Callable[[Bench], object]] = {
    "1: a newer header wave superseded the verdict": _newer_headers,
    "1: the memo dropped the verdict of one build": _forget_verdict,
    "1: the ledger's verdict is of another function": _borrow_verdict,
    "1: the ledger has no match any more": _refute,
    "2: the source was changed after it was indexed": _tamper,
}


# What a wave writes into the ledger beside a match, whose source shows nothing of it.
STAMPS = {
    "1: matched with `--wave` and older headers": {"header_wave_id": "headers-0"},
    "1: a new verdict that names no headers": {"header_wave_id": ""},
    "4: the ledger says allow_asm": {"allow_asm": True},
    "4: the ledger says allow_tuning": {"allow_tuning": True},
    "4: the ledger says allow_tu_local_inline": {"allow_tu_local_inline": True},
}


def _with(line: str) -> str:
    return SOURCE.replace("{\n", f"{{\n    {line}\n", 1)


# Each with a part of the reason that it has to be refused for.
POOR_SOURCES = {
    "local volatile": (_with("volatile int seed = 1;"), "match_only"),
    "3: the lint has a note for review": (
        SOURCE.replace("}\n", "    goto x7;\nx7:\n    return;\n}\n"), "lint, review: goto",
    ),
    "3: the lint bans it": (_with("*(int*)((char*)this + 0x24) = 0;"), "lint, ban: offset-cast"),
    "4: allow_asm": (_with("__asm { nop }"), "inline assembler"),
    "4: allow_tuning": (f"#pragma peephole off\n{SOURCE}", "#pragma peephole"),
    "4: an inline function of its own": (
        f"inline float Half(float x) {{ return x * 0.5f; }}\n{SOURCE}", "defines more than the function",
    ),
    "5: a header of a clean-room repository": (
        f'#include "../melee/include/matrix.h"\n{SOURCE}', "clean-room repository",
    ),
}  # fmt: skip


def _old_verdicts(root: Path) -> bool:
    """Matched before there was an index, under headers that nobody noted."""
    bench = Bench(root)
    bench.match(header_wave_id="")
    bench.wave = "headers-2"
    index = bench.open()
    return SHOWN in bench.dossier(index) or SHOWN in bench.dossier(bench.open())


def _is_old_ledger_read(root: Path) -> bool:
    """A ledger without the stamps, in a project whose headers were frozen only once."""
    bench = Bench(root)
    bench.match()
    ledger = read_json(ledger_path(root))
    for name in ("header_wave_id", "allow_asm", "allow_tuning", "allow_tu_local_inline"):
        del ledger["functions"][MATCH][name]
    write_json(ledger_path(root), ledger)
    index = IdiomIndex(root, bench.wave)
    index.refresh(bench.subject, bench.target_builds, is_first_wave=True)
    return SHOWN in bench.dossier(index)


def _in_clean_room(root: Path) -> bool:
    repo = root / "truth"
    atomic_write_bytes(repo / "Mill.cpp", SOURCE.encode())
    atomic_write_bytes(repo / MARKER, b"test truth only\n")
    return _is_admitted(root, Bench(root), matched_source_path="truth/Mill.cpp")


def _index_of_clean_room(root: Path) -> bool:
    atomic_write_bytes(root / MARKER, b"test truth only\n")
    try:
        IdiomIndex(root, "headers-1")
    except CleanRoomViolation:
        return False
    return True


def _faults(root: Path) -> dict[str, bool]:
    folders = (root / f"f{number}" for number in range(100))
    found = {name: _survives(next(folders), spoil) for name, spoil in SPOILS.items()}
    for name in ("1: a newer header wave superseded the verdict", "2: the source was changed after it was indexed"):
        found[f"{name}, same unit"] = _survives(next(folders), SPOILS[name], TWIN)
    found["1: verdicts of unknown headers"] = _old_verdicts(next(folders))
    for name, facts in STAMPS.items():
        folder = next(folders)
        found[name] = _is_admitted(folder, Bench(folder), **facts)
    for name, (source, why) in POOR_SOURCES.items():
        found[name] = _is_missed(next(folders), source, why)
    folder = next(folders)
    found["4: MODE_B_CAPPED"] = _is_admitted(folder, Bench(folder), outcome="MODE_B_CAPPED")
    folder, capped = next(folders), lambda name: replace(_subject(name), is_capped=True)
    found["4: a unit that is capped at Mode B"] = _is_admitted(folder, Bench(folder, subject=capped))
    folder = next(folders)
    found["4: one of two builds"] = _is_admitted(folder, Bench(folder), builds=("V1",))
    folder, only = next(folders), lambda name: replace(_subject(name), builds=frozenset({"V1"}))
    found["4: in one build only"] = _is_admitted(folder, Bench(folder, subject=only), builds=("V1",))
    folder = next(folders)
    found["4: a build without its verdict"] = _is_admitted(folder, Bench(folder), builds=("V1",), closed_builds=BUILDS)
    found["5: a source in a clean-room repository"] = _in_clean_room(next(folders))
    found["5: a workspace in a clean-room repository"] = _index_of_clean_room(next(folders))
    return found


# --- what has to be shown -------------------------------------------------------------------------


def _recipe(root: Path) -> bool:
    starter = root / "starter.cpp"
    atomic_write_bytes(starter, SOURCE.replace(SHOWN, "RotateY(Matrix, angle);").encode())
    bench = Bench(root, subject=lambda name: replace(_subject(name), starter=starter))
    bench.open()
    bench.match(outcome="MATCHED_6D", closed_by="store-run")
    index = bench.open()
    found = [(r.before, r.after) for r in index.recipes("msvc6.5_sp5", ("float",), "store-run")]
    other = [*index.recipes("mwcc_2.4.7", ("float",)), *index.recipes("msvc6.5_sp5", ("loop",))]
    return found == [("RotateY(Matrix, angle);", SHOWN)] and not other


def _header_hints(root: Path) -> str:
    """A dossier with everything in it that can be there, of a function that the headers fit."""
    atomic_write_bytes(root / "include" / "Matrix.h", HEADER.encode())
    types = Types([root / "include"], {})
    seen = Evidence(SHARED, frozenset({0, 4, 12}), frozenset({"cos"}), comparisons=2)
    long = [f"line {number:05} of what there is no room for" for number in range(2000)]
    packet = build_dossier(DossierInput(
        WANTED, {"V1": 0x401000}, disassembly=long, starter="\n".join(long), reference="\n".join(long),
        callers=long, neighbors=(TWIN_SOURCE, SOURCE), hints=types.hints(seen),
    ))  # fmt: skip
    return packet.markdown


def _own_inline(root: Path) -> dict[str, bool]:
    """The last function of a class that is longer than its lean header may be."""
    atomic_write_bytes(root / "include" / "Tower.h", f"{HEADER}{TOWER}".encode())
    types, long = Types([root / "include"], {}), [f"line {number:05}" for number in range(4000)]
    lines = types.of(WANTED)
    floats = Features(("Tower", "LHMatrix"), ("Tower::Count",), ("float",))
    seen = Evidence(floats, frozenset(range(0, 48, 4)), frozenset({"Count", "cos"}))
    quiet = types.hints(Evidence(Features(("Tower",))))
    text = build_dossier(DossierInput(
        WANTED, {"V1": 0x401000}, disassembly=long, starter="\n".join(long), reference="\n".join(long),
        callers=long, neighbors=(TWIN_SOURCE, SOURCE), types=lines, hints=types.hints(seen),
    )).markdown  # fmt: skip
    return {
        "a long class is cut, and keeps its own inline functions": (
            any(line.startswith("… ") for line in lines) and OWN in lines
        ),
        "the one that the code speaks for is in a full dossier": (
            OWN in text.partition("## Disassembly")[0]
            and len(text.encode()) <= MAX_DOSSIER_BYTES
        ),
        "without a word in the code it stands behind": not quiet or quiet[0] != OWN,
    }


def _controls(root: Path) -> dict[str, bool]:
    bench = Bench(root / "sound")
    bench.open()
    bench.match()
    before = bench.dossier(bench.open())
    bench.match(TWIN, TWIN_SOURCE)
    both = bench.dossier(bench.open())
    _newer_headers(bench)
    index = bench.open()
    evicted = SHOWN not in bench.dossier(index)
    bench.match()
    single = Bench(root / "single", target_builds=1)
    single.subject = lambda name: replace(_subject(name), builds=frozenset({"V1"}))
    text = _header_hints(root / "headers")
    idioms = text.partition("## Idioms & Golden Neighbors")[2].partition("```cpp\n")[2].partition("```")[0]
    return {
        "a match of another unit is an example": SHOWN in before,
        "beside one of the same unit": SHOWN in both and "IsShown = false;" in both,
        "verified again under newer headers": evicted and SHOWN in bench.dossier(bench.open()),
        "a ledger from before the stamps": _is_old_ledger_read(root / "old"),
        "all builds of a project that has one": _is_admitted(root / "single", single, builds=("V1",)),
        "a rewrite of 6D, for its compiler and code": _recipe(root / "recipe"),
        "an inline function of several lines": "void LHMatrix::RotateY(float angle) {" in idioms,
        **_own_inline(root / "own"),
        "a macro with parameters": "#define CLAMP(x, lo, hi) if (x < lo)" in idioms,
        "with both examples": SHOWN in idioms and "IsShown = false;" in idioms,
        "a dossier within its limits": len(text.encode()) <= MAX_DOSSIER_BYTES and len(idioms.encode()) <= MAX_IDIOM_BYTES,
    }  # fmt: skip


def run_idiom_plants() -> PlantReport:
    with short_temp_dir(own_key("idiom plants")) as folder:
        return judge_plants(_faults(folder), _controls(folder))
