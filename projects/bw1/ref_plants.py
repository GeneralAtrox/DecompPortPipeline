"""Planted faults and controls for the Mac cross-check of a change: overrides, and files read from the wrong revision.

Each fault has to be an ERROR of its own kind, and each control none. They are all in one commit of a small repository,
whose working tree is on something else.
"""
from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path

from core.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from projects.bw1.mac_bypass_plants import bypass_tables
from projects.bw1.mac_change_plants import change_tables
from projects.bw1.mac_inline_plants import inline_tables
from projects.bw1.mac_crosscheck import main
from projects.bw1.mac_unit_plants import unit_tables
from symbols.plant_report import PlantReport, judge_plants

M119, MCI = "config/BW1M119/symbols.txt", "config/BW1MCI119/symbols.txt"
MODULE = "config/BW1MCI119/New Module/symbols.txt"
CASES, BASES = "src/Black/Cases.h", "src/Black/Object.h"
_SAVE, _MAC_SAVE = "SaveObject(LHOSFile& file, const MapCoords* coords)", "FR8LHOSFileRC9MapCoords"

# The bases as they are before the change. PR #2106's method overrides Object::SaveObject, two classes up.
OBJECT_H = f"""class LHOSFile;
class Object
{{
public:
	virtual uint32_t {_SAVE} = 0;
	virtual void DrawValue(int value);
	virtual void Count(int first);
	virtual int GetKind();
	void Plain(const MapCoords* coords);
	// virtual void OnlyInAComment(const MapCoords* coords);
#if 0
	virtual void Dropped(const MapCoords* coords);
#endif
	virtual void Renewed(const MapCoords* coords);
	virtual void Respelled(const MapCoords* old_name);
#if 0
	virtual void Revived(const MapCoords* coords);
#endif
#ifdef _WIN32
	virtual void Ported(const MapCoords* coords);
#endif
#ifdef NOBODY_KNOWS
	virtual void Unsure(const MapCoords* coords);
#endif
#ifndef __APPLE__
	virtual void Swapped(const MapCoords* coords);
#endif
	virtual void Shrunk(
		int extra,
		const MapCoords* coords);
	virtual void Wrapped(
		int first,
		const MapCoords* coords);
#ifdef __APPLE__
	virtual void Freed(const MapCoords* coords);
#endif
#ifdef NOBODY_KNOWS
	virtual void Steady(const MapCoords* coords);
#endif
#ifdef _WIN32
	virtual void WinOnly(int x);
#elif 0
	virtual void ElifZero(const MapCoords* coords);
#endif
#if 1
	virtual void Reached(const MapCoords* coords);
#elif defined(__APPLE__)
	virtual void Unreached(const MapCoords* coords);
#else
	virtual void Otherwise(const MapCoords* coords);
#endif
#if 0 && defined(NOBODY_KNOWS)
	virtual void ZeroAnd(const MapCoords* coords);
#endif
#if !(NOBODY_KNOWS || 1) || false
	virtual void NotOneOr(const MapCoords* coords);
#endif
#if 0 && __has_include(<nobody.h>)
	virtual void ZeroAndOdd(const MapCoords* coords);
#endif
#if 1 && NOBODY_KNOWS
	virtual void OneAndUnsure(const MapCoords* coords);
#endif
#if 1
	virtual void Unwrapped(const MapCoords* coords);
#endif
#if !0 && (defined(__APPLE__) || NOBODY_KNOWS)
	virtual void UnwrappedToo(const MapCoords* coords);
#endif
}};
class Feature : public Object
{{
}};
class Listener
{{
	virtual void Hear(const MapCoords* coords);
}};
class Unrelated
{{
	virtual void Stray(const MapCoords* coords);
}};
class GlobalBase
{{
	virtual void Worldwide(const MapCoords* coords);
}};
namespace Outer
{{
class GlobalBase
{{
	virtual void Shadowed(const MapCoords* coords);
}};
}}
"""
_POINT, _MAC_POINT = "(const MapCoords* coords)", "FRC9MapCoords"
_AFTER = [("Respelled(const MapCoords* old_name)", "Respelled(const MapCoords* coords)"), ("Renewed(const MapCoords* coords)", "Renewed(const MapCell* cell)"),
          ("#if 0\n\tvirtual void Revived", "#if 1\n\tvirtual void Revived"), ("#ifdef _WIN32\n\tvirtual void Ported", "#if 1\n\tvirtual void Ported"),
          ("#ifdef NOBODY_KNOWS\n\tvirtual void Unsure", "#if 1\n\tvirtual void Unsure"), ("#ifndef __APPLE__", "#ifdef __APPLE__"),
          ("Shrunk(\n\t\tint extra,\n", "Shrunk(\n"), ("#ifdef __APPLE__\n\tvirtual void Freed(const MapCoords* coords);\n#endif", "\tvirtual void Freed(const MapCoords* coords);"),
          ("#if 1\n\tvirtual void Unwrapped(const MapCoords* coords);\n#endif", "\tvirtual void Unwrapped(const MapCoords* coords);"),
          ("#if !0 && (defined(__APPLE__) || NOBODY_KNOWS)\n\tvirtual void UnwrappedToo", "#if true\n\tvirtual void UnwrappedToo"),
          ("#if 1 && NOBODY_KNOWS", "#if 1")]

# name -> (class head, method, Mac's name of it without the class)
NOT_INHERITED = {
    "no base at all": ("Lone", f"virtual uint32_t {_SAVE}", f"SaveObject__{{}}{_MAC_SAVE}"),
    "not virtual, and no base declares it": ("Own : public Feature", f"void Helper{_POINT}", f"Helper__{{}}{_MAC_POINT}"),
    "the base declares other parameters": ("Other : public Feature", "virtual void DrawValue(MapCell* cell)", "DrawValue__{}Fl"),
    "the base's method is const-less": ("Constant : public Feature", "virtual int GetKind() const", "GetKind__{}Fv"),
    "the base's method is not virtual": ("Hides : public Feature", f"virtual void Plain{_POINT}", f"Plain__{{}}{_MAC_POINT}"),
    "a static method": ("Shared : public Feature", "static void DrawValue(int value)", "DrawValue__{}Fl"),
    "a base's comment": ("Commented : public Feature", f"virtual void OnlyInAComment{_POINT}", f"OnlyInAComment__{{}}{_MAC_POINT}"),
    "a base's `#if 0`": ("Disabled : public Feature", f"virtual void Dropped{_POINT}", f"Dropped__{{}}{_MAC_POINT}"),
    "only an unrelated class has it": ("Stranger : public Feature", f"virtual void Stray{_POINT}", f"Stray__{{}}{_MAC_POINT}"),
    "the change brings the base": ("Late : public Brought", f"virtual void Bring{_POINT}", f"Bring__{{}}{_MAC_POINT}"),
    "the change edits the base's signature": ("Edited : public Feature", "virtual void Renewed(const MapCell* cell)", f"Renewed__{{}}{_MAC_POINT}"),
    "the change turns the base's `#if 0` into `#if 1`": ("Revives : public Feature", f"virtual void Revived{_POINT}", f"Revived__{{}}{_MAC_POINT}"),
    "the change takes the base out of `#ifdef _WIN32`": ("Ports : public Feature", f"virtual void Ported{_POINT}", f"Ported__{{}}{_MAC_POINT}"),
    "the change opens an `#ifdef` that nobody can tell": ("Guesses : public Feature", f"virtual void Unsure{_POINT}", f"Unsure__{{}}{_MAC_POINT}"),
    "the change turns the base's `#ifndef` round": ("Swaps : public Feature", f"virtual void Swapped{_POINT}", f"Swapped__{{}}{_MAC_POINT}"),
    "the change deletes a line of the base's parameters": ("Shrinks : public Feature", f"virtual void Shrunk{_POINT}", f"Shrunk__{{}}{_MAC_POINT}"),
    "a base's `#elif 0`": ("ElifZeros : public Feature", f"virtual void ElifZero{_POINT}", f"ElifZero__{{}}{_MAC_POINT}"),
    "a base's `#elif` after `#if 1`": ("Unreaches : public Feature", f"virtual void Unreached{_POINT}", f"Unreached__{{}}{_MAC_POINT}"),
    "a base's `#else` after `#if 1`": ("Others : public Feature", f"virtual void Otherwise{_POINT}", f"Otherwise__{{}}{_MAC_POINT}"),
    "a base's `#if 0 && ...`": ("ZeroAnds : public Feature", f"virtual void ZeroAnd{_POINT}", f"ZeroAnd__{{}}{_MAC_POINT}"),
    "a base's `#if !(... || 1) || false`": ("NotOneOrs : public Feature", f"virtual void NotOneOr{_POINT}", f"NotOneOr__{{}}{_MAC_POINT}"),
    "a base's `#if 0 &&` what is no expression": ("OddOnes : public Feature", f"virtual void ZeroAndOdd{_POINT}", f"ZeroAndOdd__{{}}{_MAC_POINT}"),
    "the change opens an `#if 1 &&` that nobody can tell": ("Opens : public Feature", f"virtual void OneAndUnsure{_POINT}", f"OneAndUnsure__{{}}{_MAC_POINT}"),
    "`::GlobalBase` is not the namespace's own": ("Outer::Shadows : public ::GlobalBase", f"virtual void Shadowed{_POINT}", f"Shadowed__{{}}{_MAC_POINT}"),
    "`GlobalBase` is the namespace's own": ("Outer::Hidden : public GlobalBase", f"virtual void Worldwide{_POINT}", f"Worldwide__{{}}{_MAC_POINT}"),
}
INHERITED = {
    "PR #2106: pointer against reference, two classes up": ("CreatureIslesBuilding : public Feature", f"virtual uint32_t {_SAVE}", f"SaveObject__{{}}{_MAC_SAVE}"),
    "without the word virtual": ("Implicit : public Feature", f"uint32_t {_SAVE}", f"SaveObject__{{}}{_MAC_SAVE}"),
    "int against long": ("Valued : public Object", "virtual void DrawValue(int value)", "DrawValue__{}Fl"),
    "another number of parameters": ("Counted : public Object", "virtual void Count(int first)", "Count__{}Fii"),
    "const against none": ("Kinded : public Object", "virtual int GetKind()", "GetKind__{}CFv"),
    "the second base": ("Hearing : public Unrelated, public Listener", f"virtual void Hear{_POINT}", f"Hear__{{}}{_MAC_POINT}"),
    "the change renames a parameter of the base": ("Reader : public Feature", f"virtual void Respelled{_POINT}", f"Respelled__{{}}{_MAC_POINT}"),
    "a base of several lines in an edited file": ("Wraps : public Feature", "virtual void Wrapped(int first, const MapCoords* coords)", f"Wrapped__{{}}{_MAC_POINT}"),
    "the change drops an `#ifdef` that let the base in": ("Frees : public Feature", f"virtual void Freed{_POINT}", f"Freed__{{}}{_MAC_POINT}"),
    "the change drops an `#if 1` around the base": ("Unwraps : public Feature", f"virtual void Unwrapped{_POINT}", f"Unwrapped__{{}}{_MAC_POINT}"),
    "the change makes `#if !0 && ...` an `#if true`": ("UnwrapsToo : public Feature", f"virtual void UnwrappedToo{_POINT}", f"UnwrappedToo__{{}}{_MAC_POINT}"),
    "the base's `#if 1`": ("Reaches : public Feature", f"virtual void Reached{_POINT}", f"Reached__{{}}{_MAC_POINT}"),
    "the base's `#ifdef` stays as it was": ("Steadies : public Feature", f"virtual void Steady{_POINT}", f"Steady__{{}}{_MAC_POINT}"),
    "`public ::GlobalBase` in a namespace": ("Outer::GlobalChild : public ::GlobalBase", f"virtual void Worldwide{_POINT}", f"Worldwide__{{}}{_MAC_POINT}"),
    "`public::GlobalBase` without a space": ("Outer::Close : public::GlobalBase", f"virtual void Worldwide{_POINT}", f"Worldwide__{{}}{_MAC_POINT}"),
    "`: ::GlobalBase` without an access word": ("Outer::Quiet : ::GlobalBase", f"virtual void Worldwide{_POINT}", f"Worldwide__{{}}{_MAC_POINT}"),
    "`GlobalBase` from the namespace": ("Outer::Local : public GlobalBase", f"virtual void Shadowed{_POINT}", f"Shadowed__{{}}{_MAC_POINT}"),
}
# Revisions that git would take for an option or that are none. The file would be git's to write, in the checkout.
EVIL = "written-by-git"
NO_REVISIONS = (
    "--base=--fork-point", f"--base=--output={EVIL}", "--base=", "--base=^start", f"--commit=--output={EVIL}", "--commit=", f"--range=--output={EVIL}..change",
    f"--range=start..--output={EVIL}", "--range=--fork-point...change", "--range=...--fork-point", "--range=--fork-point..", "--range=^start..change",
    "--range=", "--range=start", "--range=..", "--range=...", "--range=....", "--range=start....change", "--range=start.....change", "--range=start....", "--range=....change",
)
SAME_RANGES = {"start...": "start...change", "start..": "start..change", "...start": "change...start", "..start": "change..start"}  # HEAD is `change`
# Free functions, by the symbols.txt that the revision has and the working tree does not, or the reverse.
_REF_CASES = """// BW1WCI 00500000 BW1MCI119 01700000
void OnlyInTheCommit();
// BW1WCI 00500010 BW1MCI119 01000010 (New Module)
void InANewModule();
// BW1WCI 00500020 BW1MCI119 01700020
void OnlyOnTheDisk();
// BW1WCI inlined BW1MCI119 null
void NullButNamed();
"""


def _symbol(name: str, address: int) -> str:
    return f".{name} = .code0:0x{address:08X}; // type:function size:0x10 scope:local\n"


def _files() -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """What the first commit, the change and the working tree after it have."""
    text, symbols = f"class Brought\n{{\n\tvirtual void Bring{_POINT};\n}};\n", ""
    for n, (head, method, mac) in enumerate([*NOT_INHERITED.values(), *INHERITED.values()]):
        parts, address = head.split()[0].split("::"), 0x01100000 + 0x10 * n
        one = f"class {head.removeprefix('Outer::')}\n{{\n\t// BW1W120 {0x500000 + 0x10 * n:08x} BW1M119 {address:08x}\n\t{method};\n}};\n"
        text += one if len(parts) == 1 else f"namespace {parts[0]}\n{{\n{one}}}\n"
        symbols += _symbol(mac.format(("" if len(parts) == 1 else f"Q{len(parts)}") + "".join(f"{len(part)}{part}" for part in parts)), address)
    after = OBJECT_H
    for old, new in _AFTER:
        assert after.count(old) == 1, old
        after = after.replace(old, new)
    anywhere = _symbol("Known__Fv", 0x01000000)
    disk = anywhere + _symbol("OnlyOnTheDisk__Fv", 0x01700020)
    commit = anywhere + _symbol("OnlyInTheCommit__Fv", 0x01700000) + _symbol("NullButNamed__Fv", 0x01700030)
    return ({BASES: OBJECT_H, M119: anywhere, MCI: disk, CASES: "\n"},
            {BASES: after, M119: symbols, MCI: commit, MODULE: _symbol("InANewModule__Fv", 0x01000010), CASES: text + _REF_CASES},
            {M119: anywhere, MCI: disk})


def _write(repo: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8", newline="\n")


def _git(repo: Path, *words: str) -> None:
    who = ["-c", "user.name=plant", "-c", "user.email=plant@invalid", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
    SandboxExec.run(["git", *who, *words], cwd=repo, capture_output=True, timeout=60, check=True)


def change_repository(repo: Path) -> None:
    """`start`, then `change` with every case, which is HEAD, then `bare`. The working tree has the sources of `change`
    with old symbols and no module."""
    before, change, disk = _files()
    _git(repo, "init", "-q")
    for name, files in (("start", before), ("change", change)):
        _write(repo, files)
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", name)
        _git(repo, "tag", name)
    (repo / MODULE).unlink()
    (repo / M119).unlink()
    _git(repo, "commit", "-q", "-a", "-m", "no symbols")
    _git(repo, "tag", "bare")
    _git(repo, "reset", "-q", "change")
    _write(repo, disk)


def crosscheck(repo: Path, *flags: str) -> tuple[int | str, dict[str, str]]:
    """The exit code, and {level: its lines} of what the command prints."""
    text = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(text):
            code = main(["--repo", str(repo), "--no-callees", *flags])
    except SystemExit as error:
        code = error.code
    text.seek(0)
    blocks = re.findall(r"^(ERROR|REVIEW) \(.*\n((?:  .*\n)*)", text.read(), re.MULTILINE)
    return code, dict(blocks)


def _has(lines: str, kind: str, what: str) -> bool:
    return any(f": {kind}: {what}" in line for line in lines.splitlines())


def _method(case: tuple[str, str, str]) -> str:
    return f"{case[0].split()[0]}::{re.search(r'(\w+)\(', case[1])[1]}("


def run_bw1_ref_plants() -> PlantReport:
    with short_temp_dir("dp-plants:bw1-ref") as repo:
        change_repository(repo)
        runs = {dots: crosscheck(repo, "--range", f"start{dots}change") for dots in ("..", "...")}
        runs["commit"] = crosscheck(repo, "--commit", "change")
        bare, _ = crosscheck(repo, "--range", "start..bare")
        _, disk = crosscheck(repo, "--base", "start")
        refused = {f"no revision: {flag}": crosscheck(repo, flag)[0] for flag in NO_REVISIONS}
        written = [path.name for path in repo.rglob("*") if path.name.startswith(EVIL)]
        same = {f"`{short}` is `{long}`": crosscheck(repo, "--range", short) == crosscheck(repo, "--range", long) for short, long in SAME_RANGES.items()}
    errors, reviews = ([levels.get(level, "") for _, levels in runs.values()] for level in ("ERROR", "REVIEW"))

    def is_error(kind: str, what: str) -> bool:
        return all(_has(lines, kind, what) for lines in errors)

    faults = {f"signature: {name}": not is_error("signature", _method(case)) for name, case in NOT_INHERITED.items()}
    faults |= {
        "a symbol that only the working tree has": not is_error("bad-address", "OnlyOnTheDisk"),
        "`null` on what only the commit's symbols name": not is_error("false-null", "NullButNamed"),
        "a commit without symbols": not (isinstance(bare, str) and "BW1M119/symbols.txt" in bare),
        "a range with errors that passes": any(code != 1 for code, _ in runs.values()),
        "a symbol that the working tree lacks, in its own check": not _has(disk.get("ERROR", ""), "bad-address", "OnlyInTheCommit"),
    }
    faults |= {name: not isinstance(code, str) for name, code in refused.items()} | {"a file that git wrote for an option": bool(written)}
    controls = {
        f"inherited: {name}": all(
            not _has(bad, "signature", _method(case)) and any(_method(case) in line and "; inherited: it overrides `virtual " in line for line in doubt.splitlines())
            for bad, doubt in zip(errors, reviews))
        for name, case in INHERITED.items()
    }
    controls |= same | {
        "a symbol that only the commit has": not any("OnlyInTheCommit" in lines for lines in errors),
        "a module that only the commit has": not any("InANewModule" in lines for lines in errors),
        "the working tree's symbol, in its own check": "OnlyOnTheDisk" not in disk.get("ERROR", ""),
    }
    for own_faults, own_controls in change_tables() + unit_tables() + bypass_tables() + inline_tables():
        faults, controls = faults | own_faults, controls | own_controls
    return judge_plants(faults, controls)
