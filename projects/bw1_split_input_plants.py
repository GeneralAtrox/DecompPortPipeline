"""Planted faults and controls for `bw1_split_inputs.changed_builds`: which builds a change makes dtk split from something
else, though no file of config/ says so. `bw1_split_run_plants` adds those of the other parts around dtk. The checkout is
made up; dtk does not run."""
from __future__ import annotations

from pathlib import Path

from core.stamp import short_temp_dir
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_split_inputs import changed_builds
from projects.bw1_split_plants import _git
from projects.bw1_split_run_plants import split_run_tables
from symbols.plant_report import PlantReport, judge_plants

_PATCH, _PROJECT = "tools/pre_dtk_patch.py", "tools/project.py"
# As much of the project's own as the split needs: what is matched goes into build.ninja, and the library objects of the
# build go into both files.
_CONFIGURE = '''"""Configures one build."""
import sys

from tools.project import LibObject, Matching, NonMatching, Object, generate

build = sys.argv[sys.argv.index("--version") + 1]
static_libs = {"libcmt": "msvc6.5"}
units = [Object(NonMatching, "Abode.cpp"), LibObject(Matching, "libcmt", "delop.obj")]
generate(build, static_libs, units)
'''
_GENERATOR = '''from pathlib import Path

Matching, NonMatching = True, False


def Object(completed, name):
    return completed, None, name


def LibObject(completed, archive, member):
    return completed, archive, member


def generate(build, static_libs, units):
    rows, edges = "", ""
    for lib, package in static_libs.items():
        edges += f"build build/lib/{lib}.lib: copy_lib orig/libs/{package}/{lib}.lib\\n"
    for completed, archive, name in units:
        path = f"build/lib/{archive}/{name}" if archive else f"build/{build}/{'src' if completed else 'obj'}/{name}.o"
        edges += f"build {path}: extract_lib_obj build/lib/{archive}.lib\\n  member = {name}\\n" if archive else f"build ok: link {path}\\n"
        rows += f"- unit: {archive}/{name}\\n  object: {path}\\n" if archive else ""
    Path("build", build).mkdir(parents=True, exist_ok=True)
    text = Path("config", build, "config.yml").read_text()
    Path("build", build, "config.yml").write_text(text.replace("modules:", "lib_objects:\\n" + rows + "modules:"))
    Path("build.ninja").write_text(edges + f"build build/{build}/pre.exe: predtk orig/{build}/game.exe\\n")
'''
_FILES = {
    "configure.py": _CONFIGURE, _PROJECT: _GENERATOR, _PATCH: "KEPT = 1\n", "tools/lint.py": "", "src/Abode.cpp": "",
    ".gitignore": "build/\norig/\n", "orig/libs/msvc6.5/libcmt.lib": "a", "orig/libs/msvc6.4/libcmt.lib": "b",
    **{f"config/{build}/config.yml": f"object_base: orig/{build}\nmodules:\n" for build in WINDOWS_BUILDS},
    **{f"orig/{build}/game.exe": "never started" for build in WINDOWS_BUILDS},
}  # fmt: skip
_LAST = "generate(build, static_libs, units)"
_FLIP = {"configure.py": ("Object(NonMatching,", "Object(Matching,")}
_SHARED = {"configure.py": (_LAST, 'units.append(LibObject(NonMatching, "libcmt", "xlock.obj"))\n' + _LAST)}

type Edits = dict[str, tuple[str, str]]


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


def _only(build: str, statement: str) -> Edits:
    return {"configure.py": (_LAST, f'if build == "{build}":\n    {statement}\n{_LAST}')}


# What the change edits, and the builds that dtk splits from something else after it.
_CHANGES: dict[str, tuple[Edits, tuple[str, ...]]] = {
    "library object of every build": (_SHARED, WINDOWS_BUILDS),
    "library object of one build": (_only("BW1W100", 'units.append(LibObject(NonMatching, "libcmt", "xlock.obj"))'), ("BW1W100",)),
    "library object that one build loses": (_only("BW1WCI", "units.pop()"), ("BW1WCI",)),
    "static library from another package": (_only("BW1W130", 'static_libs["libcmt"] = "msvc6.4"'), ("BW1W130",)),
    "library object beside a unit that now matches": (
        {"configure.py": ("NonMatching, \"Abode.cpp\")", 'Matching, "Abode.cpp"), LibObject(Matching, "libcmt", "a.obj")')}, WINDOWS_BUILDS),
    "script that patches the original": ({_PATCH: ("1", "2")}, WINDOWS_BUILDS),
    "generator that patches another program": ({_PROJECT: ("game.exe", "other.exe")}, WINDOWS_BUILDS),
    "generator that names other library objects": ({_PROJECT: ("- unit: {archive}/", "- unit: lib/{archive}/")}, WINDOWS_BUILDS),
    "library object beside the config of another build": (
        _only("BW1W100", "units.pop()") | {"config/BW1W120/config.yml": ("modules:", "name: runblack\nmodules:")}, ("BW1W100", "BW1W120")),
    "configure.py that fails": ({"configure.py": (_LAST, "raise SystemExit(1)")}, WINDOWS_BUILDS),
}
_KEPT: dict[str, Edits] = {
    "unit that now matches": _FLIP,
    "library object that now matches": {"configure.py": ('LibObject(Matching, "libcmt"', 'LibObject(NonMatching, "libcmt"')},
    "comment in configure.py": {"configure.py": (_LAST, "# The last step.\n" + _LAST)},
    "generator that writes the same": {_PROJECT: ('rows, edges = "", ""', 'rows = edges = ""')},
    "tool that does not split": {"tools/lint.py": ("", "print()\n")},
    "source": {"src/Abode.cpp": ("", "int Count;\n")},
}


def _edited(edits: Edits) -> dict[str, str]:
    for name, (old, _) in edits.items():
        if old not in _FILES[name]:
            raise ValueError(f"{name} has no {old!r}")
    return {name: _FILES[name].replace(old, new, 1) for name, (old, new) in edits.items()}


def run_bw1_split_input_plants() -> PlantReport:
    faults, controls = {}, {}
    with short_temp_dir("dp-plants:bw1-split-inputs") as repo:
        _write(repo, _FILES)
        _git(repo, "init", "-q")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "base")
        base = _git(repo, "rev-parse", "HEAD")

        def builds(edits: Edits, is_committed: bool = True) -> tuple[str, ...]:
            _write(repo, _edited(edits))
            try:
                if not is_committed:
                    return changed_builds(repo, base)
                _git(repo, "commit", "-q", "-a", "-m", "change")
                return changed_builds(repo, base, _git(repo, "rev-parse", "HEAD"))
            finally:
                _git(repo, "reset", "-q", "--hard", base)

        for name, (edits, wanted) in _CHANGES.items():
            faults[f"not split again: {name}"] = builds(edits) != wanted
        faults["not split again: library object that no commit has"] = builds(_SHARED, False) != WINDOWS_BUILDS
        for name, edits in _KEPT.items():
            controls[f"split from the same: {name}"] = builds(edits) == ()
        controls["split from the same: unit that now matches, in the working tree"] = builds(_FLIP, False) == ()
        controls["no change"] = changed_builds(repo, base, base) == ()
        (repo / "orig/BW1W110/game.exe").unlink()
        faults["an original that is not here, and a verdict"] = builds(_FLIP) != ("BW1W110",)
        faults["a file that the check wrote"] = bool(_git(repo, "status", "--porcelain")) or (repo / "build").exists()
    for own_faults, own_controls in split_run_tables():
        faults, controls = faults | own_faults, controls | own_controls
    return judge_plants(faults, controls)
