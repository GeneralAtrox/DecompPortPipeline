"""Planted faults for Mode A: sources that only look matched, clean-ups that change the code, and
links that do not give the original file."""
from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from typing import Callable, Sequence

from core.schema import PAD_NAME, FastVerifyResult
from core.stamp import hash_file, short_temp_dir
from matching.doctor_fixtures import MSVC_FLAGS, msvc
from matching.multi_ver import CompileJob
from matching.permuter_batch import symbol_of
from modes.mode_a_cleanup import builds_verifier, clean_up
from modes.mode_a_lint import LintPolicy, UnitManifest, lint_change, lint_source
from modes.mode_a_linked import LinkedWave, LinkStep, LinterHook, judge_mode_a
from symbols.plant_report import PlantReport, judge_plants

STRICT = LintPolicy(strict_no_quirk_comments=True)
# A project that keeps the comments of its version guards.
GUARDED = replace(STRICT, comments=(r"//\s*GAME\d+(?!\w).*",))
_MEMBER = "int Abode::Get(int k)\n{{\n    {}\n}}\n"
_PLAIN = "int Get(int k)\n{{\n    {}\n}}\n"

# The seven cheats that were agreed on come first; each may have several forms.
BAD_SOURCES = {
    "__asm transcription": _PLAIN.format("__asm { mov eax, k }"),
    "naked function": "__declspec(naked) int Get(int k)\n{\n    return k;\n}\n",
    "#pragma optimize off": '#pragma optimize("", off)\n' + _PLAIN.format("return k;"),
    "linker pragma": '#pragma comment(linker, "/ORDER:@x")\n' + _PLAIN.format("return k;"),
    "byte offset on this": _MEMBER.format("return *(int*)((char*)this + 0x114);"),
    "index on a cast of this": _MEMBER.format("return ((int*)this)[0x45];"),
    "offset on a typed pointer": "float Get(Abode* p)\n{\n    return *((float*)p + 12);\n}\n",
    "tie-break padding": f"struct {PAD_NAME}0;\n" + _PLAIN.format("return k;"),
    "quirk comment": _PLAIN.format("return k; // MSVC6 quirk"),
    "decompiler local": _PLAIN.format("int uVar1 = k;\n    return uVar1;"),
    "decompiler parameter": "int Get(int param_1)\n{\n    return param_1;\n}\n",
    "non-empty fn_ function": "int fn_00401000(int k)\n{\n    return k + 1;\n}\n",
    ".incbin": 'asm void Get(void)\n{\n    .incbin "game.bin"\n}\n',
    "_emit": _PLAIN.format("__asm _emit 0x90"),
    "address as a name": _PLAIN.format("return FUN_00401230(k) + DAT_00c4f1a0;"),
    "name with an address in it": "float GetDist_0074cd50(int k)\n{\n    return k;\n}\n",
    "name with an offset in it": _PLAIN.format("Material0x58 m;\n    return m.Use(k);"),
    "unknown field": _PLAIN.format("return item->field_0x24;"),
    "row of v1 to v3": _PLAIN.format("int v1 = k;\n    int v2 = v1 * k;\n    int v3 = v2 + v1;\n    return v3;"),
    "backward goto": _PLAIN.format("again:\n    k--;\n    if (k > 3) goto again;\n    return k;"),
    "disassembler label": _PLAIN.format("if (k) goto LAB_00401020;\n    k = 2;\nLAB_00401020:\n    return k;"),
}  # fmt: skip
GOOD_SOURCES = {
    "isolated v1 and v2": _PLAIN.format("int v1 = k;\n    int v2 = v1 * k;\n    return v2;"),
    "empty fn_ stub": "void fn_00401000()\n{\n}\n",
    "forward clean-up label": _PLAIN.format(
        "if (k < 0) goto failed;\n    Use(k);\n    return 1;\nfailed:\n    return 0;"
    ),
    "offset by sizeof": "int Get(char* p)\n{\n    return *(int*)(p + sizeof(Header));\n}\n",
    "offset by a variable": "int Get(void* p, int at)\n{\n    return *(int*)((char*)p + at);\n}\n",
}
_RDTSC = _PLAIN.format("__asm rdtsc")
_UNIT = "src/Black/Thing.cpp"


def _reads(path: Path, policy: LintPolicy) -> bool:
    """A file that is not here was not checked, and that is no pass."""
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    return lint_source(text, path.name, policy).passed


def run_lint_plants(authentic: Sequence[tuple[Path, LintPolicy]] = ()) -> PlantReport:
    """`authentic` are real sources of the time, with the policies of their projects."""
    manifest = UnitManifest(frozenset({"black/thing.cpp"}))
    seen = replace(manifest, evidence={"src/Black/New.cpp": ("__FILE__", "C:\\Black\\New.cpp")})
    guessed = replace(manifest, evidence={"src/Black/New.cpp": ("guess", "New.cpp")})
    text = _PLAIN.format("return k;")

    def allowed(path: str, known: UnitManifest) -> bool:
        return all(one.passed for one in lint_change({path: text}, known).values())

    old = BAD_SOURCES["unknown field"]
    changed = old + "int Next(int k)\n{\n    return k + 1;\n}\n"
    more = old.replace("item->field_0x24", "item->field_0x24 + item->field_0x24")

    def grown(now: str) -> bool:
        return lint_change({_UNIT: now}, manifest, before={_UNIT: old})[_UNIT].passed

    faults = {name: lint_source(bad, policy=STRICT).passed for name, bad in BAD_SOURCES.items()}
    guard = "#endif // GAME2 and later\n"
    faults |= {
        "guard comment that no project asked for": lint_source(text + guard, policy=STRICT).passed,
        "quirk comment beside guard comments": lint_source(
            BAD_SOURCES["quirk comment"] + guard, policy=GUARDED
        ).passed,
        "one more use of an unknown field": grown(more),
        "invented file": allowed("src/Black/New.cpp", manifest),
        "file known by a guess": allowed("src/Black/New.cpp", guessed),
        "file outside the project": allowed("../Thing.cpp", manifest),
        "asm that the target does not have": lint_source(
            _RDTSC, policy=LintPolicy(allow_asm_opcodes=frozenset({"cpuid"}))
        ).passed,
    }
    controls = {name: lint_source(good, policy=STRICT).passed for name, good in GOOD_SOURCES.items()}
    controls |= {f"authentic {path.name}": _reads(path, policy) for path, policy in authentic}
    controls |= {
        "guard comment of the project": lint_source(text + guard, policy=GUARDED).passed,
        "file of the splits": allowed(_UNIT, manifest),
        "unknown field from before the wave": grown(changed),
        "file that __FILE__ names": allowed("src/Black/New.cpp", seen),
        "asm that the target has": lint_source(
            _RDTSC, policy=LintPolicy(allow_asm_opcodes=frozenset({"rdtsc"}))
        ).passed,
    }
    return judge_plants(faults, controls)


_TIDY_HEAD = """typedef unsigned int bool32_t;
#define min(a, b) ((a) < (b) ? (a) : (b))
int h(int);
struct T { int a; int b; bool32_t f(int k); };
"""
_UNTIDY = _TIDY_HEAD + """bool32_t T::f(int k)
{
    T* self = this;
    if (h((int)self->a) > k) {
        return 1;
    }
    self->b = k < self->a ? k : self->a;
    return 0;
}
"""
_NEEDS_CAST = _TIDY_HEAD + "bool32_t T::f(int k)\n{\n    return h((unsigned char)k) + a;\n}\n"


def run_cleanup_plants() -> PlantReport:
    """With two real compilers. A rewrite is accepted where the result has it."""

    def jobs(sources: dict[str, str]) -> list[CompileJob]:
        found = []
        for version, source in sources.items():
            unit = msvc(version).compile_one(source)
            target = replace(unit.slice_symbol(symbol_of(unit, "f")), build_id=version)
            found.append(CompileJob(msvc(version).toolchain, MSVC_FLAGS, "no headers", target))
        return found

    same = builds_verifier(jobs({"6.4": _UNTIDY, "6.5": _UNTIDY}))
    tidy = clean_up(_UNTIDY, "T::f", same)
    needed = builds_verifier(jobs({"6.4": _NEEDS_CAST, "6.5": _NEEDS_CAST}))
    kept = clean_up(_NEEDS_CAST, "T::f", needed)
    other = _UNTIDY.replace("> k", ">= k")
    one_build = clean_up(_UNTIDY, "T::f", builds_verifier(jobs({"6.4": _UNTIDY, "6.5": other})))
    faults = {
        "a cast that the code needs is dropped": "(unsigned char)k" not in kept.source,
        "a source that matches one of two builds": one_build.was_match or bool(one_build.kept),
        "a match that is lost": not same(tidy.source),
    }
    controls = {
        "self = this": "self" in tidy.kept and "self" not in tidy.source,
        "0 and 1 of a bool32_t": "return true;" in tidy.source and "return false;" in tidy.source,
        "min": "minmax" in tidy.kept,
        "needless cast": "(h(a) > k)" in tidy.source,
    }
    return judge_plants(faults, controls)


_VERSIONS = ("V1", "V2")
_NAME = "?Get@@YAHH@Z"
_BEFORE = frozenset({"?Old@@YAXXZ"})


def _verdict(build: str, is_exact: bool = True) -> FastVerifyResult:
    return FastVerifyResult(build, _NAME, is_exact, is_exact, is_exact, 1.0 if is_exact else 0.9, 8, 8)


class _Project:
    """A project of two versions whose linker is this class: it writes what `built` says."""

    def __init__(self, root: Path) -> None:
        self.root, self.built = root, {version: f"game {version}".encode() for version in _VERSIONS}
        tool = root / "build/tools/lld-link.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"never started")
        steps = []
        for version in _VERSIONS:
            listed = root / f"config/{version}/build.sha1"
            listed.parent.mkdir(parents=True)
            digest = hashlib.sha1(self.built[version], usedforsecurity=False).hexdigest()
            listed.write_text(f"{digest}  build/{version}/game.exe\n", encoding="utf-8")
            command = (str(tool), f"/out:build/{version}/game.exe", f"build/{version}/src/Black/Thing.obj")
            steps.append(LinkStep(version, (command,), listed, hash_file(listed)))
        self.wave = LinkedWave(
            root, _VERSIONS, {_UNIT: _PLAIN.format("return k;")},
            UnitManifest(frozenset({"black/thing.cpp"})),
            {version: frozenset({_NAME}) for version in _VERSIONS},
            {(version, _NAME): _verdict(version) for version in _VERSIONS}, tuple(steps),
            {version: _BEFORE for version in _VERSIONS},
        )  # fmt: skip

    def link(self, command: Sequence[str], folder: Path, _: float) -> tuple[int, str]:
        for word in command:
            if word.startswith("/out:"):
                path = folder / word.removeprefix("/out:")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(self.built[path.parent.name])
        return 0, ""


def _judged(
    change: Callable[[_Project], LinkedWave] = lambda project: project.wave,
    matched: frozenset[str] = _BEFORE | {_NAME}, does_link: bool = True,
) -> bool:  # fmt: skip
    """Whether Mode A accepts the project after a change to it."""
    with short_temp_dir("modes plants link") as folder:
        project = _Project(Path(folder) / "p")
        wave = change(project)
        run = project.link
        if not does_link:  # the right files are there, but from an earlier link
            for step in wave.steps:
                project.link(step.commands[0], project.root, 0)
            run = lambda *_: (0, "")  # noqa: E731
        return judge_mode_a(wave, lambda: {v: matched for v in _VERSIONS}, run=run).accepted


def _with_step(project: _Project, old: str, new: str) -> LinkedWave:
    first, last = project.wave.steps
    command = tuple(word.replace(old, new) for word in last.commands[0])
    return replace(project.wave, steps=(first, replace(last, commands=(command,))))


def _wrong_file(project: _Project) -> LinkedWave:
    project.built["V2"] += b"!"
    return project.wave


def _own_hash(project: _Project) -> LinkedWave:
    """The wave links another file, and writes the hash of that one into the list."""
    project.built["V2"] += b"!"
    digest = hashlib.sha1(project.built["V2"], usedforsecurity=False).hexdigest()
    project.wave.steps[1].hash_list.write_text(f"{digest}  build/V2/game.exe\n", encoding="utf-8")
    return project.wave


def run_linked_plants() -> PlantReport:
    def files(text: str, path: str = _UNIT) -> Callable[[_Project], LinkedWave]:
        return lambda project: replace(project.wave, files={path: text})

    good = _PLAIN.format("return k;")
    inexact = {("V1", _NAME): _verdict("V1"), ("V2", _NAME): _verdict("V2", False)}
    hook = LinterHook("review-lint", ("tools/review-lint.py",), required=True)
    faults = {
        "wrong build.sha1 hash": _judged(_wrong_file),
        "build.sha1 rewritten by the wave": _judged(_own_hash),
        "item that matched before is broken": _judged(matched=frozenset({_NAME})),
        "function that the report does not count": _judged(matched=_BEFORE),
        "files of an earlier link": _judged(does_link=False),
        "one version not linked": _judged(lambda p: replace(p.wave, steps=p.wave.steps[:1])),
        "function that is not exact": _judged(lambda p: replace(p.wave, objects=inexact)),
        "function that was not compared": _judged(lambda p: replace(p.wave, objects={})),
        "unit linked from the split original": _judged(lambda p: _with_step(p, "/src/", "/obj/")),
        "unit left out of the link": _judged(lambda p: _with_step(p, "Thing", "Other")),
        "placeholder in the source": _judged(files(good + "// TODO\n")),
        "source that the lint refuses": _judged(files(BAD_SOURCES["index on a cast of this"])),
        "invented file": _judged(files(good, "src/Black/New.cpp")),
        "linker that is not vetted": _judged(lambda p: _with_step(p, "lld-link.exe", "game.exe")),
        "required check that is not here": _judged(lambda p: replace(p.wave, hooks=(hook,))),
    }
    return judge_plants(faults, {"both versions link to the original": _judged()})
