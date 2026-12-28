"""Planted faults for Mode A: sources that only look matched, clean-ups that change the code, and
links that do not give the original file."""
from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from typing import Callable, Sequence

from core.schema import PAD_NAME, FastVerifyResult
from core.stamp import hash_file, short_temp_dir
from matching.doctor.doctor_fixtures import MSVC_FLAGS, msvc
from matching.multi_ver import CompileJob
from matching.doctor.permuter_batch import symbol_of
from modes.mode_a.cleanup import builds_verifier, clean_up
from modes.mode_a.lint import LintPolicy, UnitManifest, lint_change, lint_source
from modes.mode_a.linked import LinkedWave, LinkStep, LinterHook, judge_mode_a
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


def _at(place: str) -> str:
    return _MEMBER.format(f"return *(int*)({place});")


# Ways to write a number for a place in `this` that a rule for `(char*)this + 0x114` misses.
BAD_SOURCES |= {
    "reinterpret_cast of this": _at("reinterpret_cast<char*>(this) + 0x114"),
    "static_cast of this": _at("static_cast<char*>(static_cast<void*>(this)) + 0x114"),
    "const_cast of this": _at("const_cast<char*>(reinterpret_cast<const char*>(this)) + 0x114"),
    "index on a reinterpret_cast": _MEMBER.format("return reinterpret_cast<int*>(this)[69];"),
    "offset of an enum": "enum { kOff = 0x114 };\n" + _at("(char*)this + kOff"),
    "offset of a constant": "static const int at = 0x114;\n" + _at("(char*)this + at"),
    "offset of a macro": "#define PLACE 0x114\n" + _at("PLACE + (char*)this"),
    "offset of a constant from elsewhere": _at("(char*)this + kNameOffset"),
    "offset of a variable that never varies": _MEMBER.format("int at = 0x114;\n    return *(int*)((char*)this + at);"),
    "offset of a multiple": _at("(char*)this + sizeof(int)*69"),
    "typedef of char": "typedef char Raw;\n" + _at("(Raw*)this + 0x114"),
    "typedef of a pointer": "typedef unsigned char *Bytes;\n" + _at("(Bytes)this + 0x114"),
    "type that nobody knows": _at("(Raw*)this + 0x114"),
    "void* that is this": _MEMBER.format("void* p = this;\n    return *(int*)(((char*)p) + 0x114);"),
    "index on a void* that is this": _MEMBER.format("void* p = this;\n    return ((int*)p)[69];"),
    "void* assigned later": _MEMBER.format(
        "void* p;\n    void* q;\n    q = this;\n    p = q;\n    return ((int*)p)[69];"
    ),
    "struct with room before its member": "struct Pad { char pad[0x114]; int x; };\n"
    + _MEMBER.format("return ((Pad*)this)->x;"),
    "such a struct by its typedef": "typedef struct { u8 pad[0x114]; int x; } Pad;\n"
    + _MEMBER.format("Pad* p = reinterpret_cast<Pad*>(this);\n    return p->x;"),
    "macro that takes this": "#define OFF(o, n) (*(int*)((char*)(o) + (n)))\n"
    + _MEMBER.format("return OFF(this, 0x114);"),
    "macro in a macro": "#define RAW(o) ((char*)(o))\n#define OFF(o, n) (*(int*)(RAW(o) + n))\n"
    + _MEMBER.format("return OFF(this, 0x114);"),
    "macro that is this": "#define SELF this\n" + _at("(char*)SELF + 0x114"),
    "prose behind a number": _PLAIN.format("return k; /* 0x1 dummy variable for the registers */"),
    "hexadecimal prose": _PLAIN.format("return k; /* 0x1 dead cafe */"),
}
BAD_SOURCES |= {
    f"method of a header's class: {head[:40]!r}": f"{head}\n{{\n    return 0;\n}}\n"
    for head in (
        "inline int Abode::Get(int k)", "__forceinline Abode::~Abode()", "inline bool Abode::operator()(int k) const",
        "#define QUICK inline\nQUICK int Abode::Get()", "template <class T>\ninline T Row<T>::Get(T k)",
    )
}  # fmt: skip
_PRAGMAS = "#pragma once\n#pragma pack(push, 4)\nstruct A { int a; };\n#pragma pack(pop)\n"
BAD_HEADERS = {
    "optimize off": '#pragma optimize("", off)\n',
    "word to the linker": '#pragma comment(linker, "/ORDER:@x")\n',
    "naked function": "__declspec(naked) int Get(int k);\n",
    "selectany": "__declspec(selectany) int g_count = 5;\n",
    "allocate": '__declspec(allocate(".mine")) int g_count;\n',
    "pragma in an operator": '__pragma(optimize("", off))\n',
    "tuning that nobody allowed": "#pragma dont_inline on\n",
}
GOOD_SOURCES = {
    "isolated v1 and v2": _PLAIN.format("int v1 = k;\n    int v2 = v1 * k;\n    return v2;"),
    "inline method of its own class": "struct Row : Base { int Get(); };\ninline int Row::Get()\n{\n    return 1;\n}\n",
    "inline function with a scope in its type": "inline A::B Get(int k = A::Of(1))\n{\n    return k;\n}\n",
    "empty fn_ stub": "void fn_00401000()\n{\n}\n",
    "forward clean-up label": _PLAIN.format(
        "if (k < 0) goto failed;\n    Use(k);\n    return 1;\nfailed:\n    return 0;"
    ),
    "offset by sizeof": "int Get(char* p)\n{\n    return *(int*)(p + sizeof(Header));\n}\n",
    "real member through this": _MEMBER.format("return this->m_count + k;"),
    "this as another real type": _MEMBER.format("return static_cast<Living*>(this)->GetAge() + 1;"),
    "bytes of this in a loop": _MEMBER.format(
        "char* at = (char*)this;\n    for (int i = 0; i < k; i++) {\n        Use(at[i]);\n    }\n    return 0;"
    ),
    "what lies behind this": _MEMBER.format("return *(int*)((char*)this + sizeof(Abode));"),
    "this through a macro": "#define CHECK(o) ((o) != 0)\n" + _MEMBER.format("return CHECK(this) + 4;"),
    "struct with a name in it": "struct Named { char name[0x20]; int x; };\n"
    + _MEMBER.format("Named n;\n    return n.x;"),
    "addresses alone in a comment": _PLAIN.format("return k; /* 0x00401234 */") + "/* 0x14 */\n",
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

    def grown(now: str, old: str = old) -> bool:
        return lint_change({_UNIT: now}, manifest, before={_UNIT: old})[_UNIT].passed

    def header(now: str, old: str = "", policy: LintPolicy = STRICT) -> bool:
        path = "src/Black/Thing.h"
        return lint_change({path: now}, UnitManifest(frozenset({"black/thing.h"})), policy, {path: old})[path].passed

    def placeholder(name: str) -> str:
        return f"int Get(int k)\n{{\n    return k + {name};\n}}\n"

    hidden = {"src/Black/Pad.h": "struct Pad { char pad[0x114]; int x; };\ntypedef char Raw;\n"}
    both = UnitManifest(frozenset({"black/thing.cpp", "black/pad.h"}))
    beside = {_UNIT: _MEMBER.format("return ((Pad*)this)->x;")} | hidden

    faults = {name: lint_source(bad, policy=STRICT).passed for name, bad in BAD_SOURCES.items()}
    faults |= {f"header with {name}": header(_PRAGMAS + bad) for name, bad in BAD_HEADERS.items()}
    faults |= {
        f"one more {name}": grown(
            placeholder(name) + placeholder(name).replace("Get", "Next").replace("+", "*"), placeholder(name)
        )
        for name in ("param_1", "DAT_00401000", "sub_401000", "item->field_0x24")
    }
    faults |= {
        "the same line with a placeholder twice": grown(placeholder("param_1") * 2, placeholder("param_1")),
        "one more pragma in a header": header(
            BAD_HEADERS["optimize off"] + BAD_HEADERS["word to the linker"], BAD_HEADERS["optimize off"]
        ),
        "struct with room in a header of the change": lint_change(beside, both)[_UNIT].passed,
    }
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
        "inline method in its header": header("inline int Abode::Get()\n{\n    return 1;\n}\n"),
        "header with its usual pragmas": header(_PRAGMAS + '#pragma comment(lib, "dsound.lib")\n'),
        "header with pragmas that were allowed": header(
            "#pragma push\n#pragma dont_inline on\nint Get(int k);\n#pragma pop\n",
            policy=replace(STRICT, allow_tuning=True),
        ),
        "header that had its pragma before": header(
            BAD_HEADERS["optimize off"] + "int Get(int k);\n", BAD_HEADERS["optimize off"]
        ),
        "placeholder from before the wave": grown(
            placeholder("param_1") + text.replace("Get", "Next"), placeholder("param_1")
        ),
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
# The compiler puts F into G, where the two ways to write it do not come out alike.
_INLINED = """inline int F(int a)
{
    return (unsigned char)a & 0xFF;
}
int (*g_f)(int) = F;
int G(int a)
{
    return %s;
}
"""
_NEEDS_CAST = _TIDY_HEAD + "bool32_t T::f(int k)\n{\n    return h((unsigned char)k) + a;\n}\n"


def run_cleanup_plants() -> PlantReport:
    """With two real compilers. A rewrite is accepted where the result has it."""

    def jobs(sources: dict[str, str], name: str = "f") -> list[CompileJob]:
        found = []
        for version, source in sources.items():
            unit = msvc(version).compile_one(source)
            target = replace(unit.slice_symbol(symbol_of(unit, name)), build_id=version)
            found.append(CompileJob(msvc(version).toolchain, MSVC_FLAGS, "no headers", target))
        return found

    same = builds_verifier(jobs({"6.4": _UNTIDY, "6.5": _UNTIDY}))
    tidy = clean_up(_UNTIDY, "T::f", same)
    needed = builds_verifier(jobs({"6.4": _NEEDS_CAST, "6.5": _NEEDS_CAST}))
    kept = clean_up(_NEEDS_CAST, "T::f", needed)
    other = _UNTIDY.replace("> k", ">= k")
    one_build = clean_up(_UNTIDY, "T::f", builds_verifier(jobs({"6.4": _UNTIDY, "6.5": other})))

    def inlined(caller: str) -> tuple[bool, bool]:
        """Whether F is cleaned with this caller, and whether a verifier that was told the source as
        it was accepts the clean one."""
        source = _INLINED % caller
        clean = source.replace("(unsigned char)a", "a")
        both = jobs({"6.4": source, "6.5": source}, "F")
        done = clean_up(source, "F", builds_verifier(both))
        return done.source == clean, builds_verifier(both, before=source)(clean)

    changed, unchanged = inlined("F(a) == 3"), inlined("F(a)")
    faults = {
        "an inline function whose caller changes": changed[0],
        "the same, with the source as it was": changed[1],
        "a cast that the code needs is dropped": "(unsigned char)k" not in kept.source,
        "a source that matches one of two builds": one_build.was_match or bool(one_build.kept),
        "a match that is lost": not same(tidy.source),
    }
    controls = {
        "an inline function whose caller stays": unchanged[0],
        "the same, with the source as it was": unchanged[1],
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
