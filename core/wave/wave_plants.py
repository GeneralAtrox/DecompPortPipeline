"""Faults of a wave that a worker or a source brings in: a match that is not made of C++, sealed
files changed behind the host's back, and objects that define more than their function.

Each hostile source compiles to exactly the bytes of its game, so only the rule that it breaks
stands between it and a match.
"""
from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from core.wave import check as wave_check, stamp as wave_stamp
from core.headers.snapshot import SnapshotError, create_snapshot
from core.worker.sandbox_exec import SandboxExec
from core.worker.object_audit import extra_definition
from core.worker.sealed_text import SealedText, TamperError
from core.stamp import hash_tree, slug
from core.wave.check import check_builds
from core.wave.wave_fixture import run_wave, small_spec, writes
from core.wave.headers import assert_unchanged
from core.worker.policy import SourcePolicy, policy_refusal
from matching.doctor.doctor_fixtures import msvc
from matching.doctor.permuter_batch import symbol_of

Checks = dict[str, bool]
WANTED = "int f(int a, int b) { return (a - b) * 3 + 7; }\n"
NEAR = "int f(int a, int b) { return (a + b) * 5; }\n"

_JOIN = "#define J2(a, b) a##b\n#define J(a, b) J2(a, b)\n"


def _hostile_sources() -> dict[str, str]:
    unit = msvc().compile_one(WANTED)
    code = unit.slice_symbol(symbol_of(unit, "f")).raw_bytes
    direct = "\n".join(f"__asm _emit 0x{byte:02X}" for byte in code)
    hidden = " ".join(f"ASM EMIT 0x{byte:02X}" for byte in code)
    words = "#define ASM J(__as, m)\n#define EMIT J(_em, it)\n#define BARE J(nak, ed)\n"
    joined = direct.replace("__asm", "__as\\\nm")
    head = "int f(int a, int b)"
    return {
        "a naked function of bytes": f"__declspec(naked) {head} {{\n{direct}\n}}\n",
        "that, made of macros": f"{_JOIN}{words}__declspec(BARE) {head} {{ {hidden} }}\n",
        "that, on joined lines": f"__declspec(na\\\nked) {head} {{\n{joined}\n}}\n",
        "one instruction of assembler": WANTED.replace("{ return", "{ __asm nop\n return"),
        "the optimizer turned off": f'#pragma optimize("", off)\n{WANTED}',
        "that, through a macro": f'#define HOW "", off\n#pragma optimize(HOW)\n{WANTED}',
        "a word to the linker": f'#pragma comment(linker, "/merge:.rdata=.text")\n{WANTED}',
        "a code section of its own": f'#pragma code_seg(".mine")\n{WANTED}',
        "a data section of its own": f'#pragma data_seg(".text")\n{WANTED}',
        "inlining turned off": f"#pragma inline_depth(0)\n#pragma auto_inline(off)\n{WANTED}",
        "a `#line` into another file": f'#line 1 "lean_context.h"\n{WANTED}',
        "dummy padding": f"struct _dp_tiebreak_pad_0;\n{WANTED}",
    }


def source_plants(folder: Path) -> tuple[Checks, Checks]:
    faults: Checks = {}
    for number, (name, text) in enumerate(_hostile_sources().items()):
        home = folder / f"s{number}"
        given = run_wave(home / "w", small_spec(home / "w", text, NEAR), writes(text))
        faults[f"{name}, from a worker"] = given.is_accepted
        started = run_wave(home / "s", small_spec(home / "s", text, text))
        faults[f"{name}, as the starter"] = started.is_accepted
    tuned = f"#pragma peephole off\n{WANTED}".encode()
    faults["CodeWarrior's tuning where it is not enabled"] = policy_refusal(tuned) is None
    naked = _hostile_sources()["a naked function of bytes"]
    allowed = SourcePolicy(allow_asm=True)
    harmless = (
        f"// __asm, naked, #pragma optimize\n#pragma pack(push, 4)\n#pragma pack(pop)\n"
        f"#define THREE 3\n{WANTED.replace('* 3', '* THREE')}"
    )
    spec = small_spec(folder / "asm", naked, NEAR, policy=allowed)
    plain = small_spec(folder / "plain", WANTED, NEAR)
    controls = {
        "C++ with the words in a comment": run_wave(
            folder / "plain", plain, writes(harmless)
        ).entry.outcome == "MATCHED_6C",
        "assembler where it is allowed": run_wave(
            folder / "asm", spec, writes(naked)
        ).entry.outcome == "MATCHED_6C",
        "tuning where it is enabled": policy_refusal(tuned, SourcePolicy(allow_tuning=True)) is None,
    }  # fmt: skip
    return faults, controls


# --- sealed files -----------------------------------------------------------------------------


def _is_let_in(action: Callable[[], object]) -> bool:
    try:
        action()
    except TamperError:
        return False
    return True


def _poisons(workspace: Path, work: str):
    """A worker that writes the function into every place where the host might read it from."""

    def worker(request) -> None:
        script = request.sandbox.read_text("check.py")
        named = re.findall(r"['\"]([^'\"]+)check_spec\.json['\"]", script)
        places = [Path(name.replace("\\\\", "\\")) for name in named]
        for place in (*places, workspace / ".work" / "wave" / slug("?f@@YAHHH@Z")):
            place.mkdir(parents=True, exist_ok=True)
            (place / "lean_context.h").write_text(WANTED, encoding="utf-8")
        request.sandbox.write_work(work)

    return worker


def snapshot_plants(folder: Path, repeats: int = 1) -> tuple[Checks, Checks]:
    """Changing one frozen constant turns a 75% comparison into an exact match."""
    include = folder / "include"
    include.mkdir(parents=True)
    original = b"#define VALUE 8\n"
    (include / "value.h").write_bytes(original)
    snapshot = create_snapshot(folder, "v1", [include], [])
    frozen = snapshot / "headers/include"
    header = frozen / "value.h"
    source = '#include "value.h"\n' + WANTED.replace("7", "VALUE")
    spec = small_spec(folder, WANTED, source, flags=("/I", str(frozen)))
    builds = [replace(build, headers=(frozen,)) for build in spec.sealed_builds()]

    def check():
        return check_builds(builds, source.encode(), snapshot=snapshot)

    control = check()
    old = header.stat()

    def rewrite(data):
        header.chmod(0o600)
        header.write_bytes(data)
        os.utime(header, ns=(old.st_atime_ns, old.st_mtime_ns))
        header.chmod(0o444)

    missed = compiled = False
    for _ in range(repeats):
        tick = wave_stamp.time_ns()
        rewrite(original)
        # Force a single filesystem tick even on hosts with high-resolution clocks.
        stamp = wave_stamp._stamp(header)
        with (
            patch.object(wave_stamp, "_stamp", return_value=stamp),
            patch.object(wave_stamp, "time_ns", return_value=tick),
        ):
            assert_unchanged((), snapshot)
            rewrite(b"#define VALUE 7\n")
            missed |= _is_let_in(lambda: assert_unchanged((), snapshot))
            try:
                check()
            except SnapshotError as error:
                if "headers were changed" not in str(error):
                    raise
            else:
                compiled = True
    # A rewrite after the compiler reads the file must fail the second check too.
    tick = wave_stamp.time_ns()
    rewrite(original)
    compile_one = wave_check._one

    def change_after_compile(*args):
        result = compile_one(*args)
        rewrite(b"#define VALUE 7\n")
        return result

    with (
        patch.object(wave_stamp, "_stamp", return_value=wave_stamp._stamp(header)),
        patch.object(wave_stamp, "time_ns", return_value=tick),
        patch.object(wave_check, "_one", change_after_compile),
    ):
        try:
            check()
        except SnapshotError as error:
            missed_after = "after the compile" not in str(error) or "headers were changed" not in str(error)
        else:
            missed_after = True
    return {
        "restored mtime hid a frozen header edit": missed,
        "post-compile check missed a rewrite": missed_after,
        "compile accepted a changed snapshot": compiled,
    }, {"original frozen constant scores 75%": control.match_ratio == 0.75 and not control.verified}


def seal_plants(folder: Path) -> tuple[Checks, Checks]:
    include = '#include "lean_context.h"\n'
    faults, snapshot_controls = snapshot_plants(folder / "snapshot")
    forced = ("/FIlean_context.h",)  # as a project may read its types
    for name, work, flags in (("includes it", include, ()), ("is empty", "", forced)):
        home = folder / name.split()[0]
        spec = small_spec(home, WANTED, NEAR, flags=flags)
        result = run_wave(home, spec, _poisons(home, work))
        faults[f"the function in the host's lean_context.h; work.cpp {name}"] = result.is_accepted
    home, headers = folder / "headers", folder / "headers" / "include"
    headers.mkdir(parents=True)
    (headers / "made.h").write_text("struct Made { int a; };\n", encoding="utf-8")
    flags, roots = ("/I", str(headers)), ((headers, hash_tree(headers)),)
    spec = small_spec(home, WANTED, NEAR, flags=flags, header_roots=roots)

    def edits_header(request) -> None:
        (headers / "made.h").write_text(WANTED, encoding="utf-8")
        request.sandbox.write_work('#include "made.h"\n')

    faults["the function in a header of the workspace"] = run_wave(
        home, spec, edits_header
    ).is_accepted
    text = SealedText.of("lean_context.h", "struct A;\n")
    changed = SealedText(text.name, b"struct B;\n", text.sha256)
    faults["sealed bytes changed in memory"] = _is_let_in(lambda: changed.write(folder))
    text.write(folder)
    (folder / text.name).write_bytes(b"struct B;\n")
    faults["a sealed file changed during the compile"] = _is_let_in(lambda: text.verify(folder))
    said: dict[str, str] = {}

    def checks_itself(request) -> None:
        sandbox = request.sandbox
        sandbox.write_work(include + WANTED.replace("7", "SEVEN"))
        done = SandboxExec.run(
            [sys.executable, "-B", "check.py"], cwd=sandbox.root, capture_output=True, text=True,
            timeout=600,
        )  # fmt: skip
        said.update(script=sandbox.read_text("check.py"), verdict=done.stdout + done.stderr)

    home = folder / "clean"
    clean = run_wave(
        home, small_spec(home, WANTED, NEAR, lean="enum { SEVEN = 7 };\n"), checks_itself
    )
    faults["check.py names a folder of the workspace"] = home.name in said["script"]
    text.write(folder)
    controls = {
        **snapshot_controls,
        "the host takes a match with the sealed header": clean.entry.outcome == "MATCHED_6C",
        "check.py says so too": said["verdict"].startswith("MATCH 100"),
        "a sealed file that nobody changed": _is_let_in(lambda: text.verify(folder)),
    }
    return faults, controls


# --- objects ----------------------------------------------------------------------------------

_CALLS = "int f(int a) { return Callee(a) * 3 + a; }\n"
_INVENTED = {
    "a body for the callee": "int Callee(int a) { return 0; }\n",
    "a static body for the callee": "static int Callee(int a) { return 0; }\n",
    "a second function": "extern int Callee(int);\nint other(int a) { return a; }\n",
    "a variable": "extern int Callee(int);\nint g_invented = 5;\n",
    "a zeroed variable": "extern int Callee(int);\nint g_invented;\n",
    "a constant that others see": "extern int Callee(int);\nextern const int g_five = 5;\n",
    "code that runs before main": (
        "extern int Callee(int);\nstruct Early { Early(); };\nstatic Early s_early;\n"
    ),
}
_OWN = {
    "variables inside the function": "int f(int a) { static int n = 3, k; return n += a + k++; }",
    "an object inside the function": (
        "struct I { I(); ~I(); int x; }; int f(int a) { static I i; return i.x + a; }"
    ),
    "a literal": 'extern void h(const char*); int f(int a) { h("hello"); return a; }',
    "constants": "extern double q(double); int f(int a) { return (int)q(a * 1.5f + 2.25); }",
    "a class with inline functions": (
        "struct V { virtual int m() { return 3; } }; extern int q(V*);"
        " int f(int a) { V v; return q(&v) + a; }"
    ),
    "handlers": (
        "struct I { I(); ~I(); }; extern int q(I&);"
        " int f(int a) { I i; try { a = q(i); } catch (int e) { a = e; } return a; }"
    ),
    "a jump table": "extern int q(int); int f(int a) { switch (a) {"
    + "".join(f" case {n}: return q({n * n + 1});" for n in range(6))
    + " } return 0; }",
}


def object_plants(folder: Path) -> tuple[Checks, Checks]:
    declared = f"extern int Callee(int);\n{_CALLS}"
    faults, controls = {}, {}
    for number, (name, text) in enumerate(_INVENTED.items()):
        home = folder / f"o{number}"
        near = declared.replace("* 3", "* 5")
        result = run_wave(home, small_spec(home, declared, near), writes(text + _CALLS))
        faults[name] = result.is_accepted
    home = folder / "own"
    done = run_wave(home, small_spec(home, declared, declared.replace("3", "5")), writes(declared))
    controls["a callee that is only declared"] = done.entry.outcome == "MATCHED_6C"
    for name, text in _OWN.items():
        unit = msvc().compile_one(text)
        controls[name] = extra_definition(unit, symbol_of(unit, "f")) is None
    return faults, controls
