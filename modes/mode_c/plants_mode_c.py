"""Planted faults for Mode C: candidates that behave otherwise, and vectors that would not show it."""
from __future__ import annotations

import struct
from dataclasses import replace
from pathlib import Path

from core.broker_zword import ZWORD_DEFAULT
from core.stamp import short_temp_dir
from formats import ObjectUnit, load_object
from formats.base import FormatError
from matching.doctor.doctor_fixtures import ppc_compiler
from matching.multi_ver import CompileError
from modes.mode_c.callable import CallableOracleBackend
from modes.mode_c.mutants import EquivalentTag
from modes.mode_c.oracle import CandidateError, OracleReport, judge_mode_c
from modes.mode_c.ppc import PpcFunction, PpcOracleBackend
from modes.mode_c.vectors import DEV_SEED, SET_SIZE, Parameter, Vector, VectorError, difference, make_vectors
from modes.mode_c.zword import VISUAL_STUDIO, Callee, Code, ZwordEmulateBackend, _Layout, visual_cpp
from symbols.function_starts import flat_image
from symbols.plant_report import PlantReport, judge_plants

_PARAMETERS = (Parameter("buffer", size=32), Parameter("int", low=0, high=8), Parameter("int"))
_CALLEES = ("Helper", "Other")
_GOOD = """
def work(m, p, n, k):
    s = 0
    i = 0
    while i < n:
        s = (s + (m.read(p, i * 4) ^ k)) & 0xFFFFFFFF
        m.write(p, i * 4, s)
        i += 1
    if s & 1:
        s = m.call("Helper", s, k)
        m.call("Other", k)
        m.state["last"] = s
    return s
"""
_OTHERWISE_WRITTEN = """
def work(m, p, n, k):
    total = 0
    for at in range(n):
        total = (total + (k ^ m.read(p, 4 * at))) & 0xFFFFFFFF
        m.write(p, 4 * at, total)
    if total & 1:
        total = m.call("Helper", total, k)
        m.call("Other", k)
        m.state["last"] = total
    return total
"""
_RARE = _GOOD.replace("    return s", '    if k == 0x12345678:\n        s = m.call("Other", 5)\n    return s')
_UNREACHED = _GOOD.replace(
    "    return s", "".join(f"    if k == {0x12345678 + at}:\n        s += {at}\n" for at in range(4)) + "    return s"
)  # fmt: skip
_ONLY_LOOKS_USEFUL = _GOOD.replace("    return s", "    if s > 5:\n        s = max(s, 5)\n    return s")


def _judge(
    source: str, original: str = _GOOD, vectors: tuple[Vector, ...] | None = None, **settings: object
) -> OracleReport:
    backend = CallableOracleBackend(original, "work", _PARAMETERS, _CALLEES, vectors=vectors)
    return judge_mode_c(backend, source, **settings)


def _changed(old: str, new: str) -> bool:
    """Whether the function is accepted with one part of it changed."""
    if old not in _GOOD:
        raise AssertionError(f"the function has no {old!r}")
    return _judge(_GOOD.replace(old, new)).accepted


def _same_seeds() -> bool:
    try:
        make_vectors(_PARAMETERS, _CALLEES, hidden_seed=DEV_SEED)
    except VectorError:
        return False
    return True


def run_oracle_plants() -> PlantReport:
    vectors = make_vectors(_PARAMETERS, _CALLEES)
    dev, hidden = vectors[:SET_SIZE], vectors[SET_SIZE:]
    shared = (*dev, replace(hidden[0], arguments=dev[0].arguments, results=dev[0].results), *hidden[1:])
    only_hidden = _GOOD.replace("    s = 0\n", f"    s = 0\n    if k == {hidden[5].arguments[2]}:\n        return 7\n", 1)
    by_hidden = _judge(only_hidden)
    untagged = _judge(_ONLY_LOOKS_USEFUL)
    survivors = [name for name, how in untagged.mutants if how == "survived"]
    killed = next(name for name, how in untagged.mutants if how == "killed")
    tags = [EquivalentTag(name, "max(s, 5) is s when s is above 5", "reviewer") for name in survivors]
    no_reason = [replace(tag, reason="") for tag in tags]
    wrong_tag = [*tags, EquivalentTag(killed, "it is the same", "reviewer")]
    no_junk = CallableOracleBackend(_GOOD, "work", _PARAMETERS, _CALLEES)
    no_junk.fills = ("zero",)
    reads_junk = ("    s = 0\n", "    u = m.frame(16)\n    s = m.read(u, 4)\n")
    faults = {
        "hidden vector that is a dev vector": _judge(_GOOD, vectors=shared).accepted,
        "one seed for both sets": _same_seeds(),
        "too few vectors": _judge(_GOOD, vectors=vectors[:-1]).accepted,
        "difference on a hidden vector only": by_hidden.accepted,
        "hidden failure shown to the worker": bool(by_hidden.agent_view()["dev_failing"]),
        "blocks below 90%": _judge(_UNREACHED, _UNREACHED).accepted,
        "wrong version that would pass": _judge(_RARE, _RARE).accepted,
        "read of memory that nobody wrote": _changed(*reads_junk),
        "original that reads such memory": _judge(*[_GOOD.replace(*reads_junk)] * 2).accepted,
        "oracle without the junk run": judge_mode_c(no_junk, _GOOD).accepted,
        "wrong result": _changed("    return s", "    return s ^ 1"),
        "write left out": _changed("        m.write(p, i * 4, s)\n", ""),
        "call with other arguments": _changed('"Helper", s, k', '"Helper", k, s'),
        "call left out": _changed('        m.call("Other", k)\n', ""),
        "calls in another order": _changed(
            's = m.call("Helper", s, k)\n        m.call("Other", k)',
            'm.call("Other", k)\n        s = m.call("Helper", s, k)',
        ),
        "other state": _changed('m.state["last"] = s', 'm.state["last"] = k'),
        "loop without an end": _changed("        i += 1\n", "        i += 0\n"),
        "same mutant without a tag": untagged.accepted,
        "tag without a reason": _judge(_ONLY_LOOKS_USEFUL, equivalents=no_reason).accepted,
        "tag on a mutant that differs": _judge(_ONLY_LOOKS_USEFUL, equivalents=wrong_tag).accepted,
    }
    controls = {
        "the function itself": _judge(_GOOD).accepted,
        "the function written otherwise": _judge(_OTHERWISE_WRITTEN).accepted,
        "same mutants tagged with a reason": _judge(_ONLY_LOOKS_USEFUL, equivalents=tags).accepted,
        "two draws give the same verdict": _judge(_GOOD, seed=7) == _judge(_GOOD, seed=7),
    }
    oracle = judge_plants(faults, controls)
    if not ZWORD_DEFAULT.is_file():
        return oracle
    from modes.mode_c.plants_mode_c_x86_mips import run_plants

    scalar = run_plants()
    return PlantReport(oracle.planted + scalar.planted, oracle.survived + scalar.survived,
                       oracle.controls + scalar.controls, oracle.refused_controls + scalar.refused_controls)


_C_SOURCE = """extern int helper(int a, int b);
int work(int *p, int k)
{
    int s = p[0] ^ k;
    p[1] = s;
    if (s & 1)
        s = helper(s, k);
    return s;
}
"""


def find_visual_cpp() -> Path | None:
    """The newest x64 compiler of Visual Studio on this machine."""
    pattern = "*/*/VC/Tools/MSVC/*/bin/Hostx64/x64/cl.exe"
    return max(VISUAL_STUDIO.glob(pattern), key=lambda path: path.parents[3].name, default=None)


def run_zword_abi_plants(compiler: Path) -> PlantReport:
    """Compare real x64 COFF slices and replay scalar and vector forms of a Zword return."""
    with short_temp_dir("modes plants zword returns") as home:
        compile_one = visual_cpp(compiler, ("/Z7", "/O2", "/GS-"))
        source = "float work(void) { return 1.0f; }\n"
        debug, mutant = "\n\n" + source, source.replace("1.0f", "2.0f")
        path = compile_one(source, home)
        code = Code(path, "work", 0x10001000, load_object(path).slice_symbol("work").raw_bytes)
        backend = ZwordEmulateBackend(code, "work", (), compile_one, home / "obj", returns="float")
        vectors = [Vector("dev", 0, ())]
        good, bad = (backend.candidate(text, vectors, "zero")[0] for text in (source, mutant))
        faults = {
            "x64 constant mutant identical": backend.identity(source) == backend.identity(mutant),
            "x64 FP mutant missed": not (difference(good, bad) or "").startswith("returned "),
        }
        controls = {
            "x64 FP constants": (good.returned, bad.returned) == (0x3F800000, 0x40000000),
            "debug-only mutant": backend.identity(source) == backend.identity(debug)
            and backend._object(source).read_bytes()[8:] != backend._object(debug).read_bytes()[8:],
        }

        def trace(registers):
            answer = {
                "status": "complete", "stop": {"reason": "returned"}, "instructions": 1,
                "entry": {"arguments": []}, "calls": {"truncated": False, "rows": []},
                "memory_written": {"next_offset": None, "ranges": []}, "trace": [{"at": "0x10"}],
                "return": registers,
            }
            return backend._trace(lambda: answer, {}, _Layout(16, {16: 16}))

        for arch, name, kind in (("x86_64", "xmm0", "float"), ("aarch64", "d0", "double"),
                                 ("aarch64", "s0", "float"), ("aarch64", "v0_low64", "double")):
            backend.arch, backend.returns = arch, kind
            integer = "rax" if arch == "x86_64" else "x0"
            one, two = (trace({integer: "0", name: hex(value)}) for value in (1, 2))
            faults[f"changed {name} missed"] = not (difference(one, two) or "").startswith("returned ")
            faults[f"missing {name} accepted"] = not trace({integer: "0"}).fault
            controls[f"only {integer} changed with {name}"] = (
                one.returned == 1 and difference(one, trace({integer: "5", name: "1"})) is None
            )
        return judge_plants(faults, controls)


def run_zword_plants(compiler: Path) -> PlantReport:
    """The same gate on machine code: an x64 object that Zword works out, and is never run."""
    with short_temp_dir("modes plants zword") as folder:
        home = Path(folder) / "z"
        (home / "original").mkdir(parents=True)
        path = visual_cpp(compiler)(_C_SOURCE, home / "original")
        code = Code(path, "work", 0x10001000, load_object(path).slice_symbol("work").raw_bytes)
        backend = ZwordEmulateBackend(
            code, "work", (Parameter("buffer", size=16), Parameter("int")),
            visual_cpp(compiler, ("/O1", "/GS-")), home / "candidates", (Callee("helper", "helper", 2),),
        )  # fmt: skip

        def accepted(old: str = "", new: str = "") -> bool:
            return judge_mode_c(backend, _C_SOURCE.replace(old, new) if old else _C_SOURCE, max_mutants=4).accepted

        junk = "int u[4]; int s = ((volatile int *)u)[1] * 0 + (p[0] ^ k) + ((volatile int *)u)[2];"
        faults = {
            "wrong operator": accepted("p[0] ^ k", "p[0] | k"),
            "write at another place": accepted("p[1] = s", "p[2] = s"),
            "call with other arguments": accepted("helper(s, k)", "helper(k, s)"),
            "read of memory that nobody wrote": accepted("int s = p[0] ^ k;", junk),
        }
        return judge_plants(faults, {"the function at another optimisation level": accepted()})


_PPC_VA, _PPC_HELPER = 0x80003100, 0x80005000
_PPC_SOURCE = """extern "C" int helper(int a, int b);
extern "C" int work(int *p, int k)
{
    int i, s = 0;
    for (i = 0; i < 4; i++)
        s += p[i] ^ k;
    p[1] = s;
    if (s & 1)
        s = helper(s, k);
    return s;
}
"""


def run_ppc_plants() -> PlantReport:
    """The same gate on PowerPC code that CodeWarrior made. It is worked out, and is never run."""
    compiler, _ = ppc_compiler()

    def compiled(source: str) -> ObjectUnit:
        try:
            return compiler.compile_one(source)
        except (CompileError, FormatError) as error:
            raise CandidateError(str(error)) from error

    record = compiled(_PPC_SOURCE).slice_symbol("work")
    code = bytearray(record.raw_bytes)
    for reloc in record.relocs:  # as the linker would
        word = struct.unpack_from(">I", code, reloc.offset)[0]
        distance = _PPC_HELPER - (_PPC_VA + reloc.offset)
        struct.pack_into(">I", code, reloc.offset, word | distance & 0x03FFFFFC)
    image = flat_image(bytes(code), _PPC_VA, record.arch, "plants")
    original = PpcFunction(image, _PPC_VA, len(code), {"helper": _PPC_HELPER})

    def accepted(old: str = "", new: str = "", is_known: bool = True) -> bool:
        if old not in _PPC_SOURCE:
            raise AssertionError(f"the function has no {old!r}")
        backend = PpcOracleBackend(
            original, "work", (Parameter("buffer", size=16), Parameter("int")), compiled,
            {"helper": 2} if is_known else {},
        )  # fmt: skip
        source = _PPC_SOURCE.replace(old, new) if old else _PPC_SOURCE
        return judge_mode_c(backend, source, max_mutants=6).accepted

    faults = {
        "wrong operator": accepted("p[i] ^ k", "p[i] | k"),
        "write at another place": accepted("p[1] = s", "p[2] = s"),
        "write left out": accepted("    p[1] = s;\n", ""),
        "call with other arguments": accepted("helper(s, k)", "helper(k, s)"),
        "one loop too few": accepted("i < 4", "i < 3"),
        "read outside the buffer": accepted("p[1] = s", "p[1] = s + p[0x100000]"),
        "loop without an end": accepted("i++", "i += 0"),
        "read of memory that nobody wrote": accepted("s = 0;", "u[4], s = ((volatile int *)u)[2];"),
        "instruction that the model does not know": accepted("return s;", "return (int)((float)s * 0.5f);"),
        "callee that was not described": accepted(is_known=False),
    }  # fmt: skip
    otherwise = """int s = 0, *at = p + 4;
    while (at-- != p)
        s += k ^ *at;
"""
    loop = _PPC_SOURCE[_PPC_SOURCE.index("int i, s") : _PPC_SOURCE.index("    p[1] = s")]
    controls = {"the function itself": accepted(), "the function written otherwise": accepted(loop, otherwise)}
    return judge_plants(faults, controls)
