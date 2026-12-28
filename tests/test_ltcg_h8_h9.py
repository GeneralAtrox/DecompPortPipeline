"""Synthetic /GL checks. Run just the injections with python -m tests.test_ltcg_h8_h9 --plant."""
from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from compilers.msvc.ltcg_reduced import ReducedImage, link_command, link_reduced
from compilers.registry import load_registry
from compilers.x360.drivers import find_compiler, staged
from core.cleanroom import CleanRoomViolation
from core.run_scope import plant_run
from core.worker.sandbox_exec import SandboxExec
from core.wave.project import compile_flags
from formats.base import FormatError
from formats.coff_object import parse_coff_object
from matching.win32.ltcg_caveats import check_reduced, compare_callees
from matching.win32.ltcg_signatures import signature_scan, signatures_match
from matching.win32.thunk_triggers import thunk_body, thunk_trigger
from matching.variant_compile import CompilerBackend
from symbols.global_consensus import Reference, entry_first, global_consensus
from tests.binary_fixtures import COFF_TEXT, Sec, Sym, coff_object, pe_file

X86, PPC = "x86_32", "ppc_xenon_be"
GRAPH = {"_root": ["b", "a"], "a": ["b"], "b": ["a", "c"], "c": [], "dead": []}
OBJECTS = {k: Path(k + ".obj") for k in GRAPH} | {"b": Path("a.obj")}
LINK = Path("link.exe")


def test_entry_first_and_closed_neighborhood():
    assert entry_first(GRAPH, "_root") == ("_root", "a", "b", "c")
    assert entry_first(GRAPH, "b") == ("b", "a", "c")
    assert entry_first({"z": ["a"], "a": ["z", "b"], "b": []}, "z") == ("z", "a", "b")
    chain = {str(i): [str(i + 1)] for i in range(2500)}
    assert entry_first(chain | {"2500": []}, "0") == tuple(map(str, range(2501)))
    args = link_command(LINK, "_root", GRAPH, OBJECTS)
    assert [Path(x).name for x in args if x.endswith(".obj")] == ["_root.obj", "a.obj", "c.obj"]
    assert {"/LTCG", "/OPT:REF", "/OPT:NOICF", "/INCLUDE:_root", "/MACHINE:X86"} <= set(args)
    assert "/OPT:NOREF" not in args


@pytest.mark.plant
@pytest.mark.parametrize("bad", ["/OPT:NOREF", "-opt:noref", "/OPT:REF,NOREF", "/OPT:ICF",
                                 "/include:dead", "@args.rsp", "/LTCG:OFF"])
def test_h8_no_ballast_or_override(bad):
    with pytest.raises(ValueError, match="flag"):
        link_command(LINK, "_root", GRAPH, OBJECTS, flags=[bad])


@pytest.mark.plant
@pytest.mark.parametrize("graph, objects", [
    (GRAPH | {"a": ["unknown"]}, OBJECTS),
    (GRAPH, {"_root": Path("one.obj")}),
    (GRAPH, OBJECTS | {"a": Path("target.dll")}),
])
def test_h8_no_unresolved_input(graph, objects):
    with pytest.raises(ValueError):
        link_command(LINK, "_root", graph, objects)


@pytest.mark.plant
def test_h8_marker_refused(work):
    (work / "CLEANROOM.md").touch()
    with pytest.raises(CleanRoomViolation):
        link_command(LINK, "_root", GRAPH, OBJECTS | {"c": work / "c.obj"})


@pytest.mark.plant
@pytest.mark.parametrize("exit_code", [0, 1])
def test_h8_cannot_reuse_stale_outputs(monkeypatch, exit_code):
    def fake(command, *, cwd, env, stdout, stderr, timeout):
        assert "LINK" not in env and "_LINK_" not in env
        assert timeout > 0 and "/OPT:REF" in command
        if exit_code:
            (cwd / "reduced.dll").write_bytes(b"partial")
            (cwd / "reduced.map").touch()
        stdout.write(b"synthetic link")
        return argparse.Namespace(returncode=exit_code)

    monkeypatch.setenv("LINK", "/OPT:NOREF")
    monkeypatch.setattr(SandboxExec, "run", fake)
    with pytest.raises(RuntimeError, match="synthetic link"):
        link_reduced(LINK, "_root", GRAPH, OBJECTS)


def test_live_xenon_link():
    compiler, reason = find_compiler("x360_1600_11886")
    if not compiler:
        pytest.skip(reason)
    with staged(compiler) as stage:
        sources = {
            "root": 'extern "C" int helper(int); extern "C" int root(int n) { return helper(n)+1; }',
            "helper": 'extern "C" __declspec(noinline) int helper(int n) { return n+7; }',
        }
        objects = {}
        for name, text in sources.items():
            artifact = stage.compile(text, ("/GL", "/O2", "/Gy"), unit=name)
            assert artifact.is_ltcg
            objects[name] = stage.folder / (name + ".obj")
        out = link_reduced(compiler.folder / LINK, "root", {"root": ["helper"], "helper": []},
                           objects, arch=PPC)
        assert out.image[:2] == b"MZ" and "/MACHINE:PPCBE" in out.command
        assert "root.obj" in out.map_text and "helper.obj" in out.map_text
        code = out.bodies({"helper": 8})["helper"]
        assert signature_scan(code, PPC) == (("r3",), 0)
        assert code == bytes.fromhex("38630007 4e800020")


def reduced_fixture():
    data = pe_file([Sec(".text", bytes.fromhex("89c8 c3 90 31c0 c3"), COFF_TEXT, va=0x401000)])
    listing = """Publics by Value
 0001:00000000 00000007H .text CODE
 0001:00000000 _root 00401000 f root.obj
 0001:00000004 _leaf 00401004 f leaf.obj
"""
    return ReducedImage(data, listing, (), "")


@pytest.mark.plant
def test_h8_entry_refusal_and_callee_warning_are_independent():
    link = reduced_fixture()
    sizes = {"_root": 3, "_leaf": 3}
    original = {"_root": bytes.fromhex("89d0 c3"), "_leaf": bytes.fromhex("33c0 c3")}
    result = check_reduced(link, original, sizes, "_root", ["_leaf"])
    assert not result.signature_agrees
    assert [c.symbol for c in result.caveats] == ["_leaf"]
    control = check_reduced(link, link.bodies(sizes), sizes, "_root", ["_leaf"])
    assert control.signature_agrees and not control.caveats


@pytest.mark.plant
@pytest.mark.parametrize("size", [0, 5])
def test_h8_no_empty_or_cross_function_extent(size):
    with pytest.raises(FormatError, match="extent"):
        reduced_fixture().bodies({"_root": size})


@pytest.mark.plant
@pytest.mark.parametrize("replacement, start", [(b"azc", 1), (b"ab", 2), (b"abcd", 3), (b"", None)])
def test_h8_callee_drift(replacement, start):
    full = {"keep": b"abc", "edited": b"x", "same": b"y"}
    fast = full | {"keep": replacement, "edited": b"z"}
    issue, = compare_callees(full, fast, ["same", "keep", "keep"])
    assert (issue.symbol, issue.severity, issue.first_difference) == ("keep", "CAVEAT", start)
    assert (issue.reference_size, issue.reduced_size) == (3, len(replacement))


@pytest.mark.plant
def test_h8_missing_callees():
    issues = compare_callees({"a": b"a"}, {"b": b"b"}, ["a", "b", "c"])
    assert [c.reason for c in issues] == ["missing reduced body", "missing reference body",
                                          "missing both body"]


def test_entry_controls():
    assert signature_scan(bytes.fromhex("8bff c3")) == ((), 0)
    assert signature_scan(bytes.fromhex("8bff 8bc7 c3")) == (("edi",), 0)
    assert signature_scan(bytes.fromhex("55 8bec 53 31c0 8b4108 5b 5d c20800")) == (("ecx",), 8)
    assert signature_scan(bytes.fromhex("b001 89c1 c3")) == (("eax",), 0)
    assert signature_scan(bytes.fromhex("b001 88c1 c3")) == ((), 0)
    assert signature_scan(bytes.fromhex("01d1 c3")) == (("ecx", "edx"), 0)
    assert signature_scan(bytes.fromhex("7401 c3 c3")) == ((), 0)
    assert signature_scan(bytes.fromhex("e800000000 89d8 c3")) == ((), 0)
    assert signature_scan(bytes.fromhex("7d8802a6 9181fff8 9421ffe0 7c642a14 4e800020"), PPC) == (
        ("r4", "r5"), 0)
    assert signature_scan(bytes.fromhex("38600001 7c632214 4e800020"), PPC) == (("r4",), 0)
    assert signatures_match(bytes.fromhex("8bc1 c3"), bytes.fromhex("8bd1 c3"))


@pytest.mark.plant
@pytest.mark.parametrize("arch, original, altered", [
    (X86, "01d1 c3", "01ca c3"),
    (X86, "89c8 c3", "89d0 c3"),
    (X86, "c20400", "c20800"),
    (X86, "c3", "c20400"),
    (X86, "31c0 c3", "30c0 89c1 c3"),
    (PPC, "7c642a14 4e800020", "7c652214 4e800020"),
    (PPC, "80640004 4e800020", "80650004 4e800020"),
    (PPC, "7c631a78 4e800020", "7c632a78 4e800020"),
])
def test_h8_wrong_signature(arch, original, altered):
    left, right = bytes.fromhex(original), bytes.fromhex(altered)
    assert signature_scan(left, arch) != signature_scan(right, arch)
    assert not signatures_match(left, right, arch)


@pytest.mark.plant
@pytest.mark.parametrize("arch, raw", [
    (X86, ""), (X86, "c204"), (X86, "90"), (X86, "7401 c3 c20400"),
    (X86, "e202 c3 90 c20400"), (X86, "0f0b c3"),
    (X86, "ebff c3"), (X86, "ffe0 c3"), (PPC, "4e8000"), (PPC, "38600001"),
    (PPC, "4e800420 4e800020"), ("unknown", "c3"),
])
def test_h8_unproven_cleanup(arch, raw):
    code = bytes.fromhex(raw)
    assert not signatures_match(code, code, arch)


def test_consensus_counts_functions():
    ref = Reference("one", "obj", 0x108, 8)
    result = global_consensus([ref, ref, Reference("two", "obj", 0x104, 4),
                               Reference("one", "next", 0x109, 0)])
    assert result.votes["obj", 0x100] == ("one", "two")
    assert result.bases == {"obj": 0x100}
    assert not result.over_merged and not result.over_split


@pytest.mark.plant
def test_h9_contradiction_beats_majority():
    refs = [Reference(n, "obj", 0x108, 8) for n in ("a", "b", "c")]
    result = global_consensus([*refs, Reference("d", "obj", 0x118, 8)])
    assert result.over_merged == {"obj": (0x100, 0x110)} and not result.bases


@pytest.mark.plant
@pytest.mark.parametrize("other", [0x100, 0x104, 0x108])
def test_h9_split_across_matched_functions(other):
    result = global_consensus([Reference("a", "one", 0x108, 8), Reference("b", "two", other, 0)])
    assert result.over_split == {other: ("one", "two")} and not result.bases


@pytest.mark.plant
@pytest.mark.parametrize("address, offset", [(0, 1), (1 << 32, 0), (32, -1)])
def test_h9_invalid_address(address, offset):
    with pytest.raises(ValueError):
        global_consensus([Reference("a", "x", address, offset)])


@pytest.mark.plant
@pytest.mark.parametrize("kind, kwargs", [("??_7", {}), ("??_9", {"slot": -1}),
                                          ("??_G", {"slot": 1}), ("??_E", {"name": "A;"}),
                                          ("??_G", {"base": "Probe"})])
def test_h9_bad_trigger(kind, kwargs):
    with pytest.raises(ValueError):
        thunk_trigger(kind, **kwargs)


@pytest.mark.plant
def test_h9_weak_vector_alias_is_no_body():
    scalar, vector = "??_GProbe@@UAEPAXI@Z", "??_EProbe@@UAEPAXI@Z"
    unit = parse_coff_object(coff_object([Sec(".text", b"\xc3", COFF_TEXT)],
                                        [Sym(scalar, 1, is_function=True), Sym(vector, 0, weak_default=0)]))
    assert thunk_body(unit, "??_G").raw_bytes == b"\xc3"
    with pytest.raises(ValueError, match="got 0"):
        thunk_body(unit, "??_E")


@pytest.mark.parametrize("kind", ["??_G", "??_E", "??_9"])
def test_vc71_native_thunks(kind):
    source = thunk_trigger(kind, base="Parent", slot=2 if kind == "??_9" else 0)
    assert "asm" not in source and kind not in source and "struct Probe : Parent" in source
    resolved = load_registry().resolve("msvc7.1")
    if not resolved.toolchain:
        pytest.skip("VC 7.1 unavailable")
    backend = CompilerBackend(resolved.toolchain, compile_flags(("/O2", "/Gy", "/GR-"), "msvc"))
    code = thunk_body(backend.compile_one(source), kind).raw_bytes
    if kind == "??_9":
        assert code == bytes.fromhex("8b01 ff6008")
    else:
        assert code.endswith(bytes.fromhex("c20400"))
        assert code == thunk_body(backend.compile_one(thunk_trigger(kind)), kind).raw_bytes


@pytest.mark.plant
def test_global_width_and_loop_end():
    def pair(name, offset, width, base=0x100):
        return [Reference(f, name, base + offset, offset, width) for f in ("a", "b")]

    first = pair("first", 4, 4)
    overlap = global_consensus(first + pair("second", 0, 1, 0x106))
    assert not overlap.bases and overlap.over_split == {0x106: ("first", "second")}
    adjacent = global_consensus(first + pair("first", 8, 0) + pair("second", 0, 1, 0x108))
    assert not adjacent.over_split and adjacent.bases == {"first": 0x100, "second": 0x108}


@pytest.mark.plant
def test_global_overlay_votes_are_independent():
    east = Reference("one", "obj", 100, 0, part="east")
    west = Reference("two", "obj", 100, 0, part="west")
    assert not global_consensus([east, east, west]).bases
    both = global_consensus([east, west, Reference("three", "obj", 100, 0, part="east"),
                             Reference("four", "obj", 100, 0, part="west")])
    assert not both.over_split and both.bases == {("east", "obj"): 100, ("west", "obj"): 100}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--plant", action="store_true", required=True)
    parser.parse_args()
    with plant_run():
        raise SystemExit(pytest.main([__file__, "-q", "-m", "plant"]))
