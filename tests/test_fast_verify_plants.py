"""The fast verifier: every planted fault is rejected, and real matches are accepted in time."""
from __future__ import annotations

import base64
import dataclasses
import json
import random
import statistics
import struct
from pathlib import Path

import pytest

import dp
from arch import get_adapter
from core.schema import SliceRecord
from core.wave_check import describe
from formats import FormatError, load_binary, load_object
from matching import plants
from matching.alignment import MAX_LINES
from matching.broker_plants import shifted_pair
from matching.fast_verify import LinkedTarget, verify_object_against_target, verify_slice
from matching.plants import ppc_sample, x86_sample
from tests.binary_fixtures import dol_file
from tests.test_formats_and_arch import coff_unit, load, needs, ppc_unit, words

BW1 = Path("D:/bw1-decomp/build/BW1W120")
SKIES = Path("C:/Projects/Phangrade/Integrations/GameCube/SkiesOfArcadia")
MWCC = SKIES / "Legacy/BuildWork/pipeline-gated-check-20261020/step0/build/new"
ULP = 0x3F800001


def replaced(record: SliceRecord, index: int, **changes) -> SliceRecord:
    """The record with one relocation changed."""
    relocs = list(record.relocs)
    relocs[index] = dataclasses.replace(relocs[index], **changes)
    return dataclasses.replace(record, relocs=tuple(relocs))


# --- the built-in self-test -------------------------------------------------------------------


@pytest.mark.plant
def test_plant_every_gate_rejects_its_faults(capsys):
    assert dp.main(["verify", "--plant", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    rows = {(row["gate"], row["arch"]): row for row in result["gates"]}
    assert set(rows) == {(g, a) for g in range(1, 6) for a in ("x86_32", "ppc_32_be")}
    assert all(row["planted"] == row["rejected"] > 0 for row in rows.values())
    assert not result["survived"] and not result["correct_answers_refused"]


@pytest.mark.plant
@pytest.mark.parametrize("answer", ["accept everything", "reject everything"])
def test_plant_broken_verifier_fails_the_self_test(monkeypatch, capsys, answer):
    good, bad = x86_sample(), x86_sample(callee="_other")
    fixed = verify_slice(good, good if answer == "accept everything" else bad)
    monkeypatch.setattr(plants, "verify_slice", lambda *_: fixed)
    assert dp.main(["verify", "--plant"]) == 1
    assert "FAIL" in capsys.readouterr().out


# --- the same faults in real file formats -----------------------------------------------------


@pytest.mark.plant
@pytest.mark.parametrize(
    ("builder", "symbol", "change", "text"),
    [
        (coff_unit, "_f", {"real": struct.pack("<I", ULP)}, "constant differs"),
        (coff_unit, "_f", {"entry": 6}, "refers to _f+0x9, target has _f+0x3"),
        (coff_unit, "_f", {"callee": "_other"}, "wrong symbol: refers to _other"),
        (ppc_unit, "f", {"real": ULP}, "constant differs"),
        (ppc_unit, "f", {"case": 16}, "refers to f+0x10, target has f+0xc"),
    ],
)
def test_plant_fault_in_an_object_file(work, builder, symbol, change, text):
    target = load(work, builder())
    assert verify_object_against_target(target, load(work, builder()), symbol).verified
    report = verify_object_against_target(target, load(work, builder(**change)), symbol)
    assert report.exact_bytes and not report.verified and report.match_ratio < 1
    assert any(text in message for message in report.reloc_mismatches)


VA = 0x80003100
F_SIZE, DATA_VA = 24, VA + 52 + 0x20


def linked_ppc(
    work, frame=0x30, register=2, base=DATA_VA + 0x10, high=0x8000, callee=28, real=0x3F800000,
    case=12,
):  # fmt: skip
    """`ppc_unit` linked into a .dol, with the start-up code that sets r2 and r13."""
    r2 = r13 = base
    table = DATA_VA + 4
    code = words(
        *(0x94210000 | -frame & 0xFFFF, 0xC0200000 | register << 16 | -0x10 & 0xFFFF),
        *(0x3C600000 | high, 0x38630000 | table & 0xFFFF),
        *(0x48000001 | callee - 16, 0x48000004, 0x4E800020, 0x4E800020),
        *(0x3C400000 | r2 >> 16, 0x60420000 | r2 & 0xFFFF),
        *(0x3DA00000 | r13 >> 16, 0x61AD0000 | r13 & 0xFFFF, 0x4E800020),
    )
    image = load(work, dol_file(code, words(real, VA + 8, VA + case)), load_binary, "main.dol")
    symbols = {"f": VA, "g": VA + 24, "callee": VA + 28}
    return LinkedTarget(image, symbols, {".rodata": (table, 8)})


def test_object_matches_its_linked_dol(work):
    report = verify_object_against_target(
        linked_ppc(work), load(work, ppc_unit()), "f", size=F_SIZE
    )
    assert report.verified, report


@pytest.mark.plant
@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({"register": 5}, "small-data base register is r0, target has r5"),
        ({"register": 13}, "target is in writable data"),  # a variable, though it starts with the same 1.0
        ({"high": 0x8001}, "unproven"),
        ({"callee": 24}, "wrong symbol: refers to callee, target has g"),
        ({"real": ULP}, "constant differs"),
        ({"case": 16}, "refers to f+0xc, target has f+0x10"),
        ({"frame": 0x38}, ""),
    ],
    ids=lambda value: str(value) if isinstance(value, dict) else "",
)
def test_plant_fault_in_a_linked_dol(work, change, text):
    unit = load(work, ppc_unit())
    report = verify_object_against_target(linked_ppc(work, **change), unit, "f", size=F_SIZE)
    assert not report.verified
    assert not text or any(text in message for message in report.reloc_mismatches), report
    assert report.frame_delta == (-8 if "frame" in change else 0)


@pytest.mark.plant
def test_plant_zeroed_variable_is_not_the_constant_zero(work):
    unit = load(work, ppc_unit(real=0))
    in_bss = linked_ppc(work, base=DATA_VA + 0x90)
    report = verify_object_against_target(in_bss, unit, "f", size=F_SIZE)
    assert "target is in writable data" in report.reloc_mismatches[0]
    in_data = linked_ppc(work, real=0)
    assert verify_object_against_target(in_data, unit, "f", size=F_SIZE).verified


@pytest.mark.plant
def test_plant_linked_target_of_unknown_size_is_refused(work):
    with pytest.raises(FormatError, match="size of f"):
        verify_object_against_target(linked_ppc(work), load(work, ppc_unit()), "f")
    longer = verify_object_against_target(
        linked_ppc(work), load(work, ppc_unit()), "f", size=F_SIZE + 4
    )
    assert not longer.verified and "size" in longer.diff_shapes


# --- references that cannot be proven ---------------------------------------------------------


@pytest.mark.plant
@pytest.mark.parametrize("sample", [x86_sample, ppc_sample])
def test_plant_branch_without_a_relocation(sample):
    """Both sides lack the record, so only the completeness check can notice."""
    whole = sample()
    index = next(i for i, r in enumerate(whole.relocs) if r.target_kind == "extern")
    field = whole.relocs[index].offset
    code = bytearray(whole.raw_bytes)
    code[field : field + 4] = b"\x00\x10\x00\x00" if sample is x86_sample else words(0x48001001)
    record = dataclasses.replace(
        whole,
        raw_bytes_b64=base64.b64encode(code).decode(),
        relocs=tuple(r for r in whole.relocs if r.offset != field),
    )
    report = verify_slice(record, record)
    assert not report.verified and "has no relocation" in report.reloc_mismatches[0]


@pytest.mark.plant
def test_plant_unproven_references_are_rejected():
    good = x86_sample()
    outside = replaced(good, 2, target_kind="outside", target_name="0x1005")
    assert not verify_slice(outside, outside).verified
    made_up = replaced(good, 3, target_kind="bss", target_name="_$S5")
    splitter = replaced(good, 3, target_kind="bss", target_name="lbl_00C58670")
    assert "unproven" in verify_slice(splitter, made_up).reloc_mismatches[0]
    # A named variable that starts with equal content is still another variable.
    content = {"target_kind": "data", "target_const_bytes_b64": "AAAAAA=="}
    named = replaced(good, 3, **content)
    splitter = replaced(good, 3, target_name="lbl_00C58670", **content)
    assert "unproven" in verify_slice(splitter, named).reloc_mismatches[0]


@pytest.mark.plant
def test_plant_made_up_name_cannot_stand_for_two_variables():
    def pair(first: str, second: str) -> SliceRecord:
        zero = {"target_kind": "data", "target_const_bytes_b64": "AAAAAA==", "target_relocs": ()}
        record = replaced(x86_sample(), 0, target_name=first, **zero)
        return replaced(record, 3, target_name=second, **zero)

    assert verify_slice(pair("lbl_00001000", "lbl_00002000"), pair("$SG1", "$SG2")).verified
    for wrong in (("$SG1", "$SG1"), ("$SG1", "$SG2")):
        same = "lbl_00001000", "lbl_00001000" if wrong[1] == "$SG2" else "lbl_00002000"
        assert not verify_slice(pair(*same), pair(*wrong)).verified


# --- mismatches are explained -----------------------------------------------------------------


def test_moved_code_is_aligned():
    """An extra instruction shifts all that follows; only that one is a difference."""
    target = x86_sample()
    code = target.raw_bytes
    compiled = dataclasses.replace(
        target,
        size=target.size + 1,
        raw_bytes_b64=base64.b64encode(code[:3] + b"\x53" + code[3:]).decode(),
        relocs=tuple(dataclasses.replace(r, offset=r.offset + 1) for r in target.relocs),
    )
    report = verify_slice(target, compiled)
    assert not report.verified and not report.exact_relocs and not report.reloc_mismatches
    assert report.saved_reg_diff == ("+ebx",) and report.frame_delta == 0
    assert report.match_ratio == pytest.approx(2 * target.size / (2 * target.size + 1))
    marked = [line for line in report.diff_lines if line.startswith("!")]
    assert len(marked) == 1 and "push ebx" in marked[0] and marked[0].endswith("insert")
    assert type(report).from_json(json.loads(json.dumps(report.to_json()))) == report


def x86(code: str) -> SliceRecord:
    encoded = base64.b64encode(data := bytes.fromhex(code)).decode()
    return SliceRecord("B1", "f", "x86_32", "_f", 0, len(data), ".text", encoded)


@pytest.mark.plant
def test_plant_shifted_linked_code_shows_only_what_differs():
    linked, compiled = shifted_pair(wrong_callee=True)
    probe = lambda record: linked.slice_for(record, size=600)  # noqa: E731
    report = verify_slice(probe(compiled), compiled, probe=probe)
    marked = [line.split()[1] for line in report.diff_lines if line.startswith("!")]
    assert marked == ["40", "120", "220"] and report.shifted_at == 0x40
    assert report.diff_lines[-1] == "0x0121: wrong symbol: refers to _callee2, target has _callee6"


@pytest.mark.plant
def test_plant_long_hunk_hides_no_later_one():
    same, tail = "8b4124" * 20, "894124"
    report = verify_slice(x86("40" * 400 + same + tail + "c3"), x86("41" * 400 + same + "894128c3"))
    text, told = "\n".join(report.diff_lines), describe([("B1", report, "")])
    assert "+ 0x28], eax  operand" in text and "+ 0x28], eax  operand" in told
    assert "rows in hunk +" in text and len(report.diff_lines) <= MAX_LINES and len(told) < 6000


@pytest.mark.parametrize(("target", "compiled", "hint"), [
    ("d9e0 dec1 c3", "dee9 c3", "target negates and adds"),
    ("d9c9 dec1 c3", "d8442404 c3", "x87 precision/stack order differs"),
    ("83c404 dec1 c3", "dec1 83c404 c3", "call cleanup vs x87 op order differs"),
    ("dec1 c3", "dec9 c3", ""),
])  # fmt: skip
def test_x87_hints(target, compiled, hint):
    hints = [line for line in verify_slice(x86(target), x86(compiled)).diff_lines if "hint:" in line]
    assert len(hints) == bool(hint) and all(hint in line for line in hints)


def test_builds_with_the_same_difference_are_told_once():
    one, two, other = (
        verify_slice(x86(f"a1{at}9c00 {rest} c3"), x86(f"a1{at}9c00 894128 c3"))
        for at, rest in (("408a", "894124"), ("508b", "894124"), ("408a", "894120"))
    )
    told = describe([("B1", one, ""), ("B2", two, ""), ("B3", other, ""), ("B4", None, "C2065")])
    heads = [line for line in told.splitlines() if line.startswith("B")]
    assert [head.split(":")[0] for head in heads] == ["B1 (same diff in B2)", "B3", "B4"]


def test_other_architecture_is_rejected_cleanly():
    report = verify_slice(x86_sample(), ppc_sample())
    assert not report.verified and report.match_ratio == 0 and report.frame_delta == 0x30 - 0x24
    assert "arch" in report.diff_shapes and report.diff_lines


def test_verify_command(work, capsys):
    paths = {name: work / f"{name}.o" for name in ("target", "same", "wrong")}
    for name, path in paths.items():
        path.write_bytes(coff_unit(callee="_other" if name == "wrong" else "_callee"))

    def run(compiled: str, *extra: str, symbol: str = "_f") -> tuple[int, str]:
        files = ["--target", str(paths["target"]), "--compiled", str(paths[compiled])]
        code = dp.main(["verify", *files, "--symbol", symbol, *extra])
        return code, "".join(capsys.readouterr())

    assert run("same")[0] == 0
    code, text = run("wrong")
    assert code == 1 and "MISMATCH _f" in text and "wrong symbol" in text
    code, text = run("wrong", "--json")
    assert code == 1 and json.loads(text)["exact_bytes"] is True
    assert run("same", symbol="_missing")[0] == dp.EXIT_BAD_INPUT


# --- real files, only read --------------------------------------------------------------------


def bw1_pairs(wanted: int):
    """(target slice, compiled slice, target unit, compiled unit) from evenly spread units."""
    paths = sorted((BW1 / "src/Black").glob("*.o"))
    found = 0
    for path in paths[:: max(1, len(paths) // 25)]:
        target_path = BW1 / "obj/Black" / path.name
        if not target_path.exists():
            continue
        target, compiled = load_object(target_path, "BW1W120"), load_object(path, "BW1W120")
        functions = [{s.name for s in u.symbols if s.is_function and s.section_index}
                     for u in (target, compiled)]  # fmt: skip
        for name in sorted(functions[0] & functions[1]):
            yield target.slice_symbol(name), compiled.slice_symbol(name), target, compiled
            found += 1
        if found >= wanted:
            return


@needs(BW1)
def test_real_msvc_pairs_within_the_latency_limit():
    times, sliced, accepted = [], [], 0
    for target, compiled, target_unit, compiled_unit in bw1_pairs(600):
        report = verify_slice(target, compiled)
        whole = verify_object_against_target(target_unit, compiled_unit, target.symbol_id)
        assert whole.verified == report.verified
        times.append(report.elapsed_ms)
        sliced.append(whole.elapsed_ms)
        accepted += report.verified
    for name, values in {"verify": times, "slice and verify": sliced}.items():
        p50, p95 = statistics.median(values), statistics.quantiles(values, n=100)[94]
        print(f"\n{name}: {len(values)} pairs, p50 {p50:.2f} ms, p95 {p95:.2f} ms", end="")
        assert len(values) >= 200 and p95 < 50
    print(f"; {accepted} verified")
    assert accepted > len(times) / 2


@needs(BW1)
@pytest.mark.plant
def test_plant_faults_in_real_msvc_functions():
    """One changed bit, and one renamed reference, in every real function that matches."""
    pick, adapter, bits, names = random.Random(1), get_adapter("x86_32"), 0, 0
    for target, compiled, *_ in bw1_pairs(300):
        if not verify_slice(target, compiled).verified:
            continue
        kept = adapter.mask_relocs(b"\xff" * compiled.size, compiled.relocs)
        at = pick.choice([i for i, byte in enumerate(kept) if byte])
        code = bytearray(compiled.raw_bytes)
        code[at] ^= 1 << pick.randrange(8)
        bad = dataclasses.replace(compiled, raw_bytes_b64=base64.b64encode(code).decode())
        assert not verify_slice(target, bad).verified, (target.symbol_id, at)
        bits += 1
        kinds = [reloc.target_kind for reloc in compiled.relocs]
        calls = [i for i, kind in enumerate(kinds) if kind in ("extern", "function")]
        if calls:
            bad = replaced(compiled, pick.choice(calls), target_name="?planted@@YAXXZ")
            assert not verify_slice(target, bad).verified, target.symbol_id
            names += 1
    print(f"\n{bits} changed bits and {names} renamed references rejected")
    assert bits > 100 and names > 50


@needs(MWCC)
def test_real_mwcc_objects_against_the_linked_dol():
    """Sizes come from an independent list of function bounds, not from the compiled objects."""
    linked = LinkedTarget(load_binary(SKIES / "decomp/disc/main.dol"))
    rows = (SKIES / "decomp/state/function_bodies.txt").read_text().splitlines()
    bounds = {int(start, 16): int(end, 16) for start, _, end in map(str.split, rows)}
    reports, small_data = {}, 0
    for path in sorted(MWCC.glob("*/match.o")):
        folder = path.parent.name
        va, unit = int(folder[:8], 16), load_object(path)
        (name,) = [s.name for s in unit.symbols if s.is_function and s.section_index]
        size = bounds[va] - va
        report = verify_object_against_target(linked, unit, name, va=va, size=size)
        reports[folder] = report
        if report.verified:
            kinds = [site.kind for site in unit.slice_symbol(name).relocs]
            small_data += kinds.count("R_PPC_EMB_SDA21")
    rejected = {folder for folder, report in reports.items() if not report.verified}
    print(f"\n{len(reports) - len(rejected)} of {len(reports)} verified, {small_data} SDA21 sites")
    assert rejected == {"8025ef18_strchr", "801f58b8_801f58b8.broken"}
    assert len(reports) == 16 and small_data >= 10
    strchr = reports["8025ef18_strchr"]  # compiled with signed char, so its compares are signed
    marked = [line for line in strchr.diff_lines if line.startswith("!")]
    assert strchr.exact_relocs and [line.split()[2][:4] for line in marked] == ["cmpl"] * 3


@needs(MWCC)
@pytest.mark.plant
def test_plant_wrong_small_data_register_in_a_real_function():
    linked = LinkedTarget(load_binary(SKIES / "decomp/disc/main.dol"))
    compiled = load_object(MWCC / "80005a44_80005a44/match.o").slice_symbol("fn_80005A44")
    target = linked.slice_for(compiled, size=16)
    assert verify_slice(target, compiled).verified
    code = bytearray(target.raw_bytes)
    assert code[1] & 31 == 13
    code[1] = code[1] & 0xE0 | 5
    bad = dataclasses.replace(target, raw_bytes_b64=base64.b64encode(code).decode())
    report = verify_slice(bad, compiled)
    assert not report.verified and not report.exact_bytes
    assert "base register is r0, target has r5" in report.reloc_mismatches[0]
