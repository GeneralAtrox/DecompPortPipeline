"""Frozen headers, lean projections and the canary, on a small mock project and on real bw1-decomp,
and the faults that the review of Phase 2 left open."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from compilers import registry
from compilers.registry import RemoteMachine, load_machines
from core.codec import SchemaError
from core.headers.index import HeaderTree
from core.headers.mock import mock_compiler
from core.headers.header_plants import _Project, console_probe, request, run_header_plants
from core.headers.promotion import Access, Caller, PromotionProof
from core.headers.requests import CANARY_LIMIT_S, apply_batch_canary, enqueue_request, list_requests
from core.headers.snapshot import (
    compile_against_snapshot,
    discard_snapshot,
    load_snapshot,
    verify_snapshot_intact,
)
from core.headers.sources import HeaderSources
from core.headers.lean_proof import prove_lean
from core.headers.lean_select import MAX_LEAN_BYTES, select_lean_context
from core.schema import ChangeEvidence, HeaderChangeRequest
from core.stamp import hash_file, short_temp_dir
from matching.bench_5ver import BW1, BW1_BUILDS, SOURCE
from matching.bench_headers import BW1_HEADER_ROOTS, bw1_frozen_job, bw1_pch_source, bw1_snapshot
from symbols.cross_game_plants import run_plants as run_cross_game_plants
from symbols.graph import is_placeholder
from symbols.library_probes import SshRemoteProbe
from symbols.sdk_plants import run_plants as run_sdk_plants
from tests.test_formats_and_arch import needs

FULL_HEADERS = 6_200_000  # bytes of headers that a prompt would hold without the projection
UNITS = (
    "Alignment", "Abode", "WorshipSite", "AnimalCow", "Bonfire", "Villager", "Object",
    "CameraModeFollow", "VillagerFootball",
)  # fmt: skip
real = needs(BW1 / "build/BW1WCI/src/Black/BlackPCH.pch")


# --- notes of the Phase 2 review --------------------------------------------------------------


@pytest.mark.parametrize("run", [run_sdk_plants, run_cross_game_plants, run_header_plants])
def test_plants_are_rejected_and_controls_accepted(run):
    report = run()
    assert (report.survived, report.refused_controls) == ((), ())
    assert report.passed


@pytest.mark.parametrize("python", [
    "cmd /c py", "cmd.exe /c python", "powershell", "py -3.12; whoami", "py & whoami",
    "py | more", "python -c pass", "py -3.12\nwhoami", "C:/tools/run.exe", "",
])
def test_plant_only_python_starts_on_another_machine(python):
    with pytest.raises(SchemaError):
        RemoteMachine("laptop2", python=python)
    with pytest.raises(SchemaError):
        SshRemoteProbe("laptop2", python)


@pytest.mark.parametrize("python", [
    "py", "py -3.12", "python", "python3", "python.exe", r"C:\Python312\python.exe",
])
def test_python_commands_that_are_allowed(python):
    assert RemoteMachine("laptop2", python=python).python == python
    SshRemoteProbe("laptop2", python)


def test_plant_a_project_cannot_choose_the_remote_command(work, monkeypatch):
    def machines(folder, **settings):
        folder.mkdir()
        text = json.dumps({"machines": [{"host": "laptop2", **settings}]})
        (folder / registry.MACHINES).write_text(text, encoding="utf-8")
        return folder

    monkeypatch.setattr(registry, "REPO", machines(work / "repo", ssh="trusted", python="py -3.12"))
    project = machines(
        work / "project", ssh="other-host", python="C:/x/python.exe", pdb_library_root="D:/Library"
    )
    with pytest.warns(RuntimeWarning, match="cannot set ssh, python"):
        machine, = load_machines(project)
    assert (machine.ssh, machine.python) == ("trusted", "py -3.12")
    assert machine.pdb_library_root == "D:/Library"


def test_names_made_from_addresses():
    made = "nullsub_12 unknown_libname_3 UNK_00401000 caseD_4 D_80012345 byte_401000".split()
    names = "D_1234 byte_2000 word_16 data_face UNK_reason".split()
    assert [name for name in made if not is_placeholder(name)] == []
    assert [name for name in names if is_placeholder(name)] == []


# --- a small project --------------------------------------------------------------------------


def test_the_proof_with_static_assert(work):
    (work / "src").mkdir()
    (work / "src/P.h").write_text("struct P { char A; int B; };\n", encoding="utf-8")
    master = replace(mock_compiler(work, "V1", work / "src", "P.h"), has_static_assert=True)
    master = master.without_pch()
    tree = HeaderTree(HeaderSources([work / "src"]), master.defines)
    context = select_lean_context(tree, "P")
    assert prove_lean(context, tree, master).passed
    shifted = context.text.replace("char A", "double A")
    assert shifted != context.text
    assert "sizeof(P) is not 8" in prove_lean(context, tree, master, shifted).mismatches


def test_the_queue_keeps_each_request_once(work):
    first = request("hcr_1", "int Extra", "0x9")
    assert enqueue_request(work, first)
    assert not enqueue_request(work, first)
    with pytest.raises(SchemaError):
        enqueue_request(work, request("hcr_1", "int Other", "0x9"))
    assert [item.request for item in list_requests(work, "queued")] == [first]


# --- real bw1-decomp --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def wave():
    with short_temp_dir("bw1 headers") as workspace:
        sources = [bw1_pch_source(build) for build in BW1_BUILDS]
        yield workspace, bw1_snapshot(workspace, "wave-001", sources), sources


def _state(paths):
    return {path: (hash_file(path), path.stat().st_mtime_ns) for path in paths}


@real
def test_real_five_versions_share_frozen_pchs(wave):
    _, folder, sources = wave
    frozen = [folder / entry.pch.path for entry in load_snapshot(folder).pch]
    pchs = [*frozen, *(source.prebuilt for source in sources)]
    before = _state(pchs)
    jobs = [bw1_frozen_job(build) for build in BW1_BUILDS]
    result = compile_against_snapshot(folder, (BW1 / SOURCE).read_bytes(), jobs)
    assert len(result.outcomes) == len(frozen) == 5
    assert result.verified and result.pch_rebuilds == 0
    assert _state(pchs) == before and verify_snapshot_intact(folder)


@real
@pytest.mark.parametrize("unit", UNITS)
def test_real_lean_header_is_small_and_has_the_same_layout(unit, bw1_tree):
    tree, master = bw1_tree
    context = select_lean_context(tree, unit)
    assert context.tree_bytes >= FULL_HEADERS and 0 < context.size <= MAX_LEAN_BYTES
    proof = prove_lean(context, tree, master)
    assert proof.passed, (proof.mismatches, proof.error)
    assert proof.assertions


@pytest.fixture(scope="module")
def bw1_tree():
    master = bw1_pch_source("BW1W120").compiler
    return HeaderTree(HeaderSources(BW1_HEADER_ROOTS), master.defines), master


@real
def test_real_canary_takes_a_harmless_change_and_no_shift(wave):
    workspace, folder, sources = wave

    def field(name, decl):
        evidence = (ChangeEvidence("BW1W120", "0x401000"),)
        kind = "add_struct_field"
        return HeaderChangeRequest(name, "WorshipSite", "f", kind, "WorshipSite", decl, evidence, "0xc5")

    enqueue_request(workspace, field("shift", "uint32_t NewWord"), matched=True)
    refused = apply_batch_canary(workspace, folder, sources)
    assert not refused.passed and "offsetof" in refused.rejected["shift"]
    enqueue_request(workspace, field("fits", "uint8_t NewByte"), matched=True)
    taken = apply_batch_canary(workspace, folder, sources)
    assert taken.passed and taken.applied == ("fits",) and taken.snapshot.name == "wave-002"
    assert max(refused.seconds, taken.seconds) <= CANARY_LIMIT_S
    assert {i.request.request_id: i.status for i in list_requests(workspace)} == {
        "shift": "rejected", "fits": "applied"
    }
    jobs = [bw1_frozen_job(build) for build in BW1_BUILDS]
    after = compile_against_snapshot(taken.snapshot, (BW1 / SOURCE).read_bytes(), jobs)
    assert after.verified and after.pch_rebuilds == 0
    assert verify_snapshot_intact(folder)  # units under way keep the old wave
    discard_snapshot(taken.snapshot)

@pytest.mark.parametrize("profile", ["mwccps2", "mwcceppc", "gcc", "shc"])
def test_console_refuses_shift(work, profile):
    assert not console_probe(work, profile, "int TooBig")


def test_worker_cannot_bypass_staging_with_explicit_list(work):
    project = _Project(work)
    one = request("worker", "uint8_t Guess", "0x9")
    enqueue_request(work, one)
    assert list_requests(work)[0].status == "staged"
    for given in (None, [one]):
        result = apply_batch_canary(work, project.snapshot, project.sources, given)
        assert not result.passed and not result.rejected and "worker" in result.staged


def test_interaction_isolates_pair_and_leaves_bystander_pending(work):
    project = _Project(work)
    for one in (request("a", "uint8_t Same", "0x9"), request("b", "short Same", "0xa"),
                request("c", "int Named", "0x18", "Box")):
        enqueue_request(work, one, matched=True)
    result = apply_batch_canary(work, project.snapshot, project.sources)
    assert not result.passed and not result.rejected and set(result.conflicts) == {"a", "b"}
    assert [i.status for i in list_requests(work)] == ["conflict", "conflict", "queued"]


def _caller(project):
    from core.headers.mock import run_mock
    from formats import load_object
    from matching.multi_ver import CompileJob

    master = project.compilers[0]
    source = b'#include "Box.h"\nvoid dp_slot_of_0() { dp_sink(0, &Box::Open); }\n'
    with short_temp_dir(f"caller {project.folder}") as temp:
        obj = run_mock(master.without_pch(), source, temp)
        target = load_object(obj, "V1").slice_symbol("_dp_slot_of_0")
    job = CompileJob(master.toolchain, master.flags, "", target)
    return Caller(target.symbol_id, source, (job,), 0.3)


def test_staged_promotion_requires_actual_access_and_verified_caller(work):
    import capstone
    from core.headers.mock import run_mock

    project = _Project(work)
    caller = _caller(project)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True

    def read(build, va):
        if (build, va) != ("V1", 0x401000):
            return None
        insn, = decoder.disasm(bytes.fromhex("8a4109"), va)
        operand = insn.operands[1]
        return Access(f"{insn.mnemonic} {insn.op_str}", operand.mem.disp, operand.size)

    access = read("V1", 0x401000)
    evidence = ChangeEvidence("V1", "0x401000", access.insn)
    one = replace(request("new", "uint8_t Guess", "0x9"), function=caller.function,
                  evidence=(evidence,))
    enqueue_request(work, one)

    def attempt(proof):
        return apply_batch_canary(work, project.snapshot, project.sources, proof=proof)

    proof = PromotionProof(read, (caller,), run_mock)
    wrong = replace(caller, source=caller.source.replace(b"Box::Open", b"Box::Area"))
    for bad in (replace(proof, instruction=lambda *_: None),
                replace(proof, instruction=lambda *_: replace(access, width=2)),
                replace(proof, instruction=lambda *_: replace(access, insn="different")),
                replace(proof, callers=(wrong,)), replace(proof, callers=())):
        result = attempt(bad)
        assert not result.passed and result.staged and not result.rejected
        assert list_requests(work)[0].status == "staged"
        assert not (project.snapshot.parent / "plant1-02").exists()
    assert attempt(proof).applied == ("new",)
    assert list_requests(work)[0].status == "applied"


def test_independent_improvements_and_matched_regression(work, monkeypatch):
    from types import SimpleNamespace
    from core.headers.declaration import ChangeRefused

    project = _Project(work)
    caller = _caller(project)
    ref = ("Shape", 9, "uint8_t", 1)
    def named(name):
        job, = caller.jobs
        target = replace(job.target, symbol_id=name)
        return replace(caller, function=name, jobs=(replace(job, target=target),), references=(ref,))

    a, b = named("a"), named("b")
    matched = replace(named("matched"), matched=True)

    def compile_trial(*args, **kwargs):
        outcome = SimpleNamespace(report=SimpleNamespace(match_ratio=0.6))
        return SimpleNamespace(verified=False, invalidated=(), outcomes={"V1": outcome})

    monkeypatch.setattr("core.headers.promotion.compile_against_snapshot", compile_trial)

    def check(*callers):
        proof = PromotionProof(lambda *_: None, callers)
        proof.corroborate(work, [("requester", ref)], float("inf"))

    for group in ((a, a), (a, replace(a, function="alias")),
                  (a, replace(b, references=(("Shape", 9, "char", 1),))),
                  (a, b, matched), (a, replace(b, ratio=0.6))):
        with pytest.raises(ChangeRefused):
            check(*group)
    check(a, b)
