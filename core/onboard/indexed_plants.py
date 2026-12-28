"""Negative controls for the part-qualified and signature-indexed inputs."""
from __future__ import annotations

import hashlib
from pathlib import Path

from core.filelock import write_json
from core.onboard.indexed_inputs import open_build, windows
from core.schema import BinarySpec, BuildSpec
from core.stamp import short_temp_dir
from formats.ps2 import overlays_in
from symbols.plant_report import PlantReport
from symbols.ps2.fixture import BASE, SLOT, container, elf, overlay


def ps2_fixture(root: Path, code: bytes) -> BuildSpec:
    packed = container(overlay(1, 2, "east"), overlay(2, 3, "west"))
    parts = overlays_in(packed)
    main = elf(code, [(p.va, p.size) for p in parts])
    files = []
    for name, data in (("main", main), ("overlays", packed)):
        (root / name).write_bytes(data)
        files.append(BinarySpec(name, name, hashlib.sha1(data).hexdigest()))
    work = ["part\taddress\tsize\tkey\tstage\tsource"]
    discovery = ["part\taddress\tsize\tstate"]
    for i, (part, va, size) in enumerate([("main", BASE, len(code)), ("east", SLOT+64, 8), ("west", SLOT+64, 8)]):
        work.append(f"{part}\t{va:#x}\t{size}\t{i}_{va:x}\topen\t")
        discovery.append(f"{part}\t{va:#x}\t{size}\tsure")
    (root / "work").write_text("\n".join(work))
    (root / "bounds").write_text("\n".join(discovery))
    return BuildSpec("ee", "target", "ps2", "mips_32_le", tuple(files), "mwps2_3.0b52_030722",
                     base_cflags=("-O3,p",), function_inputs={"worklist": "work", "discovery": "bounds"})


def win_tables(root: Path, size=8):
    paths = {name: root / name for name in ("signatures", "starts", "inventory", "returns")}
    paths["signatures"].write_text(f"address\tsize\tdemangled\tgrade\tkind\n0x401000\t{size}\tGroup::Count()\tproven\tgame")
    paths["starts"].write_text(f"address\tsize\tend\tgrade\tkind\n0x401000\t{size}\t{0x401000+size:#x}\tproven\tfunction")
    paths["returns"].write_text("address\tsize\tverdict\n")
    write_json(paths["inventory"], {"0x401000": "generated"})
    return paths


def run_plants():
    from core.onboard.function_mapping import Target, map_program, ranked_batch
    from core.onboard.onboard import open_workspace
    from core.onboard.prepare import prepare
    from core.onboard.prepare_inputs import load_programs
    from core.schema import PROJECT_SCHEMA, ProjectConfig
    from core.filelock import read_json

    faults, controls = {}, {}

    def rejected(label, fn):
        try:
            fn()
        except ValueError:
            faults[label] = True
        else:
            faults[label] = False

    with short_temp_dir("indexed functions") as root:
        build = ps2_fixture(root, bytes.fromhex("0800e00300000000"))
        project = ProjectConfig(PROJECT_SCHEMA, "indexed", "ps2", "ee", (build,))
        write_json(root / "project.json", project.to_json())
        packets = prepare(root, bounds=(2, 8, 8), broker_factory=lambda *_: None)
        controls["ranked packets"] = packets["functions"] == 2 and packets["largest_dossier_bytes"] <= 12288
        ws = open_workspace(root)
        programs = load_programs(ws, read_json(ws.output / "symbols.json"), [])
        target = Target.bind(ws, None)
        graph = map_program(ws, programs, target)
        faults["overlay VA collision"] = len(graph.nodes) == 3
        rejected("empty byte interval", lambda: ranked_batch(ws, programs, [], target, (2, 9, 8)))
        from dataclasses import replace
        labelled = replace(build, function_inputs={**build.function_inputs, "labels": "labels"})
        (root / "labels").write_text(f"part\taddress\tname\neast\t{SLOT+64}\tCount\nwest\t{SLOT+64}\tCount")
        rejected("ambiguous overlay labels", lambda: open_build(root, labelled))
        work = root / "work"
        text = work.read_text()
        for label, change in [
            ("wrong bank", text.replace("1_", "2_")),
            ("duplicate row", text + "\n" + text.splitlines()[-1]),
            ("false credit", text.replace("open", "verified")),
            ("range drift", text.replace("\t8\t", "\t4\t")),
        ]:
            work.write_text(change)
            rejected(label, lambda: open_build(root, build))
        paths = win_tables(root)
        controls["signature"] = windows(paths)[0x401000]["unit"] == "Group"
        for verdict in ("contradicts", "several"):
            paths["returns"].write_text(f"address\tsize\tverdict\n0x401000\t8\t{verdict}")
            faults[verdict] = not windows(paths)
        paths["returns"].write_text("address\tsize\tverdict\n0x401000\t7\tcontradicts")
        rejected("stale cleanup evidence", lambda: windows(paths))
        paths = win_tables(root)
        paths["starts"].write_text(paths["starts"].read_text().replace("proven", "candidate"))
        faults["unproven start"] = not windows(paths)
        paths = win_tables(root)
        paths["signatures"].write_text(paths["signatures"].read_text().replace("\t8\t", "\t9\t"))
        rejected("signature length", lambda: windows(paths))
        from core.onboard.indexed_inputs import check_member
        from core.wave.wave_fixture import _program
        from formats.pe_coff import parse_pe
        image = parse_pe(_program(bytes.fromhex("33c0c20400"), 128))
        member = "?IsAllied@Player@@QAEHPAU1@@Z"
        row = dict(signature="Player::IsAllied(Player*)", size=5)
        check_member(member, row, image, 0x401000)
        controls["member binding"] = True
        rejected("member identity", lambda: check_member(member.replace("Allied", "Other"), row, image, 0x401000))
        rejected("member convention", lambda: check_member(member.replace("QAE", "QAI"), row, image, 0x401000))
        wrong = parse_pe(_program(bytes.fromhex("33c0c20800"), 128))
        rejected("callee stack pop", lambda: check_member(member, row, wrong, 0x401000))
        _member_controls(faults, controls)
        for ee in (True, False):
            _compiled_controls(root, ee, faults, controls)
        _worker_controls(faults, controls)
    return PlantReport(len(faults), tuple(k for k, v in faults.items() if not v),
                       len(controls), tuple(k for k, v in controls.items() if not v))


def _compiled_controls(root, ee, faults, controls):
    from dataclasses import replace
    from compilers.registry import load_registry
    from core.onboard.prepare import prepare
    from core.schema import PROJECT_SCHEMA, ProjectConfig
    from core.wave.wave_fixture import _program
    from core.wave.project import compile_flags, load_wave, wave_hooks
    from matching.variant_compile import CompilerBackend

    compiler = "mwps2_3.0b52_030722" if ee else "msvc7.1"
    r = load_registry().resolve(compiler)
    if not r.toolchain:
        return
    folder = root / compiler
    folder.mkdir()
    name = "CountEntries"
    flags = ("-O3,p",) if ee else ("/O2", "/Gy")
    backend = CompilerBackend(r.toolchain, compile_flags(flags, r.spec.family))
    source = f'extern "C" int {name}(int count) {{ return count + 3; }}'
    obj = backend.compile_one(source)
    code = obj.slice_symbol(name if ee else "_" + name).raw_bytes
    if ee:
        build = ps2_fixture(folder, code)
    else:
        (folder / "image").write_bytes(_program(code, 128))
        files = {k: v.name for k, v in win_tables(folder, len(code)).items()}
        build = BuildSpec("win", "target", "pe", "x86_32", (BinarySpec("image", "image"),),
                          compiler, base_cflags=flags, function_inputs=files)
    address = BASE if ee else 0x401000
    (folder / "labels").write_text(f"part\taddress\tname\nmain\t{address:#x}\t{name}")
    build.function_inputs["labels"] = "labels"
    project = ProjectConfig(PROJECT_SCHEMA, "test", "indexed", build.id, (build,))
    write_json(folder / "project.json", project.to_json())
    prepare(folder, bounds=(3, 1, 256), broker_factory=lambda *_: None)
    _, specs, _ = load_wave(folder)
    spec = specs[name]
    metrics = {}
    hooks = wave_hooks(specs, metrics=metrics)
    controls[compiler] = hooks.check(spec.task, source.encode()).verified
    dirty = source.replace("count", "count_00123000")
    faults[compiler + " address in source"] = not hooks.check(spec.task, dirty.encode()).verified
    wrong = source.replace("+ 3", "+ 4").encode()
    miss = hooks.check(spec.task, wrong)
    faults[compiler + " changed code"] = miss.compared and not miss.verified
    hooks.subtier_6d(spec.task, wrong, miss)
    controls[compiler + " 6D"] = metrics[name].get("compiler_runs", 0) > 0
    if ee:
        _doctor_controls(backend, faults, controls)
        b = spec.builds[0]
        shifted = replace(b, program=replace(b.program, part="west"))
        bad = wave_hooks({name: replace(spec, builds=(shifted,))})
        faults["wrong part in check"] = not bad.check(spec.task, source.encode()).verified
        (folder / "overlays").write_bytes(b"changed")
        faults["changed overlay container"] = not hooks.check(spec.task, source.encode()).verified
    else:
        faults["wrong stack cleanup"] = not hooks.check(
            spec.task, source.replace("int CountEntries", "int __stdcall CountEntries").encode()
        ).verified


# Each pair must be different real objects. The specified rule, on its own,
# must close the second object against the first, including relocations.
EE_PAIRS = {
    "frame": ("int f(int a,int b)", "int x=a; int y=b; use(&x,&y); return x+y;",
              "int y=b; int x=a; use(&x,&y); return x+y;"),
    "width": ("int f(int x)", "return (unsigned short)x;", "return (short)x;"),
    "float_conversion": ("unsigned f(float x)", "return (unsigned)(int)x;", "return (unsigned)x;"),
    "operands": ("float f(float a,float b,float c)", "return a+(b+c);", "return a+b+c;"),
    "branch": ("int f(int x,int y)", "if(x<=y) return y; return x;", "if(x>y) return x; return y;"),
    "cursor": ("int f(int *p,int n)", "int s=0; for(int i=0;i<n;++i) s+=*p++; return s;",
               "int s=0; for(int i=0;i<n;++i) s+=p[i]; return s;"),
    "registers": ("int f(int a,int b)", "return (b+7)*(a+3);", "return (a+3)*(b+7);"),
    "stores": ("void f(int *p,int x,int y)", "p[1]=y; p[0]=x;", "p[0]=x; p[1]=y;"),
}


def doctor_pair(backend, name, pair):
    from matching.doctor.doctor import classify_diff, propose_rewrites
    from matching.variant_compile import MatchGoal, judge_alone

    given = dict(arch="mips_32_le", compiler="mwps2_3.0b52_030722", function="f")
    head, target, draft = pair
    prefix = 'extern "C" void use(int*,int*); extern "C" ' + head + " { "
    goal = MatchGoal(backend.compile_one(prefix + target + " }"), "f")
    source = prefix + draft + " }"
    first = judge_alone(backend, goal, source)
    found = classify_diff(first.report, source, **given) if first.report else []
    candidates = propose_rewrites(source, [d for d in found if d.shape == "ee_" + name], **given)
    winner = next((c.source for c in candidates if judge_alone(backend, goal, c.source).verified), "")
    # A changed return (or an extra store) must still be rejected after repair.
    wrong = winner.rsplit("}", 1)[0] + (" p[0]=42; }" if head.startswith("void") else " }")
    if not head.startswith("void"):
        wrong = wrong.replace("return ", "return 42 + ")
    mutation = judge_alone(backend, goal, wrong) if winner else None
    return bool(first.report and not first.verified and winner), bool(mutation and mutation.report and not mutation.verified)


def _doctor_controls(backend, faults, controls):
    for name, pair in EE_PAIRS.items():
        controls["EE " + name], faults["EE " + name] = doctor_pair(backend, name, pair)


def command_session(script, *, cap=100, timeout=10):
    import sys
    from core.wave.orch_types import FunctionTask
    from core.worker.sandbox import CheckResult, SandboxSession, SessionLimits, WorkerSandbox
    from core.worker.cli import make_command_worker

    worker = make_command_worker((sys.executable, "-I", "-c", script), timeout_s=timeout)
    sealed = {"dossier.md": "# f", "check.py": "# host", "lean_context.h": ""}
    with WorkerSandbox(sealed, "int f(){return 0;}", key="command test") as sandbox:
        def check(source):
            return CheckResult(1, True) if source == b"int f(){return 7;}" else CheckResult(0)
        return SandboxSession(sandbox, lambda req: worker(FunctionTask("f"), req), check,
                              SessionLimits(output_token_cap=cap), CheckResult(0)).run()


def _worker_controls(faults, controls):
    import json

    good = dict(source="int f(){return 7;}", tokens=10)
    for label, answer in (
        ("control", good), ("host file", good | {"check.py": ""}),
        ("source escape", good | {"source": '#include "../file.h"'}),
        ("over cap", good | {"tokens": 101}),
    ):
        result = command_session(f"print({json.dumps(answer)!r})")
        if label == "control":
            controls["command"] = result.accepted and result.output_tokens == 10
        else:
            faults[label] = result.outcome == ("TOKEN_CAP" if label == "over cap" else "TAMPER")


def _member_controls(faults, controls):
    from core.onboard.indexed_inputs import check_member
    from core.wave.wave_fixture import _program
    from formats.pe_coff import parse_pe

    for shape, encoded, args, pop in (
        ("QAE", "HM_NAAHN", "int, float, bool, int&, double", 24),
        ("UAE", "H", "int", 4),
        ("QAA", "H", "int", 0),
        ("QAG", "H", "int", 8),
        ("QAI", "HM", "int, float", 4),
        ("SA", "H", "int", 0),
        ("SG", "H", "int", 4),
        ("SI", "HMH", "int, float, int", 4),
    ):
        name = f"?Test@Unit@@{shape}H{encoded}@Z"
        row = dict(signature=f"Unit::Test({args})", size=3)
        for amount in (pop, pop + 4):
            image = parse_pe(_program(bytes((0xc2, amount, 0)), 128))
            try:
                check_member(name, row, image, 0x401000)
            except ValueError:
                accepted = False
            else:
                accepted = True
            if amount == pop:
                controls["member " + shape] = accepted
            else:
                faults["wrong pop " + shape] = not accepted

    for opcode in ("c3", "c20400"):
        image = parse_pe(_program(bytes.fromhex("e900000000" + opcode), 128))
        try:
            check_member("?Test@Unit@@QAEHXZ", dict(signature="Unit::Test()", size=5), image, 0x401000)
        except ValueError:
            accepted = False
        else:
            accepted = True
        if opcode == "c3":
            controls["tail return"] = accepted
        else:
            faults["tail pop"] = not accepted
