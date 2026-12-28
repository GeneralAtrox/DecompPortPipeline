"""Negative controls for the part-qualified and signature-indexed inputs."""
from __future__ import annotations

import hashlib
from pathlib import Path

from core.filelock import write_json
from core.indexed_inputs import open_build, windows
from core.schema import BinarySpec, BuildSpec
from core.stamp import short_temp_dir
from formats.ps2 import overlays_in
from symbols.plant_report import PlantReport
from symbols.ps2_fixture import BASE, SLOT, container, elf, overlay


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
    from core.function_mapping import Target, map_program, ranked_batch
    from core.onboard import open_workspace
    from core.prepare import prepare
    from core.prepare_inputs import load_programs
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
        from core.indexed_inputs import check_member
        from core.wave_fixture import _program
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
        for ee in (True, False):
            _compiled_controls(root, ee, faults, controls)
    return PlantReport(len(faults), tuple(k for k, v in faults.items() if not v),
                       len(controls), tuple(k for k, v in controls.items() if not v))


def _compiled_controls(root, ee, faults, controls):
    from dataclasses import replace
    from compilers.registry import load_registry
    from core.prepare import prepare
    from core.schema import PROJECT_SCHEMA, ProjectConfig
    from core.wave_fixture import _program
    from core.wave_project import compile_flags, load_wave, wave_hooks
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
