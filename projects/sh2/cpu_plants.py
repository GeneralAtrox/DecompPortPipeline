"""Manifests with the wrong CPU for their game, which `dp.py sh2-verify --plant` must refuse, and
right ones for the SH-1 and the SH-2. Only compiled cases need a GNU C for SuperH."""
from __future__ import annotations

import functools
import json
from dataclasses import replace
from pathlib import Path
from typing import Sequence

from compilers.sh2.cpu_plants import (
    FUNCTION,
    SH1,
    SH2,
    SOURCE,
    SYMBOLS,
    flag_outcome,
    gnu_compiler,
    small_game,
)
from core.stamp import short_temp_dir
from formats.elf import parse_elf_object
from matching.sh.fixtures import TEXT_VA, Content, Fixture, write_elf
from matching.sh.outcomes import Outcome, judged
from matching.sh.plants import ShPlantResult, run_plants
from matching.sh.verify import CPU, OPCODE, SIZE, ShFunction, ShIssue, ShReport, ShTu, verify_sh_tu
from projects.sh2.manifest import UnitResult, load_manifest, verify_manifest

_FORBIDDEN = {
    "gnu_sh_2.6.3": (["-m"], ["-m="], ["-ml"], ["-m3"], ["-m4"], ["-cpu=sh4"], [SH1, SH2], [SH2, SH1, "-O2"]),
    "shc_5.0_r26": (["-cpu="], ["-endian=little"], ["-cpu=sh4"], ["-cp=sh4"], ["-cpu=sh1", "-cpu=sh2"]),
}


def _write(folder: Path, code: bytes, compiler_id: str, flags: Sequence[str]) -> Path:
    for name in ("src", "include"):
        (folder / name).mkdir()
    (folder / "src" / "a.c").write_text(SOURCE)
    (folder / "image.bin").write_bytes(code)
    path = folder / "manifest.json"
    path.write_text(json.dumps({
        "image": "image.bin", "base_va": f"{TEXT_VA:08x}", "symbols": SYMBOLS,
        "compiler": {"id": compiler_id, "flags": [*flags]},
        "units": [{
            "source": "src/a.c", "va_start": TEXT_VA, "va_end": TEXT_VA + len(code),
            "functions": [{"name": FUNCTION, "va": TEXT_VA}],
        }],
    }))  # fmt: skip
    return path


def _forbidden() -> list[Outcome]:
    found = []
    for compiler_id, cases in _FORBIDDEN.items():
        for flags in cases:
            with short_temp_dir("sh2-cpu-plant") as folder:
                path = _write(folder, bytes(16), compiler_id, flags)
                reason = "contradict each other" if len(flags) > 1 else "is not for the Saturn"
                use = functools.partial(load_manifest, path)
                found.append(flag_outcome(f"{compiler_id} {' '.join(flags)}", reason, use))
    return found


def _verified(cpu: str, flags: Sequence[str]) -> UnitResult:
    """Keep the comparison report distinct from compiler and lint errors."""
    with short_temp_dir("sh2-cpu-plant") as folder:
        code = small_game(cpu).sections[0].data
        path = _write(folder, code, gnu_compiler().compiler_id, flags)
        findings, (result,) = verify_manifest(load_manifest(path))
    return replace(result, findings=(*findings, *result.findings))


def _opcode_mismatch(result: UnitResult) -> bool:
    report = result.report
    return (not result.error and not result.findings and result.status == "MISMATCH"
            and report is not None and report.checked_bytes > 0 and OPCODE in report.codes)


def _failed_comparison() -> list[Outcome]:
    failure = "compiler failed before comparison"
    opcode = ShReport((ShIssue(OPCODE, TEXT_VA, "different instruction"),), (FUNCTION,))
    size = ShReport((ShIssue(SIZE, TEXT_VA, "different size"),), (FUNCTION,), 8)
    cases = {
        "compiler error": UnitResult("a.c", error=failure),
        "error with stale report": UnitResult("a.c", replace(opcode, checked_bytes=8), error=failure),
        "zero bytes": UnitResult("a.c", opcode),
        "size only": UnitResult("a.c", size),
    }
    return [Outcome(name, () if _opcode_mismatch(result) else ("no opcode proof",))
            for name, result in cases.items()]


def _other_cpu() -> list[Outcome]:
    found = []
    for cpu, flags in ((SH1, [SH2, "-O2"]), (SH1, ["-O2"]), (SH2, [SH1, "-O2"])):
        result = _verified(cpu, flags)
        codes = tuple(sorted(result.report.codes)) if result.report else ()
        missing = () if _opcode_mismatch(result) else (f"opcode mismatch after compilation: {result}",)
        found.append(Outcome(f"{cpu} game with {' '.join(flags)}", codes, missing))
    return found


def _match_errors(cpu: str, *cases: Sequence[str]) -> list[str]:
    found = []
    for flags in cases:
        result = _verified(cpu, flags)
        if result.status != "MATCH":
            found.append(f"{' '.join(flags)}: {result}")
    return found


def instruction(word: int) -> Fixture:
    # The object and image agree exactly. Only the selected CPU can disqualify the opcode.
    code = word.to_bytes(2, "big") + bytes.fromhex("0009 000B 0009")
    if word & 0xF0FF == 0x0023:  # braf does not return
        code = code[:4]
    tu = ShTu(TEXT_VA, TEXT_VA + len(code), (ShFunction("f", TEXT_VA),))
    return Fixture(Content(code, {"f": 0}), write_elf, parse_elf_object, code, tu)


def _forbidden_instructions() -> list[Outcome]:
    found = []
    for word in (0x0127, 0x312D, 0x3125, 0x0123, 0x0103, 0x4110, 0x012F, 0x8D00, 0x8F00):
        fixture = instruction(word)
        for flag in (SH1, "-cpu=sh1"):
            report = verify_sh_tu(fixture.unit, fixture.image, fixture.tu, {}, flags=[flag])
            found.append(judged(f"{flag} {word:#06x}", report, CPU, at=0, users=["f"]))
    return found


FAULTS = {
    "sh2_instruction_on_sh1": _forbidden_instructions,
    "manifest_with_forbidden_flags": _forbidden,
    "verify_failure_as_opcode_mismatch": _failed_comparison,
}
COMPILED_FAULTS = {"manifest_for_the_other_cpu": _other_cpu}
COMPILED_CONTROLS = {
    "manifest_for_the_sh1": lambda: _match_errors(SH1, [SH1, "-O2"], [SH1, "-mb", "-O2"]),
    "manifest_for_the_sh2": lambda: _match_errors(SH2, ["-O2"], [SH2, "-O2"]),
}


def _load_errors() -> list[str]:
    with short_temp_dir("sh2-cpu-plant") as folder:
        flags = load_manifest(_write(folder, bytes(16), "gnu_sh_2.6.3", [SH1, "-O2"])).flags
    return [] if flags == (SH1, "-O2") else [f"the flags are read as {flags}"]


CONTROLS = {"manifest_that_names_the_sh1": _load_errors}


def run_manifest_plants() -> ShPlantResult:
    if gnu_compiler() is None:
        return run_plants(FAULTS, CONTROLS)
    return run_plants({**FAULTS, **COMPILED_FAULTS}, {**CONTROLS, **COMPILED_CONTROLS})
