"""`dp.py onboard --plant`: every planted fault of Phase 2, in one table."""
from __future__ import annotations

import json
import sys

from compilers.plants import run_compiler_plants
from core.run_scope import plant_run
from symbols.cold.bridge_plants import run_cold_bridge_plants
from symbols.cold.plants import run_cold_plants
from symbols.cross_build import run_cross_build_plants
from symbols.cross_game import run_cross_game_plants
from symbols.readers.debug_plants import run_controls
from symbols.library_plants import run_library_plants
from symbols.plant_report import PlantReport
from symbols.range_plants import run_range_plants
from symbols.readers.rtc_rtti_asserts import run_debug_rtc_plants
from symbols.sdk_matcher import run_sdk_plants


def _debug_report() -> PlantReport:
    faults, controls = run_debug_rtc_plants(), run_controls()
    return PlantReport(
        len(faults),
        tuple(name for name, rejected in faults if not rejected),
        len(controls),
        tuple(name for name, read in controls if not read),
    )


SUITES = {
    "compiler fingerprint": run_compiler_plants,
    "debug, RTC and RTTI": _debug_report,
    "PE code and functions": run_range_plants,
    "SDK sweeper": run_sdk_plants,
    "cross-build aligner": run_cross_build_plants,
    "cross-game transplant": run_cross_game_plants,
    "symbol library": run_library_plants,
    "cold Win32 synthesizer": run_cold_plants,
    "cold header bridge": run_cold_bridge_plants,
}


def run_gates(as_json: bool = False) -> int:
    """0 if every fault was rejected and every sound control accepted, else 1. A suite whose
    compiler is not on this machine is named, and not counted."""
    with plant_run():
        found = {name: run() for name, run in SUITES.items()}
    if missing := [name for name, report in found.items() if report is None]:
        print(f"not run, no compiler here: {', '.join(missing)}", file=sys.stderr)
    reports = {name: report for name, report in found.items() if report is not None}
    return print_gates(reports, "onboard --plant", as_json)


def print_gates(reports: dict[str, PlantReport], command: str, as_json: bool = False) -> int:
    """One row for each suite. 0 if every one passed, else 1."""
    passed = all(report.passed for report in reports.values())
    planted = sum(report.planted for report in reports.values())
    rejected = sum(report.rejected for report in reports.values())
    controls = sum(report.controls for report in reports.values())
    refused = sum(len(report.refused_controls) for report in reports.values())
    if as_json:
        suites = {
            name: {
                "planted": report.planted,
                "rejected": report.rejected,
                "survived": list(report.survived),
                "controls": report.controls,
                "refused_controls": list(report.refused_controls),
            }
            for name, report in reports.items()
        }
        print(json.dumps({
            "passed": passed, "planted": planted, "rejected": rejected,
            "controls": controls, "refused_controls": refused, "suites": suites,
        }, indent=2))  # fmt: skip
        return 0 if passed else 1
    print(f"{'suite':<24}{'planted':>8}{'rejected':>9}{'survived':>9}{'controls':>9}{'refused':>8}")
    for name, report in reports.items():
        print(
            f"{name:<24}{report.planted:>8}{report.rejected:>9}{len(report.survived):>9}"
            f"{report.controls:>9}{len(report.refused_controls):>8}"
        )
    for name, report in reports.items():
        for fault in report.survived:
            print(f"SURVIVED {name}: {fault}")
        for control in report.refused_controls:
            print(f"REFUSED correct input: {name}: {control}")
    print(
        f"{command} {'ok' if passed else 'FAIL'}: {rejected} of {planted} faults rejected, "
        f"{refused} of {controls} correct inputs refused"
    )
    return 0 if passed else 1
