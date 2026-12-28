"""`dp.py prepare --plant`: every planted fault of Phase 3 and of the idiom index, in one table."""
from __future__ import annotations

from core.wave.access_plants import run_access_plants
from core.headers.header_plants import run_header_plants
from core.wave.idiom_plants import run_idiom_plants
from core.onboard.input_plants import run_input_plants
from core.onboard.gates import print_gates
from core.onboard.prepare_plants import scoped_plants
from core.run_scope import plant_run
from matching.broker_plants import run_broker_controls, run_broker_plants
from matching.starter.abi_plants import run_abi_plants
from matching.starter.starter_plants import run_starter_plants
from symbols.plant_report import PlantReport


def _broker_report() -> PlantReport:
    result, controls = run_broker_plants(), run_broker_controls()
    survived = tuple(
        f"{gate['fault']}: {gate['planted'] - gate['rejected']} of {gate['planted']}"
        for gate in result["gates"]
        for _ in range(gate["planted"] - gate["rejected"])
    )
    refused = tuple(name for name, accepted in controls.items() if not accepted)
    return PlantReport(result["planted"], survived, len(controls), refused)


SUITES = {
    "unit packets, SDK and references": scoped_plants,
    "programs and functions": run_input_plants,
    "constants and variables": run_access_plants,
    "headers, lean proof, canary": run_header_plants,
    "broker, dossier, RAM brake": _broker_report,
    "idiom index": run_idiom_plants,
    "starter prototypes": run_starter_plants,
    "starter conventions": run_abi_plants,
}


def run_gates(as_json: bool = False) -> int:
    """0 if every fault was rejected and every sound control accepted, else 1."""
    with plant_run():
        reports = {name: run() for name, run in SUITES.items()}
    return print_gates(reports, "prepare --plant", as_json)
