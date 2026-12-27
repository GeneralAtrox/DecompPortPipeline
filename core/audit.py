"""`dp.py audit`: whether what a workspace claims is still backed by what lies in it.

Nothing is compiled, run or changed. The audit re-hashes the programs and every matched source and
compares them with the project and the ledger; the checks are in `core.audit_checks`. It can't tell
a source that was changed together with its hash in the ledger: the next wave can, because a
verdict's key covers the source. A match is one of objects here: whether the linked program is the
same is for Mode A's link gate to say.

Exit codes: 0 nothing is wrong, 1 something is, 2 the project can't be read.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from core.cleanroom import CleanRoomViolation
from core.codec import Record
from core.run_scope import plant_run

if TYPE_CHECKING:
    from symbols.plant_report import PlantReport

MAX_SHOWN = 40
MSVC_SUITE = "generic MSVC adapter"


@dataclass(frozen=True)
class Finding(Record):
    """An error means that a claim of the workspace does not hold."""

    severity: Literal["error", "warning"]
    code: str
    where: str
    detail: str


@dataclass(frozen=True)
class AuditReport(Record):
    """`checked` counts what was looked at, so that a pass over nothing shows as such."""

    project: str
    findings: tuple[Finding, ...] = ()
    modes: dict[str, dict[str, int]] = field(default_factory=dict)
    checked: dict[str, int] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)

    @property
    def errors(self) -> tuple[Finding, ...]:
        return tuple(one for one in self.findings if one.severity == "error")

    @property
    def passed(self) -> bool:
        return not self.errors

    @property
    def codes(self) -> frozenset[str]:
        """The kinds of errors."""
        return frozenset(one.code for one in self.errors)


def audit_workspace(project_json: str | os.PathLike[str]) -> AuditReport:
    """Raises for a project that can't be read, and CleanRoomViolation for one that reaches a
    clean-room repository. All else is a finding."""
    from core.audit_checks import CHECKS, Audit
    from core.schema import load_project
    from core.workspace_facts import project_file, read_facts

    path = project_file(project_json)
    project = load_project(path)  # raises, where `read_facts` only takes a note
    audit = Audit(read_facts(path))
    for check in CHECKS:
        check(audit)
    order = {"error": 0, "warning": 1}
    findings = sorted(set(audit.findings), key=lambda f: (order[f.severity], f.code, f.where, f.detail))
    return AuditReport(
        project.name, tuple(findings), audit.modes, dict(sorted(audit.checked.items())),
        audit.facts.states,
    )  # fmt: skip


def run_audit_plants() -> PlantReport:
    """Tampered workspaces, all to be refused, beside sound ones."""
    from core.audit_plants import run_plants

    return run_plants()


# --- the command -------------------------------------------------------------------------------


def report_json(report: AuditReport) -> dict[str, Any]:
    return {"passed": report.passed, **report.to_json()}


def report_text(report: AuditReport) -> str:
    lines = []
    for severity in ("error", "warning"):
        found = [one for one in report.findings if one.severity == severity]
        lines += [
            f"{severity.upper():<8}{one.code}: {one.where}: {one.detail}" for one in found[:MAX_SHOWN]
        ]
        if len(found) > MAX_SHOWN:
            kinds = Counter(one.code for one in found)
            counts = ", ".join(f"{code} {count}" for code, count in sorted(kinds.items()))
            lines.append(f"{severity.upper():<8}{len(found) - MAX_SHOWN} more, in all: {counts}")
    lines += [
        f"{mode}: {count['matched']} of {count['functions']} functions match as objects"
        for mode, count in report.modes.items()
    ]
    lines.append("checked: " + ", ".join(f"{name} {n}" for name, n in report.checked.items()))
    if absent := [name for name, state in report.artifacts.items() if state == "absent"]:
        lines.append(f"not there yet: {', '.join(absent)}")
    warnings = len(report.findings) - len(report.errors)
    lines.append(
        f"audit {'ok' if report.passed else 'FAIL'}: {report.project}, "
        f"{len(report.errors)} errors, {warnings} warnings"
    )
    # Names come from programs: nothing in them may steer the terminal.
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)


def add_audit_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("audit", help="check that what a workspace claims is backed by it")
    parser.add_argument("--project", help="the workspace's project.json, or its folder")
    parser.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    parser.add_argument("--sandbox", action="store_true", help="run only the execution checks with --plant")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def _run_plants(as_json: bool, sandbox: bool) -> int:
    """The faults of a workspace and those of the completion modes, in one table."""
    from core.exec_plants import contention_report, crash_report, lint_report
    from core.onboard_gates import print_gates
    from modes.mode_plants import run_mode_plants, suites
    from projects.authentic import authentic_sources
    from projects.bw1_gate_plants import run_bw1_gate_plants
    from projects.bw1_mac_null_plants import run_bw1_mac_null_plants
    from projects.bw1_ref_plants import run_bw1_ref_plants
    from projects.bw1_split_input_plants import run_bw1_split_input_plants
    from projects.bw1_split_plants import run_bw1_split_plants
    from projects.msvc_plants import run_msvc_plants

    reports = {"execution AST": lint_report(), "four parallel workers": contention_report()}
    if os.name == "nt":
        reports["heavy slot recovery"] = crash_report()
    if sandbox:
        return print_gates(reports, "audit --plant --sandbox", as_json)
    reports |= {
        "workspace audit": run_audit_plants(),
        **run_mode_plants(authentic_sources()),
        "BW1 Mac null-vs-inlined": run_bw1_mac_null_plants(),
        "BW1 Mac change check": run_bw1_ref_plants(),
        "BW1 dtk split": run_bw1_split_plants(),
        "BW1 dtk split inputs": run_bw1_split_input_plants(),
        "BW1 gates and relink": run_bw1_gate_plants(),
    }
    missing = list(suites()[1])
    if (msvc := run_msvc_plants()) is None:
        missing.append(MSVC_SUITE)
    else:
        reports[MSVC_SUITE] = msvc
    if missing:
        print(f"not run, no compiler here: {', '.join(missing)}", file=sys.stderr)
    return print_gates(reports, "audit --plant", as_json)


def run_audit(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.plant:
        with plant_run():
            return _run_plants(args.json, args.sandbox)
    if args.sandbox:
        parser.error("--sandbox needs --plant")
    if not args.project:
        parser.error("give --project, or --plant")
    try:
        report = audit_workspace(args.project)
    except CleanRoomViolation as error:
        print(f"audit FAIL: clean room: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"audit: {error}", file=sys.stderr)
        return 2
    text = json.dumps(report_json(report), indent=2) if args.json else report_text(report)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))
    return 0 if report.passed else 1
