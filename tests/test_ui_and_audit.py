"""`core.audit`, the status snapshot and its renderings, and the monitor on a live local port."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import threading
from html.parser import HTMLParser
from pathlib import Path

import pytest

from core import audit, serve
from core.audit_fixture import CAPPED, FIRST, GAP, SECOND, small_workspace
from core.audit_plants import FAULTS
from core.cleanroom import MARKER, CleanRoomViolation
from core.codec import SchemaError
from core.filelock import write_json
from core.headers.requests import enqueue_request, queue_path
from core.wave.orch_support import ledger_path, record_entry
from core.wave.orch_types import LedgerEntry
from core.schema import PAD_NAME, ChangeEvidence, HeaderChangeRequest
from core.workspace_facts import DOCUMENTS, read_facts
from matching.doctor.doctor_fixtures import has_msvc
from ui.monitor import render_html, render_json, render_terminal
from ui.server import LOOPBACK, BindRefused, MonitorServer, running
from ui.status import RamStatus, collect_status

RAM = RamStatus(40.0, 85.0, 25.6, 64.0)
HOSTILE = "<script>alert('x')</script>\"onload=\"x\x1b[2J"


@pytest.fixture
def project(work) -> Path:
    return small_workspace(work / "ws")


def header_request(name: str, text: str = "int food;", *, pad: bool = False) -> HeaderChangeRequest:
    return HeaderChangeRequest(
        name, "Hut.cpp", FIRST, "decl_count_window", text, text,
        (ChangeEvidence("V1", "0x401000"),), synthetic_pad=pad,
    )  # fmt: skip


def options(add, *words: str) -> tuple[argparse.Namespace, argparse.ArgumentParser]:
    parser = argparse.ArgumentParser()
    command = add(parser.add_subparsers())
    name = "audit" if add is audit.add_audit_command else "serve"
    return parser.parse_args([name, *words]), command


# --- the audit ---------------------------------------------------------------------------------


@pytest.mark.plant
def test_audit_plants_all_die_and_controls_pass():
    report = audit.run_audit_plants()
    assert report.survived == () and report.refused_controls == ()
    assert report.planted == len(FAULTS) >= 30 and report.controls >= 10 and report.passed


def test_audit_changes_nothing_and_counts_what_it_saw(project):
    def content():
        return {p: p.read_bytes() for p in project.parent.rglob("*") if p.is_file()}

    before = content()
    report = audit.audit_workspace(project)
    assert report.passed and report.findings == ()
    assert report.modes["mode_a"] == {"functions": 2, "matched": 2}
    assert report.modes["mode_b"] == {"functions": 1, "matched": 0}
    assert (report.checked["binaries"], report.checked["sources"], report.checked["verdicts"]) == (1, 2, 2)
    assert content() == before


def test_audit_command_exit_codes(project, capsys):
    assert audit.run_audit(*options(audit.add_audit_command, "--project", str(project))) == 0
    assert "audit ok: small" in capsys.readouterr().out
    (project.parent / "game.exe").write_bytes(b"MZ other")
    args = options(audit.add_audit_command, "--project", str(project.parent), "--json")
    assert audit.run_audit(*args) == 1
    found = json.loads(capsys.readouterr().out)
    assert not found["passed"]
    assert {one["code"] for one in found["findings"]} == {"binary-sha1", "binary-changed"}
    project.write_text("{", encoding="utf-8")
    assert audit.run_audit(*options(audit.add_audit_command, "--project", str(project))) == 2
    with pytest.raises(SchemaError):
        audit.audit_workspace(project)


def test_a_functions_mode_comes_from_its_own_unit(project):
    facts = read_facts(project)
    assert facts.placement(FIRST).mode == "mode_a"
    placed = facts.placement(CAPPED)
    assert (placed.mode, placed.unit, placed.blockers) == ("mode_b", "Pen.cpp", (GAP,))


def test_ps2_multipart_audit_accepts_part_builds_and_catches_tamper(work):
    import hashlib
    from core.audit_fixture import edit_artifact, edit_ledger, edit_project
    from core.schema import FastVerifyResult
    from core.wave.verdict_memo import VerdictMemo

    proj = small_workspace(work / "ps2")
    root = proj.parent
    raw_file = root / "game.exe"
    raw_sha256 = hashlib.sha256(raw_file.read_bytes()).hexdigest()
    view_sha256 = hashlib.sha256(b"synthesized elf view part 0").hexdigest()
    edit_project(lambda p: p["builds"][0].update(
        format="ps2", arch="mips_32_le", function_inputs={"worklist": "w.tsv", "discovery": "d.json"},
    ))(root)
    edit_artifact("ingest", lambda d: d["binaries"].__setitem__(0, d["binaries"][0] | {
        "key": "V1/0", "part": "main", "sha256": view_sha256, "file_sha256": raw_sha256,
    }))(root)
    memo = VerdictMemo(root / "state" / "verdicts")
    key = hashlib.sha256(b"ps2-v1-0").hexdigest()
    memo.record(key, FastVerifyResult("V1/0", FIRST, True, True, True, 1.0, 8, 8))
    edit_ledger(lambda f: f[FIRST].update(closed_builds=["V1/0"], verdict_keys={"V1/0": key}))(root)
    report = audit.audit_workspace(proj)
    assert report.passed and not report.findings, report.findings
    # Tampering file_sha256 in ingest must be caught as binary-changed
    edit_artifact("ingest", lambda d: d["binaries"][0].update(file_sha256="0" * 64))(root)
    tampered = audit.audit_workspace(proj)
    assert not tampered.passed and {f.code for f in tampered.findings} == {"binary-changed"}
    # Unknown non-ingested part key must still be refused as verdict-builds
    edit_artifact("ingest", lambda d: d["binaries"][0].update(file_sha256=raw_sha256))(root)
    key_bad = hashlib.sha256(b"ps2-v1-9").hexdigest()
    memo.record(key_bad, FastVerifyResult("V1/9", FIRST, True, True, True, 1.0, 8, 8))
    edit_ledger(lambda f: f[FIRST].update(closed_builds=["V1/9"], verdict_keys={"V1/9": key_bad}))(root)
    bad_part = audit.audit_workspace(proj)
    assert not bad_part.passed and {f.code for f in bad_part.findings} == {"verdict-builds"}


@pytest.mark.skipif(not has_msvc(), reason="MSVC 6 of bw1-decomp is not here")
def test_audit_passes_what_a_real_wave_wrote(project):
    from core.wave.wave_fixture import run_wave, small_spec

    root = project.parent
    spec = small_spec(root / "built", "int f(int a) { return a * 3; }\n", "int f(int a) { return a * 3; }\n")
    assert run_wave(root, spec).entry.is_match
    report = audit.audit_workspace(project)
    assert report.passed and report.modes["mode_a"]["matched"] == 3, report.errors


# --- the snapshot ------------------------------------------------------------------------------


def test_status_counts_ledger_requests_and_stages(project):
    root = project.parent
    record_entry(root, "?Eat@Hut@@QAEXXZ", LedgerEntry("TAMPER", 0.5, output_tokens=70))
    record_entry(root, "?Nap@Hut@@QAEXXZ", LedgerEntry("RETRY"))
    enqueue_request(root, header_request("hcr_1"))
    enqueue_request(root, header_request("hcr_2", f"struct {PAD_NAME}0;", pad=True))
    status = collect_status(root, ram=RAM)
    assert (status.tried, status.matched, status.tampered, status.retries) == (5, 2, 1, 1)
    assert status.subtiers == {"6A": 2, "6B": 0, "6C": 0, "6D": 0}
    assert status.modes["mode_b"] == {"known": 1, "tried": 1, "matched": 0}
    assert status.output_tokens == 70 and [r.request_id for r in status.queued] == ["hcr_1", "hcr_2"]
    assert status.ingest == {"binaries": 1, "units": 2, "compiler_gaps": 1}
    assert status.symbols["names"] == 3 and status.artifacts["headers"] == "absent"
    assert json.loads(render_json(status))["ram"]["brake_pct"] == 85.0
    text = render_terminal(status)
    for part in ("Mode A", "6D", "TAMPER 1", "RETRY 1", "queued: 2", "dummy padding", "brake at 85%: clear"):
        assert part in text
    assert "BRAKED" in render_terminal(collect_status(root, ram=RamStatus(91.0, 85.0, 58.0, 64.0)))


def test_status_of_empty_and_damaged_workspaces(work, project):
    empty = work / "empty"
    empty.mkdir()
    status = collect_status(empty)
    assert status.known == 0 and 0 < status.ram.used_pct <= 100
    assert "no project.json" in render_terminal(status) and "empty" in render_html(status)
    root = project.parent
    for path in (ledger_path(root), queue_path(root), root / DOCUMENTS["ingest"][0]):
        path.write_text("{", encoding="utf-8")
    write_json(root / DOCUMENTS["symbols"][0], {
        "schema": "onboard-symbols/1", "builds": {"V1": {"names": [1, None]}, "V2": 3},
    })  # fmt: skip
    status = collect_status(root)
    assert status.artifacts["ledger"] == status.artifacts["ingest"] == "damaged"
    assert len(status.warnings) == 3 and render_html(status)


@pytest.mark.plant
def test_status_refuses_a_clean_room_workspace(project):
    (project.parent / MARKER).write_text("test truth only", encoding="utf-8")
    with pytest.raises(CleanRoomViolation):
        collect_status(project.parent)


class Page(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.names: set[str] = set()
        self.links: list[str] = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.names |= {name for name, _ in attrs}
        self.links += [value for name, value in attrs if name in ("src", "href")]


@pytest.mark.plant
def test_hostile_names_stay_text(project):
    root = project.parent
    data = json.loads(project.read_bytes())
    write_json(project, data | {"name": HOSTILE})
    record_entry(root, HOSTILE, LedgerEntry("UNMATCHED", reason=HOSTILE))
    enqueue_request(root, header_request(HOSTILE, HOSTILE))
    status = collect_status(root, ram=RAM)
    text = render_html(status)
    page = Page(text)
    assert "script" not in page.tags and "onload" not in page.names and not page.links
    assert "&lt;script&gt;" in text and "<script" not in text
    assert "\x1b" not in render_terminal(status)
    assert "\x1b" not in audit.report_text(audit.audit_workspace(project))


# --- the live monitor --------------------------------------------------------------------------


def ask(server: MonitorServer, path: str, method: str = "GET", host: str | None = None):
    port = server.server_address[1]
    link = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
    try:
        link.request(method, path, headers={"Host": host or f"{LOOPBACK}:{port}"})
        reply = link.getresponse()
        return reply, reply.read()
    finally:
        link.close()


def test_live_monitor_answers_on_an_ephemeral_port(project):
    root = project.parent
    enqueue_request(root, header_request("hcr_1", HOSTILE))
    with running(MonitorServer(project, 0, fresh_s=0.0)) as server:
        assert server.server_address[0] == LOOPBACK and server.server_address[1] > 0
        reply, body = ask(server, "/healthz")
        assert reply.status == 200 and json.loads(body) == {"ok": True}
        reply, body = ask(server, "/api/status")
        assert reply.status == 200 and json.loads(body)["matched"] == 2
        assert reply.headers["Content-Type"].startswith("application/json")
        record_entry(root, "?Eat@Hut@@QAEXXZ", LedgerEntry("TAMPER"))
        assert json.loads(ask(server, "/api/status")[1])["outcomes"]["TAMPER"] == 1
        functions = json.loads(ask(server, "/api/ledger")[1])["functions"]
        assert functions[SECOND]["mode"] == "mode_a" and functions[CAPPED]["blockers"] == [GAP]
        assert ask(server, "/api/wave")[1] == ask(server, "/api/ledger")[1]
        assert json.loads(ask(server, "/api/requests")[1])["requests"][0]["change"] == HOSTILE
        reply, body = ask(server, "/")
        assert reply.headers["Content-Type"].startswith("text/html") and b"<script" not in body
        assert "default-src 'none'" in reply.headers["Content-Security-Policy"]
        assert ask(server, "/", "HEAD")[1] == b""
        assert ask(server, "/project.json")[0].status == 404
        assert ask(server, "/../project.json")[0].status == 404
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            assert ask(server, "/api/status", method)[0].status == 405
        assert ask(server, "/", host="evil.example")[0].status == 403
        port = server.server_address[1]
        assert ask(server, "/healthz", host=f"localhost:{port}")[0].status == 200
    with pytest.raises(OSError):
        socket.create_connection((LOOPBACK, port), timeout=2).close()
    assert not [t for t in threading.enumerate() if t.name == "dp-monitor"]


def test_live_monitor_outlives_a_workspace_that_turns_bad(project):
    with running(MonitorServer(project, 0, fresh_s=0.0)) as server:
        (project.parent / MARKER).write_text("test truth only", encoding="utf-8")
        assert ask(server, "/api/status")[0].status == 500
        assert ask(server, "/healthz")[0].status == 200


@pytest.mark.plant
@pytest.mark.parametrize("host", ["0.0.0.0", "", "::", "::1", "192.168.1.5", "localhost", "example.org"])
def test_any_other_address_is_refused(project, host, capsys):
    with pytest.raises(BindRefused):
        MonitorServer(project, 0, host=host)
    args = options(serve.add_serve_command, "--project", str(project), "--port", "0", f"--host={host}")
    assert serve.run_serve(*args) == 2
    assert "listens only on" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="the option is of Windows")
def test_port_cannot_be_taken_over(project):
    with running(MonitorServer(project, 0)) as server:
        with pytest.raises(OSError):
            MonitorServer(project, server.server_address[1])


def test_serve_command_ends_by_itself_and_checks_the_project(project, capsys):
    words = ("--project", str(project), "--port", "0", "--seconds", "0.3")
    assert serve.run_serve(*options(serve.add_serve_command, *words)) == 0
    assert "monitor stopped" in capsys.readouterr().out
    assert serve.run_serve(*options(serve.add_serve_command, "--project", str(project), "--once")) == 0
    assert "Mode A" in capsys.readouterr().out
    missing = str(project.parent / "none" / "project.json")
    assert serve.run_serve(*options(serve.add_serve_command, "--project", missing, "--once")) == 2
    (project.parent / MARKER).write_text("test truth only", encoding="utf-8")
    assert serve.run_serve(*options(serve.add_serve_command, *words)) == 1
