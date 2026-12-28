"""`dp.py wave` against a frozen PCH, in a build of two programs and with a header that starts up
something of its own in every object. Compilers only compile."""
from __future__ import annotations

import json

import pytest

from core.onboard.onboard import open_workspace
from core.wave.check import check_builds
from core.wave.project import load_wave
from matching.doctor.doctor_fixtures import has_msvc
from tests.binary_fixtures import COFF_TEXT, Sec, pe_file
from tests.test_phase4_cli import CASE, project, run

pytestmark = pytest.mark.skipif(not has_msvc(), reason="MSVC 6 of bw1-decomp is not here")
PCH = """struct Start { Start(); ~Start(); int state; };
static Start start_up;
"""


def frozen_project(folder):
    """(project.json, the function's name, its unit, the wave), prepared from the frozen headers."""
    path, name = project(folder)
    home = path.parent
    (home / "include" / "Pch.h").write_text(PCH, encoding="utf-8")
    (home / "other.dll").write_bytes(pe_file([Sec(".text", b"\xc3", COFF_TEXT, va=0x401000)]))
    content = json.loads(path.read_bytes())
    build = content["builds"][0]
    build["binaries"].append({"name": "other.dll", "path": "other.dll"})
    build["base_cflags"].append("/Zi")
    build["pch"] = {"header": "Pch.h", "pch_name": "Pch.pch"}  # found below `header_roots`
    path.write_text(json.dumps(content), encoding="utf-8")
    onboard = run("onboard", "--project", str(path), "--until", "headers", "--json")
    assert onboard.returncode == 0, onboard.stdout + onboard.stderr
    headers = json.loads(onboard.stdout)
    assert len(headers["pch"]) == 1 and not headers["skipped"]
    prepared = run("prepare", "--project", str(path), "--no-ghidra", "--wave", headers["wave_id"])
    assert prepared.returncode == 0, prepared.stdout + prepared.stderr
    packets = home / ".work" / "prepare"
    rows = json.loads((packets / "index.json").read_bytes())["functions"]
    row = next(row for row in rows if row["name"] == name)
    (packets / row["starter"]).write_text(CASE.near, encoding="utf-8")
    return path, name, row["unit"], headers["wave_id"]


def test_wave_reads_the_frozen_pch(work):
    path, name, unit, wave_id = frozen_project(work)
    result = run("wave", "--project", str(path), "--wave", wave_id, "--unit", unit, "--json")
    assert result.returncode == 0, result.stdout + result.stderr
    entry = json.loads(result.stdout)["functions"][name]
    assert entry["outcome"] == "MATCHED_6D", result.stdout + result.stderr

    _, specs, _ = load_wave(path, unit, wave_id)
    spec = specs[name]
    builds = spec.sealed_builds()
    (build,) = builds
    assert build.job.build_id == "V1/game.exe"
    pch = next(flag for flag in build.job.flags if flag.startswith("/Fp"))
    assert str(open_workspace(path).root / "state" / "snapshots" / wave_id) in pch

    def check(source: str):
        return check_builds(builds, source.encode(), snapshot=spec.snapshot)

    assert check(CASE.wanted).verified
    for own in ("static Start mine;", "int mine;", "int f(); static int mine = f();",
                "void mine() {}"):  # fmt: skip
        refused = check(f"{own}\n{CASE.wanted}")
        assert not refused.verified and "the source also defines" in refused.detail, own
