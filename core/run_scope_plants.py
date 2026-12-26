"""Faults of a `--plant` run that shares the host with another one: a temp folder that both want, which
one of them then waits for in vain, and a compiler that is given up while it only waits its turn."""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import dp
from core import onboard_gates, prepare_gates, stamp, wave_cli
from core.header_compile import HeaderCompiler
from core.run_scope import TEMP_SCOPE, compiler_timeout, own_key
from matching.multi_ver import CompileJob
from matching.variant_compile import CompilerBackend
from symbols.plant_report import PlantReport

Checks = dict[str, bool]
_LEAST_S = 180.0
_VARIABLES = ("DP_TEMP_SCOPE", "DP_COMPILER_TIMEOUT_S")
_ELSEWHERE = {"checkout": ("core.wave_cli.__file__", str(Path("C:/other/core/wave_cli.py"))), "process": ("os.getpid", lambda: 1)}


def _patience() -> dict[str, float]:
    """How long each kind of job waits for its compiler where nobody says."""
    toolchain = SimpleNamespace(binaries=(), stamp="")
    jobs = {
        "a source": CompileJob(toolchain, (), "", None), "a header": HeaderCompiler("V1", toolchain, ()),
        "a variant": CompilerBackend(toolchain, ("/c", "{src}")),
    }  # fmt: skip
    return {name: job.timeout_s for name, job in jobs.items()}


_RUNNERS = {
    "audit": "core.audit._run_plants", "verify": "dp.run_plants",
    "x360-verify": "projects.x360_cli._plants", "sh2-verify": "projects.sh2_cli._plants",
    "m68k-verify": "projects.m68k_cli._plants",
}


def _during(command: str) -> tuple[str, dict[str, float]]:
    """The folder of one key, and the patience, while the suites of this command run."""
    seen: list[tuple[str, dict[str, float]]] = []

    def suite(*_: object) -> list:
        seen.append((str(stamp.short_temp_path("a suite's folder")), _patience()))
        return []

    names = ("_sandbox_plants", "_wave_plants", "_local_worker_plants", "_matching_plants")
    report = {"one": lambda: suite() or PlantReport(0, (), 0, ())}
    with (
        patch.multiple(wave_cli, **dict.fromkeys(names, suite)), patch.object(prepare_gates, "SUITES", report),
        patch.object(onboard_gates, "SUITES", report), contextlib.redirect_stdout(io.StringIO()),
        patch(_RUNNERS[command], suite) if command in _RUNNERS else contextlib.nullcontext(),
    ):  # fmt: skip
        dp.main([command, "--plant", "--json"])
    return seen[0]


def _wave_folder(**elsewhere: object) -> str:
    """The folder that the wave suites run in; empty if it is still taken after a moment."""
    seen: list[str] = []
    taken = partial(stamp.short_temp_dir, timeout_s=0.5)
    with (
        patch("core.ledger_plants.run_wave_plants", lambda folder: seen.append(str(folder)) or {}),
        patch.object(stamp, "short_temp_dir", taken), contextlib.suppress(TimeoutError, OSError),
        contextlib.ExitStack() as stack,
    ):  # fmt: skip
        for name, value in elsewhere.values():
            stack.enter_context(patch(name, value))
        wave_cli._wave_plants()
    return seen[0] if seen else ""


def host_plants(_: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    with patch.dict(os.environ):
        os.environ[TEMP_SCOPE] = own_key("host controls")
        with stamp.short_temp_dir("wave plants"):
            faults["the wave suites wait for whoever has their folder by its plain name"] = not _wave_folder()
        own = _wave_folder()
        for name, where in _ELSEWHERE.items():
            faults[f"another {name} has the wave suites' folder"] = _wave_folder(other=where) == own
        controls["one run has one folder"] = own != "" and _wave_folder() == own
        for name in _VARIABLES:  # as at the start of a command: this may be a suite of one itself
            os.environ.pop(name, None)
        usual, shared = _patience(), str(stamp.short_temp_path("a suite's folder"))
        for command in ("wave", "permute", "prepare", "onboard", *_RUNNERS):
            folder, patience = _during(command)
            faults[f"{command} --plant: its suites use the folders of the rest of the host"] = folder == shared
            with patch("os.getpid", return_value=1):
                faults[f"{command} --plant: two processes share a folder"] = _during(command)[0] == folder
            with patch("core.run_scope.__file__", "other/core/run_scope.py"):
                faults[f"{command} --plant: two checkouts share a folder"] = _during(command)[0] == folder
            for kind, seconds in patience.items():
                faults[f"{command} --plant: a compiler has under 180 s for {kind}"] = seconds < _LEAST_S
            controls[f"{command} --plant: nothing of it stays behind"] = (
                _patience() == usual and str(stamp.short_temp_path("a suite's folder")) == shared
            )
        os.environ["DP_COMPILER_TIMEOUT_S"] = "240"
        faults["the environment has no say in how long a compiler may take"] = _patience() != dict.fromkeys(usual, 240.0)
        os.environ["DP_COMPILER_TIMEOUT_S"] = "1e100"
        faults["a huge finite compiler limit overflows the wait"] = _patience() != dict.fromkeys(usual, 86400.0)
        try:
            probe = subprocess.run([sys.executable, "-c", "pass"], timeout=compiler_timeout(), shell=False)
            controls["a short job finishes under a huge limit"] = probe.returncode == 0
        except (OverflowError, subprocess.TimeoutExpired):
            controls["a short job finishes under a huge limit"] = False
        given = CompileJob(SimpleNamespace(binaries=()), (), "", None, timeout_s=0.5)
        controls["a job that names its own limit keeps it"] = given.timeout_s == 0.5
        for text in ("nan", "inf", "-1", "soon", "1"):
            os.environ["DP_COMPILER_TIMEOUT_S"] = text
            controls[f"{text!r} is no such limit"] = _patience() == usual
    controls["without a suite the limits are the usual ones"] = usual == {"a source": 60.0, "a header": 60.0, "a variant": 30.0}
    return faults, controls
