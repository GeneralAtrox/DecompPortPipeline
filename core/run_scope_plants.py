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
from compilers.sh2 import drivers as sh2_drivers
from compilers.x360 import drivers as x360_drivers
from core.onboard import gates as onboard_gates, prepare_gates
from core import stamp
from core.wave import cli as wave_cli
from core.headers.compile import HeaderCompiler
from core.run_scope import TEMP_SCOPE, compiler_timeout, own_key
from core.worker.sandbox_exec import SandboxExec
from matching.m68k import msvc as m68k_msvc
from matching.multi_ver import CompileJob
from matching.variant_compile import CompilerBackend
from modes.mode_c import zword as mode_c_zword
from modes.mode_a.linked import LinkStep
from projects.dtk import debug_pair, tools as dtk_tools
from projects.msvc import fixture as msvc_fixture
from games.skies import relink as skies_relink
from games.bw1 import relink as bw1_relink, split_check as bw1_split_check
from symbols.cold import emit as cold_emit, fixtures as cold_fixtures
from symbols.readers import dwarf as dwarf_reader
from symbols.plant_report import PlantReport

Checks = dict[str, bool]
_LEAST_S = 180.0
_VARIABLES = ("DP_TEMP_SCOPE", "DP_COMPILER_TIMEOUT_S")
_ELSEWHERE = {"checkout": ("core.wave.cli.__file__", str(Path("C:/other/core/wave/cli.py"))), "process": ("os.getpid", lambda: 1)}


def _patience() -> dict[str, float]:
    """How long each kind of job waits for its compiler where nobody says."""
    toolchain = SimpleNamespace(binaries=(), stamp="")
    jobs = {
        "a source": CompileJob(toolchain, (), "", None), "a header": HeaderCompiler("V1", toolchain, ()),
        "a variant": CompilerBackend(toolchain, ("/c", "{src}")),
    }  # fmt: skip
    waits = {name: job.timeout_s for name, job in jobs.items()}
    xenon = x360_drivers.XenonCompiler("probe", Path(), (), None)
    sh2 = sh2_drivers.Sh2Compiler("probe", "shc", ())
    with x360_drivers.staged(xenon) as xbox, sh2_drivers.staged(sh2) as sh:
        waits["a direct Xenon stage"] = x360_drivers.Stage(xenon, xbox.folder).timeout_s
        waits["a direct SH-2 stage"] = sh2_drivers.Stage(sh2, sh.folder).timeout_s
        waits.update(_compiler_waits(xbox, sh))
        waits.update(_project_waits(xbox.folder))
    return waits


def _compiler_waits(xbox: x360_drivers.Stage, sh: sh2_drivers.Stage) -> dict[str, float]:
    """Observe the actual wait arguments without requiring installed toolchains."""
    folder = xbox.folder
    tool = folder / "cl.exe"
    result = folder / "work.obj"
    result.touch()
    ok = subprocess.CompletedProcess([], 0, b"", b"")
    with (
        patch.object(SandboxExec, "run", return_value=ok) as run,
        patch.object(mode_c_zword, "vet_tool", return_value=tool),
    ):
        xbox._run("cl.exe", ())
        sh._write("", {})
        sh._run(["shc.exe"])
        m68k_msvc.run_compiler(m68k_msvc.Toolset(tool, ()), folder, ())
        cold_fixtures._run([tool], folder, result)
        mode_c_zword.visual_cpp(tool)("", folder)
        drivers = ("Xenon", "SH-2", "MC68000", "cold fixtures", "Mode C")
        return {name: call.kwargs["timeout"] for name, call in zip(drivers, run.call_args_list, strict=True)}


def _project_waits(folder: Path, limit: float | None = None) -> dict[str, float]:
    """Observe tool invocations, including the split and the link of the same DOL."""
    tool = folder / "tool.exe"
    tool.touch()
    chain = SimpleNamespace(command=(str(tool),))
    opts = {} if limit is None else {"timeout_s": limit}
    waits = {}
    with patch.object(SandboxExec, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
        cold_emit.compile_header(tool, "", "", folder, **opts)
        waits["cold header"] = run.call_args.kwargs["timeout"]
        bw1_relink.run([tool], folder, **opts)
        waits["BW1"] = run.call_args.kwargs["timeout"]
        dtk_tools._run(tool, **({} if limit is None else {"timeout": limit}))
        waits["dtk"] = run.call_args.kwargs["timeout"]
        if limit is not None:
            return waits
        msvc_fixture._run(str(tool), folder=folder)
        waits["MSVC fixture"] = run.call_args.kwargs["timeout"]
        (folder / "pair.elf").touch()
        with (
            patch.object(debug_pair, "_objects", return_value={}),
            patch.object(debug_pair, "sdk_compiler", return_value=HeaderCompiler("V1", chain, ())),
            patch.object(debug_pair, "run_compiler", return_value=tool),
            patch.object(debug_pair, "toolchain", return_value=chain),
            patch.object(debug_pair, "mwcc_view", return_value=b""),
            patch.object(debug_pair, "load_binary", return_value=SimpleNamespace(symbols=())),
        ):
            debug_pair._link(folder, (), (), folder)
            waits["debug pair"] = run.call_args.kwargs["timeout"]
        config = folder / "original"
        config.mkdir()
        splits = config / "splits.txt"
        splits.touch()
        version = SimpleNamespace(build_id="probe", compiler="probe", symbols=[splits], binaries=[(tool, "0" * 40)])
        build = folder / "build"
        build.mkdir()
        (build / "ldscript.lcf").write_text(skies_relink._USUAL_STACK + skies_relink._UNUSED)
        (build / "config.json").write_text('{"units":[]}')
        with patch.object(skies_relink, "toolchain", return_value=chain):
            link = skies_relink.DolLink(SimpleNamespace(version=version), folder, {}).prepare({})
            waits["Skies split"] = run.call_args.kwargs["timeout"]
            waits["Skies link"] = link.step(()).timeout_s
        waits["Mode A link"] = LinkStep("probe", (), tool, "").timeout_s
        (folder / "build.ninja").touch()
        link.dol.touch()
        with patch("shutil.which", return_value=str(tool)):
            dtk_tools.ninja_relink(folder)
            waits["Ninja build"] = run.call_args.kwargs["timeout"]
        bw1_split_check.dtk_split(tool)(folder)
        waits["BW1 split"] = run.call_args.kwargs["timeout"]
        dwarf_reader._dwarfdump_functions(str(tool), tool, SimpleNamespace())
        waits["DWARF dump"] = run.call_args.kwargs["timeout"]
    return waits


_RUNNERS = {
    "audit": "core.audit._run_plants", "verify": "dp.run_plants",
    "x360-verify": "projects.x360.cli._plants", "sh2-verify": "projects.sh2.cli._plants",
    "m68k-verify": "projects.m68k.cli._plants",
}


def _during(command: str) -> tuple[str, dict[str, float]]:
    """The scope key, and the patience, while the suites of this command run."""
    seen: list[tuple[str, dict[str, float]]] = []

    def suite(*_: object) -> list:
        seen.append((os.environ.get(TEMP_SCOPE, ""), _patience()))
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
        patch("core.wave.ledger_plants.run_wave_plants", lambda folder: seen.append(str(folder)) or {}),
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
        controls["each run gets its own folder"] = own != "" and _wave_folder() not in ("", own)
        for name in _VARIABLES:  # as at the start of a command: this may be a suite of one itself
            os.environ.pop(name, None)
        usual, shared = _patience(), os.environ.get(TEMP_SCOPE, "")
        for command in ("wave", "permute", "prepare", "onboard", *_RUNNERS):
            folder, patience = _during(command)
            faults[f"{command} --plant: its suites use the folders of the rest of the host"] = folder == shared
            with patch("os.getpid", return_value=1):
                faults[f"{command} --plant: two processes share a folder"] = _during(command)[0] == folder
            with patch("core.run_scope.__file__", "other/core/run_scope.py"):
                faults[f"{command} --plant: two checkouts share a folder"] = _during(command)[0] == folder
            for kind, seconds in patience.items():
                faults[f"{command} --plant: wrong compiler limit for {kind}"] = seconds != max(_LEAST_S, usual[kind])
            controls[f"{command} --plant: nothing of it stays behind"] = (
                _patience() == usual and os.environ.get(TEMP_SCOPE, "") == shared
            )
        os.environ["DP_COMPILER_TIMEOUT_S"] = "240"
        expected = {name: max(240.0, seconds) for name, seconds in usual.items()}
        faults["the environment has no say in how long a compiler may take"] = _patience() != expected
        os.environ["DP_COMPILER_TIMEOUT_S"] = "1e100"
        faults["a huge finite compiler limit overflows the wait"] = _patience() != dict.fromkeys(usual, 86400.0)
        try:
            probe = SandboxExec.run([sys.executable, "-c", "pass"], timeout=compiler_timeout())
            controls["a short job finishes under a huge limit"] = probe.returncode == 0
        except (OverflowError, subprocess.TimeoutExpired):
            controls["a short job finishes under a huge limit"] = False
        for limit in (0.0, 0.5):
            with stamp.short_temp_dir(own_key("explicit compiler timeout")) as folder:
                waits = _project_waits(folder, limit)
                controls[f"project drivers keep {limit} s"] = waits == dict.fromkeys(("cold header", "BW1", "dtk"), limit)
                controls[f"a link step keeps {limit} s"] = LinkStep("probe", (), folder, "", limit).timeout_s == limit
            given = CompileJob(SimpleNamespace(binaries=()), (), "", None, timeout_s=limit)
            controls[f"a compile job keeps {limit} s"] = given.timeout_s == limit
            with x360_drivers.staged(x360_drivers.XenonCompiler("probe", Path(), (), None), timeout_s=limit) as xbox:
                controls[f"a Xenon stage keeps {limit} s"] = xbox.timeout_s == limit
            with sh2_drivers.staged(sh2_drivers.Sh2Compiler("probe", "shc", ()), timeout_s=limit) as sh:
                controls[f"an SH-2 stage keeps {limit} s"] = sh.timeout_s == limit
        for text in ("nan", "inf", "-1", "0", "soon", "1"):
            os.environ["DP_COMPILER_TIMEOUT_S"] = text
            controls[f"{text!r} is no such limit"] = _patience() == usual
    controls["without a suite the limits are the usual ones"] = usual == {
        "a source": 60.0, "a header": 60.0, "a variant": 30.0, "Xenon": 120.0, "SH-2": 60.0,
        "a direct Xenon stage": 120.0, "a direct SH-2 stage": 60.0,
        "MC68000": 60.0, "cold fixtures": 60.0, "Mode C": 60.0,
        "cold header": 120.0, "BW1": 120.0, "dtk": 60.0, "MSVC fixture": 60.0, "debug pair": 60.0,
        "Skies split": 60.0, "Skies link": 60.0, "Mode A link": 600.0, "Ninja build": 1800.0,
        "BW1 split": 180.0, "DWARF dump": 120.0,
    }  # fmt: skip
    return faults, controls
