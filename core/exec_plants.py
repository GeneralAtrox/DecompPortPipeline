"""Repository execution rules and a four-process stress test using only Python fixtures."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil

from core.exec_lint import execution_faults
from core.filelock import FileLock
from core.sandbox_exec import HEAVY_LIMIT, SandboxExec
from core.stamp import short_temp_dir
from symbols.plant_report import PlantReport, judge_plants

_WORKERS = 4
_BAD = {
    "implicit shell": 'import subprocess; subprocess.Popen(["tool"])',
    "computed shell": 'import subprocess as s; s.run(["tool"], shell=flag)',
    "raw compiler": 'from subprocess import run as go; go(["cl.exe"], shell=False, timeout=1)',
    "host TEMP": 'import tempfile as tmp; tmp.TemporaryDirectory()',
    "unlocked cleanup": 'from core.stamp import short_temp_path as p; folder = p(key); shutil.rmtree(folder)',
    "unowned tree": 'from shutil import rmtree as rm; rm(short_temp_path(key))',
}


def lint_report() -> PlantReport:
    from dp import REPO, python_files

    errors = []
    for path in python_files():
        tree = ast.parse(path.read_bytes(), str(path))
        errors.extend(execution_faults(path.relative_to(REPO).as_posix(), tree))
    faults = {name: not execution_faults("tool.py", ast.parse(code)) for name, code in _BAD.items()}
    controls = {"repository": not errors, **{error: False for error in errors}}
    controls["sandbox launch"] = not execution_faults(
        "core/sandbox_exec.py", ast.parse('import subprocess; subprocess.Popen(["tool"], shell=False)')
    )
    return judge_plants(faults, controls)


# The subject of the timeout deliberately starts a helper outside the wrapper. Its inherited
# output pipe would keep communicate() waiting after a kill of the leader alone.
_PARENT = """
import json, os, subprocess, sys
from pathlib import Path
temps = [os.environ[name] for name in ('TMP', 'TEMP', 'TMPDIR')]
for name in temps:
    (Path(name) / 'compiler.tmp').write_bytes(b'x')
child = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)'], shell=False)
Path('pending').write_text(json.dumps([child.pid, *temps]))
Path('pending').rename('ready')
child.wait()
"""


def _wait(condition, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError("contention fixture did not reach its barrier")
        time.sleep(0.005)


def _alive(pid: int) -> bool:
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def _worker(root: Path, number: str) -> dict:
    # Each worker's simulated host TEMP is empty and private. A leak leaves a real probe file
    # here without writing into or counting unrelated activity in the user's profile.
    host = root / f"host-{number}"
    host.mkdir()
    os.environ.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(host)))
    with short_temp_dir("identical live key") as work:
        (root / f"worker-{number}").touch()
        _wait(lambda: len(list(root.glob("worker-*"))) == _WORKERS, 20)
        with FileLock(root / "count.lock", remove_on_release=True):
            with (root / "count").open("a") as out:
                out.write(number)
        command = [sys.executable, "-I", "-S", "-c", _PARENT]
        ready = work / "ready"
        try:
            with SandboxExec.start(command, cwd=work, heavy=True, stdout=subprocess.PIPE) as proc:
                entered = time.monotonic_ns()
                _wait(lambda: ready.exists() or proc.poll() is not None, 10)
                pid, *temps = json.loads(ready.read_bytes())
                if not _alive(pid):
                    raise RuntimeError("grandchild never ran")
                try:
                    proc.communicate(timeout=0.100)
                finally:
                    leaving = time.monotonic_ns()
        except subprocess.TimeoutExpired:
            pass
        else:
            raise RuntimeError("the planted timeout did not fire")
        _wait(lambda: not _alive(pid) and not _alive(proc.pid), 3)
        return dict(worker=os.getpid(), work=str(work), temps=temps, span=[entered, leaving],
                    parent=proc.pid, grandchild=pid)


def contention_report() -> PlantReport:
    with short_temp_dir("parallel execution gate") as root:
        def launch(number: int) -> dict:
            command = [sys.executable, "-B", "-m", "core.exec_plants", str(root), str(number)]
            done = SandboxExec.run(command, cwd=Path(__file__).resolve().parents[1],
                                   capture_output=True, timeout=60)
            if done.returncode:
                raise RuntimeError(done.stderr.decode("utf-8", "replace")[-1000:])
            return json.loads(done.stdout)

        try:
            with ThreadPoolExecutor(_WORKERS) as pool:
                rows = list(pool.map(launch, range(_WORKERS)))
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            return judge_plants({"four timed trees": True}, {str(error): False})
        spans = [row["span"] for row in rows]
        peak = max(sum(a <= start < b for a, b in spans) for start, _ in spans)
        temps = [row["temps"][0] for row in rows]
        faults = {
            f"worker {i} left a live process": _alive(row["parent"]) or _alive(row["grandchild"])
            for i, row in enumerate(rows)
        }
        controls = {
            "four processes": len({row["worker"] for row in rows}) == _WORKERS,
            "private workspaces": len({row["work"] for row in rows}) == _WORKERS,
            "serialized writes": sorted((root / "count").read_text()) == list("0123"),
            "lock removed": not (root / "count.lock").exists(),
            "host-wide limit": 0 < peak <= HEAVY_LIMIT,
            "private TMP": len(set(temps)) == _WORKERS and all(len(set(row["temps"])) == 1 for row in rows),
            "short TMP": all(len(os.fsencode(t)) <= 15 for t in temps),
            "no host writes": not any(root.glob("host-*/*")),
            "teardown": all(not Path(p).exists() for p in temps + [row["work"] for row in rows]),
        }
        return judge_plants(faults, controls)


if __name__ == "__main__":
    print(json.dumps(_worker(Path(sys.argv[1]), sys.argv[2])))
