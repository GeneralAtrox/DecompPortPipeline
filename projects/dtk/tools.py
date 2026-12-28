"""The programs that dtk projects are built and compared with. Each is started without a shell and
with a time limit, and reads its input only. `ninja_relink` alone writes: it builds the workspace.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from core.worker.sandbox_exec import SandboxExec
from compilers.registry import CompilerRegistry, load_registry
from core.run_scope import compiler_timeout
from matching.linked_target import READ_ONLY_NAMES, WRITABLE_NAMES
from matching.multi_ver import Toolchain
from projects.base import AdapterError, GateCheck, read_input, read_sha1_list, sha1_of

_TOOLS = Path("C:/Tools/decomp")
COMPILERS = _TOOLS / "compilers-20251118-x"
DTK = _TOOLS / "dtk-1.8.4/dtk-windows-x86_64.exe"
OBJDIFF = _TOOLS / "objdiff-cli-3.8.2/objdiff-cli-windows-x86_64.exe"
_SECTION = re.compile(r"^\s*(\.\w+)\s*\|\s*0x([0-9A-F]+)\s*\|\s*0x([0-9A-F]+)", re.MULTILINE)
_TIMEOUT_S = 60.0
_BUILD_TIMEOUT_S = 1800.0


def registry(workspace: Path | None = None) -> CompilerRegistry:
    """This machine's registry, with the common folder of compilers as its last root."""
    found = load_registry(workspace)
    return CompilerRegistry(found.compilers, (*found.roots, COMPILERS), found.wrapper, found.machines)


def toolchain(compiler_id: str) -> Toolchain:
    found = registry().resolve(compiler_id)
    if found.toolchain is None:
        raise AdapterError(f"{compiler_id} is not here: {found.reason}")
    return found.toolchain


def _run(program: Path, *arguments: str, cwd: Path | None = None, timeout: float | None = None) -> str:
    if timeout is None:
        timeout = compiler_timeout(_TIMEOUT_S)
    if not program.is_file():
        raise AdapterError(f"{program} is not here")
    try:
        done = SandboxExec.run(
            [str(program), *arguments], cwd=cwd, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise AdapterError(f"{program.name}: no answer after {timeout:g} s") from None
    if done.returncode:
        text = (done.stdout + done.stderr).decode("utf-8", "replace").strip()
        raise AdapterError(f"{program.name}: exit code {done.returncode}: {text[-400:]}")
    return done.stdout.decode("utf-8", "replace")


def _dol_info(path: Path) -> str:
    # dtk reads a colon as the way into an archive, so it gets the bare name.
    return _run(DTK, "--no-color", "dol", "info", path.name, cwd=path.parent)


def dol_sections(path: Path) -> dict[str, tuple[int, int]]:
    """{name: (address, size)} of a DOL's data sections. The file itself has no names for them; dtk
    knows them from how the linker lays them out."""
    known = READ_ONLY_NAMES | WRITABLE_NAMES
    rows: dict[str, tuple[int, int]] = {}
    for name, va, size in _SECTION.findall(_dol_info(path)):
        rows.setdefault(name, (int(va, 16), int(size, 16)))  # a list of parts of them comes later
    return {name: place for name, place in rows.items() if name in known}


def dol_check(path: Path) -> GateCheck:
    """Whether dtk itself reads the program. It places the sections by what real games look like, and
    a program without that shape gets no verdict from it: only the hash says which program it is."""
    label = f"dtk dol info {path.name}"
    if not path.is_file():
        return GateCheck(label, None, "the program is not here")
    try:
        text = _dol_info(path)
    except AdapterError as error:
        unknown = not DTK.is_file() or "Failed to locate" in str(error)
        return GateCheck(label, None if unknown else False, str(error))
    return GateCheck(label, "Entry point" in text, text.strip()[:200])


def objdiff_percent(target: Path, base: Path, symbol: str) -> float | None:
    """objdiff's own verdict on one function of two objects. None if it did not pair them."""
    text = _run(OBJDIFF, "diff", "-1", str(target), "-2", str(base), "-o", "-", "--format", "json", symbol)
    for found in _symbols(json.loads(text).get("left")):
        if found.get("name") == symbol:
            return found.get("match_percent")
    return None


def _symbols(side: object) -> Sequence[Mapping]:
    if not isinstance(side, dict):
        return []
    inner = [s for section in side.get("sections", ()) for s in section.get("symbols", ())]
    return [*side.get("symbols", ()), *inner]


def ninja_relink(root: Path) -> dict[str, bool]:
    """Build the project as it builds itself, then hash what it linked. This writes into the
    workspace, so the link gate does it only where it is asked to."""
    ninja = shutil.which("ninja")
    if ninja is None or not (root / "build.ninja").is_file():
        raise AdapterError("ninja or build.ninja is missing; run the project's configure.py first")
    _run(Path(ninja), cwd=root, timeout=compiler_timeout(_BUILD_TIMEOUT_S))
    wanted: dict[str, str] = {}
    for path in sorted(root.glob("config/*/build.sha1")):
        wanted |= read_sha1_list(read_input(path))
    if not wanted:
        raise AdapterError("no config/*/build.sha1 says what the build should give")
    return {name: sha1_of(root / name) == digest for name, digest in wanted.items()}
