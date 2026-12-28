"""Compile Stage 4 starters individually. No linker or generated code runs."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from core.broker_zword import vet_tool
from core.cleanroom import assert_clean_room_path
from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from matching.multi_ver import CompilerUnavailable, is_crash
from matching.starter.starter import synthesize_starter

MIN_PERCENT = 95
_VISUAL_STUDIO = Path(r"C:\Program Files\Microsoft Visual Studio")
_EXPRESSIONS = (
    "a + b", "a - b", "a * b", "b ? a / b : 0", "b ? a % b : 0",
    "a & b", "a | b", "a ^ b", "a << (b & 7)", "a >> (b & 7)",
    "a < b ? a : b", "a > b ? a : b", "a == b", "a != b", "!a && b",
    "~a", "-b", "a ? b : 0", "(a + b) / 2", "(a & 255) | (b << 8)",
)


def starters(folder: Path | None) -> dict[str, str]:
    if folder is not None:
        root = assert_clean_room_path(folder)
        return {path.relative_to(root).as_posix(): assert_clean_room_path(path).read_text("utf-8")
                for path in sorted(root.rglob("starter.cpp"))}
    result = {}
    for i, expression in enumerate(_EXPRESSIONS):
        va, name = 0x1000 + i * 16, f"Value{i}"
        draft = f"int FUN_{va:x}(int a, int b) {{ return {expression}; }}"
        inputs = {"ghidra_code" if i % 2 else "zword_code": draft}
        result[name] = synthesize_starter(
            f"?{name}@@YAHHH@Z", va, header=[f"int {name}(int left, int right);"], **inputs
        ).source_code
    return result


def _compiler() -> list[str]:
    if os.name == "nt":
        tools = sorted(_VISUAL_STUDIO.glob("*/*/VC/Tools/MSVC/*/bin/Hostx64/x64/cl.exe"))
        if tools:
            tool = vet_tool(tools[-1], frozenset({"cl.exe"}), (_VISUAL_STUDIO,))
            return [str(tool), "/nologo", "/c", "/Fowork.obj", "work.cpp"]
    elif tool := shutil.which("c++"):
        return [tool, "-c", "-o", "work.obj", "work.cpp"]
    raise CompilerUnavailable("starter gate needs Visual Studio C++ or a host C++ compiler")


def compile_starters(sources: dict[str, str]) -> dict[str, bool]:
    if not sources:
        raise ValueError("no starter.cpp files to compile")
    command = _compiler()
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"CL", "_CL_", "INCLUDE", "EXTERNAL_INCLUDE"}}
    results = {}
    for name, source in sources.items():
        with short_temp_dir(f"starter-{name}") as folder:
            (folder / "work.cpp").write_text(source, encoding="utf-8")
            done = SandboxExec.run(command, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=compiler_timeout())
            if is_crash(done.returncode):
                raise CompilerUnavailable(f"{command[0]} crashed ({done.returncode:#x})")
            obj = folder / "work.obj"
            results[name] = bool(source.strip() and not done.returncode and obj.is_file() and obj.stat().st_size)
    return results


def rate(results: dict[str, bool]) -> dict:
    total, passed = len(results), sum(results.values())
    return {"passed": total > 0 and 100 * passed >= MIN_PERCENT * total,
            "compiled": passed, "total": total, "minimum_percent": MIN_PERCENT,
            "failed": [name for name, ok in results.items() if not ok]}


def starter_gate(folder: Path | None = None, plant: bool = False) -> dict:
    sources = starters(folder)
    results = compile_starters(sources)
    if not plant:
        return rate(results)
    # Recompile only the changed starters. Keep the same denominator for both mutations.
    broken = compile_starters({name: source + "\n#error planted failure\n"
                               for name, source in list(sources.items())[:2]})
    clean = rate(results)
    boundary, below = [rate(results | dict(list(broken.items())[:n])) for n in (1, 2)]
    return {"passed": clean["passed"] and boundary["passed"] and not below["passed"]
            and boundary["compiled"] == 19 and below["compiled"] == 18 and not any(broken.values()),
            "clean": clean, "boundary": boundary, "below": below}
