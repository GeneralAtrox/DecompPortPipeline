"""Wrong answers that the cold synthesizer once gave for real games, asked of `cold_shapes` again.

Each fault is a claim that must not be made, next to a control that is close to it and has to hold:
a COM method and one that merely ignores its object, a float moved as an integer and an integer that
is passed where a float once was. The programs are only read.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from symbols.cold_code import ColdImage
from symbols.cold_fixtures import Probe, with_word
from symbols.cold_flow import Flow
from symbols.cold_model import ColdClass, ColdProgram
from symbols.cold_shapes import build_debug, build_release
from symbols.cold_sigs import STDCALL, THISCALL, resolve_pops
from symbols.cold_thunks import link_thunks, without_link_thunks
from symbols.cold_types import recover_cold_program

_ROOT = Path(__file__).resolve().parent.parent
_TIMEOUT_S = 60.0
Results = tuple[dict[str, bool], dict[str, bool]]  # faults that were accepted, controls that hold


def _is_done_in_time(program: Path) -> bool:
    """In a process of its own: what this looks for would never end."""
    try:
        return subprocess.run(
            [sys.executable, "-m", "symbols.cold_eval", str(program)], cwd=_ROOT, shell=False,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=_TIMEOUT_S, check=False,
        ).returncode == 0  # fmt: skip
    except subprocess.TimeoutExpired:
        return False


def _class(program: ColdProgram, probe: Probe, name: str) -> ColdClass:
    table = probe.names[f"?_7{name}"]
    return next((c for c in program.classes if c.tables and c.tables[0].va == table), ColdClass(""))


def _fields(one: ColdClass) -> dict[int, str]:
    return {field.offset: field.type_name for field in one.fields}


def _signature(program: ColdProgram, probe: Probe, name: str) -> tuple[str, int] | None:
    one = program.signatures.get(probe.names[name])
    return (one.convention, one.stack_bytes) if one else None


def _is_decoded_whole(probe: Probe) -> bool:
    """Whether the windows that code is decoded in leave nothing out, wherever they begin."""
    cold = ColdImage(probe.image)
    text = cold.memory.code[0]
    end = text.va + len(text.data.rstrip(b"\0"))
    data = text.data[: end - text.va]
    return all(
        list(cold._decode(data, text.va, at, end))
        == list(cold._decoder.disasm_lite(data[at - text.va :], at))
        for at in range(text.va, text.va + 32)
    )


def _counts_room_as_arguments(probe: Probe) -> bool:
    """`add esp, -4` makes room for the next call. It takes nothing of the last one off the stack."""
    cold = ColdImage(without_link_thunks(probe.image))
    flow = Flow(resolve_pops(cold.functions), lambda _: False, lambda _: False, {})
    calls = [call for code in cold.functions.values() for call in flow.run(code).calls]
    return not calls or any((call.cleaned or 0) > 0x1000 for call in calls)


def _with_stray_jump(folder: Path, probe: Probe) -> bool:
    """A jump of the table that leads to the data is none of it."""
    va = max(link_thunks(probe.image))
    stray = probe.names["arena"] - (va + 5) & 0xFFFFFFFF
    return va in link_thunks(with_word(probe, folder / "stray.exe", va + 1, stray))


def _plant_debug(folder: Path) -> Results:
    probe = build_debug(folder)
    code = [section for section in probe.image.sections if section.executable]
    has_shape = len(code) == 2 and any(b"\x83\xc4\xfc" in section.data for section in code)
    controls = {"debug program has two code sections and `add esp, -4`": has_shape}
    faults = {"debug program: `add esp, -4` is read as 4 GB of arguments": not _is_done_in_time(probe.path)}
    if any(faults.values()):
        return faults, controls
    program = recover_cold_program(probe.image)
    door = _class(program, probe, "Door")
    thunks, targets = link_thunks(probe.image), {probe.names[n] for n in ("Away", "Open@Door", "Count")}
    faults |= {
        "debug program: `add esp, -4` counts for the call before it": _counts_room_as_arguments(probe),
        "debug program: jumps to a second code section are no jump table": not targets <= {*thunks.values()},
        "debug program: a jump to the data is in the table": _with_stray_jump(folder, probe),
        "debug program: a method with its object on the stack is __thiscall": (
            _signature(program, probe, "Open@Door") != (STDCALL, 8)
        ),
        "debug program: a method that does not use its object is __stdcall": (
            _signature(program, probe, "Knock@Door") != (THISCALL, 4)
        ),
    }
    controls |= {
        "debug program: the class is found through the jump table": (
            door.slots == (probe.names["Open@Door"], probe.names["Knock@Door"])
            and door.size == 8 and _fields(door) == {4: "uint32_t"}
        ),
        "debug program: arguments around `add esp, -4`": (
            _signature(program, probe, "Half") == ("__cdecl", 4)
            and _signature(program, probe, "Wide") == ("__cdecl", 8)
        ),
    }  # fmt: skip
    return faults, controls


def _plant_release(folder: Path) -> Results:
    probe = build_release(folder)
    program = recover_cold_program(probe.image)
    node, order, gauge = (_class(program, probe, name) for name in ("Node", "Order", "Gauge"))
    com = {"QueryInterface": 12, "AddRef": 4, "Release": 4, "Weigh": 8}
    plain = {"Twice": 4, "Sum": 8, "Most": 0}
    kinds = _fields(gauge)
    faults = {
        "release program: COM methods are __thiscall": any(
            _signature(program, probe, f"{name}@Part") != (STDCALL, size) for name, size in com.items()
        ),
        "release program: methods that do not use their object are __stdcall": any(
            _signature(program, probe, f"{name}@Rules") != (THISCALL, size) for name, size in plain.items()
        ),
        "release program: a base has the fields of what derives from it": (
            node.size != 8 or _fields(node) != {4: "uint32_t"}
        ),
        "release program: what is passed to a function that takes anything is a float": (
            "float" in (kinds.get(4), kinds.get(8))
        ),
    }
    controls = {
        "release program: a float that is moved as an integer": kinds.get(12) == "float",
        "release program: fields that only a destructor writes are the derived class's": (
            {8, 28, 32, 36} <= set(_fields(order)) and order.size == 40
        ),
        "release program: a destructor without its own table shows the base": (
            _class(program, probe, "List").bases == ((node.name, 0),)
        ),
        "release program: a constructor that a virtual function calls is one": (
            _class(program, probe, "List").size_source == "alloc" and order.bases == ((node.name, 0),)
        ),
        "release program: code is the same decoded in windows": _is_decoded_whole(probe),
    }
    return faults, controls


def plant_shapes(folder: Path) -> Results:
    folder = folder / "shapes"
    folder.mkdir()
    faults, controls = _plant_debug(folder)
    more_faults, more_controls = _plant_release(folder)
    return faults | more_faults, controls | more_controls
