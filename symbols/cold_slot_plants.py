"""Wrong answers about arguments that are stored and not pushed, asked of `cold_slot_shapes`.

Each fault was given once for this program: a place that is used again counted for the wrong call or for
none, and `push ecx` that only makes room taken for a use of `ecx`. The controls have locals and calls that
look the same. The program is only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_shape_plants import Results, _class, _fields
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_slot_shapes import build_slots
from symbols.cold_types import recover_cold_program


def plant_slots(folder: Path) -> Results:
    folder = folder / "slots"
    folder.mkdir()
    probe = build_slots(folder)
    program = recover_cold_program(probe.image)
    meter = _fields(_class(program, probe, "Meter2"))

    def is_wrong(convention: str, **sizes: int) -> bool:
        return not _have(program, probe, convention, sizes)

    faults = {
        "slot program: a callee has an argument of the call around it": is_wrong(CDECL, FloatFn=4),
        "slot program: so has one that ignores its own": is_wrong(CDECL, FloatIgnore=4, OuterIgnore=8),
        "slot program: a float behind a place that a pointer's callee takes off is an integer": (
            meter.get(12) != "float"
        ),
        "slot program: a float in the place of an ignored argument is none": is_wrong(CDECL, LogFloat=4),
        "slot program: a double that is stored is no argument": is_wrong(CDECL, WideIgnore=8),
        "slot program: only half of a double is one": is_wrong(CDECL, WideAfter=8),
        "slot program: new and old places together make a callee without arguments": (
            is_wrong(CDECL, Skip=8, WidePair=16)
        ),
        "slot program: a struct that is copied is no argument": is_wrong(CDECL, TakeVec=12),
        "slot program: room for a float is a use of ecx": is_wrong(CDECL, SendScaled=4),
        "slot program: such a COM method is __thiscall": (
            not _have(program, probe, STDCALL, {"Weigh@Part": 8})
        ),
    }
    controls = {
        "slot program: the calls around have all arguments": not is_wrong(CDECL, OuterFloat=8, GetTick=0),
        "slot program: a result that waits is no argument of the next call": not is_wrong(CDECL, Half=0),
        "slot program: ignored and used arguments": (
            not is_wrong(CDECL, LogStub=4, Keep=4, Sink=4) and not is_wrong(STDCALL, TakeFloat=4)
        ),
        "slot program: the callers": not is_wrong(
            CDECL, Nest=4, NestIgnore=4, PrintBoth=0, RelayMixed=8, MixFloat=4, SendWide=0, MixWide=4,
            SkipWide=4, SendVec=4,
        ),
        "slot program: integers next to the float": [meter.get(at) for at in (4, 8)] == ["uint32_t"] * 2,
        "slot program: a COM method that stores no float": (
            _have(program, probe, STDCALL, {"Count@Part": 4})
        ),
        "slot program: methods that use their object, or pass it on": (
            _have(program, probe, THISCALL, {"Weigh@Scale": 4, "Give@Scale": 4})
        ),
        "slot program: locals are no arguments": (
            not is_wrong(CDECL, Fill=4, Fetch=4, Locals=4, FetchLocal=0, Spill=0)
        ),
        "slot program: the header compiles": _errors(folder / "slots_header", program) == 0,
    }  # fmt: skip
    return faults, controls
