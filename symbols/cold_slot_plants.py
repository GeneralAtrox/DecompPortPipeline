"""Wrong answers about arguments that are stored and not pushed, asked of `cold_slot_shapes`.

Each fault was given once for this program: a place that is used again counted for the wrong call or for
none, `push ecx` that only makes room taken for a use of `ecx`, and a `struct` that is copied where a
function begins taken for its locals. The controls have locals and calls that look the same. The programs
are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_shape_plants import Results, _class, _fields
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_slot_shapes import build_copies, build_slots
from symbols.cold_types import _Recovery, recover_cold_program


def plant_slots(folder: Path) -> Results:
    folder = folder / "slots"
    folder.mkdir()
    runs = [_plant_stored(folder), _plant_copies(folder, False), _plant_copies(folder, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_stored(folder: Path) -> Results:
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
        "slot program: a result that waits is no argument of the next call": (
            not is_wrong(CDECL, Half=0, Twice=0, Print=20)
        ),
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


def _plant_copies(folder: Path, is_small: bool) -> Results:
    probe = build_copies(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small copy program" if is_small else "copy program"

    def is_wrong(**sizes: int) -> bool:
        return not _have(program, probe, CDECL, sizes)

    faults = {
        f"{name}: a callee without arguments behind a float one has one": is_wrong(ZeroA=0),
        f"{name}: so has one where the outer call ignores its last": is_wrong(ZeroB=0),
        f"{name}: that outer call has no last argument": is_wrong(OuterThreeIg=12),
        f"{name}: only the nearest of two such callees has none": is_wrong(ZeroC=0, OuterFourIg=16),
        f"{name}: the same with integers": is_wrong(ZeroD=0, OuterWhole=12),
        f"{name}: a struct where a function begins is a local": is_wrong(TakeBigPrologue=32),
        f"{name}: a large struct is": is_wrong(TakeHuge=80),
        f"{name}: the first struct in shared room is no argument": is_wrong(TakeVecStub=12),
        f"{name}: the second one is none": is_wrong(TakeVecIg=12),
        f"{name}: a struct over earlier arguments is none": is_wrong(TakeBigReuse=32),
    }
    controls = {
        f"{name}: the calls inside and around": not is_wrong(
            FloatInner=4, FloatIgnore=4, OuterThree=12, WholeIgnore=4, Skip8=32
        ),
        f"{name}: a call before is not inside": not is_wrong(Before=4, OuterTwo=8),
        f"{name}: the callers": not is_wrong(
            NestThree=8, NestThreeIg=8, NestFourIg=8, NestWhole=8, BeforeNest=8, PassBigOnce=0, PassHuge=0,
            PassVecTwice=0, SkipThenBig=4, SendZeroWide=0, PassFar=8,
        ),
        f"{name}: locals are no arguments": not is_wrong(
            Idle=0, Fill=4, KeepSeven=0, KeepTwo=0, KeepWide=0, KeepBig=0
        ),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }  # fmt: skip
    zero, tiny = is_wrong(WideIgnore=8), is_wrong(TakeTiny=4)
    # Only the smaller code has `push ecx` for these two, where nothing else came before.
    (faults if is_small else controls).update({
        f"{name}: a double where a function begins": zero if is_small else not zero,
        f"{name}: a struct of three bytes": tiny if is_small else not tiny,
    })  # fmt: skip
    far = _Recovery(probe.image).summaries[probe.names["PassFar"]]
    faults[f"{name}: arguments are lost behind a struct for an import"] = far.argument_bytes != 8
    faults[f"{name}: room for a struct of three bytes is a use of ecx"] = is_wrong(PassTiny=0)
    return faults, controls
