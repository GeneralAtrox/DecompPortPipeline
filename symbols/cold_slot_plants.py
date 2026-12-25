"""Wrong answers about arguments that are stored and not pushed, asked of `cold_slot_shapes`.

Each fault was given once for this program: a place that is used again counted for the wrong call or for
none, `push ecx` that only makes room taken for a use of `ecx`, and a `struct` that is copied or made where
a function begins taken for its locals. The controls have locals and calls that look the same. The programs
are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_shape_plants import Results, _class, _fields
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_slot_shapes import build_copies, build_rooms, build_slots
from symbols.cold_types import _Recovery, recover_cold_program


def plant_slots(folder: Path) -> Results:
    folder = folder / "slots"
    folder.mkdir()
    runs = [_plant_stored(folder)]
    runs += [plant(folder, is_small) for plant in (_plant_copies, _plant_rooms) for is_small in (False, True)]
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


def _plant_rooms(folder: Path, is_small: bool) -> Results:
    probe = build_rooms(folder, is_small)
    program = recover_cold_program(probe.image)
    summaries = _Recovery(probe.image).summaries
    name = "small room program" if is_small else "room program"

    def is_wrong(**sizes: int) -> bool:
        return not _have(program, probe, CDECL, sizes)

    def loses(caller: str) -> bool:
        return is_wrong(**{caller: 8}) or summaries[probe.names[caller]].argument_bytes != 8

    faults = {
        f"{name}: a float callee that ignores two arguments has fewer": is_wrong(FloatFromTwoStub=8),
        f"{name}: so has a double one that ignores three": is_wrong(WideFromThreeStub=12),
        f"{name}: so has one that is two calls deep": is_wrong(DeepStub=8),
        f"{name}: an object made for a callee is none of its arguments": is_wrong(TakeNonTrivStub=12),
        f"{name}: the same where the callee has code": is_wrong(TakeNonTrivIg=12),
        f"{name}: a small object is none": is_wrong(TakeHandle=4),
        f"{name}: room for a small object is a use of ecx": is_wrong(PassHandle=0),
        f"{name}: arguments are lost behind a pointer's callee and a branch": loses("PassFarBranch"),
        f"{name}: they are behind two such callees": loses("PassFarTwice"),
        f"{name}: they are behind one with more than a struct": loses("PassFarMore"),
    }
    controls = {
        f"{name}: the calls inside and around": not is_wrong(
            WholeFromTwoStub=8, OuterOneFloat=4, OuterTwoFloat=8, OuterWide=12, OuterWhole=8, OuterDeep=4
        ),
        f"{name}: calls before are not inside": not is_wrong(BeforeA=4, BeforeB=8, AfterBoth=4),
        f"{name}: the callers": not is_wrong(
            CallNested1=8, CallNested2=12, CallWide=12, CallWhole=12, CallDeep=12, InLine=4,
            PassNonTrivStub=0, PassNonTrivIg=0,
        ),
        f"{name}: a local object is no argument": not is_wrong(
            Idle=0, FillNonTriv=4, KeepLocalNonTriv=0, KeepLocalFill=0
        ),
        f"{name}: nor are locals before a pointer's callee": not (loses("KeepBigFar") or loses("KeepWideFar")),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }  # fmt: skip
    two, middle, loop = is_wrong(FloatFromTwoIg=8), is_wrong(MiddleStub=8), loses("PassFarLoop")
    # Only the smaller code takes one argument off and stores over the other, and shares room in a loop.
    (faults if is_small else controls).update({
        f"{name}: a float callee that ignores one of two arguments": two if is_small else not two,
        f"{name}: a float callee inside, around another one": middle if is_small else not middle,
        f"{name}: a struct for a pointer's callee in a loop": loop if is_small else not loop,
    })  # fmt: skip
    if not is_small:  # the smaller code has functions off a boundary that only a vtable leads to
        gauge = _fields(_class(program, probe, "Gauge2"))
        faults[f"{name}: a float behind a pointer's callee is an integer"] = gauge.get(8) != "float"
        controls[f"{name}: the integer next to it"] = gauge.get(4) == "uint32_t"
    return faults, controls
