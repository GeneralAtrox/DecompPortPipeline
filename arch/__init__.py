"""Architecture adapters, looked up by the arch names used in project.json."""
from __future__ import annotations

from arch.base import (
    ArchAdapter as ArchAdapter,
    ArchError as ArchError,
    FrameInfo as FrameInfo,
    InsnView as InsnView,
    PcRelField as PcRelField,
)
from arch.arm import ArmAdapter
from arch.arm64 import Arm64Adapter
from arch.m68k import M68kAdapter
from arch.mips import MipsAdapter, PROFILES
from arch.ppc import PpcAdapter
from arch.sh import ShAdapter
from arch.x86 import X86Adapter

_ADAPTERS: dict[str, ArchAdapter] = {
    adapter.name: adapter
    for adapter in (
        X86Adapter(32),
        X86Adapter(64),
        PpcAdapter(32),
        PpcAdapter(64),
        PpcAdapter(32, "gekko"),
        PpcAdapter(32, "xenon"),
        ShAdapter("sh2_be"),
        ShAdapter("sh4_le"),
        M68kAdapter(),
        MipsAdapter(),
        MipsAdapter(big=True),
        ArmAdapter(),
        ArmAdapter(thumb=True),
        Arm64Adapter(),
    )
}
_ADAPTERS.update(dict.fromkeys(PROFILES, _ADAPTERS["mips_32_le"]))


def has_adapter(name: str) -> bool:
    return name in _ADAPTERS


def get_adapter(name: str) -> ArchAdapter:
    try:
        return _ADAPTERS[name]
    except KeyError:
        known = ", ".join(sorted(_ADAPTERS))
        raise ArchError(f"no adapter for arch {name!r}; available: {known}") from None
