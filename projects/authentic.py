"""Real sources of the time that the lint must not refuse, each with its project's own policy."""
from __future__ import annotations

from pathlib import Path

from modes.mode_a_lint import LintPolicy
from projects.base import get_adapter
from projects.bw1_layout import BW1_ROOT

_DOLPHIN = Path("C:/Projects/Phangrade/External/dolsdk2004/src")
_FILES = {
    "bw1_adapter": (
        BW1_ROOT / "src/Black/InterfaceImmersion.cpp",
        BW1_ROOT / "src/Lionhead/LH3DLib/development/LH3DAnimation.cpp",
    ),
    "generic_dtk": (_DOLPHIN / "gd/GDLight.c", _DOLPHIN / "card/CARDBlock.c"),
}


def authentic_sources() -> tuple[tuple[Path, LintPolicy], ...]:
    return tuple(
        (path, get_adapter(adapter).lint_policy()) for adapter, paths in _FILES.items() for path in paths
    )
