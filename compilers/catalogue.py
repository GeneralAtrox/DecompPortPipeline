"""The period compilers that the pipeline knows by name."""
from __future__ import annotations

from dataclasses import dataclass

from compilers.clues import Family

_MSVC = ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll")
_MWCC = ("mwcceppc.exe",)


@dataclass(frozen=True)
class ToolchainSpec:
    """`binaries` are all the files that shape the generated code, the program to start first.
    `places` are the folders that projects keep the compiler in, below their compiler root.
    `decomp_me` is the site's name for the compiler, as far as known; check it before use."""

    compiler_id: str
    family: Family
    description: str
    binaries: tuple[str, ...]
    places: tuple[str, ...] = ()
    decomp_me: str | None = None


_SPECS = (
    ToolchainSpec("msvc6.0_rtm_sp3", "msvc", "Visual C++ 6.0 to SP3, cl 12.00.8168 or 8447", _MSVC,
                  ("MSVC/6.0", "MSVC/6.3"), "msvc6.3"),
    ToolchainSpec("msvc6.4_sp4", "msvc", "Visual C++ 6.0 SP4, build 8799", _MSVC,
                  ("MSVC/6.4",), "msvc6.4"),
    ToolchainSpec("msvc6.5_sp5", "msvc", "Visual C++ 6.0 SP5, build 8966", _MSVC,
                  ("MSVC/6.5",), "msvc6.5"),
    ToolchainSpec("msvc6.5_pp", "msvc", "Visual C++ 6.0 SP5 with the Processor Pack", _MSVC,
                  ("MSVC/6.5pp",), "msvc6.5pp"),
    ToolchainSpec("msvc6.6_sp6", "msvc", "Visual C++ 6.0 SP6", _MSVC, ("MSVC/6.6",), "msvc6.6"),
    ToolchainSpec("msvc7.0", "msvc", "Visual C++ .NET 2002, cl 13.00", _MSVC,
                  ("MSVC/7.0",), "msvc7.0"),
    ToolchainSpec("msvc7.1", "msvc", "Visual C++ .NET 2003, cl 13.10", _MSVC,
                  ("MSVC/7.1",), "msvc7.1"),
    ToolchainSpec("msvc8.0", "msvc", "Visual C++ 2005, cl 14.00", _MSVC, ("MSVC/8.0",)),
    ToolchainSpec("msvc9.0", "msvc", "Visual C++ 2008, cl 15.00", _MSVC, ("MSVC/9.0",)),
    ToolchainSpec("msvc10.0", "msvc", "Visual C++ 2010, cl 16.00", _MSVC, ("MSVC/10.0",)),
    ToolchainSpec("icc5.0.1", "icc", "Intel C++ 5.0.1 for 32-bit applications",
                  ("icl.exe", "mcpcom.exe"), ("ICC/5.0.1",)),
    ToolchainSpec("mwcc_2.3.3", "mwcc", "CodeWarrior GC 1.2.5, build 163", _MWCC,
                  ("GC/1.2.5", "GC/1.2.5n"), "mwcc_233_163"),
    ToolchainSpec("mwcc_2.4.2", "mwcc", "CodeWarrior GC 1.3.2, build 81", _MWCC,
                  ("GC/1.3.2",), "mwcc_242_81"),
    ToolchainSpec("mwcc_2.4.7", "mwcc", "CodeWarrior GC 2.6, build 107", _MWCC,
                  ("GC/2.6", "GC/2.5", "GC/2.0", "GC/2.7"), "mwcc_247_107"),
)  # fmt: skip
CATALOGUE = {spec.compiler_id: spec for spec in _SPECS}
