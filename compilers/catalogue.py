"""The period compilers that the pipeline knows by name."""
from __future__ import annotations

from dataclasses import dataclass, replace

from compilers.clues import Family
from compilers.msvc.modern import x64_places

_MSVC = ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll")
_MSVC71 = (*_MSVC, "mspdb71.dll", "msvcr71.dll", "msvcp71.dll")
_MWCC = ("mwcceppc.exe",)
# Hitachi's driver starts one program per stage and reads its messages from the files beside it.
_SHC_STAGES = ("shcmdl.exe", "shcpep.exe", "shcgen.exe", "shcasm.exe")
_SHC = (
    "shc.exe", "shcfrt.exe", "shcpp.exe", "shcppfrt.exe", "shcprep.exe", "shcprm.exe",
    "shctil.exe", "shcerr.msg", "shcerr.off", "shchlp.msg", "shcpperr.msg", "shcpperr.off",
    "shcpphlp.msg",
)  # fmt: skip
# 5.0 release 10 only knows C: it has no preprocessor of its own and no front end for C++.
_SHC_C_ONLY = (
    "shc.exe", "shcfrt.exe", "shcprm.exe", "shctil.exe", "shcerr.msg", "shcerr.off", "shchlp.msg",
)  # fmt: skip
_SHC_NO_CPP_HELP = tuple(name for name in _SHC if name != "shcpphlp.msg")  # 5.0 release 32
# Xbox 360: link.exe too, because `link /LTCG` is what generates the code of a /GL object.
_XENON = (*_MSVC, "link.exe")
_XDK_KITS = "Tools/Xbox360/XDK-tools"
_SH_GCC = ("gcc.exe", "cc1.exe", "cpp.exe", "as.exe")
_KATANA_R10 = (
    "SegaSDK/dreamcast-docs-master/SDK/EXES/INSTALL KATANA SDK/INPUT/R10.1_000518/Utl/Dev"
)
_KATANA_R9 = "SegaSDK_work/r9/src"
# Folders with the headers of a compiler, below its own folder or else below the root of all. No
# SHC but that of the Katana kit is kept with its headers, and those have been the same since 3.0.
_KATANA = f"Tools/DreamCast/{_KATANA_R10.removesuffix('/Utl/Dev')}"
_SHC_HEADERS = ("include", f"{_KATANA}/Include/SHC", f"{_KATANA}/Include")
_GNU_SH2_HEADERS = ("include",)
_GNU_SH4_HEADERS = ("include", *(
    f"Tools/DreamCast/{_KATANA_R10}/Gnu/{folder}"
    for folder in ("lib/gcc-lib/sh-elf/2.9-SYSDEV-sh4p2_final-990407/include", "sh-elf/include")
))  # fmt: skip


def _katana_gcc(gnu: str, version: str) -> tuple[str, ...]:
    """The R9 kit lacks the Cygwin library that its programs need, so both take that of R10."""
    stages = f"{gnu}/lib/gcc-lib/sh-elf/2.9-SYSDEV-sh4p2_final-{version}"
    return (f"{gnu}/Bin/gcc.exe", f"{stages}/cc1.exe", f"{stages}/cpp.exe", f"{gnu}/Bin/as.exe",
            f"{_KATANA_R10}/Gnu/Bin/cygwin1.dll")  # fmt: skip


@dataclass(frozen=True)
class ToolchainSpec:
    """`binaries` are all the files that shape the generated code, the program to start first.
    `places` are the folders that projects keep the compiler in, below their compiler root.
    `decomp_me` is the site's name for the compiler, as far as known; check it before use.
    `headers` are the folders that its own headers may be in, the first one first.
    `arranged` gives the files of a place that keeps them under other names than `binaries`. Only
    that place may: elsewhere the same names can be other programs."""

    compiler_id: str
    family: Family
    description: str
    binaries: tuple[str, ...]
    places: tuple[str, ...] = ()
    decomp_me: str | None = None
    headers: tuple[str, ...] = ()
    arranged: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def files_in(self, place: str) -> tuple[str, ...]:
        return dict(self.arranged).get(place, self.binaries)


def _xenon(version: str, build: str, note: str, *kits: str) -> ToolchainSpec:
    """`headers` are development kits, whose include folders the driver chooses from; the first is
    the one that the compiler came with."""
    name = f"x360_{version.replace('.', '')}_{build}"
    places = tuple(f"X360/{version}.{build}{revision}" for revision in ("", ".00", ".0"))
    kits = tuple(f"{_XDK_KITS}/{kit}" for kit in kits)
    text = f"Xbox 360 C++ {version}.{build}, {note}"
    return ToolchainSpec(name, "msvc_xenon", text, _XENON, places, headers=kits)


def _ps2(version: str, date: str) -> ToolchainSpec:
    """Metrowerks' compiler for the PlayStation 2 under the name it has at github.com/decompme/compilers.
    Many need a licence, without which they stop. Versions and dates are those of the archives."""
    folder = f"mwcps2-{version}-{date}"
    driver = "mwccmips.exe" if version == "2.3" else "mwccps2.exe"
    year = f"{19 if date.startswith('9') else 20}{date[:2]}"
    text = f"CodeWarrior PS2 {version}, {year}-{date[2:4]}-{date[4:]}"
    places = tuple(f"{root}{folder}" for root in ("", "ps2_compilers/", "PS2/"))
    return ToolchainSpec(f"mwps2_{version}_{date}", "mwcc_ps2", text, (driver, "lmgr326b.dll"), places)


_INSTALLED = x64_places()
_SPECS = (
    *(ToolchainSpec(f"msvc{v}_x64", "msvc", f"Visual C++ {v} for AMD64", _MSVC,
                    (f"MSVC/{v}/bin/Hostx64/x64", f"MSVC/{v}/bin/amd64", f"MSVC/{v}/x64",
                     *_INSTALLED.get(v, ()))) for v in (
        "8.0", "9.0", "10.0", "11.0", "12.0", "14.0", "14.1x", "14.2x", "14.3x", "14.4x", "14.5x"
    )),
    ToolchainSpec("mingw_gcc_x64", "unknown", "MinGW-w64 GCC for AMD64", ("gcc.exe",),
                  ("mingw64/bin", "msys64/mingw64/bin", "ucrt64/bin", "msys64/ucrt64/bin", "bin"),
                  arranged=(("bin", ("x86_64-w64-mingw32-gcc.exe",)),)),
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
    ToolchainSpec("msvc7.1", "msvc", "Visual C++ .NET 2003, cl 13.10", _MSVC71,
                  ("MSVC/7.1",), "msvc7.1"),
    ToolchainSpec("msvc8.0", "msvc", "Visual C++ 2005, cl 14.00", _MSVC, ("MSVC/8.0",)),
    ToolchainSpec("msvc9.0", "msvc", "Visual C++ 2008, cl 15.00", _MSVC, ("MSVC/9.0",)),
    ToolchainSpec("msvc10.0", "msvc", "Visual C++ 2010, cl 16.00", _MSVC, ("MSVC/10.0",)),
    ToolchainSpec("icc5.0.1", "icc", "Intel C++ 5.0.1 for 32-bit applications",
                  ("icl.exe", "mcpcom.exe"), ("ICC/5.0.1",)),
    # An object names the compiler's version, not its build. So the id of a version stands for its
    # usual build, and other builds of it follow under an id with the build number.
    ToolchainSpec("mwcc_2.3.3", "mwcc", "CodeWarrior GC 1.2.5n, else 1.2.5, build 163", _MWCC,
                  ("GC/1.2.5n", "GC/1.2.5"), "mwcc_233_163n"),
    ToolchainSpec("mwcc_2.3.3_159p1", "mwcc", "CodeWarrior GC 1.1p1, build 159p1", _MWCC,
                  ("GC/1.1p1",), "mwcc_233_159p1"),
    ToolchainSpec("mwcc_2.4.2", "mwcc", "CodeWarrior GC 1.3.2, build 81", _MWCC,
                  ("GC/1.3.2",), "mwcc_242_81"),
    ToolchainSpec("mwcc_2.4.7", "mwcc", "CodeWarrior GC 2.6, build 107, else another 2.4.7", _MWCC,
                  ("GC/2.6", "GC/2.5", "GC/2.0", "GC/2.7"), "mwcc_247_107"),
    ToolchainSpec("mwcc_2.4.2_53", "mwcc", "CodeWarrior GC 1.3, build 53", _MWCC,
                  ("GC/1.3",), "mwcc_242_53"),
    ToolchainSpec("mwcc_2.4.2_81r", "mwcc", "CodeWarrior GC 1.3.2r, build 81", _MWCC,
                  ("GC/1.3.2r",), "mwcc_242_81r"),
    ToolchainSpec("mwcc_2.4.7_92", "mwcc", "CodeWarrior GC 2.0, build 92", _MWCC,
                  ("GC/2.0",), "mwcc_247_92"),
    ToolchainSpec("mwcc_2.4.7_105", "mwcc", "CodeWarrior GC 2.5, build 105", _MWCC,
                  ("GC/2.5",), "mwcc_247_105"),
    ToolchainSpec("mwcc_2.4.7_108", "mwcc", "CodeWarrior GC 2.7, build 108", _MWCC,
                  ("GC/2.7",), "mwcc_247_108"),
    ToolchainSpec("mwcc_4.1.0", "mwcc", "CodeWarrior GC 3.0a3, build 51213", _MWCC,
                  ("GC/3.0a3",), "mwcc_41_51213"),
    ToolchainSpec("mwcc_4.1.0_60831", "mwcc", "CodeWarrior GC 3.0a5.2, build 60831", _MWCC,
                  ("GC/3.0a5.2",), "mwcc_41_60831"),
    ToolchainSpec("mwcc_4.3.0", "mwcc", "CodeWarrior Wii 1.0, build 145", _MWCC,
                  ("Wii/1.0",), "mwcc_43_145"),
    # SuperH. `compilers.sh2.drivers` puts all the files of one into a single short folder.
    ToolchainSpec("shc_3.0", "shc", "Hitachi SHC 3.0", _SHC + _SHC_STAGES, ("shc-3.0",)),
    ToolchainSpec("shc_4.0", "shc", "Hitachi SHC 4.0", _SHC + _SHC_STAGES, ("shc-4.0",)),
    ToolchainSpec("shc_4.1", "shc", "Hitachi SHC 4.1", _SHC + _SHC_STAGES, ("shc-4.1",)),
    ToolchainSpec("shc_5.0_r10", "shc", "Hitachi SHC 5.0 release 10, C only, linked in April 1998",
                  _SHC_C_ONLY + _SHC_STAGES, ("shc-v5.0r10/bin",)),
    ToolchainSpec("shc_5.0_r26", "shc", "Hitachi SHC 5.0 release 26, 1996",
                  _SHC + tuple(f"original/{name}" for name in _SHC_STAGES),
                  ("shc-5.0-r26", "External/sfIII-cps3-decomp/bin", "shc-v5.0r26/bin"),
                  arranged=(("shc-v5.0r26/bin", _SHC + _SHC_STAGES),)),
    ToolchainSpec("shc_5.0_r26_configurable", "shc",
                  "SHC 5.0 release 26 with stages rebuilt to take code generation switches",
                  _SHC + _SHC_STAGES, ("shc-5.0-r26-configurable", "External/sfIII-cps3-decomp/bin")),
    ToolchainSpec("shc_5.0_r32", "shc", "Hitachi SHC 5.0 release 32, linked in October 1998",
                  _SHC_NO_CPP_HELP + _SHC_STAGES, ("shc-v5.0r32/bin",)),
    ToolchainSpec("shc_5.1_r03", "shc", "Hitachi SHC 5.1 release 3, linked in February 1999",
                  _SHC + _SHC_STAGES, ("shc-v5.1r03/bin",)),
    ToolchainSpec("shc_5.1_r04", "shc", "Hitachi SHC 5.1 release 4, 1998", _SHC + _SHC_STAGES,
                  ("shc-5.1-r04", f"Tools/DreamCast/{_KATANA_R9}/UtlDevHitachi")),
    ToolchainSpec("shc_5.1_r11", "shc", "Hitachi SHC 5.1 release 11, 1999", _SHC + _SHC_STAGES,
                  ("shc-5.1-r11", f"Tools/DreamCast/{_KATANA_R10}/Hitachi")),
    ToolchainSpec("gnu_sh_2.6.3", "gnu_sh", "Cygnus GCC 2.6.3 for sh-coff or sh-hms, 1995",
                  _SH_GCC, ("cygnus-2.6.3", "gcc-2.6.3"), headers=_GNU_SH2_HEADERS),
    ToolchainSpec("gnu_sh_2.7_96q3", "gnu_sh", "Cygnus GCC 2.7-96Q3 for sh-coff, 1996", _SH_GCC,
                  ("cygnus-2.7-96q3",), headers=_GNU_SH2_HEADERS),
    ToolchainSpec("gnu_sh_2.9_990407", "gnu_sh", "GCC 2.9-SYSDEV-sh4p2_final-990407 for sh-elf",
                  _katana_gcc(f"{_KATANA_R10}/Gnu", "990407"), ("Tools/DreamCast",), headers=_GNU_SH4_HEADERS),
    ToolchainSpec("gnu_sh_2.9_991007", "gnu_sh", "GCC 2.9-SYSDEV-sh4p2_final-991007 for sh-elf",
                  _katana_gcc(f"{_KATANA_R9}/UtlDevGnu", "991007"), ("Tools/DreamCast",), headers=_GNU_SH4_HEADERS),
    *(_ps2(*build.split("-")) for build in (
        "2.3-991202", "2.3.3-000906", "2.4-001213", "3.0-011126", "3.0.1-020123", "3.0.3-020716",
        "3.0b22-020926", "3.0b38-030307", "3.0.1b44-030325", "3.0.1b51-030512", "3.0b50-030527",
        "3.0b52-030722", "3.0.1b74-030811", "3.0.1b75-030916", "3.0.1b87-031208", "3.0.1b95-040309",
        "3.0.1b103-040528", "3.0.1b119-040914", "3.0.1b145-050209", "3.0.1b151-050317",
        "3.0.1b198-051011", "3.0.1b205-051227", "3.0.1b210-060308",
    )),
    _xenon("14.00", "1863", "XDK 2099, 2005", "2099.11"),
    _xenon("14.00", "2110", "XDK 2417, 2005", "2417.4"),
    _xenon("14.00", "2909", "XDK 2920 to 4025, 2006", "3529", "2920", "3215.1", "3424", "4025"),
    _xenon("14.00", "5603", "XDK 5632, 2007", "6534.4", "4929"),
    _xenon("14.00", "7032", "XDK 6995, 2008", "6995"),
    _xenon("14.00", "7151", "XDK 7645, 2008", "7645"),
    # 20764 was archived without its C library headers; those of 20353 are for the same compiler.
    _xenon("16.00", "11886", "XDK 20353 and 20764, 2010", "20764.6", "20353"),
)  # fmt: skip
CATALOGUE = {
    spec.compiler_id: replace(spec, headers=_SHC_HEADERS) if spec.family == "shc" else spec
    for spec in _SPECS
}
