"""Unit and planted-fault tests for BW1 non-BW1W120 version-guarded `// BW1W120 null` data."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from formats.coff_object import parse_coff_object
from projects.bw1.change import Change
from projects.bw1.coff_data import built_findings, coff_findings
from projects.bw1.data_lint import lint_bw1_data, null_guarded_builds, placed_in
from projects.bw1.lint import lint
from projects.bw1.mac_change_plants import M119, _commit, _git, _lines, _run
from projects.bw1.mac_source import Source

_UNIT = "src/Black/SpinningSprite.cpp"
_OTHER = "src/Black/Other.cpp"
_M119_BASE = ".Known__Fv = .code0:0x01000000; // type:function size:0x4 scope:local\n"
_SYM_130 = "_ReciprocalLogHalf = .data:0x00E219CC; // type:object size:0x4 scope:local data:float\n"
_SPLITS_130 = (
    "Black/SpinningSprite.cpp:\n"
    "\t.text       start:0x00732880 end:0x00732ED0\n"
    "\t.bss        start:0x00E219C8 end:0x00E219DC\n"
    "\n"
    "Black/Other.cpp:\n"
    "\t.text       start:0x00732ED0 end:0x00733000\n"
    "\t.bss        start:0x00E22000 end:0x00E22010\n"
)
_CONFIGURE = 'libs = [{"lib": "Black", "objects": [Object(Matching, "Black/SpinningSprite.cpp")]}]\n'
_GOOD_SRC = (
    "#ifdef VERSION_BW1W130\n"
    "// BW1W120 null BW1M119 null\n"
    "static float ReciprocalLogHalf = 1.0f;\n"
    "#endif\n"
)


def _coff_static(name: str) -> bytes:
    sections = struct.pack("<8s8I", b".data", 0, 0, 4, 60, 0, 0, 0, 0xC0000040)
    data = bytes(4)
    strings = name.encode() + b"\0"
    symbols = struct.pack("<IIIhHBB", 0, 4, 0, 1, 0, 3, 0)
    header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 64, 1, 0, 0)
    return header + sections + data + symbols + struct.pack("<I", len(strings) + 4) + strings


def _setup_repo(repo: Path, extra_base: dict[str, str], changed: dict[str, str]) -> None:
    _git(repo, "init", "-q")
    base = {M119: _M119_BASE, "configure.py": _CONFIGURE, **extra_base}
    _commit(repo, "start", base)
    _commit(repo, "change", changed)


def test_bw1w130_guarded_static_with_null_comment_and_symbol_passes_crosscheck_and_lint(work: Path) -> None:
    _setup_repo(
        work,
        {"config/BW1W130/symbols.txt": _SYM_130, "config/BW1W130/splits.txt": _SPLITS_130},
        {_UNIT: _GOOD_SRC},
    )
    code, output = _run(work, "--no-callees", "--range", "start..change")
    assert code == 0, output
    assert "missing-address" not in output
    assert "Mac null  ReciprocalLogHalf" in output

    lint_result = lint(Change.since(work, "start", "change"))
    assert lint_result.passed, lint_result.bans


def test_bw1w100_and_bw1w110_guard_passes_when_both_builds_have_symbol(work: Path) -> None:
    src = (
        "#if defined(VERSION_BW1W100) || defined(VERSION_BW1W110)\n"
        "// BW1W120 null BW1M119 null\n"
        "static float ReciprocalLogHalf = 1.0f;\n"
        "#endif\n"
    )
    _setup_repo(
        work,
        {
            "config/BW1W100/symbols.txt": _SYM_130,
            "config/BW1W100/splits.txt": _SPLITS_130,
            "config/BW1W110/symbols.txt": _SYM_130,
            "config/BW1W110/splits.txt": _SPLITS_130,
        },
        {_UNIT: src},
    )
    code, output = _run(work, "--no-callees", "--range", "start..change")
    assert code == 0, output
    assert lint(Change.since(work, "start", "change")).passed


def test_dll_module_bw1w130_symbol_passes(work: Path) -> None:
    dll_unit = "src/Lionhead/LHAudio/ver7.0/LHAudioAtmos.cpp"
    dll_splits = "Lionhead/LHAudio/ver7.0/LHAudioAtmos.cpp:\n\t.data start:0x10037050 end:0x1003716C\n"
    dll_syms = "_AtmosScale = .data:0x10037060; // type:object size:0x4 scope:local\n"
    src = "#ifdef VERSION_BW1W130\n// BW1W120 null BW1M119 null\nstatic float AtmosScale = 1.0f;\n#endif\n"
    _setup_repo(
        work,
        {
            "config/BW1W130/symbols.txt": "",
            "config/BW1W130/LHAudio/symbols.txt": dll_syms,
            "config/BW1W130/LHAudio/splits.txt": dll_splits,
            "configure.py": 'libs = [{"lib": "LHAudio", "objects": [Object(Matching, "Lionhead/LHAudio/ver7.0/LHAudioAtmos.cpp")]}]\n',
        },
        {dll_unit: src},
    )
    code, output = _run(work, "--no-callees", "--range", "start..change")
    assert code == 0, output
    assert lint(Change.since(work, "start", "change")).passed


@pytest.mark.plant
@pytest.mark.parametrize("case, src", [
    ("no comment under 1.30 guard", "#ifdef VERSION_BW1W130\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("unguarded BW1W120 null", "// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n"),
    ("active in BW1W120", "#ifdef VERSION_BW1W120\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("120 or 130 guard", "#if defined(VERSION_BW1W120) || defined(VERSION_BW1W130)\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("CI-only guard uses BW1W120 null", "#ifdef VERSION_BW1WCI\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("dead #if 0 guard", "#if 0\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("unknown macro guard", "#ifdef SOME_UNKNOWN_FLAG\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
    ("not-120 with unknown macro", "#if !defined(VERSION_BW1W120) && defined(UNKNOWN)\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"),
])
def test_plant_invalid_guards_or_missing_comment_rejected(work: Path, case: str, src: str) -> None:
    _setup_repo(
        work,
        {"config/BW1W130/symbols.txt": _SYM_130, "config/BW1W130/splits.txt": _SPLITS_130},
        {_UNIT: src},
    )
    code, output = _run(work, "--no-callees", "--range", "start..change")
    assert code == 1 and any("missing-address: ReciprocalLogHalf:" in line for line in _lines(output, "ERROR")), case
    lint_result = lint(Change.since(work, "start", "change"))
    assert not lint_result.passed and any(f.rule == "unannotated-data" for _, f in lint_result.bans), case


@pytest.mark.plant
@pytest.mark.parametrize("case, base_files, path, src", [
    (
        "invented static missing from 1.30 symbols.txt",
        {"config/BW1W130/symbols.txt": _SYM_130, "config/BW1W130/splits.txt": _SPLITS_130},
        _UNIT,
        "#ifdef VERSION_BW1W130\n// BW1W120 null BW1M119 null\nstatic float InventedPadding = 1.0f;\n#endif\n",
    ),
    (
        "wrong unit borrows another unit's 1.30 static",
        {"config/BW1W130/symbols.txt": _SYM_130, "config/BW1W130/splits.txt": _SPLITS_130},
        _OTHER,
        _GOOD_SRC,
    ),
    (
        "function symbol in .text cannot place data",
        {
            "config/BW1W130/symbols.txt": "_ReciprocalLogHalf = .text:0x00732890; // type:function size:0x4\n",
            "config/BW1W130/splits.txt": _SPLITS_130,
        },
        _UNIT,
        _GOOD_SRC,
    ),
    (
        "zero-VA symbol cannot place data",
        {"config/BW1W130/symbols.txt": "_ReciprocalLogHalf = .data:0x00000000; // type:object size:0x4\n"},
        _UNIT,
        _GOOD_SRC,
    ),
    (
        "missing from one of two active builds",
        {
            "config/BW1W100/symbols.txt": _SYM_130,
            "config/BW1W100/splits.txt": _SPLITS_130,
            "config/BW1W110/symbols.txt": "_Other = .data:0x00E219CC; // type:object size:0x4\n",
            "config/BW1W110/splits.txt": _SPLITS_130,
        },
        _UNIT,
        "#if defined(VERSION_BW1W100) || defined(VERSION_BW1W110)\n// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n",
    ),
    (
        "no symbols.txt for active build fails closed",
        {},
        _UNIT,
        _GOOD_SRC,
    ),
])
def test_plant_symbol_and_split_proof_enforced(work: Path, case: str, base_files: dict[str, str], path: str, src: str) -> None:
    _setup_repo(work, base_files, {path: src})
    code, output = _run(work, "--no-callees", "--range", "start..change")
    assert code == 1 and any("missing-address:" in line for line in _lines(output, "ERROR")), case
    lint_result = lint(Change.since(work, "start", "change"))
    assert not lint_result.passed and any(f.rule == "unannotated-data" for _, f in lint_result.bans), case


@pytest.mark.plant
def test_repoless_data_lint_never_silently_waives_null() -> None:
    findings = lint_bw1_data(_GOOD_SRC, _UNIT)
    assert len(findings) == 1 and findings[0].severity == "ban"
    src = Source(_UNIT, _GOOD_SRC)
    assert null_guarded_builds(src, src.decls[0]) == ("BW1W130",)


@pytest.mark.plant
def test_coff_data_accepts_confirmed_bw1w130_null_and_rejects_unconfirmed(work: Path) -> None:
    obj_130 = parse_coff_object(_coff_static("_ReciprocalLogHalf"), build_id="BW1W130")
    obj_120 = parse_coff_object(_coff_static("_ReciprocalLogHalf"), build_id="BW1W120")
    source = Source(_UNIT, _GOOD_SRC)

    assert not coff_findings(obj_130, source, placed_in([]), {"_ReciprocalLogHalf"})
    assert coff_findings(obj_130, source, placed_in([]), set())
    assert coff_findings(obj_130, source, placed_in([]), None)
    assert coff_findings(obj_120, Source(_UNIT, "// BW1W120 null BW1M119 null\nstatic float ReciprocalLogHalf = 1.0f;\n"), placed_in([]), {"_ReciprocalLogHalf"})

    # Comment separated by #endif cannot donate null to active declaration.
    split_comment = "#ifdef VERSION_BW1W130\n#if 0\n// BW1W120 null BW1M119 null\n#endif\nstatic float ReciprocalLogHalf = 1.0f;\n#endif\n"
    assert coff_findings(obj_130, Source(_UNIT, split_comment), placed_in([]), {"_ReciprocalLogHalf"})

    # End-to-end built_findings against build/BW1W130/src/Black/SpinningSprite.o.
    obj_path = (work / "build" / "BW1W130" / _UNIT).with_suffix(".o")
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(_coff_static("_ReciprocalLogHalf"))
    (work / "config" / "BW1W130").mkdir(parents=True, exist_ok=True)
    (work / "config" / "BW1W130" / "symbols.txt").write_text(_SYM_130, encoding="utf-8")
    assert not built_findings(work, _UNIT, _GOOD_SRC, placed_in([]))

    (work / "config" / "BW1W130" / "symbols.txt").write_text("_Other = .data:0x00E219CC; // type:object size:0x4\n", encoding="utf-8")
    assert built_findings(work, _UNIT, _GOOD_SRC, placed_in([]))
