"""Symbol libraries as donors: a whole library, one build of it, and one on another machine."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.cleanroom import MARKER, CleanRoomViolation
from symbols.symbol_library import SymbolLibrary, pack_names
from tests.test_symbol_gates_plants import (
    COUNT,
    DONOR,
    TARGET,
    build,
    program,
    project,
    read,
    run,
    symbols_txt,
)

plant = pytest.mark.plant
ROOT = "D:\\Library"  # where the other machine has it
ENGINE, BUILD = "planted", "[MAC] Black & White [2001-12-22]"  # the kind of name that is there
UNLISTED = 5  # the donor's map names it, the catalogue does not


def symbol_library(root: Path) -> Path:
    """A library with one build: a program, its map, and the catalogue's names."""
    folder = root / "Games" / ENGINE / BUILD
    folder.mkdir(parents=True)
    data, places = program(DONOR)
    names = {i: f"?Run{i}@Donor@@QAEXXZ" for i in range(COUNT)}
    symbol_map = symbols_txt(places, names).encode()
    contents = {"game.exe": ("pe", data), "GAME.MAP": ("msvc_map", symbol_map)}
    files = []
    for name, (kind, content) in contents.items():
        (folder / name).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        files.append({"path": name, "format": kind, "size": len(content), "sha256": digest})
    listed = [("M", "Donor", f"Run{i}") for i in range(COUNT) if i != UNLISTED]
    (folder / "names.txt.gz").write_bytes(pack_names(listed))
    entry = {"folder": "Games", "kind": "collection", "index": "Games/index.json"}
    summary = {"engine": ENGINE, "build": BUILD, "index": f"{ENGINE}/{BUILD}/index.json"}
    indexes = {
        root: {"schema": "pdb-library-root/1", "folders": [entry]},
        root / "Games": {"schema": "crucible-pdb-library-summary/1", "builds": [summary]},
        folder: {
            "schema": "crucible-pdb-library-index/1", "engine": ENGINE,
            "names_file": "names.txt.gz", "files": files,
        },
    }  # fmt: skip
    for place, content in indexes.items():
        (place / "index.json").write_text(json.dumps(content))
    return folder


def onboard(work: Path, prior: str, machines: list[dict]) -> tuple[int, str, dict | None]:
    """A target without any name, and what `dp.py onboard` makes of it with this prior."""
    (work / "target.exe").write_bytes(program(TARGET)[0])
    content = project("game", [build("T", "target", "target.exe")], symbol_priors=[prior])
    (work / "project.json").write_text(json.dumps(content))
    (work / "machines.local.json").write_text(json.dumps({"machines": machines}))
    done = run("--project", str(work / "project.json"), "--until", "symbols")
    text = done.stdout + done.stderr
    symbols = None if done.returncode else read(work / "project.json", "symbols.json")
    return done.returncode, text, symbols


def mounted(host: str, library: Path) -> dict:
    return {"host": host, "pdb_library_root": ROOT, "pdb_library_mount": str(library)}


def assert_named_by_the_donor(symbols: dict) -> None:
    names = {int(n["symbol_id"], 16): n for n in symbols["builds"]["T"]["names"]}
    places = program(TARGET)[1]
    assert names[places[4]]["name"] == "?Run4@Donor@@QAEXXZ"
    assert names[places[4]]["stream"] == "cross_game"
    assert places[UNLISTED] not in names, "the catalogue's list of names was not used"
    assert symbols["cross_game"]["skipped_priors"] == []


@plant
@pytest.mark.parametrize("prior", ["library", "library/Games", f"library/Games/{ENGINE}/{BUILD}"])
def test_plant_local_library_is_a_donor(work, prior):
    symbol_library(work / "library")
    code, text, symbols = onboard(work, prior, [])
    assert code == 0, text
    assert_named_by_the_donor(symbols)


@plant
@pytest.mark.parametrize("place", [f"{ENGINE}/{BUILD}", f"{ROOT}\\Games\\{ENGINE}\\{BUILD}"])
def test_plant_library_of_another_machine_is_a_donor(work, place):
    symbol_library(work / "mounted")
    code, text, symbols = onboard(work, f"laptop2:{place}", [mounted("laptop2", work / "mounted")])
    assert code == 0, text
    assert_named_by_the_donor(symbols)


@pytest.mark.parametrize("machines, reason", [
    ([], "machines.local.json does not describe laptop2"),
    ([{"host": "laptop2"}], "gives no pdb_library_root"),
    ([{"host": "laptop2", "pdb_library_root": ROOT, "pdb_library_mount": "not there"}],
     "is not mounted"),
])  # fmt: skip
def test_a_machine_that_cannot_be_asked_is_only_a_warning(work, machines, reason):
    code, text, symbols = onboard(work, f"laptop2:{ENGINE}/{BUILD}", machines)
    assert code == 0, text
    (skipped,) = symbols["cross_game"]["skipped_priors"]
    assert reason in skipped and skipped in symbols["warnings"]


def test_a_build_that_the_library_lacks_is_a_warning(work):
    symbol_library(work / "library")
    machine = mounted("magnus", work / "library")
    code, _, symbols = onboard(work, f"magnus:{ENGINE}/Another Game", [machine])
    assert code == 0 and "no such build" in symbols["cross_game"]["skipped_priors"][0]


@plant
def test_plant_marked_library_is_refused(work):
    folder = symbol_library(work / "library")
    (folder / MARKER).write_text("test truth only")
    machine = mounted("laptop2", work / "library")
    for prior in ("library", f"laptop2:{ENGINE}/{BUILD}"):
        code, text, _ = onboard(work, prior, [machine])
        assert code == 2 and "clean-room" in text, text


@plant
def test_plant_file_of_a_mounted_library_that_links_away(work, monkeypatch):
    """A symbolic link needs a privilege here, so the lookup of links is replaced."""
    from symbols.library_probes import LocalLibraryProbe

    folder = symbol_library(work / "library")
    real = os.path.realpath
    linked = os.path.normcase(folder / "names.txt.gz")
    monkeypatch.setattr(
        os.path, "realpath",
        lambda path, **options: "D:\\src\\melee\\names.txt.gz"
        if os.path.normcase(path) == linked else real(path, **options),
    )  # fmt: skip
    for library in (
        SymbolLibrary(work / "library"),
        SymbolLibrary(f"laptop2:{ROOT}", LocalLibraryProbe(ROOT, work / "library")),
    ):
        (found,) = library.builds()
        with pytest.raises(CleanRoomViolation):
            library.names(found)


def test_the_script_that_ssh_sends(work):
    """It runs here instead of on the other machine, in the same way: on standard input."""
    from symbols.library_probes import SshRemoteProbe

    def send(script: str) -> bytes:
        done = subprocess.run(
            [sys.executable, "-I", "-"], input=script.encode("ascii"), capture_output=True,
            timeout=60, shell=False, check=True,
        )  # fmt: skip
        return done.stdout

    folder = symbol_library(work / "library")
    library = SymbolLibrary(f"laptop2:{work / 'library'}", SshRemoteProbe("laptop2", send=send))
    (found,) = library.select(f"{ENGINE}/{BUILD}")
    listed = library.files(found)
    copy = library.fetch(found, listed[0], work / "cache")
    assert copy.read_bytes() == (folder / "game.exe").read_bytes()
    assert copy.is_relative_to(work / "cache")
    (folder / "GAME.MAP").unlink()
    with pytest.raises(FileNotFoundError):
        library.fetch(found, listed[1], work / "cache")
    (folder / MARKER).write_text("test truth only")
    again = SymbolLibrary(f"laptop2:{work / 'library'}", SshRemoteProbe("laptop2", send=send))
    with pytest.raises(CleanRoomViolation):
        again.names(found)
