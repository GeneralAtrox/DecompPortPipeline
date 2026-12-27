"""Planted clean-room bypasses in project.json; every one must be refused.

These import only names that the first Phase 0 commit already had, so the file can be run against
it to show each bypass was open.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from core.schema import CleanRoomViolation, SchemaError, assert_clean_room_path, load_project

FORBIDDEN = [
    "ac-decomp", "melee", "pikmin", "pikmin2", "pso-decomp", "tp",
    "halo2-decompiled", "nfsu2-gba", "rb3-xenon", "White-Knight-Chronicles-2-JP-Byte-Match",
    "tlg", "xc2-decomp", "so3-decomp", "lom-decomp", "radiant-dawn-decomp", "smt4-decomp",
    "dc-decomp-kickoff",
]
DOCUMENTED_FLAGS = "/nologo /W0 /O2 /Og /Ob1 /MT /GR /G6 /DNDEBUG=1 /Zi".split()


def write_project(work: Path, flags=(), pch_name="unit.pch", **changes) -> Path:
    build = {
        "id": "B1",
        "role": "target",
        "format": "pe_coff",
        "arch": "x86_32",
        "binaries": [{"name": "game.exe", "path": "orig/game.exe"}],
        "base_cflags": list(flags),
        "pch": {"header": "src/unit.h", "pch_name": pch_name},
    }
    project = {
        "schema": "decompile-pipeline-project/1",
        "name": "sample",
        "adapter": "generic",
        "primary_build": "B1",
        "builds": [build],
        **changes,
    }
    path = work / "game" / "project.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(project), encoding="utf-8")
    return path


@pytest.fixture
def truth(work) -> Path:
    """A marked repository beside the workspace, `../truth` from its project.json."""
    repo = work / "truth"
    (repo / "inc").mkdir(parents=True)
    (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    return repo


guard_module = sys.modules[CleanRoomViolation.__module__]


def link_folder(link: Path, target: Path) -> None:
    if os.name == "nt":  # a junction, because symbolic links need a privilege
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_ordinary_project_loads(work):
    (work / "game" / "inc" / "deep").mkdir(parents=True)
    flags = [*DOCUMENTED_FLAGS, "/TP", "-DTP", "/std:c++14", "-O4,p", "-I", "inc", "/Iinc", "-I-"]
    flags += ["-i", ".", '-DHOME="http://example.org/a"', "/Yc", "/TP", "-Wp,-I,inc", "-lang=c++"]
    project = write_project(
        work,
        flags,
        sdk_libraries=["inc", "../not/there"],
        symbol_priors=["laptop2:lionhead/[MAC] Black & White [2001-12-22]", "Magnus:maps/a.map"],
    )
    assert load_project(project).name == "sample"


@pytest.mark.plant
@pytest.mark.parametrize(
    "flags",
    [
        ["-I{}/inc"],
        ["/I{}/inc"],
        ['/I"{}/inc"'],
        ["-I {}/inc"],
        ["/I {}/inc"],
        ["-I", "{}/inc"],
        ["/I", "{}/inc"],
        ["-I../truth/inc"],
        ["/O2 /I../truth/inc"],
        ["/Yc", "/I../truth/inc"],
        ["-isystem", "{}/inc"],
        ["-isystem{}/inc"],
        ["-iquote", "../truth/inc"],
        ["-include", "../truth/inc/a.h"],
        ["-i", "../truth/inc"],
        ["-ir ../truth"],
        ["-prefix", "../truth/inc/a.mch"],
        ["--sysroot={}"],
        ["/FI{}/inc/a.h"],
        ["/FI {}/inc/a.h"],
        ["/FI", "{}/inc/a.h"],
        ["/Fp../truth/a.pch"],
        ["/external:I{}/inc"],
        ["/LIBPATH:{}/inc"],
        ["/link /libpath:{}/inc"],
        ["-L{}/inc"],
        ["-L", "{}/inc"],
        ["-Wl,-L,../truth/inc"],
        ["-Iinc;../truth/inc"],
        ['-DHEADER=\\"../truth/inc/a.h\\"'],
        ["-unknown-option:{}/inc"],
        ["@../truth/flags.rsp"],
        ["/Qoption,cpp,-I{}/inc"],
        ["-Qoption,cpp,--x,-I,../truth/inc"],
        ["/Qlocation,link,{}/inc"],
        ["/clang:-I{}/inc"],
    ],
    ids=" ".join,
)
def test_plant_clean_room_path_in_a_flag(work, truth, flags):
    project = write_project(work, [flag.replace("{}", str(truth)) for flag in flags])
    with pytest.raises(CleanRoomViolation):
        load_project(project)


@pytest.mark.plant
def test_plant_intel_option_naming_a_folder_of_clean_room_repositories(work):
    repo = work / "External" / "truth"
    repo.mkdir(parents=True)
    (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, ["/Qoption,cpp,-I../External"]))


@pytest.mark.parametrize(
    "flags",
    [["-pragma warning(disable:4786)"], ["-pragma", "warning(disable:4786)"],
     ["/D X=a::b"], ["/D", "X=a::b"], ["/Qoption,cpp,-DX=a::b"]],
    ids=" ".join,
)  # fmt: skip
def test_flag_value_that_is_no_file_name_is_accepted(work, flags):
    assert load_project(write_project(work, flags)).name == "sample"


@pytest.mark.plant
def test_plant_marker_beside_an_impossible_file_name(work, truth):
    """Ignoring the bad name must not skip the check of the folders above it."""
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, ["/D", f"{truth}/X=a::b"]))


@pytest.mark.plant
@pytest.mark.parametrize("name", ["../truth/a.pch", "{}/a.pch", "../a.pch", "..", "C:a.pch", ""])
def test_plant_pch_name_with_a_folder(work, truth, name):
    with pytest.raises(SchemaError):
        load_project(write_project(work, pch_name=name.replace("{}", str(truth))))


@pytest.mark.plant
@pytest.mark.parametrize(
    "prior", ["file:///{}", "file:{}", "http://truth/a.map", "elsewhere:a.map"]
)
def test_plant_prior_on_an_unknown_host(work, truth, prior):
    priors = [prior.replace("{}", truth.as_posix())]
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, symbol_priors=priors))


@pytest.mark.plant
@pytest.mark.parametrize("repo", FORBIDDEN)
@pytest.mark.parametrize(
    "prior", ["laptop2:{}", "laptop2:D:/External/{}/config/symbols.txt", "MAGNUS:x\\{}\\a.map"]
)
def test_plant_named_repository_on_a_remote_host(work, prior, repo):
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, symbol_priors=[prior.format(repo)]))


@pytest.mark.plant
@pytest.mark.parametrize("repo", [*FORBIDDEN, "Melee", "melee.git", "pikmin2-main"])
def test_plant_fresh_clone_without_a_marker(work, repo):
    (work / repo / "inc").mkdir(parents=True)
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, sdk_libraries=[f"../{repo}/inc"]))


@pytest.mark.plant
@pytest.mark.parametrize("inner", ["truth", "a/b/truth", "melee", "a/b/melee"])
@pytest.mark.parametrize("as_flag", [False, True])
def test_plant_folder_containing_a_clean_room_repository(work, inner, as_flag):
    repo = work / "External" / inner
    repo.mkdir(parents=True)
    if repo.name == "truth":
        (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    parent = str(work / "External")
    changes = {"flags": ["-I" + parent]} if as_flag else {"sdk_libraries": [parent]}
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, **changes))


@pytest.mark.plant
def test_plant_link_below_an_input_into_a_clean_room_repository(work, truth):
    libs = work / "game" / "libs"
    libs.mkdir(parents=True)
    link_folder(libs / "sdk", truth / "inc")
    with pytest.raises(CleanRoomViolation):
        load_project(write_project(work, sdk_libraries=["libs"]))


@pytest.mark.plant
def test_plant_link_to_a_clean_room_repository(work, truth):
    """Fails if only the path as written is checked: the link's own parents hold no marker."""
    link_folder(work / "innocent", truth / "inc")
    with pytest.raises(CleanRoomViolation):
        assert_clean_room_path(work / "innocent" / "a.h")


@pytest.mark.plant
@pytest.mark.parametrize("inner", [".", "CLEANROOM.md", "src", "src/deep/file.c", "not/there.h"])
def test_plant_clean_room_path_is_rejected(work, inner):
    repo = work / "truth"
    (repo / "src/deep").mkdir(parents=True)
    (repo / "src/deep/file.c").write_bytes(b"")
    assert assert_clean_room_path(repo / inner) == repo / inner
    (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    with pytest.raises(CleanRoomViolation):
        assert_clean_room_path(repo / inner)
    assert_clean_room_path(work / "elsewhere")


@pytest.mark.plant
def test_plant_folder_too_large_to_check(work, monkeypatch):
    monkeypatch.setattr(guard_module, "MAX_SCANNED_FOLDERS", 3, raising=False)
    libs = work / "game" / "libs"
    (libs / "a" / "b").mkdir(parents=True)
    project = write_project(work, sdk_libraries=["libs"])
    load_project(project)
    (libs / "c").mkdir()
    with pytest.raises(CleanRoomViolation, match="too many"):
        load_project(project)
