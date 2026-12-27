"""The project adapters, on real projects and on small ones made here.

Nothing here writes into bw1-decomp, dolsdk2004 or SkiesOfArcadia, and nothing runs a game.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from core.run_scope import compiler_timeout
from core.schema import ProjectConfig
from modes.mode_a_lint import lint_source
from modes.mode_a_linked import judge_mode_a
from projects.base import ADAPTERS, MODE_B, AdapterError, LinkGateResult, ProjectAdapter, get_adapter
from projects.bw1_adapter import LHDLL, LHVERSION
from projects.bw1_gates import Relinked, run_tool
from projects.bw1_layout import BW1_ROOT, WINDOWS_BUILDS
from projects.dtk_tools import DTK, ninja_relink, toolchain
from projects.skies_holdout import SDK_ROOT, SKIES_ROOT
from projects.splat_yaml import parse_yaml
from projects.waves import WaveClaim
from symbols.graph import is_placeholder

EXTERNAL = Path("C:/Projects/Phangrade/External")


def needs(*paths: Path) -> None:
    for path in paths:
        if not path.exists():
            pytest.skip(f"{path} is not on this machine")


# --- adapters ----------------------------------------------------------------------------------


def test_registry():
    assert set(ADAPTERS) == {"bw1_adapter", "generic_dtk", "generic_msvc", "generic_splat"}
    for name in ADAPTERS:
        adapter = get_adapter(name)
        assert isinstance(adapter, ProjectAdapter) and adapter.adapter_id == name
        assert len(adapter.style_card().encode()) < 500
    with pytest.raises(AdapterError, match="no adapter"):
        get_adapter("generic_other")
    assert is_placeholder("fn_80005A44") and is_placeholder("field_0x1c") and not is_placeholder("OSInit")
    assert not LinkGateResult("any", {}).passed, "a gate that hashed nothing must not pass"


def test_bw1_adapter():
    needs(BW1_ROOT)
    adapter = get_adapter("bw1_adapter")
    config = adapter.discover_project(BW1_ROOT)
    assert Counter(build.role for build in config.builds) == {"target": 5, "reference": 4}
    caps = adapter.preflight_mode_caps(BW1_ROOT)
    assert set(caps) <= {LHDLL, LHVERSION}
    assert all(mode == MODE_B and reason for mode, reason in caps.values())
    every = {unit.name: unit for unit in adapter.list_units(BW1_ROOT, include_third_party=True)}
    units = {unit.name: unit for unit in adapter.list_units(BW1_ROOT)}
    assert len(every) > 700 and all(every[name].mode_cap == MODE_B for name in caps)
    assert len(units) > 650 and units.items() <= every.items()
    ignored = {name: every[name] for name in every.keys() - units.keys()}
    assert not [name for name in ignored if name.startswith("Black/")]
    assert {unit.module for name, unit in ignored.items() if name.startswith("Lionhead/")} == {
        "LHJpeg", "slim",
    }  # fmt: skip
    libraries = {"zlib", "gamespy", "jpeg", "lhjpeg", "slim", "mpg123", "p5", "ifc22", "amaths"}
    for unit in units.values():
        assert not libraries & {unit.module.casefold(), *unit.name.casefold().split("/")}, unit.name
    assert {"GameSpy", "zlib", "jpeg"} <= {name.split("/")[0] for name in ignored}
    assert {unit.source for unit in every.values()} <= adapter.authorized_files(BW1_ROOT)
    standing = adapter.run_link_gate(BW1_ROOT, relink=None)
    assert not standing.relinked and standing.failed == (), "it only hashes what stands"
    with pytest.raises(ValueError, match="would write"):
        run_tool(BW1_ROOT, "review-lint.py", ["--fix"])


def test_bw1_builds_have_the_flags_of_the_game():
    needs(BW1_ROOT)
    config = get_adapter("bw1_adapter").discover_project(BW1_ROOT)
    assert ProjectConfig.from_json(config.to_json()) == config
    assert config.ignored_prefix("GameSpy") == "GameSpy/" and not config.ignored_prefix("FootBall")
    for build in config.builds:
        if build.role != "target":
            assert build.pch is None
            continue
        flags = build.base_cflags
        folders = [flags[i + 1] for i, flag in enumerate(flags) if flag == "/I"]
        assert folders and all(Path(folder).is_absolute() for folder in folders)
        assert {str(BW1_ROOT / "src"), str(BW1_ROOT / "orig/directx7.0/include")} <= set(folders)
        assert Path(build.pch.header) == BW1_ROOT / "src" / "Black" / "BlackPCH.h"
        assert {"/D_GOLD", "/D_GOLD_", "/G6"} <= set(flags)
        assert ("/Gy" in flags) == (build.id == "BW1W100")


def test_bw1_gate_links_all_five_builds():
    needs(BW1_ROOT)
    before = git(BW1_ROOT, "--no-optional-locks", "status", "--porcelain")
    gate = get_adapter("bw1_adapter").run_link_gate(BW1_ROOT)
    checks = {check.name: check.passed for check in gate.checks}
    stale = {build for build in WINDOWS_BUILDS if checks.get(f"{build} is up to date") is False}
    # What is linked is the original, whatever else the checkout's own tools say of its present state.
    assert gate.relinked and len(gate.sha1) == 5 * len(set(WINDOWS_BUILDS) - stale) and all(gate.sha1.values())
    assert {name.split("/")[1] for name in gate.sha1} == set(WINDOWS_BUILDS) - stale
    if stale:
        assert not gate.passed and ("not linked, as stale" in gate.detail or "nothing was linked" in gate.detail)
    else:
        assert gate.passed and gate.failed == (), gate.detail
    assert checks["a mutated object is refused"] is (None if "BW1WCI" in stale else True)
    assert git(BW1_ROOT, "--no-optional-locks", "status", "--porcelain") == before
    if stale == set(WINDOWS_BUILDS):
        assert "nothing was linked" in gate.detail and gate.sha1 == {}
        pytest.skip(f"all five builds of {BW1_ROOT} are stale: the gate refused them, and nothing was linked")


@pytest.mark.plant
def test_plant_bw1_gate_refuses_a_link_that_failed():
    needs(BW1_ROOT)

    def broken(_: Path) -> Relinked:
        raise AdapterError("lld-link gave code 1")

    def other(_: Path) -> Relinked:
        return Relinked({"build/BW1W100/runblack.exe": False}, (), "")

    adapter = get_adapter("bw1_adapter")
    failed = adapter.run_link_gate(BW1_ROOT, relink=broken)
    assert not failed.passed and not failed.relinked and "lld-link gave code 1" in failed.detail
    assert not adapter.run_link_gate(BW1_ROOT, relink=other).passed


def comment_bans(text: str) -> list[str]:
    policy = get_adapter("bw1_adapter").lint_policy()
    return [one.text for one in lint_source(text, "src/Black/Any.cpp", policy).bans if one.rule == "comment"]


@pytest.mark.parametrize("comment", [
    "// BW1W120", "// BW1W120: 0x00401234", "// BW1M119: 0x1005a2f0", "/* For 0x00401234 */",
])  # fmt: skip
def test_bw1_annotations_pass(comment):
    assert comment_bans(f"{comment}\nint f() {{ return 1; }}\n") == []


@pytest.mark.plant
@pytest.mark.parametrize("comment", [
    "// BW1W120 dummy var forces ebx", "/* For matching the codegen quirk */",
    "// BW1W120: 0x00401234 forces the register", "/* For 0x00401234, keeps ebx alive */",
])  # fmt: skip
def test_plant_quirk_behind_an_annotation(comment):
    assert comment_bans(f"int f() {{\n    {comment}\n    return 1;\n}}\n"), comment


@pytest.mark.parametrize("path", [
    "src/Black/InterfaceImmersion.cpp", "src/Lionhead/LH3DLib/development/LH3DAnimation.cpp",
])  # fmt: skip
def test_authentic_bw1_files_have_no_bans(path):
    needs(BW1_ROOT / path)
    text = (BW1_ROOT / path).read_text(encoding="utf-8", errors="replace")
    report = lint_source(text, path, get_adapter("bw1_adapter").lint_policy())
    assert report.bans == (), [(one.line, one.rule, one.text) for one in report.bans[:5]]


def test_dtk_adapter_on_a_workspace_and_on_an_sdk():
    needs(SKIES_ROOT, SDK_ROOT)
    adapter = get_adapter("generic_dtk")
    (build,) = adapter.discover_project(SKIES_ROOT).builds
    assert (build.format, build.arch, build.default_compiler) == ("dol", "ppc_32_be", "mwcc_2.4.2")
    gate = adapter.run_link_gate(SKIES_ROOT)
    assert gate.passed and not gate.relinked and gate.sha1 == {"decomp/disc/main.dol": True}
    assert [check.passed for check in gate.checks] == [True], "dtk reads the DOL"
    assert adapter.preflight_mode_caps(SKIES_ROOT) == {} == adapter.preflight_mode_caps(SDK_ROOT)
    assert {build.id for build in adapter.discover_project(SDK_ROOT).builds} == {"release", "debug"}
    units, files = adapter.list_units(SDK_ROOT), adapter.authorized_files(SDK_ROOT)
    assert len(units) > 150 and "src/os/OS.c" in files and "include/dolphin/os.h" in files
    # Its original archives are not here, so nothing vouches for it.
    assert adapter.check_sha1(SDK_ROOT) == {} and not adapter.run_link_gate(SDK_ROOT).passed


NINJA = """\
rule cc
  command = "{cc}" -c -O4,p -nodefaults -proc gekko -fp hard -lang=c $in -o $out
rule link
  command = "{ld}" -nodefaults -fp hard -proc gekko -m __start $in -o $out
rule dol
  command = "{dtk}" elf2dol $in $out
build build/main.o: cc src/main.c
build build/main.elf: link build/main.o
build build/TEST01/main.dol: dol build/main.elf
"""
CONFIGURE = """\
config.linker_version = "GC/1.3.2"
config.libs = [
    {"lib": "game", "mw_version": "GC/1.3.2", "objects": [Object(Matching, "main.c")]},
    {"lib": "odd", "mw_version": "GC/9.9", "objects": [Object(NonMatching, "odd.c")]},
]
"""


def test_dtk_template_is_relinked_by_ninja_with_the_real_linker(work):
    """A whole project in small: mwcceppc, mwldeppc and dtk give the DOL, and a changed source
    gives another."""
    needs(DTK)
    ninja = shutil.which("ninja") or pytest.skip("ninja is not on this machine")
    compiler = Path(toolchain("mwcc_2.4.2").command[0])
    for folder in ("src", "config/TEST01", "orig/TEST01"):
        (work / folder).mkdir(parents=True)
    source = work / "src/main.c"
    source.write_text("int count;\nvoid __start(void) { for (;;) count += 3; }\n")
    programs = {"cc": compiler, "ld": compiler.with_name("mwldeppc.exe"), "dtk": DTK}
    (work / "build.ninja").write_text(NINJA.format(**programs))
    (work / "configure.py").write_text(CONFIGURE)
    subprocess.run(
        [ninja], cwd=work, check=True, capture_output=True, timeout=compiler_timeout(), shell=False
    )  # fmt: skip
    original = Path(shutil.copy(work / "build/TEST01/main.dol", work / "orig/TEST01"))
    digest = hashlib.sha1(original.read_bytes()).hexdigest()
    config = work / "config/TEST01"
    (config / "config.yml").write_text(f"object: orig/TEST01/main.dol\nhash: {digest}\n")
    (config / "build.sha1").write_text(f"{digest}  build/TEST01/main.dol\n")
    (config / "splits.txt").write_text("Sections:\n\t.text type:code\n\nmain.c:\n\t.text start:0 end:4\n")

    adapter = get_adapter("generic_dtk")
    main, odd = adapter.list_units(work)
    assert (main.matching, main.builds, main.mode_cap) == (True, ("TEST01",), None)
    assert odd.mode_cap == MODE_B and "GC/9.9" in odd.compiler_gap_reason
    gate = adapter.run_link_gate(work, relink=ninja_relink)
    assert gate.passed and gate.relinked
    source.write_text(source.read_text().replace("+= 3", "+= 4"))
    assert adapter.run_link_gate(work).passed, "without a relink the gate still sees the old DOL"
    assert adapter.run_link_gate(work, relink=ninja_relink).failed == ("build/TEST01/main.dol",)


SPLAT = """\
name: tiny
sha1: {sha1}
options:
  platform: psx
  target_path: disk/MAIN.EXE
  src_path: src
  asm_path: asm
segments:
  - name: main
    type: code
    start: 0x800
    vram: 0x80010800
    subsegments:
      - [0x800, c, done]
      - [0x900, c, open]
      - [0xA00, asm, crt0]
      - {{ start: 0xB00, type: .bss, vram: 0x80020000, name: done }}
  - [0xC00]
"""


def test_splat_adapter(work):
    for folder in ("src", "disk"):
        (work / folder).mkdir()
    (work / "disk/MAIN.EXE").write_bytes(b"PS-X EXE")
    config = SPLAT.format(sha1=hashlib.sha1(b"PS-X EXE").hexdigest())
    (work / "tiny.yaml").write_text(config)
    (work / "src/done.c").write_text("int one(void) { return 1; }\n")
    (work / "src/open.c").write_text('INCLUDE_ASM("asm/open", two);\n')
    (work / "symbol_addrs.txt").write_text("one = 0x80010800; // type:func size:0x8\ncount = 0x80020000;\n")
    adapter = get_adapter("generic_splat")
    (build,) = adapter.discover_project(work).builds
    assert (build.format, build.arch) == ("psx_exe", "mips_32_le")
    assert [(u.source, u.matching) for u in adapter.list_units(work)] == [
        ("src/done.c", True), ("src/open.c", False),
    ]  # fmt: skip
    assert adapter.authorized_files(work) == {"src/done.c", "src/open.c", "asm/crt0.s"}
    one, count = adapter.symbols(work)["tiny.yaml"]
    assert one.is_function and one.va == 0x80010800 and not count.is_function
    assert adapter.check_sha1(work) == {"disk/MAIN.EXE": True} and adapter.run_link_gate(work).passed
    (work / "disk/MAIN.EXE").write_bytes(b"another")
    assert adapter.run_link_gate(work).failed == ("disk/MAIN.EXE",)
    (work / "tiny.yaml").write_text(config.replace("src_path: src", "src_path: ../elsewhere"))
    with pytest.raises(AdapterError, match="outside the project"):
        adapter.authorized_files(work)
    with pytest.raises(AdapterError):  # what the small reader does not know, it does not guess
        parse_yaml("a: &anchor 1\nb: *anchor\n")


@pytest.mark.parametrize(
    "folder, arch, least", [("conker-decomp", "mips_32_be", 700), ("sotn-decomp", "mips_allegrex", 1900)]
)
def test_splat_adapter_on_real_projects(folder, arch, least):
    needs(EXTERNAL / folder)
    adapter = get_adapter("generic_splat")
    units = adapter.list_units(EXTERNAL / folder)
    assert len(units) >= least and all((EXTERNAL / folder / unit.source).is_file() for unit in units)
    assert arch in {build.arch for build in adapter.discover_project(EXTERNAL / folder).builds}
    # Neither has its ROM or disc here, and a missing binary is not the right one.
    assert set(adapter.check_sha1(EXTERNAL / folder).values()) == {False}


# --- a wave for Mode A, from the project's own repository --------------------------------------

OLD_UNIT = "int First(int k)\n{\n    return item->field_0x24;\n}\n"
NEW_UNIT = "int Next(int k)\n{\n    return k + 1;\n}\n"


def git(root: Path, *words: str) -> str:
    who = ["-c", "user.name=wave", "-c", "user.email=wave@localhost", "-c", "core.autocrlf=false"]
    done = subprocess.run(
        ["git", *who, *words], cwd=root, check=True, capture_output=True, timeout=60, shell=False
    )  # fmt: skip
    return done.stdout.decode().strip()


@pytest.fixture
def small_dtk(work):
    """A dtk project with one unit in a repository, and the commit that a wave starts from."""
    for folder in ("src", "config/TEST01", "orig/TEST01"):
        (work / folder).mkdir(parents=True)
    (work / "configure.py").write_text(CONFIGURE)
    (work / "config/TEST01/config.yml").write_text(
        f"object: orig/TEST01/main.dol\nhash: {'0' * 40}\n"
    )  # fmt: skip
    (work / "config/TEST01/build.sha1").write_text("")
    (work / "config/TEST01/splits.txt").write_text("main.c:\n\t.text start:0 end:4\n")
    (work / "src/main.c").write_text(OLD_UNIT)
    git(work, "init", "-q")
    git(work, "add", ".")
    git(work, "commit", "-q", "-m", "start")
    return work, git(work, "rev-parse", "HEAD")


def lint_bans(root: Path, base: str | None, text: str, path: str = "src/main.c") -> list[str]:
    claim = WaveClaim(base, {path: text}, {}, {}, (), {})
    wave = get_adapter("generic_dtk").linked_wave(root, claim)
    lint = judge_mode_a(wave, dict).lint
    return [ban.rule for report in lint.values() for ban in report.bans]


def test_a_wave_is_not_charged_for_what_stood_there(small_dtk):
    root, base = small_dtk
    # What the worker left on the disk is not what was there before.
    (root / "src/main.c").write_text(OLD_UNIT + OLD_UNIT.replace("First", "Second"))
    assert lint_bans(root, base, OLD_UNIT + NEW_UNIT) == []


@pytest.mark.plant
@pytest.mark.parametrize("text", [
    OLD_UNIT + OLD_UNIT.replace("First", "Second"),  # one more
    OLD_UNIT.replace("item->field_0x24", "item->field_0x24 + k"),  # the line was touched
    NEW_UNIT.replace("k + 1", "item->field_0x28"),
])  # fmt: skip
def test_plant_added_or_touched_unknown_field_is_refused(small_dtk, text):
    assert lint_bans(*small_dtk, text) != []


@pytest.mark.plant
def test_plant_wave_from_a_commit_that_does_not_exist(small_dtk):
    root, base = small_dtk
    for commit in ("no-such-commit", "--help"):
        with pytest.raises(AdapterError):
            lint_bans(root, commit, OLD_UNIT)
    with pytest.raises(AdapterError):
        lint_bans(root, base, OLD_UNIT, "../main.c")


def test_bw1_wave_has_the_texts_of_its_commit():
    needs(BW1_ROOT)
    path = "src/Black/InterfaceImmersion.cpp"
    head = git(BW1_ROOT, "--no-optional-locks", "rev-parse", "HEAD")
    adapter = get_adapter("bw1_adapter")
    wave = adapter.linked_wave(BW1_ROOT, WaveClaim(head, {path: "int f();\n"}, {}, {}, (), {}))
    assert wave.versions == WINDOWS_BUILDS and len(wave.before[path]) > 100
    assert wave.policy == adapter.lint_policy() and wave.policy.comments
    assert head in wave.hooks[0].command
