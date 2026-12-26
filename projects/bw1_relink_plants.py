"""Planted faults and controls for the relink of bw1-decomp: objects, libraries and precompiled headers that are older
than what they were made from, a wave's object inside of a library, and the copy of the project. The checkouts are made
up; no compiler, librarian or linker runs."""
from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from core.stamp import short_temp_dir
from formats.archive import archive_members
from modes.mode_a_linked import LinkedWave, LinkStep, placeholder_problems
from modes.plants_mode_a import _Project
from projects.base import AdapterError, LinkGateResult
from projects.bw1_adapter import Bw1Adapter
from projects.bw1_includes import Includes
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_link_inputs import stale_config, stale_objects
from projects.bw1_project_copy import unpack
from projects.bw1_relink import MODULES, BuildLink, relink_checkout
from projects.bw1_split_plants import _git
from projects.ninja_graph import read_graph

type Table = tuple[dict[str, bool], dict[str, bool]]

_NONE = "int Same(int a)\n{\n    return a;\n}\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


_BUILD = "BW1W120"
_LINKS = "".join(f"build build/{_BUILD}/{name}: link build/{_BUILD}/src/{name[:6]}.o\n  ldscript = x\n" for name in MODULES[:-1])
_LOOSE = f"""\
build build\\{_BUILD}\\src\\Black\\BlackPCH.pch | build\\{_BUILD}\\src\\Black\\BlackPCH.pch.o: cl_pch src/Black/BlackPCH.cpp
build build\\{_BUILD}\\src\\Black\\GJPersistent.o: cl src\\Black\\GJPersistent.cpp | build\\{_BUILD}\\src\\Black\\BlackPCH.pch
  cflags = /nologo /FIBlackPCH.h /YuBlackPCH.h
build build\\{_BUILD}\\src\\Black\\Ordered.o: cl src\\Black\\Ordered.cpp || build\\{_BUILD}\\src\\Black\\BlackPCH.pch
build build\\{_BUILD}\\src\\Black\\Folded.o: cl src\\Black\\Folded.cpp
build build\\{_BUILD}\\src\\Black\\Folded.fold.o: fold build\\{_BUILD}\\src\\Black\\Folded.o
build build\\{_BUILD}\\obj\\Black\\Split.fold.o: fold build\\{_BUILD}\\obj\\Black\\Split.o
build build\\{_BUILD}\\src\\LHFile\\LHOSFile.o: cl src\\LHFile\\LHOSFile.cpp
build build\\{_BUILD}\\src\\LHFile\\Version.o: cl src\\LHFile\\Version.cpp
build build\\{_BUILD}\\src\\LHFile\\Version.fold.o: fold build\\{_BUILD}\\src\\LHFile\\Version.o
{_LINKS}build build/{_BUILD}/{MODULES[-1]}: link build\\{_BUILD}\\src\\Black\\GJPersistent.o build\\{_BUILD}\\src\\Black\\Folded.fold.o $
    build\\{_BUILD}\\obj\\Black\\Split.fold.o build\\{_BUILD}\\src\\Black\\Ordered.o"""
_ARCHIVED = f"""\
build build\\{_BUILD}\\lib\\runblack\\LHFileLib.lib: archive build\\{_BUILD}\\src\\LHFile\\LHOSFile.o $
    build\\{_BUILD}\\src\\LHFile\\Version.fold.o build\\{_BUILD}\\obj\\LHFile\\BitmapInfo.o | build\\tools
build build\\{_BUILD}\\lib\\runblack\\Other.lib: archive build\\{_BUILD}\\obj\\LHFile\\Other.o
"""
# The same program from loose objects alone, and with two libraries, which it takes the project's librarian to make.
_NINJA = f"""{_ARCHIVED}{_LOOSE} build\\{_BUILD}\\lib\\runblack\\LHFileLib.lib $
    build\\{_BUILD}\\lib\\runblack\\Other.lib
  ldscript = x
"""
_CONFIGURE = f"""import sys
from pathlib import Path
Path("build.ninja").write_text({_LOOSE + chr(10) + "  ldscript = x" + chr(10)!r}.replace("{_BUILD}", sys.argv[-1]))
"""
_MADE = f"build/{_BUILD}"
_INPUTS = [f"{_MADE}/{name}" for name in (
    "src/Black/GJPersistent.o", "src/Black/Folded.fold.o", "obj/Black/Split.fold.o", "src/Black/Ordered.o",
    "lib/runblack/LHFileLib.lib", "lib/runblack/Other.lib")]
_OBJECTS = [_INPUTS[0], *(f"{_MADE}/{name}" for name in (
    "src/Black/Folded.o", "src/Black/Folded.fold.o", "obj/Black/Split.o", "obj/Black/Split.fold.o", "src/Black/Ordered.o",
    "src/Black/BlackPCH.pch", "src/LHFile/LHOSFile.o", "src/LHFile/Version.o", "src/LHFile/Version.fold.o",
    "obj/LHFile/BitmapInfo.o", "obj/LHFile/Other.o"))]
_SOURCES = {
    "src/Black/GJPersistent.cpp": '#include "Abode.h"\n#include "Local.h"\n' + _NONE, "src/Black/Folded.cpp": "#include <Twin.h>\n", "src/Black/Ordered.cpp": _NONE,
    "src/Black/BlackPCH.cpp": '#include "BlackPCH.h"\n', "src/Black/BlackPCH.h": '#include "../Shared/Types.h"\n',
    "src/Black/Abode.h": "#ifdef VERSION_BW1W120\n#include <Shared/Town.h>\n#endif\n", "src/Black/Any.h": "",
    "src/Shared/Types.h": '#include "BlackPCH.h"\n', "src/Shared/Town.h": "", "src/LHFile/Town.h": "",
    "src/Black/Local.h": "", "src/LHFile/Local.h": '#include "Sub.h"\n', "src/LHFile/Sub.h": "", "src/Shared/Twin.h": "", "src/LHFile/Twin.h": "",
    "src/LHFile/LHOSFile.cpp": '#include "LHOSFile.h"\n', "src/LHFile/LHOSFile.h": "", "src/LHFile/Version.cpp": _NONE,
}


def _built_repository(root: Path) -> None:
    config = {f"config/{build}/symbols.txt": "old\n" for build in WINDOWS_BUILDS}
    config |= {f"config/{build}/build.sha1": f"{'0' * 40}  build/{build}/runblack.exe\n" for build in WINDOWS_BUILDS}
    made = {name: "" for name in _OBJECTS} | {f"build/{build}/config.json": "{}" for build in WINDOWS_BUILDS}
    _write(root, _SOURCES | config | {"configure.py": _CONFIGURE, "tools/t.py": "", ".gitignore": "build/\n.ninja_log\n"} | made)
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "old")
    for name in (*_SOURCES, *config):
        os.utime(root / name, (1000, 1000))
    for name in made:
        os.utime(root / name, (2000, 2000))


def _found(root: Path, name: str, ask: Callable[[], object], at: int | None = 3000) -> object:
    """What `ask` says while a file has another time, or is gone with None."""
    path = root / name
    was = path.stat().st_mtime
    if at is None:
        path.rename(path.with_suffix(".away"))
    else:
        os.utime(path, (at, at))
    found = ask()
    if at is None:
        path.with_suffix(".away").rename(path)
    os.utime(path, (was, was))
    return found


def _while(root: Path, name: str, at: int | None, ask: Callable[[], object]) -> bool:
    return bool(_found(root, name, ask, at))


def stale(root: Path) -> Table:
    _built_repository(root)
    graph, symbols = read_graph(_NINJA), f"config/{_BUILD}/symbols.txt"

    def objects(*changed: str) -> object:
        return stale_objects(root, _BUILD, graph, _INPUTS, Includes(root, changed))

    def split() -> object:
        return stale_config(root, _BUILD)

    def missed(name: str, at: int | None = 3000, ask: Callable[[], object] = objects) -> bool:
        return not _while(root, name, at, ask)

    def deleted(name: str) -> object:
        return _found(root, name, lambda: objects(name), None)

    faults = {
        "source newer than its object": missed("src/Black/GJPersistent.cpp"),
        "source newer than an object that is folded": missed("src/Black/Folded.cpp"),
        "object that was not built": missed(_OBJECTS[0], None),
        "object newer than its fold": missed(f"{_MADE}/src/Black/Folded.o"),
        "source newer than its object in a library": missed("src/LHFile/LHOSFile.cpp"),
        "object of a library that was not built": missed(f"{_MADE}/src/LHFile/LHOSFile.o", None),
        "source newer than an object that is folded in a library": missed("src/LHFile/Version.cpp"),
        "object of a library that was not folded": missed(f"{_MADE}/src/LHFile/Version.fold.o", None),
        "object newer than its fold in a library": missed(f"{_MADE}/src/LHFile/Version.o"),
        "symbols.txt newer than the split": missed(symbols, ask=split),
        "build that was never split": missed(f"build/{_BUILD}/config.json", None, split),
        "header newer than an object that includes it": missed("src/Black/Abode.h"),
        "header behind another header and a guard": missed("src/Shared/Town.h"),
        "header of an object in a library": missed("src/LHFile/LHOSFile.h"),
        "header that the change deleted": missed("src/Black/Abode.h", None, lambda: objects("src/Black/Abode.h")),
        "header beside its reader deleted, and another folder has one of its name": "src/Black/Local.h is gone" not in str(
            deleted("src/Black/Local.h")),
        "first header of a name that two answer to deleted": "src/LHFile/Twin.h is gone" not in str(deleted("src/LHFile/Twin.h")),
        "second header of a name that two answer to deleted": "src/Shared/Twin.h is gone" not in str(deleted("src/Shared/Twin.h")),
        "header of the precompiled header": missed("src/Black/BlackPCH.h"),
        "header behind the precompiled header": missed("src/Shared/Types.h"),
        "source of the precompiled header": missed("src/Black/BlackPCH.cpp"),
        "precompiled header that was not built": missed(f"{_MADE}/src/Black/BlackPCH.pch", None),
        "precompiled header newer than an object that uses it": missed(f"{_MADE}/src/Black/BlackPCH.pch"),
        "precompiled header that only has to be there before": "Ordered.o" not in str(
            _found(root, f"{_MADE}/src/Black/BlackPCH.pch", objects)),
    }
    controls = {
        "objects newer than their sources": objects() is None and split() is None,
        "split object, as old as the split": missed(f"{_MADE}/obj/Black/Split.o"),
        "split object in a library": missed(f"{_MADE}/obj/LHFile/BitmapInfo.o"),
        "header that nobody includes": missed("src/Black/Any.h"),
        "header of the same name in another folder": missed("src/LHFile/Town.h"),
        "header of the same name in another folder, deleted": deleted("src/LHFile/Local.h") is None,
        "header of the same name on another path, deleted": deleted("src/LHFile/Town.h") is None,
        "both headers of a name there, and older": objects("src/LHFile/Twin.h", "src/Shared/Twin.h", "src/Black/Local.h") is None,
        "header that the change edited, and what was compiled after it": objects("src/Black/Abode.h") is None,
        "header that only one object includes, by name": "Folded" not in str(_found(root, "src/Black/Abode.h", objects)),
    }
    late = 1_800_000_000  # when ninja ran the split again: it changed nothing, so config.json is as old as it was
    _write(root, {".ninja_log": f"# ninja log v7\n1\t2\t{(late - 978_296_800) * 10**7}\tbuild/{_BUILD}/config.json\tabc\n"})
    controls["split that ran after the edit"] = missed(symbols, late - 5, split)
    faults["edit after the last split"] = missed(symbols, late + 5, split)
    (root / ".ninja_log").unlink()
    return faults, controls


def _gone_at(root: Path, name: str) -> int:
    """Deletes a file, and says when its folder changed."""
    (root / name).unlink()
    return (root / name).parent.stat().st_mtime_ns


def _build_again(root: Path, at: int) -> None:
    for name in _OBJECTS:
        os.utime(root / name, ns=(at, at))


def moved(root: Path) -> Table:
    """A header is deleted while another of its name stays, and then all is compiled again: the readers are as new as
    their files. Everything is compiled at the very time at which the folder changed, or a second after an edit."""
    _built_repository(root)
    graph, local, twin, abode, second = read_graph(_NINJA), "src/Black/Local.h", "src/Shared/Twin.h", "src/Black/Abode.h", 10**9
    faults, controls = {}, {}

    def objects(*changed: str) -> str:
        return str(stale_objects(root, _BUILD, graph, _INPUTS, Includes(root, changed)) or "")

    def judged(*changed: str) -> str:
        """Why the build with the objects is not linked; empty if the gate goes on to the linker, which is not here."""
        result = Bw1Adapter().run_link_gate(root, changed=changed, tools=False)
        why = "".join(one.detail for one in result.checks if one.name == f"{_BUILD} is up to date" and one.passed is False)
        return why or ("" if "lld-link" in result.detail else f"no link: {result.detail}")

    for name, reader in ((local, "GJPersistent.o"), (twin, "Folded.o")):
        gone = _gone_at(root, name)
        before = objects(name)
        faults[f"{name} deleted, and nothing compiled again"] = f"{name} is gone" not in before or reader not in before
        _build_again(root, gone - 1)
        faults[f"{name} deleted, and compiled just before"] = f"{name} is gone" not in objects(name)
        _build_again(root, gone)
        controls[f"{name} deleted, and all compiled again"] = objects(name) == ""
    controls["header deleted and all compiled again, at the gate"] = judged() == ""
    controls["header deleted and all compiled again, at the gate that knows of it"] = judged(local) == ""
    for name in ("src/LHFile/Local.h", "src/LHFile/Sub.h"):
        _build_again(root, gone)
        os.utime(root / name, ns=(gone + second, gone + second))
        found = objects(local)
        faults[f"{name} edited, which is read in place of the deleted one"] = f"{name} is newer" not in found or "GJPersistent.o" not in found
        _build_again(root, gone + 2 * second)
        controls[f"{name} edited, and all compiled again"] = objects(local) == ""
        os.utime(root / name, (1000, 1000))
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "moved")
    controls["deletion that is committed, at the gate that knows of it"] = judged(local, twin) == ""

    folder, wide = "src/Black/Deep/Down", "src/Black/Deep/Down/Wide.h"
    _write(root, {wide: "", "src/Shared/Wide.h": "", "src/Black/Ordered.cpp": '#include "Deep/Down/Wide.h"\n#include <Wide.h>\n'})
    (root / wide).unlink()
    (root / folder).rmdir()
    (root / folder).parent.rmdir()
    gone = (root / "src/Black").stat().st_mtime_ns
    _build_again(root, gone + second)
    faults["header deleted with its folders, and one `#include` that names them"] = f"{wide} is gone" not in objects(wide)
    _write(root, {"src/Black/Ordered.cpp": "#include <Wide.h>\n"})
    os.utime(root / "src/Black/Ordered.cpp", (1000, 1000))
    controls["header deleted with its folders, and all compiled again"] = objects(wide) == ""
    _build_again(root, gone - 1)
    faults["header deleted with its folders, and nothing compiled again"] = f"{wide} is gone" not in objects(wide)

    gone = _gone_at(root, abode)
    _build_again(root, gone + 3600 * second)
    faults["object touched after the only header of a name was deleted"] = f"{abode} is gone" not in objects(abode)
    faults["object touched after the only header of a name was deleted, at the gate"] = f"{abode} is gone" not in judged()
    (root / "src/Black/BlackPCH.h").unlink()
    faults["precompiled header touched after the header that is forced was deleted"] = "src/Black/BlackPCH.h is gone" not in objects(
        "src/Black/BlackPCH.h")
    (root / "src/LHFile/Local.h").unlink()
    faults["object touched after both headers of a name were deleted"] = any(
        f"{name} is gone" not in objects(local, "src/LHFile/Local.h") for name in (local, "src/LHFile/Local.h"))
    return faults, controls


class _Links(BuildLink):
    """`archive` writes what lib.exe would: each object by the path that it was given. Nothing is started."""

    def archive(self, made: Path, objects: Sequence[Path]) -> None:
        names, table = [], b""
        for path in objects:
            names.append(f"/{len(table)}")
            table += str(path).encode() + b"\0"
        rows = [("//", table), *((name, path.read_bytes()) for name, path in zip(names, objects))]
        made.parent.mkdir(parents=True, exist_ok=True)
        made.write_bytes(b"!<arch>\n" + b"".join(
            f"{name:<48}{len(data):<10}`\n".encode() + data + b"\n" * (len(data) & 1) for name, data in rows))


def archived(root: Path) -> Table:
    """A wave's object in place of the project's own: by itself, in a library, and folded in a library."""
    link = _Links(root, _BUILD, root / "build/copy")
    _write(root, {"build/copy/build.ninja": _NINJA, "build/wave/w.o": "the wave's"})
    ours, exe, listed = root / "build/wave/w.o", root / "never-started.exe", f"build/{_BUILD}/{MODULES[-1]}.rsp"

    def linked(name: str, units: Sequence[str]) -> tuple[LinkStep, dict[str, bytes], str]:
        """The step, {member: content} of the library, and all that the program is linked from."""
        out, given = root / "build" / name, {}
        for unit in units:
            given[unit] = root / f"build/{name}-wave/{unit}.o"
            given[unit].parent.mkdir(parents=True, exist_ok=True)
            given[unit].write_bytes(ours.read_bytes())
        commands = link.commands(out, exe, given)
        text = (out / listed).read_text(encoding="utf-8").replace("\\", "/")
        library = Path(next(line for line in text.splitlines() if line.endswith("/LHFileLib.lib")))
        members = {n.replace("\\", "/"): content for n, content in archive_members(library.read_bytes())}
        return LinkStep(_BUILD, commands, root / "build.sha1", ""), members, text

    def problems(step: LinkStep, unit: str) -> list[str]:
        base: LinkedWave = _Project(root / "build" / f"judge-{len(list((root / 'build').iterdir()))}").wave
        return placeholder_problems(replace(base, root=root, files={f"src/{unit}.cpp": _NONE}, steps=(step,)))

    def content(members: dict[str, bytes], end: str) -> bytes | None:
        return next((data for name, data in members.items() if name.endswith(end)), None)

    plain, before, text = linked("out", ())
    in_library, after, _ = linked("wave", ("LHFile/LHOSFile",))
    _, folded, _ = linked("folded", ("lhfile/version",))
    _, both, both_text = linked("both", ("LHFile/LHOSFile", "Black/Folded"))
    again, _, _ = linked("wave", ("LHFile/LHOSFile",))
    (root / "build/wave/libraries.txt").write_text("", encoding="utf-8")
    broken = root / "build/broken.lib"
    broken.write_bytes(b"!<arch>\ndamaged")

    def is_refused(unit: str) -> bool:
        try:
            link.commands(root / "build/refused", exe, {unit: ours})
        except AdapterError:
            return True
        return False

    faults = {
        "split original in place of a compiled object": "/obj/Black/GJPersistent.o" in text,
        "library with the project's object, not the wave's": content(after, "LHFile/LHOSFile.o") != b"the wave's" or len(after) != 3,
        "library with an unfolded object, not the wave's": content(folded, "/version.o") != b"the wave's" or len(folded) != 3,
        "the wave's object in the checkout's library": content(before, "LHFile/LHOSFile.o") != b"",
        "unit that is linked nowhere": not is_refused("LHFile/Nothing"),
        "archived unit from the split original": not any("split original" in one for one in problems(plain, "LHFile/BitmapInfo")),
        "archived unit that is not there": not problems(plain, "LHFile/Nothing"),
        "library that nobody can read": not problems(replace(plain, commands=(("x", str(broken)),)), "LHFile/LHOSFile"),
        "library that was not made": not problems(replace(plain, commands=(("x", "build/none/LHOSFile.lib"),)), "LHFile/LHOSFile"),
    }
    controls = {
        "compiled object that is linked": "/src/Black/GJPersistent.o" in text,
        "archived unit of the wave": problems(in_library, "LHFile/LHOSFile") == [],
        "archived unit of the wave, linked again": problems(again, "LHFile/LHOSFile") == [],
        "units in a library and beside it": content(both, "LHFile/LHOSFile.o") == b"the wave's" and "/both-wave/Black/Folded.o" in both_text,
        "library without a unit of the wave": "/copy/" in next(line for line in both_text.splitlines() if line.endswith("Other.lib")),
        "the other objects of that library": {Path(name).name for name in after} == {"LHOSFile.o", "Version.fold.o", "BitmapInfo.o"},
    }
    return faults, controls


def copies(root: Path) -> Table:
    """What the link's copy of the project holds. The build was configured before the last commit."""
    name = f"config/{_BUILD}/symbols.txt"
    _write(root, {name: "new\n", "tools/gone.py": ""})
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "new")
    paths, folder = ("configure.py", "tools", "config", "src"), root / "build"
    head, clean = unpack(root, None, folder / "head", paths)
    old, _ = unpack(root, "HEAD~1", folder / "old", paths)
    _write(root, {name: "edited\n", "tools/untracked.py": ""})
    (root / "tools/gone.py").unlink()
    _, edited = unpack(root, None, folder / "edited", paths)
    unpack(root, "HEAD", folder / "commit", paths)

    def text(copy: str) -> str:
        return (folder / copy / name).read_text(encoding="utf-8")

    for build in WINDOWS_BUILDS:  # every split is older than the edit
        _write(root, {f"config/{build}/splits.txt": "edited\n"})
        os.utime(root / f"build/{build}/config.json", (2000, 2000))
    relinked = relink_checkout(root)
    names = {check.name for check in relinked.checks if check.passed is False}
    faults = {
        "project files of the time when the build was configured": text("head") != "new\n",
        "edit that no commit has, left out": text("edited") != "edited\n" or not (folder / "edited/tools/untracked.py").is_file(),
        "deleted file that is still copied": (folder / "edited/tools/gone.py").exists(),
        "edit of the working tree in the copy of a commit": text("commit") != "new\n",
        "stale builds that pass": not {f"{build} is up to date" for build in WINDOWS_BUILDS} <= names or bool(relinked.sha1),
        "gate over stale builds and one good file": LinkGateResult("", {"a": True}, relinked.checks, True).passed,
    }
    controls = {
        "clean checkout": (head, clean) == (_git(root, "rev-parse", "HEAD"), 0),
        "commit by its name": text("old") == "old\n" and old == _git(root, "rev-parse", "HEAD~1"),
        "edited, new and deleted files counted": edited == 3,
        "remedy in the report": all("ninja" in check.detail for check in relinked.checks if check.name in names),
    }
    return faults, controls


def gate(root: Path) -> Table:
    """The adapter's own gate, up to the link: this checkout has no linker. Only one build has objects."""
    abode = "src/Black/Abode.h"

    def judged(name: str, at: int | None, *changed: str) -> tuple[str, str]:
        """(why the build with the objects is stale, what the gate says at the end)"""
        result = _found(root, name, lambda: Bw1Adapter().run_link_gate(root, changed=changed, tools=False), at)
        why = [one.detail for one in result.checks if one.name == f"{_BUILD} is up to date" and one.passed is False]
        return "" if result.passed else "".join(why), result.detail

    faults = {
        "header edited after the compile, before the gate": abode not in judged(abode, 3000, abode)[0],
        "header edited, and nobody says that it changed": abode not in judged(abode, 3000)[0],
        "header deleted after the compile": abode not in judged(abode, None)[0],
        "header deleted after the compile, and another folder has one of its name": "Local.h is gone" not in judged(
            "src/Black/Local.h", None)[0],
    }
    any_header = judged("src/Black/Any.h", 3000, "src/Black/Any.h")
    controls = {"unrelated header edited": any_header[0] == "" and "lld-link" in any_header[1]}
    return faults, controls


def relink_tables() -> list[Table]:
    with short_temp_dir("dp-plants:bw1-stale") as root:
        tables = [stale(root), archived(root), gate(root), copies(root)]
    with short_temp_dir("dp-plants:bw1-moved") as root:
        return [*tables, moved(root)]
