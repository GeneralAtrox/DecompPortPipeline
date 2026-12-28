"""Fresh splits and builds for qualification when the installed outputs predate the checkout."""
from __future__ import annotations

import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from projects.base import AdapterError
from projects.bw1.layout import WINDOWS_BUILDS
from projects.bw1.link_inputs import stale_config
from projects.bw1.project_copy import run, unpack
from projects.bw1.relink import LINKER, BuildLink, prepare_links
from projects.wave_judge import execute


class FreshLink(BuildLink):
    def input(self, name: str) -> Path:
        """Ninja already built the private libraries. All relinks read the same baseline."""
        return self.host(name)


def fresh_link(root: Path, folder: Path, build: str) -> BuildLink:
    """Use only installed build tools. All generated files, including compiler headers, are private."""
    folder.mkdir(parents=True)
    commit, edited = unpack(root, None, folder, ("configure.py", "tools", "config", "src", "include"))
    for name in ("build/compilers", "orig/libs", "orig/directx7.0"):
        shutil.copytree(root / name, folder / name)
    for name in (LINKER, LINKER.with_name("llvm-ar.exe"), Path("build/tools/dtk.exe")):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, folder / name)
    originals = folder / "orig" / build
    originals.mkdir()
    for path in (root / "orig" / build).iterdir():
        if path.suffix.lower() in (".exe", ".dll"):
            shutil.copyfile(path, originals / path.name)
    run([sys.executable, "-B", "configure.py", "--version", build, "--compilers", "build/compilers",
         "--dtk", "build/tools/dtk.exe", "--lld-link", LINKER], folder)
    code, output = execute(["ninja", "-j8", f"build/{build}/runblack.exe"], folder, 900)
    if code:
        error = output.partition("FAILED:")[2] or output
        raise AdapterError(f"{build}: clean Ninja link failed: {error[:1600]} {output[-400:]}")
    link = FreshLink(folder, build, folder, commit=commit, edited=edited)
    if wrong := [name for name, same in link.verdicts(folder).items() if not same]:
        raise AdapterError(f"{build}: clean build differs from build.sha1: {wrong}")
    return link


def qualification_links(root: Path, folder: Path) -> dict[str, BuildLink]:
    """Never mix a current link graph with earlier splits or stale object files."""
    if not any(stale_config(root, build) for build in WINDOWS_BUILDS):
        links = prepare_links(root, folder, WINDOWS_BUILDS)
        if not any(link.stale for link in links.values()):
            return links
    with ThreadPoolExecutor(2) as pool:
        fresh = pool.map(lambda build: fresh_link(root, folder / build, build), WINDOWS_BUILDS)
        return dict(zip(WINDOWS_BUILDS, fresh))
