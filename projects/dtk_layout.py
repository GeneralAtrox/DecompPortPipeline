"""The three shapes in which decomp-toolkit projects come, read into one.

* `template`: dtk's own project template, with `config/<version>/config.yml` and configure.py.
* `workspace`: a project.json beside a disc, with a dtk config somewhere below it.
* `sdk`: a library's sources with objdiff.json, whose original archives may be absent.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from compilers.catalogue import CATALOGUE
from core.codec import load_json_file
from projects.base import AdapterError, AdapterUnit, read_input, read_sha1_list, sha1_of
from symbols.graph import is_placeholder
from projects.dtk_files import configured_units, hashed_objects, parse_configure, symbols_of, units_of_splits

_PROJECTS = ("project.json", "decomp/project.json")
_CONFIGS = ("dtk/config.yml", "*/dtk/config.yml", "*/*/dtk/config.yml", "*/*/*/dtk/config.yml")
_NAMED_SYMBOLS = (".work/extnames/*/symbols.txt", "*/.work/extnames/*/symbols.txt")
_SOURCES = (".c", ".cp", ".cpp", ".s")


@dataclass(frozen=True)
class DtkVersion:
    """One version of the program. `binaries` are (path, SHA-1 or None)."""

    build_id: str
    binaries: tuple[tuple[Path, str | None], ...]
    symbols: tuple[Path, ...] = ()  # the first has the best names
    compiler: str | None = None
    cflags: tuple[str, ...] = ()


@dataclass(frozen=True)
class DtkLayout:
    kind: str
    name: str
    root: Path
    versions: tuple[DtkVersion, ...]
    units: tuple[AdapterUnit, ...]
    header_roots: tuple[Path, ...] = ()
    unit_compilers: dict[str, str] = field(default_factory=dict)  # those that differ

    def compiler_of(self, unit: AdapterUnit) -> str | None:
        return self.unit_compilers.get(unit.name, self.versions[0].compiler)


def compiler_id(name: str) -> str | None:
    """The registry's id for `GC/1.3.2`, as projects name folders, or for decomp.me's name."""
    first = [i for i, spec in CATALOGUE.items() if name == spec.decomp_me or name in spec.places[:1]]
    other = [i for i, spec in CATALOGUE.items() if name in spec.places]
    return next(iter(first + other), None)


def _below(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


# --- dtk's template ----------------------------------------------------------------------------


def _library_compilers(root: Path) -> tuple[str | None, dict[str, str]]:
    """(the linker's version, {library: its `mw_version`}) of configure.py."""
    linker, libraries = None, {}
    for node in ast.walk(parse_configure(root)):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            if any(isinstance(t, ast.Attribute) and t.attr == "linker_version" for t in node.targets):
                linker = str(node.value.value)
        elif isinstance(node, ast.Dict):
            entries = zip(node.keys, node.values)
            words = {k.value: v.value for k, v in entries
                     if isinstance(k, ast.Constant) and isinstance(v, ast.Constant)}  # fmt: skip
            if "lib" in words and "mw_version" in words:
                libraries[str(words["lib"])] = str(words["mw_version"])
    return linker, libraries


def _known(name: str) -> str:
    """An unknown compiler keeps the project's own name for it, which no registry can resolve."""
    return compiler_id(name) or name


def _template(root: Path) -> DtkLayout | None:
    configs = sorted(root.glob("config/*/config.yml"))
    if not configs or not (root / "configure.py").is_file():
        return None
    linker, libraries = _library_compilers(root)
    versions, builds = [], {}
    for config in configs:
        folder = config.parent
        binaries = tuple((root / path, digest) for path, digest in hashed_objects(config))
        symbols = tuple(sorted(folder.rglob("symbols.txt"), key=lambda p: len(p.parts)))
        versions.append(DtkVersion(folder.name, binaries, symbols, _known(linker) if linker else None))
        for splits in folder.rglob("splits.txt"):
            for name in units_of_splits(splits):
                builds.setdefault(name, []).append(folder.name)
    listed = [unit for unit in configured_units(root) if unit.name.endswith(_SOURCES)]
    units = tuple(
        AdapterUnit(
            unit.name, f"src/{unit.name}", unit.lib, unit.state == "Matching",
            tuple(dict.fromkeys(builds.get(unit.name, ()))), unit.options,
        )
        for unit in listed
    )  # fmt: skip
    compilers = {unit.name: _known(libraries[unit.lib]) for unit in listed if unit.lib in libraries}
    headers = tuple(path for name in ("include", "src") if (path := root / name).is_dir())
    return DtkLayout("template", root.name, root, tuple(versions), units, headers, compilers)


# --- a workspace around a disc -----------------------------------------------------------------


def _workspace(root: Path) -> DtkLayout | None:
    path = next((p for name in _PROJECTS if (p := root / name).is_file()), None)
    if path is None:
        return None
    project = load_json_file(path)
    if not isinstance(project, dict) or project.get("target") not in ("gamecube_ppc", "wii_ppc"):
        return None
    config = next((found for pattern in _CONFIGS for found in sorted(root.glob(pattern))), None)
    if config is None:
        raise AdapterError(f"{root} has no dtk config.yml")
    binary = path.parent / str(project["binary"])
    digests = [digest for name, digest in hashed_objects(config) if Path(name).name == binary.name]
    dtk, match = config.parent, {}
    if (settings := dtk.parent / "project.json").is_file():
        match = load_json_file(settings).get("match", {})
    symbols = [found for pattern in _NAMED_SYMBOLS for found in sorted(root.glob(pattern))]
    symbols.append(dtk / "config/symbols.txt")
    version = DtkVersion(
        str(project.get("ghidra_name") or dtk.parent.name), ((binary, digests[0] if digests else None),),
        tuple(p for p in symbols if p.is_file()),
        _known(match["compiler"]) if "compiler" in match else None, tuple(match.get("cflags", ())),
    )  # fmt: skip
    units = []
    for name in units_of_splits(dtk / "config/splits.txt"):
        if name.endswith(_SOURCES):
            source = dtk / "src" / name
            module = name.partition("/")[0]
            units.append(AdapterUnit(name, _below(root, source), module, False, (version.build_id,)))
    headers = (dtk / "src",) if (dtk / "src").is_dir() else ()
    return DtkLayout("workspace", str(project["name"]), root, (version,), tuple(units), headers)


# --- a library's sources -----------------------------------------------------------------------


def _sdk(root: Path) -> DtkLayout | None:
    if not (root / "objdiff.json").is_file() or not (root / "src").is_dir():
        return None
    entries = load_json_file(root / "objdiff.json").get("units", [])
    builds: dict[str, list[str]] = {}
    targets: dict[str, list[tuple[Path, None]]] = {}
    compilers = set()
    for entry in entries:
        build, _, unit = entry["name"].partition("/")
        source = next((f"{unit}{end}" for end in _SOURCES if (root / f"{unit}{end}").is_file()), f"{unit}.c")
        builds.setdefault(source, []).append(build)
        targets.setdefault(build, []).append((root / entry["target_path"], None))
        compilers.add(entry.get("scratch", {}).get("compiler"))
    if not targets:
        raise AdapterError(f"{root}/objdiff.json lists no units")
    name = compilers.pop() if len(compilers) == 1 else None
    versions = tuple(
        DtkVersion(build, tuple(paths), compiler=_known(name) if name else None)
        for build, paths in sorted(targets.items(), reverse=True)  # release first
    )
    units = tuple(
        AdapterUnit(source.removeprefix("src/"), source, source.split("/")[1], False, tuple(found))
        for source, found in builds.items()
    )
    headers = tuple(path for part in ("include", "src") if (path := root / part).is_dir())
    return DtkLayout("sdk", root.name, root, versions, units, headers)


def read_layout(root: Path) -> DtkLayout:
    for read in (_template, _workspace, _sdk):
        if found := read(root):
            return found
    raise AdapterError(f"{root} is no decomp-toolkit project")


def best_names(version: DtkVersion) -> dict[str, int]:
    """{name: address} of all of a version's symbols.txt files. A made-up name in one of them never
    hides a real one in another, since both lead to the address."""
    names: dict[str, int] = {}
    for path in version.symbols:
        for name, symbol in symbols_of(path).items():
            names.setdefault(name, symbol.va)
    return names


def functions_of(version: DtkVersion) -> dict[int, tuple[str, int]]:
    """{address: (name, size)}, with a real name wherever any of the files has one."""
    found: dict[int, tuple[str, int]] = {}
    for path in version.symbols:
        for name, symbol in symbols_of(path).items():
            if symbol.is_function and symbol.size:
                known = found.get(symbol.va)
                if known is None or (is_placeholder(known[0]) and not is_placeholder(name)):
                    found[symbol.va] = (name, symbol.size)
    return found


def check_binaries(layout: DtkLayout) -> dict[str, bool]:
    """Whether each binary with a known hash is the right one, and each in a build.sha1."""
    wanted = {_below(layout.root, p): d for v in layout.versions for p, d in v.binaries if d}
    for path in sorted(layout.root.glob("config/*/build.sha1")):
        wanted |= read_sha1_list(read_input(path))
    return {name: sha1_of(layout.root / name) == digest for name, digest in wanted.items()}
