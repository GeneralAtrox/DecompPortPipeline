"""Read BW1's CL edges as data. Never run Ninja, cmd, or the post-compile labeler."""
from __future__ import annotations

import ntpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from compilers.catalogue import CATALOGUE
from core.header_escape import change_folders, shown_folders
from core.schema import PchSpec
from matching.multi_ver import Toolchain
from projects.base import AdapterError
from projects.bw1.layout import WINDOWS_BUILDS, CompileTables, SourceTrees
from projects.ninja_graph import edge_key, read_graph

DEFAULT_UNIT = "Black/Alignment.cpp"
_FALLBACK_PCH = ("/FIBlackPCH.h", "/YuBlackPCH.h")
VERSIONS = dict(zip(WINDOWS_BUILDS, ("6.4", "6.4", "6.5", "6.5", "6.5")))
_VAR = re.compile(r"\$(?:\{([\w.-]+)\}|([\w-]+))")
_BUILD = re.compile(r"(?:^|/)(BW1W(?:\d+|CI))/", re.I)


def _expand(value: str, variables: Mapping[str, str]) -> str:
    def lookup(match):
        key = match[1] or match[2]
        if key not in variables:
            raise AdapterError(f"unknown Ninja variable {key}")
        return variables[key]

    for _ in range(12):
        if not _VAR.search(value):
            return value
        value = _VAR.sub(lookup, value)
    raise AdapterError("recursive Ninja variable")


def _argv(text: str) -> tuple[str, ...]:
    """Windows argv quoting, including escaped quotes in string defines."""
    args, arg, quoted, slashes = [], "", False, 0
    for ch in text.strip() + " ":
        if ch == "\\":
            slashes += 1
            continue
        if ch == '"':
            arg += "\\" * (slashes // 2)
            if slashes % 2:
                arg += ch
            else:
                quoted = not quoted
        else:
            arg += "\\" * slashes
            if ch.isspace() and not quoted:
                if arg:
                    args.append(arg)
                arg = ""
            else:
                arg += ch
        slashes = 0
    if quoted:
        raise AdapterError("unclosed quote in Ninja flags")
    return tuple(args)


def _forced_includes(unit: str, flags: tuple[str, ...]) -> tuple[str, ...]:
    """Both /FIheader and /FI "header" after Ninja expansion and Windows quoting."""
    args = iter(flags)
    names = []
    for flag in args:
        if flag.startswith("/FI"):
            name = flag[3:] or next(args, "")
            if not name:
                raise AdapterError(f"{unit}: /FI without a header")
            names.append(name)
    return tuple(names)


@dataclass(frozen=True)
class Recipe:
    root: Path
    unit: str
    compiler: str
    executable: str
    flags: tuple[str, ...]
    source: str
    path_map: str
    pdb: str

    @property
    def compiler_id(self) -> str:
        for key, spec in CATALOGUE.items():
            if self.compiler in spec.places and spec.binaries[0].lower() == self.executable.lower():
                return key
        raise AdapterError(f"unregistered BW1 compiler {self.compiler}/{self.executable}")

    @property
    def toolchain(self) -> Toolchain:
        home = self.root / "build/compilers" / self.compiler
        names = CATALOGUE[self.compiler_id].files_in(self.compiler)
        return Toolchain(tuple(home / name for name in names))

    def real(self, path: str) -> Path:
        for shown, real in shown_folders({"CL6_MAP": self.path_map}):
            if (ntpath.normcase(path) + "\\").startswith(ntpath.normcase(shown) + "\\"):
                return Path(real) / path[len(shown):].lstrip("\\/").replace("\\", "/")
        return self.root / path.replace("\\", "/")

    @property
    def pch_path(self) -> Path | None:
        return next((self.real(f[3:]) for f in self.flags if f.startswith("/Fp")), None)

    @property
    def pch(self) -> PchSpec | None:
        header = next((f[3:] for f in self.flags if f.startswith("/Yu")), None)
        if not header:
            return None
        if not self.pch_path:
            raise AdapterError(f"{self.unit}: /Yu without /Fp")
        return PchSpec(str(self.root / "src" / Path(self.unit).parent / header), self.pch_path.name)

    @property
    def forced_includes(self) -> tuple[str, ...]:
        return _forced_includes(self.unit, self.flags)

    @property
    def base_flags(self) -> tuple[str, ...]:
        flags = (f for f in self.flags if not f.startswith(("/Yu", "/Fp", "/FI")))
        return change_folders(flags, lambda path: str(self.real(path)))

    def job_flags(self) -> tuple[str, ...]:
        # A temp source no longer has its own folder on the implicit search path.
        flags = list(self.flags)
        at = next((i for i, f in enumerate(flags) if f.startswith("/I")), len(flags))
        flags[at:at] = ["/I", ntpath.dirname(self.source) or str(self.root / "src" / Path(self.unit).parent)]
        return (*flags, "/c", "{src}", "/Fo{obj}", "/Fd{tmp}\\" + self.pdb)


def _fallback(root: Path, build: str, unit: str, tree: SourceTrees) -> Recipe:
    """Single game-code default for checkouts without generated compile edges."""
    version = VERSIONS[build]
    home = rf"C:\Black\build\compilers\MSVC\{version}"
    paths = [r"C:\Black\include", r"C:\Black\orig\directx7.0\include", r"C:\Black\src",
             rf"C:\Black\build\{build}\include", tree.released_headers,
             tree.folders.get("Lionhead/LH3DLib/development", r"C:\Black\src\Lionhead\LH3DLib\development"),
             home + r"\include"]
    mapping = [f"{root / 'src' / name}={path}" for name, path in tree.folders.items() if path]
    mapping += [f"{root / 'src/LHALL/Released/Headers'}={tree.released_headers}", rf"{root}=C:\Black"]
    folder = tree.folders.get(Path(unit).parent.as_posix(), tree.game)
    flags = ["/nologo", "/W0", "/O2", "/Og", "/Ob1", "/MT", "/GR"]
    flags += [word for path in paths for word in ("/I", path)]
    flags += [f"/DBUILD_VERSION={WINDOWS_BUILDS.index(build)}", f"/DVERSION_{build}", "/DNDEBUG=1",
              "/Zi", "/D_GOLD", "/D_GOLD_", "/G6", *(["/Gy"] if build == "BW1W100" else [])]
    flags += ['/DSOURCE_DIRECTORY="{}"'.format((folder + "\\").replace("\\", "\\\\")),
              *_FALLBACK_PCH, rf"/Fpbuild\{build}\src\Black\BlackPCH.pch"]
    return Recipe(root, unit, f"MSVC/{version}", "cl.exe", tuple(flags), ntpath.join(folder, Path(unit).name),
                  "|".join(mapping), "blackpch.pdb")


class Ninja:
    """One generated build graph, shared by every unit of a wave."""

    def __init__(self, root: Path, trees: Mapping[str, SourceTrees]):
        self.root, self.trees = root, trees
        self.edges: dict[str, dict[str, Recipe]] = {}
        self.builders: dict[tuple[str, str], Recipe] = {}
        path = root / "build.ninja"
        if not path.is_file():
            return
        text = re.sub(r"\$\r?\n[ \t]*", "", path.read_text(encoding="utf-8"))
        globals_ = dict(re.findall(r"(?m)^([\w.-]+) *= *(.*)$", text))
        rules = dict(re.findall(r"(?m)^rule (\S+)\n +command *= *(.*)$", text))
        for edge in read_graph(text).values():
            output = edge.output.replace("\\", "/")
            found = _BUILD.search(output)
            builder = edge.rule == "cl_pch" and output.endswith(".pch")
            if not found or not edge.inputs or not (builder or output.endswith((".o", ".obj"))):
                continue
            source = edge.inputs[0].replace("\\", "/")
            if not source.lower().endswith((".cpp", ".c", ".cxx")):
                continue
            build = found[1].upper()
            # The same file can be compiled into several libraries with different switches.
            logical = re.sub(r"^(?:src|obj)/", "", output[found.end():], flags=re.I)
            unit = source.removeprefix("src/") if builder else logical.rsplit(".", 1)[0] + Path(source).suffix
            values = globals_ | edge.variables | {"in": edge.inputs[0], "out": output}
            if "cflags" not in values:
                continue
            version = _expand(values.get("compiler_version", "MSVC/" + VERSIONS[build]), values).replace("\\", "/")
            exe = _expand(values.get("cl_exe", "cl.exe"), values)
            command = rules.get(edge.rule, "")
            # Read the compiler's arguments only, before the output and post-link steps.
            args = re.search(r"(?:\$\{cl_exe\}|\$cl_exe|\b(?:i?cl)\.exe)\"?\s+(.*?)\s+/c\b", command)
            flags = _argv(_expand(args[1] if args and not builder else "$cflags", values))
            if flags[:2] == ("/nologo", "/nologo"):
                flags = flags[1:]
            if builder:
                # HeaderCompiler.pch_builder turns these back into /Yc and a temporary /Fp.
                context = flags
                flags = tuple(f for f in context if not f.startswith("/Fd"))
                flags += ("/Yu" + values["pch_header"], "/Fp" + edge.output)
                values["pdb"] = next((f[3:] for f in context if f.startswith("/Fd")), "unit.pdb")
            if any(f.startswith(("/Fo", "/Fd", "/Yc", "/YX", "@")) for f in flags):
                raise AdapterError(f"{unit}: unexpected compiler output or response file")
            shown = _expand(values.get("cl_src", edge.inputs[0]), values).strip('"')
            if not ntpath.dirname(shown) and values.get("cl_up"):
                # A direct cl_dir edge has include operands relative to its source directory.
                base = root / Path(source).parent
                flags = change_folders(flags, lambda path: ntpath.normpath(ntpath.join(str(base), path)))
            pdb = ntpath.basename(_expand(values.get("pdb", "unit.pdb"), values))
            recipe = Recipe(root, unit, version, exe, flags, shown, _expand(values.get("cl6_map", ""), values), pdb)
            if builder:
                self.builders[build, edge_key(output)] = recipe
            else:
                self.edges.setdefault(build, {})[edge_key(unit)] = recipe

    @cached_property
    def _config(self) -> CompileTables:
        return CompileTables(self.root)

    def pch_builder(self, build: str, recipe: Recipe) -> Recipe:
        """The PCH producer may have other defines and switches than its consumers."""
        if not recipe.pch:
            raise AdapterError(f"{build}/{recipe.unit}: no PCH requested")
        if not self.edges:
            return recipe
        path = next(f[3:] for f in recipe.flags if f.startswith("/Fp"))
        builder = self.builders.get((build, edge_key(path)))
        if not builder:
            for (old, output), candidate in self.builders.items():
                if edge_key(path) == output.replace(old.lower(), build.lower()):
                    builder = self._retarget(candidate, old, build, recipe.unit)
                    break
        if (not builder or builder.compiler != recipe.compiler or builder.executable != recipe.executable
                or not builder.pch or builder.pch.header.casefold() != recipe.pch.header.casefold()):
            raise AdapterError(f"{build}/{recipe.unit}: missing or incompatible PCH producer for {path}")
        return builder

    def _uses_fallback(self, key: str) -> bool:
        return not self.edges and key.startswith("black/")

    def forced_headers(self, unit: str) -> set[str]:
        """Union across generated builds, or the default game recipe without needing path maps."""
        key = edge_key(unit).removeprefix("src/")
        if self._uses_fallback(key):
            return set(_forced_includes(unit, _FALLBACK_PCH))
        return {name for build, recipes in self.edges.items() if key in recipes
                for name in self.for_unit(build, unit).forced_includes}

    def for_unit(self, build: str, unit: str = DEFAULT_UNIT) -> Recipe:
        key = edge_key(unit).removeprefix("src/")
        own = self.edges.get(build, {})
        if key in own:
            recipe = own[key]
            # A generated edge can outlive a change to the unit's pch= selector.
            # Preserve explicit compiler edges and all unrelated switches.
            if (self.root / "configure.py").is_file() and key in self._config.units:
                configured = self._config.settings(recipe.unit, build)
                yu = next((f[3:] for f in recipe.flags if f.startswith("/Yu")), None)
                wanted = configured.pch
                if configured.compiler == recipe.compiler and (
                    yu != (wanted[0] if wanted else None)
                    or (wanted and wanted[2] != (yu in recipe.forced_includes))
                ):
                    return self._retarget(recipe, build, build)
            return recipe
        for old, recipes in self.edges.items():
            if key in recipes and old in self.trees and build in self.trees:
                return self._retarget(recipes[key], old, build)
        if self._uses_fallback(key):
            return _fallback(self.root, build, unit, self.trees[build])
        raise AdapterError(f"{build}/{unit}: no proven compile edge")

    def _retarget(self, recipe: Recipe, old: str, new: str, consumer: str = "") -> Recipe:
        unit = consumer or recipe.unit
        original, wanted = (self._config.settings(unit, build) for build in (old, new))
        header = next((f[3:] for f in recipe.flags if f.startswith("/Yu")), None)
        if recipe.compiler != original.compiler or "/" not in original.compiler or "/" not in wanted.compiler:
            raise AdapterError(f"{old}/{unit}: compiler disagrees with configure.py")
        if consumer and (not wanted.pch or wanted.pch[0] != header
                         or edge_key(wanted.pch[1]).removeprefix("src/") != edge_key(recipe.unit)):
            raise AdapterError(f"{new}/{unit}: wrong PCH producer")
        # The generated graph can predate a change to a unit's pch= option.
        # Only add a PCH when the named producer is actually in that graph.
        add_pch = []
        pdb = recipe.pdb
        if not consumer and wanted.pch:
            name, source, forced = wanted.pch
            producers = [r for (b, _), r in self.builders.items() if b == old
                         and edge_key(r.unit) == edge_key(source).removeprefix("src/")
                         and "/Yu" + name in r.flags and r.compiler == original.compiler]
            if len(producers) != 1:
                raise AdapterError(f"{new}/{unit}: no proven producer for {name}")
            if forced:
                add_pch.append("/FI" + name)
            add_pch += ["/Yu" + name, next(f for f in producers[0].flags if f.startswith("/Fp"))]
            pdb = producers[0].pdb
        elif not consumer and header:
            pdb = Path(unit).stem + ".o.pdb"
        before, after = self.trees[old], self.trees[new]
        paths = {path.lower(): after.folders[key] for key, path in before.folders.items()
                 if path and after.folders.get(key)}
        folder = Path(unit).parent.as_posix()
        paths[before.headers_for(folder).lower()] = after.headers_for(folder)
        pattern = re.compile("|".join(map(re.escape, sorted(paths, key=len, reverse=True))), re.I)

        versions = {original.compiler: wanted.compiler, original.msvc_headers: wanted.msvc_headers}

        def swap(text: str) -> str:
            text = pattern.sub(lambda m: paths[m[0].lower()], text.replace(old, new))
            for source, dest in versions.items():
                text = re.sub(re.escape(source).replace("/", r"([\\/])") + r"(?=[\\/]|$)",
                              lambda m: dest.replace("/", m[1]), text, flags=re.I)
            return text

        flags = []
        relative = folder in after.relative
        for flag in recipe.flags:
            if flag.startswith("/DBUILD_VERSION="):
                flag = f"/DBUILD_VERSION={WINDOWS_BUILDS.index(new)}"
            elif flag.startswith("/DSOURCE_DIRECTORY="):
                flag = '/DSOURCE_DIRECTORY=""' if relative else swap(flag.replace("\\\\", "\\")).replace("\\", "\\\\")
            elif not consumer and (flag.startswith(("/Yu", "/Fp")) or (header and flag == "/FI" + header)):
                continue
            elif flag == "/Gy" and original.function_sections and not wanted.function_sections:
                continue
            elif flag == "/Zi" and wanted.embedded_debug:
                flag = "/Z7"
            elif flag == "/Z7" and original.embedded_debug and not wanted.embedded_debug:
                flag = "/Zi"
            else:
                flag = swap(flag)
            flags.append(flag)
        flags.extend(map(swap, add_pch))
        if wanted.function_sections and "/Gy" not in flags:
            flags.append("/Gy")
        if wanted.embedded_debug and "/Z7" not in flags:
            raise AdapterError(f"{new}/{unit}: debug switch not proven")
        source = ntpath.basename(recipe.source) if relative else swap(recipe.source)
        return Recipe(self.root, recipe.unit, wanted.compiler, recipe.executable, tuple(flags),
                      source, swap(recipe.path_map), pdb)
