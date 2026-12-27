"""What bw1-decomp's own files say of its builds, units and symbols. The checkout is only read.

`configure.py` is taken apart as text. Only its plain tables of source folders are evaluated, not the
script, which would write a new build.ninja.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from core.schema import BinarySpec
from projects.base import AdapterError
from projects.dtk_files import (
    ConfiguredUnit,
    Symbol,
    hashed_objects,
    parse_configure,
    symbols_of,
    units_of_splits,
)

BW1_ROOT = Path("D:/bw1-decomp")
WINDOWS_BUILDS = ("BW1W100", "BW1W110", "BW1W120", "BW1W130", "BW1WCI")
MAC_BUILDS = ("BW1M110", "BW1M115", "BW1M119", "BW1MCI119")
PRIMARY = "BW1W120"
# What the game links but Lionhead did not write, as `ignored_unit_prefixes`: libraries with their
# sources below `src`, and those that are only linked, by the names of their folders and archives.
_LIBRARY_FOLDERS = tuple(
    "zlib/ GameSpy/ jpeg/ bink/ delayimp/ IFC/ MFC/ mpg123/ P5/ slim/ lib/".split()
)
_ARCHIVES = tuple(
    "d3d dinput dxguid directx libc libcmt libcpmt libcimt libircmt msvcrtd OLDNAMES amaths IFC22 "
    "qmixer LHJpeg".split()
)
# A DLL's own copy of a library is named below the DLL: `LHAudio/zlib/inflate.c`.
_MODULES = ("LHAudio", "LHDialog", "LHLog", "LHMultiplayer")
# The two files of `slim` and the one that configure.py counts to libjpeg lie among LHLib's own.
_AMONG_OURS = ("Lionhead/LHLib/ver5.0/LHJpeg", "Lionhead/LHLib/ver5.0/TbIME")
THIRD_PARTY = (
    *_LIBRARY_FOLDERS, *_ARCHIVES, *_AMONG_OURS,
    *(f"{module}/{folder}" for module in _MODULES for folder in _LIBRARY_FOLDERS),
)  # fmt: skip
_TABLES = frozenset(
    "VERSIONS OriginalDirectory SOURCE_TREES game library released_headers paths "
    "ORIGINAL_SOURCE_DIRECTORIES".split()
)
_BUILTINS = {"callable": callable, "str": str, "__build_class__": __build_class__}


def is_plain_game_code(unit: ConfiguredUnit) -> bool:
    """Compiled with the game's usual flags and precompiled header."""
    return unit.maker == "GameCodeObject" and not unit.options


def _names_of(node: ast.stmt) -> set[str]:
    if isinstance(node, ast.FunctionDef | ast.ClassDef):
        return {node.name}
    if isinstance(node, ast.Assign):
        return {target.id for target in node.targets if isinstance(target, ast.Name)}
    return set()


@dataclass(frozen=True)
class SourceTrees:
    """Where the original developers had each folder of `src`, in one build. `__FILE__` shows it."""

    folders: dict[str, str]  # folder below src -> original
    released_headers: str
    relative: frozenset[str] = frozenset()
    module_headers: dict[str, str] = field(default_factory=dict)

    def headers_for(self, folder: str) -> str:
        return self.module_headers.get(folder, self.released_headers)

    @property
    def game(self) -> str:
        return self.folders["Black"]


def source_trees(root: Path) -> dict[str, SourceTrees]:
    """configure.py's table of them, for each Windows build."""
    wanted = [node for node in parse_configure(root).body if _names_of(node) & _TABLES]
    if missing := _TABLES - {name for node in wanted for name in _names_of(node)}:
        raise AdapterError(f"configure.py has no {', '.join(sorted(missing))}")
    space: dict[str, object] = {"__builtins__": _BUILTINS, "__name__": "tables"}
    exec(compile(ast.Module(wanted, []), "configure.py", "exec"), space)  # tables, see _TABLES
    originals = space["ORIGINAL_SOURCE_DIRECTORIES"]
    return {
        build: SourceTrees(
            {folder: found.sources[build] for folder, found in originals.items()},
            originals["Black"].headers[build],
            frozenset(folder for folder, found in originals.items() if build in found.relative),
            {folder: found.headers[build] for folder, found in originals.items() if build in found.headers},
        )
        for build in WINDOWS_BUILDS
    }


@dataclass(frozen=True)
class CompileSettings:
    compiler: str
    msvc_headers: str
    pch: tuple[str, str, bool] | None  # header, producer source, forced
    embedded_debug: bool
    function_sections: bool


_MUTATORS = frozenset("append extend insert pop remove clear sort reverse update setdefault".split())


def _targets(target: ast.expr) -> Iterable[str]:
    match target:
        case ast.Tuple(elts=items) | ast.List(elts=items):
            for item in items:
                yield from _targets(item)
        case ast.Starred(value=base) | ast.Subscript(value=base):
            yield from _targets(base)
        case ast.Name() | ast.Attribute():
            yield ast.unparse(target)


def _loads(value: ast.expr) -> Iterable[str]:
    for node in ast.walk(value):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            yield node.id
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            yield ast.unparse(node)


class CompileTables:
    """Read the library defaults and object overrides without running the build script."""

    def __init__(self, root: Path):
        body = parse_configure(root).body
        self.values = {ast.unparse(n.targets[0]): n.value for n in body
                       if isinstance(n, ast.Assign) and len(n.targets) == 1}
        self.makers = {n.name: n for n in body if isinstance(n, ast.FunctionDef)}
        self.gy, self.debug, self.conditional = {}, {}, set()
        self._conditional_settings(body)
        self.units = {}
        for lib in getattr(self.values.get("config.libs"), "elts", ()):
            if not isinstance(lib, ast.Dict):
                continue
            entries = {k.value: v for k, v in zip(lib.keys, lib.values) if isinstance(k, ast.Constant)}
            for call in getattr(entries.get("objects"), "elts", ()):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                        and len(call.args) == 2 and isinstance(call.args[1], ast.Constant)):
                    continue
                name = str(call.args[1].value)
                if call.func.id == "MultiplayerGameSpyObject":
                    name = "LHMultiplayer/" + name
                key = name.casefold()
                self.units[key] = (entries, call) if key not in self.units else None

    def _conditional_settings(self, body: list[ast.stmt]) -> None:
        dependents = {}
        for statement in body:
            match statement:
                case ast.If():
                    self._overrides(statement)
                    continue
                case ast.Assign(targets=targets, value=value):
                    names = {name for t in targets for name in _targets(t)}
                    if isinstance(value, ast.Name):
                        for name in names - {value.id, "config.libs"}:
                            dependents.setdefault(name, set()).add(value.id)
                case ast.AnnAssign(target=t, value=ast.expr() as value) | ast.AugAssign(target=t, value=value):
                    names = set(_targets(t))
                case ast.Expr(value=ast.Call(func=ast.Attribute(value=ast.Name(id=name), attr=attr)) as value) if (
                        attr in ("append", "extend", "insert", "update", "setdefault")):
                    names = {name}
                case _:
                    continue
            # Check config.libs per recipe so an override cannot invalidate unrelated units.
            names.discard("config.libs")
            if names:
                for source in _loads(value):
                    dependents.setdefault(source, set()).update(names - {source})

        # Even known rewrites can only be replayed on their own table. A derived
        # expression may filter out or change the affected flags.
        pending = list(self.conditional | self.gy.keys() | self.debug.keys())
        while pending:
            for name in dependents.get(pending.pop(), ()):
                if name not in self.conditional:
                    self.conditional.add(name)
                    pending.append(name)

    def _overrides(self, branch: ast.If) -> None:
        # Only the two known, single-condition rewrites can be replayed. An
        # else or nested condition also depends on the enclosing branch.
        simple = not branch.orelse
        for statement in (branch.test, *branch.body, *branch.orelse):
            match statement:
                case ast.Expr(value=ast.Call(func=ast.Attribute(value=ast.Name(id=name), attr="append"),
                                             args=[ast.Constant(value="/Gy")], keywords=[])) if (
                        simple and name not in self.gy):
                    self.gy[name] = branch.test
                    continue
                case ast.Assign(targets=[ast.Name(id=name)], value=expr) if (
                        simple and name not in self.debug and self._debug_override(name, expr)):
                    self.debug[name] = branch.test
                    continue
            for node in ast.walk(statement):
                match node:
                    case ast.Assign(targets=targets) | ast.Delete(targets=targets):
                        for target in targets:
                            self.conditional.update(_targets(target))
                    case ast.AugAssign(target=t) | ast.AnnAssign(target=t) | ast.NamedExpr(target=t):
                        self.conditional.update(_targets(t))
                    case ast.Call(func=ast.Attribute(value=base, attr=method)) if method in _MUTATORS:
                        self.conditional.update(_targets(base))

    @staticmethod
    def _debug_override(name, expr):
        """A flag list rebuilt by replacing each /Zi with /Z7."""
        if not isinstance(expr, ast.ListComp) or len(expr.generators) != 1:
            return False
        loop = expr.generators[0]
        if loop.ifs or not isinstance(loop.target, ast.Name) or ast.unparse(loop.iter) != name:
            return False
        var = loop.target.id
        return ast.unparse(expr.elt) == f"'/Z7' if {var} == '/Zi' else {var}"

    def _has_gy(self, node, build, depth=0):
        if depth > 12:
            raise ValueError("recursive flag table")
        if depth == 0 and node is not None and not self.conditional.isdisjoint(_loads(node)):
            raise ValueError(f"unknown flag override for {ast.unparse(node)}")
        if isinstance(node, ast.Name):
            if node.id in self.gy:
                return self._value(self.gy[node.id], build)
            node = self.values.get(node.id)
        if isinstance(node, ast.IfExp):
            return self._has_gy(node.body if self._value(node.test, build) else node.orelse, build, depth + 1)
        if isinstance(node, ast.List):
            return any((isinstance(item, ast.Constant) and item.value == "/Gy")
                       or (isinstance(item, ast.Starred) and self._has_gy(item.value, build, depth + 1))
                       for item in node.elts)
        return False

    def _named(self, name, build, depth=0):
        if name in self.conditional:
            raise ValueError(f"conditional assignment to {name}")
        return build if name == "config.version" else self._value(self.values[name], build, depth + 1)

    def _value(self, node, build, depth=0):
        """Only literal data, names and the version selectors used by the tables."""
        if depth > 12:
            raise ValueError("recursive setting")

        def read(expr):
            return self._value(expr, build, depth + 1)

        match node:
            case ast.Constant(value=value):
                return value
            case ast.Name() | ast.Attribute():
                return self._named(ast.unparse(node), build, depth)
            case ast.JoinedStr(values=parts):
                return "".join(read(p.value if isinstance(p, ast.FormattedValue) else p) for p in parts)
            case ast.Subscript(value=table, slice=key):
                return ast.literal_eval(table)[read(key)]
            case ast.Tuple() | ast.List():
                return ast.literal_eval(node)
            case ast.IfExp(test=test, body=yes, orelse=no):
                return read(yes if read(test) else no)
            case ast.Compare(left=left, ops=[op], comparators=[right]):
                a, b = read(left), read(right)
                if isinstance(op, (ast.Eq, ast.NotEq)):
                    return (a == b) == isinstance(op, ast.Eq)
                if isinstance(op, (ast.In, ast.NotIn)):
                    return (a in b) == isinstance(op, ast.In)
            case ast.Call(func=ast.Name(id="PCHExceptNoStringIn"), args=args):
                return build not in [read(arg) for arg in args]
            case ast.Call(func=ast.Name(id="PrecompiledHeader"), args=[header, source], keywords=opts):
                if not opts or (len(opts) == 1 and opts[0].arg == "forced"):
                    return read(header), read(source), read(opts[0].value) if opts else True
        raise ValueError(f"unknown setting {ast.unparse(node)}")

    def settings(self, unit: str, build: str) -> CompileSettings:
        try:
            return self._settings(unit, build)
        except (KeyError, ValueError, TypeError, AttributeError, IndexError) as error:
            raise AdapterError(f"{build}/{unit}: unproven configure.py recipe ({error})") from None

    def _settings(self, unit: str, build: str) -> CompileSettings:
        if "config.libs" in self.conditional:
            raise ValueError("conditional assignment to config.libs")
        lib, call = self.units[unit.casefold()]
        maker = call.func.id
        options = {k.arg: k.value for k in call.keywords}
        if None in options or "compiler_exe" in options:
            raise ValueError("unknown object overrides")
        compiler = options.get("compiler_version", lib["compiler_version"])
        flags = options.get("cflags", lib["cflags"])
        pch = options.get("pch", ast.Constant(None))
        if maker not in ("Object", "GameSpyObject", "MultiplayerGameSpyObject"):
            func = self.makers[maker]
            result = func.body[-1]
            if (not isinstance(result, ast.Return) or not isinstance(result.value, ast.Call)
                    or ast.unparse(result.value.func) != "Object"):
                raise ValueError(maker)
            defaults = {k.arg: k.value for k in result.value.keywords}
            compiler = defaults.get("compiler_version", compiler)
            flags = defaults.get("cflags", flags)
            if "pch" in defaults:
                choice = defaults["pch"]
                if not isinstance(choice, ast.IfExp) or ast.unparse(choice.test) != "pch":
                    raise ValueError("unknown PCH selector")
                enabled = self._value(options.get("pch", func.args.defaults[0]), build)
                pch = choice.body if enabled else choice.orelse
        version = self._value(compiler, build)
        header = self._value(pch, build)
        if not isinstance(version, str) or (header is not None and not (
                isinstance(header, tuple) and len(header) == 3 and isinstance(header[0], str)
                and isinstance(header[1], str) and isinstance(header[2], bool))):
            raise ValueError("invalid compiler or PCH")
        table = ast.unparse(flags)
        if table in self.conditional or (table == "cflags_lhlog" and table not in self.debug):
            raise ValueError(f"unknown flag override for {table}")
        embedded = table in self.debug and self._value(self.debug[table], build)
        gy = any((self._has_gy(flags, build), self._has_gy(options.get("extra_cflags"), build)))
        # ICC uses its own headers alongside those of the configured MSVC linker.
        msvc = self._named("config.linker_version", build) if version.startswith("ICC/") else version
        if not msvc.startswith("MSVC/"):
            raise ValueError("unknown MSVC include version")
        return CompileSettings(version, msvc, header, embedded, gy)


def split_units(root: Path, build: str) -> list[str]:
    """The units that splits.txt gives an address range."""
    return units_of_splits(root / "config" / build / "splits.txt")


def read_symbols(root: Path, build: str) -> dict[str, Symbol]:
    """The main program's symbols by name."""
    return symbols_of(root / "config" / build / "symbols.txt")


def config_binaries(root: Path, build: str) -> list[tuple[str, str]]:
    """(path, SHA-1) of the binaries in a build's config.yml."""
    return hashed_objects(root / "config" / build / "config.yml")


def binary_specs(root: Path, build: str, retail: dict[str, str] | None = None) -> tuple[BinarySpec, ...]:
    """Pair each original with its own DTK lists. Windows config.yml describes a
    preprocessed EXE, while build.sha1 names the original with its original hash.
    Mac object names may identify a PEF fragment inside a resource fork.
    """
    folder = root / "config" / build
    config = folder / "config.yml"
    # Limit fields to the top level of each module. lib_objects has its own object keys.
    text = config.read_text(encoding="utf-8") if config.is_file() else ""
    main, _, modules = text.partition("\nmodules:")
    records = [main, *re.split(r"(?m)^- ", modules)[1:]]
    by_name, result = {}, []
    for i, record in enumerate(records):
        fields = dict(re.findall(r"(?m)^(?:  )?(name|object|hash|symbols|splits):[ \t]+(.+?)\s*$", record))
        fields = {key: value.strip("\"'") for key, value in fields.items()}
        if "object" not in fields:
            continue
        path = fields["object"]
        name = fields.get("name", Path(path).name.split(":")[-1]) if i else Path(path).name
        base = folder / name if i else folder
        symbols = str(root / fields["symbols"]) if "symbols" in fields else str(base / "symbols.txt")
        splits = str(root / fields["splits"]) if "splits" in fields else str(base / "splits.txt")
        if retail is None:
            container, separator, _ = path.partition(":")
            result.append(BinarySpec(name, str(root / container), fields["hash"].lower(), symbols, splits, bool(separator)))
        else:
            by_name[Path(path).name.lower() if i else ""] = symbols, splits
    for path, digest in (retail or {}).items():
        if not path.startswith("orig/"):
            continue
        key = "" if path.lower().endswith(".exe") else Path(path).name.lower()
        default = (str(folder / "symbols.txt"), str(folder / "splits.txt")) if not key else (None, None)
        result.append(BinarySpec(Path(path).name, str(root / path), digest, *by_name.get(key, default)))
    return tuple(result)


def original_files(strings: Iterable[str], trees: Iterable[SourceTrees]) -> dict[str, str]:
    """{path below the checkout: `__FILE__` string} for the strings that name a known folder."""
    folders = {(original.lower(), name) for tree in trees for name, original in tree.folders.items()}
    found = {}
    for text in strings:
        parent, _, name = text.replace("/", "\\").rpartition("\\")
        for original, folder in folders:
            if parent.lower() == original:
                found[f"src/{folder}/{name}"] = text
    return found
