"""Where each period compiler can be run: here, under a wrapper, on another machine, or nowhere.

`config.local.json` and `machines.local.json` say what a machine has. Both are git-ignored, and
either may be missing. A compiler that is not found is reported with the reason, so that a unit
that needs it is capped at an object-level proof before any work is spent on it.
"""
from __future__ import annotations

import os
import warnings
from dataclasses import dataclass, field, replace
from pathlib import Path, PureWindowsPath
from typing import Literal, Mapping

from compilers.catalogue import CATALOGUE, ToolchainSpec as ToolchainSpec
from compilers.clues import covers
from core.cleanroom import (
    REMOTE_HOSTS,
    CleanRoomViolation,
    assert_clean_room_path,
    refuse_forbidden_names,
)
from core.codec import Record, load_json_file, require
from core.remote_command import DEFAULT_PYTHON, check_python_command, check_ssh_alias
from core.worker.wibo_paths import resolve_case_insensitive
from matching.multi_ver import WRAPPERS, Toolchain

REPO = Path(__file__).resolve().parent.parent
WORKSPACE_COMPILERS = "build/compilers"
MACHINES = "machines.local.json"


@dataclass(frozen=True)
class RemoteMachine(Record):
    """A machine that can compile or that has the symbol library.

    `compilers` maps a compiler to its folder there. `pdb_library_root` is where the library is,
    and `pdb_library_mount` a place on this machine where the same folder can be read. Without a
    mount the library is read over ssh, from the ssh host `ssh` and with its `python`."""

    host: str
    machine_id: str | None = None
    compilers: dict[str, str] = field(default_factory=dict)
    pdb_library_root: str | None = None
    pdb_library_mount: str | None = None
    ssh: str | None = None
    python: str = DEFAULT_PYTHON

    def __post_init__(self) -> None:
        require(self.host in REMOTE_HOSTS, f"{self.host!r} is not one of {sorted(REMOTE_HOSTS)}")
        check_python_command(self.python)
        check_ssh_alias(self.host if self.ssh is None else self.ssh)
        for folder in self.compilers.values():
            refuse_forbidden_names(folder)
        if root := self.pdb_library_root:
            refuse_forbidden_names(root)
            absolute = PureWindowsPath(root).is_absolute() or root.startswith("/")
            require(absolute, f"{self.host}: pdb_library_root must be an absolute path")
        require(
            not self.pdb_library_mount or bool(self.pdb_library_root),
            f"{self.host}: pdb_library_mount needs pdb_library_root",
        )


@dataclass(frozen=True)
class RemoteDispatch(Record):
    """What a dispatcher needs to compile elsewhere. Nothing is started from here."""

    host: str
    folder: str
    binaries: tuple[str, ...]


@dataclass(frozen=True)
class ResolvedCompiler:
    """`toolchain` is set where the compiler can run on this machine. `decomp.me` is only a site
    where a person can try one function, so it does not make a compiler available."""

    spec: ToolchainSpec
    kind: Literal["local", "wrapped", "remote", "decomp.me", "missing"]
    toolchain: Toolchain | None = None
    remote: RemoteDispatch | None = None
    reason: str | None = None

    @property
    def is_available(self) -> bool:
        return self.kind in ("local", "wrapped", "remote")


@dataclass(frozen=True)
class CompilerRegistry:
    """Looks for a compiler in this order: its own folder in `compilers`, the standard layout under
    each of `roots`, then the remote machines."""

    compilers: Mapping[str, Path] = field(default_factory=dict)
    roots: tuple[Path, ...] = ()
    wrapper: Path | None = None
    machines: tuple[RemoteMachine, ...] = ()
    ps2_license_file: str | None = None

    def __post_init__(self) -> None:
        unknown = sorted(set(self.compilers) - set(CATALOGUE))
        require(not unknown, f"unknown compilers {unknown}; known: {sorted(CATALOGUE)}")
        if self.wrapper is not None:
            name = Path(self.wrapper).name.lower()
            require(name in WRAPPERS, f"{name!r} is not one of the wrappers {sorted(WRAPPERS)}")

    def resolve(self, compiler_id: str) -> ResolvedCompiler:
        """Raises KeyError for a compiler that is not in the catalogue."""
        spec = CATALOGUE[compiler_id]
        reasons = []
        for folder, files in self._folders(spec):
            resolved: list[Path] = []
            missing: list[str] = []
            for idx, name in enumerate(files):
                hit = resolve_case_insensitive(folder, name, allow_parent_dll=idx > 0)
                if hit is None:
                    missing.append(name)
                else:
                    resolved.append(hit)
            if missing:
                reasons.append(f"{folder} lacks {', '.join(missing)}")
                continue
            try:
                toolchain = self._toolchain(tuple(resolved), folder)
            except (ValueError, CleanRoomViolation) as error:
                reasons.append(str(error))
                continue
            return ResolvedCompiler(spec, "wrapped" if self.wrapper else "local", toolchain)
        for machine in self.machines:
            if folder := machine.compilers.get(compiler_id):
                remote = RemoteDispatch(machine.host, folder, spec.binaries)
                return ResolvedCompiler(spec, "remote", remote=remote)
        reason = "; ".join(reasons) or f"no folder is configured for {compiler_id}"
        kind = "decomp.me" if spec.decomp_me else "missing"
        return ResolvedCompiler(spec, kind, reason=reason)

    def is_available(self, compiler_id: str) -> bool:
        """For a family such as `mwcc_2.4.x`, true if any compiler in it is available."""
        names = [n for n in CATALOGUE if n == compiler_id or covers(compiler_id, n)]
        return any(self.resolve(name).is_available for name in names)

    def _folders(self, spec: ToolchainSpec) -> list[tuple[Path, tuple[str, ...]]]:
        """Each folder that may have the compiler, and the files that it must have there."""
        own = self.compilers.get(spec.compiler_id)
        found = [(Path(own), spec.binaries)] if own else []
        if own and (Path(own) / "bin").is_dir():
            found.append((Path(own) / "bin", spec.binaries))
        found += [
            (Path(root) / place, spec.files_in(place)) for root in self.roots for place in spec.places
        ]
        return found

    def _toolchain(self, files: tuple[Path, ...], folder: Path) -> Toolchain:
        assert_clean_room_path(folder)
        if os.name != "nt" and self.wrapper is None:
            raise ValueError(f"{files[0].name} needs wibo or wine on this system")
        if self.wrapper is not None and not Path(self.wrapper).is_file():
            raise ValueError(f"the wrapper {self.wrapper} does not exist")
        wrapper = (Path(self.wrapper),) if self.wrapper else ()
        license_file = self.ps2_license_file if files[0].name.lower() in ("mwccps2.exe", "mwccmips.exe") else None
        return Toolchain(wrapper + files, ps2_license_file=license_file)


@dataclass(frozen=True)
class _CompilerSettings(Record):
    """The part of `config.local.json` that is about compilers."""

    compilers: dict[str, str] = field(default_factory=dict)
    compiler_roots: tuple[str, ...] = ()
    wrapper: str | None = None
    ps2_license_file: str | None = None


@dataclass(frozen=True)
class _MachineSettings(Record):
    machines: tuple[RemoteMachine, ...] = ()


def load_machines(
    workspace: str | os.PathLike[str] | None = None,
    file: str | os.PathLike[str] | None = None,
) -> tuple[RemoteMachine, ...]:
    """The other machines, from `file` or this repository's `machines.local.json`.

    A project's own file says instead which of the machines it uses and where their symbol library
    is. What is started there, and through which ssh host, stays this repository's to say: a
    project's folder may come from anyone."""
    trusted = _read_machines(Path(file) if file else REPO / MACHINES)
    own = Path(workspace) / MACHINES if workspace else None
    if file or own is None or not own.is_file():
        return trusted
    by_host = {machine.host: machine for machine in trusted}
    return tuple(
        _with_trusted_commands(machine, by_host.get(machine.host) or RemoteMachine(machine.host))
        for machine in _read_machines(own)
    )


def _read_machines(path: Path) -> tuple[RemoteMachine, ...]:
    if not path.is_file():
        return ()
    return _MachineSettings.from_json(load_json_file(path), MACHINES).machines


def _with_trusted_commands(machine: RemoteMachine, trusted: RemoteMachine) -> RemoteMachine:
    kept = {name: getattr(trusted, name) for name in ("ssh", "python", "compilers", "machine_id")}
    default = RemoteMachine(machine.host)
    ignored = [
        name
        for name, value in kept.items()
        if getattr(machine, name) not in (value, getattr(default, name))
    ]
    if ignored:
        text = f"{machine.host}: a project's {MACHINES} cannot set {', '.join(ignored)}; ignored"
        warnings.warn(text, RuntimeWarning, stacklevel=3)
    return replace(machine, **kept)


def load_registry(
    workspace: str | os.PathLike[str] | None = None,
    *,
    config: str | os.PathLike[str] = REPO / "config.local.json",
    machines: str | os.PathLike[str] | None = None,
) -> CompilerRegistry:
    """The registry of this machine; a project's own `build/compilers` comes first."""
    settings = _CompilerSettings()
    if Path(config).is_file():
        content = load_json_file(config)
        require(isinstance(content, dict), f"{config} must hold an object")
        known = ("compilers", "compiler_roots", "wrapper", "ps2_license_file")  # other keys belong to other tools
        settings = _CompilerSettings.from_json(
            {key: content[key] for key in known if key in content}, "config.local.json"
        )
    own = [Path(workspace) / WORKSPACE_COMPILERS] if workspace else []
    return CompilerRegistry(
        {name: Path(folder) for name, folder in settings.compilers.items()},
        tuple(own + [Path(root) for root in settings.compiler_roots]),
        Path(settings.wrapper) if settings.wrapper else None,
        load_machines(workspace, machines), settings.ps2_license_file,
    )


def resolve_compiler(
    compiler_id: str, workspace: str | os.PathLike[str] | None = None
) -> ResolvedCompiler:
    return load_registry(workspace).resolve(compiler_id)


def is_available(compiler_id: str, workspace: str | os.PathLike[str] | None = None) -> bool:
    return load_registry(workspace).is_available(compiler_id)
