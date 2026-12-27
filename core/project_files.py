"""Whether the files that a project names are there, told before any of them is read."""
from __future__ import annotations

from pathlib import Path

from core.codec import require
from core.schema import ProjectConfig


def require_files(root: Path, project: ProjectConfig) -> None:
    for build in project.builds:
        for binary in build.binaries:
            require((root / binary.path).is_file(), f"{build.id}: no file {binary.path}")
            for name in (binary.symbols_path, binary.splits_path):
                require(not name or (root / name).is_file(), f"{build.id}/{binary.name}: no file {name}")
        hint = build.symbols_hint
        require(not hint or (root / hint).is_file(), f"{build.id}: no file {hint}")
    for library in project.sdk_libraries:
        require((root / library).exists(), f"sdk_libraries: {library} does not exist")
