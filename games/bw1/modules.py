"""The program and each of its DLLs or PEF fragments have separate DTK address spaces."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from core.schema import BinarySpec
from projects.base import AdapterError


@dataclass(frozen=True)
class Lists:
    symbols: str
    splits: str
    binary: str = ""
    digest: str = ""


def parse_lists(build: str, text: str) -> dict[str | None, Lists]:
    """Only direct fields of the main mapping and module records, never nested lib_objects."""
    main, _, tail = text.partition("\nmodules:")
    records = [main]
    if first := re.search(r"(?m)^( *)- +", tail):
        indent = first[1]
        records.extend(re.split(rf"(?m)^{indent}- +", tail)[1:])
    result = {}
    for i, record in enumerate(records):
        prefix = " " * (len(indent) + 2) if i else ""
        fields = {key: value.strip().strip("\"'") for key, value in re.findall(
            rf"(?m)^(?:\A|{prefix})(name|object|hash|symbols|splits):[ \t]+(.+)$", record)}
        path = fields.get("object", "")
        module = fields.get("name", Path(path).name.split(":")[-1]) if i else None
        if module in result or module == "":
            raise AdapterError(f"{build}: missing or duplicate module {module!r}")
        base = f"config/{build}" + (f"/{module}" if module else "")
        symbols = fields.get("symbols", f"{base}/symbols.txt")
        splits = fields.get("splits", f"{base}/splits.txt")
        for name in (symbols, splits):
            if not PurePosixPath(name).is_relative_to(f"config/{build}") or ".." in name or "\\" in name:
                raise AdapterError(f"{build}: unexpected module list {name}")
        result[module] = Lists(symbols, splits, path, fields.get("hash", "").lower())
    return result


def module_lists(root: Path, build: str) -> dict[str | None, Lists]:
    folder = root / "config" / build
    config = folder / "config.yml"
    result = parse_lists(build, config.read_text(encoding="utf-8") if config.is_file() else "")
    for file in sorted(folder.glob("*/splits.txt")):
        base = file.parent.relative_to(root).as_posix()
        result.setdefault(file.parent.name, Lists(f"{base}/symbols.txt", f"{base}/splits.txt"))
    return result


def binary_specs(root: Path, build: str, retail: dict[str, str] | None = None) -> tuple[BinarySpec, ...]:
    """Windows lists the preprocessed EXE in YAML, but the original in build.sha1."""
    config = root / "config" / build / "config.yml"
    lists = parse_lists(build, config.read_text(encoding="utf-8") if config.is_file() else "")
    result = []
    if retail is None:
        for module, row in lists.items():
            container, sep, _ = row.binary.partition(":")
            result.append(BinarySpec(module or Path(container).name, str(root / container), row.digest,
                                     str(root / row.symbols), str(root / row.splits), bool(sep)))
    else:
        dlls = {Path(row.binary).name.casefold(): row for name, row in lists.items() if name}
        if len(dlls) != len(lists) - 1:
            raise AdapterError(f"{build}: ambiguous DLL configuration")
        for path, digest in sorted(retail.items(), key=lambda pair: not pair[0].lower().endswith(".exe")):
            if not path.startswith("orig/"):
                continue
            binary = Path(path).name
            row = lists[None] if path.lower().endswith(".exe") else dlls.pop(binary.casefold(), None)
            if row is None:
                raise AdapterError(f"{build}: no module lists for {binary}")
            result.append(BinarySpec(binary, str(root / path), digest, str(root / row.symbols), str(root / row.splits)))
        if dlls:
            raise AdapterError(f"{build}: missing retail DLLs {sorted(dlls)}")
    return tuple(result)
