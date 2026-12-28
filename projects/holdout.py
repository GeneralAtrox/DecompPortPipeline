"""What both proving grounds share: a draw that nobody steers, stubs, and a script for a worker.

Also the check that the pipeline's own modules make no decision by a project's name.
"""
from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from core.worker.sandbox_guard import source_doubt
from core.worker.policy import STRICT
from matching.cxx_source import FunctionSource, SourceError
from matching.fast_verify import VerifyReport
from matching.starter.starter import pretty_name
from modes.mode_a.lint_text import blanked
from projects.worker_adapter import ScriptedTurn
from symbols.graph import is_placeholder

_BYTES_PER_TOKEN = 4  # of a scripted turn, which has no tokenizer
_IDENTIFIER = re.compile(r"\b[A-Za-z_]\w*")
AGNOSTIC = ("arch", "capture", "compilers", "core", "formats", "matching", "modes", "symbols", "ui")
_PROJECT_NAME = re.compile(r"bw1|black.?and.?white|openblack|skies|dolsdk", re.IGNORECASE)


def name_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def by_hash(names: Iterable[str]) -> list[str]:
    return sorted(names, key=name_hash)


def definition(source: str, symbol: str) -> FunctionSource | None:
    """The function's one definition, if it stands in this source and not in a header."""
    try:
        return FunctionSource(source, pretty_name(symbol))
    except (SourceError, StopIteration, IndexError, KeyError):
        return None


def stubbed(source: str, symbol: str) -> str | None:
    """The source with an empty body for the function; None if that is no plain function, or if a
    worker may not submit such a source at all, for a pragma elsewhere in it."""
    if source_doubt(source.encode("utf-8", "surrogateescape"), STRICT) is not None:
        return None
    found = definition(source, symbol)
    if found is None or found.name_at == found.first:
        return None
    head = found.span(found.first, found.name_at)
    if "~" in head or not re.match(r"[\w\s*&]+?\s[\w:~*&\s]+$", head):
        return None  # a constructor or a destructor
    is_void = re.match(r"\s*(?:static\s+)?void\s+(?!\*)", head) is not None
    body = "{\n}" if is_void else "{\n    return 0;\n}"
    return found.with_edits([found.edit(found.body_at, found.end_at, body)])


def placeholder_names(source: str, symbol: str) -> list[str]:
    """Mode A links the entire translation unit, including siblings of the claim."""
    names = {word for word in _IDENTIFIER.findall(blanked(source)) if is_placeholder(word)}
    if is_placeholder(symbol):
        names.add(symbol)
    return sorted(names)


def scripted_turns(source: str, symbol: str) -> tuple[ScriptedTurn, ...]:
    """Read the dossier and see the stub fail, then write the project's own source. The tokens are
    those that the function's text would take, not a model's."""
    body = definition(source, symbol)
    tokens = len(body.span(body.first, body.end_at)) // _BYTES_PER_TOKEN + 1
    look = (("read_text", {"rel_path": "dossier.md"}), ("check", {}))
    return ScriptedTurn(None, 1, look), ScriptedTurn(source, tokens)


def why(report: VerifyReport) -> str:
    return f"{report.match_ratio:.3f} {'; '.join((*report.reloc_mismatches, *report.diff_shapes)[:2])}"


# --- no project's name in the pipeline ---------------------------------------------------------


@dataclass(frozen=True)
class NameUse:
    path: str
    line: int
    name: str
    decides: bool  # it stands in a condition


def _conditions(tree: ast.AST) -> Iterator[ast.AST]:
    for node in ast.walk(tree):
        if isinstance(node, ast.If | ast.IfExp | ast.While | ast.Assert):
            yield node.test
        elif isinstance(node, ast.comprehension):
            yield from node.ifs
        elif isinstance(node, ast.BoolOp):
            # In a value expression only the operands before the last control
            # evaluation. The last may simply supply a default checkout path.
            yield from node.values[:-1]
        elif isinstance(node, ast.Compare):
            yield node
        elif isinstance(node, ast.match_case):
            yield node.pattern
            if node.guard is not None:
                yield node.guard


def _named(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = node.value
    else:
        text = getattr(node, "id", None) or getattr(node, "attr", None)
    return text if isinstance(text, str) and _PROJECT_NAME.search(text) else None


def name_uses(source: str, path: str) -> list[NameUse]:
    """Where a module's code, docstrings aside, has a project's name."""
    tree = ast.parse(source)
    prose = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    deciding = {id(part) for condition in _conditions(tree) for part in ast.walk(condition)}
    # Registering a CLI subcommand group is independent of the selected project.
    for node in ast.walk(tree):
        if (isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.In)
                and isinstance(node.left, ast.Attribute) and node.left.attr == "command"
                and isinstance(node.comparators[0], ast.Name)):
            deciding.discard(id(node.comparators[0]))
    return [
        NameUse(path, node.lineno, name[:60], id(node) in deciding)
        for node in ast.walk(tree)
        if id(node) not in prose and (name := _named(node))
    ]


def scan_pipeline(repo: Path) -> list[NameUse]:
    paths = [path for folder in AGNOSTIC for path in (repo / folder).rglob("*.py")]
    return [
        use
        for path in sorted([*repo.glob("*.py"), *paths])
        for use in name_uses(path.read_text(encoding="utf-8"), path.relative_to(repo).as_posix())
    ]


def is_proof(path: str) -> bool:
    """A module of plants, fixtures or benchmarks. It proves the pipeline on a real project, so it
    may name that project."""
    name = Path(path).stem
    return name in ("plants", "fixtures") or name.endswith(("_plants", "_fixtures")) or name.startswith("bench_")
