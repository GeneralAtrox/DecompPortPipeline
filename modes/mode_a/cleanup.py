"""Makes a matched function read better without asking a model: small rewrites of the text, each
kept only where every build still has the same bytes and the same relocations, in every function of
the object: a change to an inline function changes those that it goes into.

A rewrite is tried because it is cleaner, and it stays because the compiler says that it changes
nothing. A function that did not match to begin with is not touched.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Sequence

from core.wave.lint_gate import check_source_lint
from formats import FormatError, ObjectUnit, load_object
from matching.doctor import rewrites_flow
from matching.cxx_source import Edit, SourceError
from matching.cxx_types import TypedFunction
from matching.fast_verify import verify_slice
from matching.multi_ver import CompileError, CompileJob, run_compiler, verify_builds
from modes.mode_a.lint import LintPolicy, lint_source
from modes.mode_a.rename_locals import PLACEHOLDER, rename_placeholder_locals

MAX_TRIALS = 64
_TRUTH = {
    "bool32_t": {"0": "false", "1": "true"}, "bool": {"0": "false", "1": "true"},
    "BOOL": {"0": "FALSE", "1": "TRUE"},
}  # fmt: skip
# Whether every target build still has the bytes and the references of the original.
Verifier = Callable[[str], bool]


@dataclass(frozen=True)
class CleanupResult:
    """`source` is the input where nothing was kept. `kept` names the rewrites that stayed."""

    source: str
    kept: tuple[str, ...]
    trials: int
    was_match: bool


def _functions(unit: ObjectUnit) -> list[str]:
    """The names of all functions that the object defines, in their order."""
    code = {section.index for section in unit.sections if section.executable}
    found = [one for one in unit.symbols if one.is_function and one.section_index in code]
    return [one.name for one in sorted(found, key=lambda one: (one.section_index, one.offset, one.name))]


def other_function(before: ObjectUnit, after: ObjectUnit) -> str | None:
    """The first function that the two objects do not have alike, byte for byte and reference for
    reference, or None."""
    wanted, seen = _functions(before), _functions(after)
    if wanted != seen:
        return next(iter(sorted(set(wanted) ^ set(seen))), "the order of the functions")
    for name in wanted:
        report = verify_slice(before.slice_symbol(name), after.slice_symbol(name))
        if not (report.verified and report.exact_bytes and report.exact_relocs):
            return name
    return None


def _sections(unit: ObjectUnit, executable: bool) -> list[tuple]:
    return [
        (s.index, s.name, s.size, s.alignment, s.readonly, s.bss, s.is_comdat,
         s.associated_with, s.coff_selection, s.data, unit.relocs_by_section.get(s.index, ()),
         getattr(unit, "holes", {}).get(s.index, ()))
        for s in unit.sections if s.executable == executable
    ]


def _symbols(unit: ObjectUnit, functions: bool) -> list[tuple]:
    return [
        (s.name, s.section_index, s.offset, s.size, s.storage_class,
         s.is_comdat, s.is_weak, s.weak_default)
        for s in unit.symbols if s.is_function == functions
    ]


def _text_data(unit: ObjectUnit) -> list[tuple]:
    """SH-COFF can store read-only tables alongside the instructions."""
    return [
        (s.index, a, b, s.read(a, b - a))
        for s in unit.sections for a, b in getattr(unit, "text_data", {}).get(s.index, ())
    ]


def noncode_mismatch(before: ObjectUnit, after: ObjectUnit) -> str | None:
    """Zero-filled storage can change owners even when no section bytes change."""
    if _sections(before, False) != _sections(after, False):
        return "non-executable sections"
    if _symbols(before, False) != _symbols(after, False):
        return "non-function symbols"
    if _text_data(before) != _text_data(after):
        return "data in executable sections"
    return None


def builds_verifier(jobs: Sequence[CompileJob], before: str | None = None) -> Verifier:
    """Compiles a source for every build. One build that differs, or does not compile, is a no.

    The function itself is held against each build's target, and every function of the object against
    the object of `before`, the source as it was. Without it, that is the first source which matches:
    `clean_up` starts with the one that it was given."""
    if not jobs:
        raise ValueError("no build to verify a clean-up with")
    first: dict[str, ObjectUnit] = {}

    def compiled(source: str) -> dict[str, ObjectUnit] | None:
        """The object of each build, or None unless the function matches in all of them."""
        data = source.encode("utf-8")
        units: dict[str, ObjectUnit] = {}

        def keep(job: CompileJob, text: bytes, folder: Path) -> Path:
            path = run_compiler(job, text, folder)
            unit = load_object(path, job.build_id)
            # Check storage before the target slice can short-circuit on a changed relocation.
            if first and (reason := noncode_mismatch(first[job.build_id], unit)):
                raise CompileError(reason)
            units[job.key(text)] = unit
            return path

        # Without a memo: it remembers one function's verdict, and all of them are asked for.
        outcomes = verify_builds(data, jobs, compiler=keep)
        if len(outcomes) != len(jobs) or not all(one.verified for one in outcomes.values()):
            return None
        return {build: units[one.key] for build, one in outcomes.items()}

    def verify(source: str) -> bool:
        if not first and before is not None:
            first.update(compiled(before) or {})
            if not first:
                return False
        if (units := compiled(source)) is None:
            return False
        if not first:
            first.update(units)
        try:
            return all(
                other_function(first[build], unit) is None
                and _sections(first[build], True) == _sections(unit, True)
                and _symbols(first[build], True) == _symbols(unit, True)
                for build, unit in units.items()
            )
        except FormatError:
            return False

    return verify


def _without_self(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """`T* self = this;` and every use of it."""
    owner = fn.scope[-1] if fn.scope else ""
    for stmt in fn.statements():
        names = fn.declared(stmt)
        if len(names) != 1:
            continue
        name, kind, value = names[0]
        text = re.sub(r"\((?:const )?\w+ ?\*\)", "", fn.span(*value)).strip()
        if text != "this" or kind.replace(" ", "") != f"{owner}*":
            continue
        for bare in (True, False):  # members by their names alone, else through `this`
            edits = [fn.edit(stmt.lo, stmt.hi, "")]
            for at in fn.uses(name, stmt.hi, fn.end_at):
                member = fn.word(at + 2)
                if bare and fn.word(at + 1) == "->" and member not in fn.locals:
                    edits.append(fn.edit(at, at + 2, ""))
                else:
                    edits.append(fn.edit(at, at + 1, "this"))
            yield "self", edits


def _without_casts(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """Each cast in the old style. The compiler says whether the value needed it."""
    for _, node in fn.all_nodes():
        if node.kind == "cast":
            inner = node.parts[0]
            yield "cast", [fn.edit(node.lo, node.hi, fn.span(*inner))]


def _truth_words(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """0 and 1 where the type is a truth value: what is returned, given to a variable, assigned."""
    declared = fn.span(fn.first, fn.name_at).split()
    returned = next((_TRUTH[kind] for kind in _TRUTH if kind in declared), {})
    edits = []
    for stmt in fn.statements():
        if stmt.kind == "return" and stmt.hi - stmt.lo == 3:
            if word := returned.get(fn.word(stmt.lo + 1)):
                edits.append(fn.edit(stmt.lo + 1, stmt.lo + 2, word))
        for _, kind, value in fn.declared(stmt):
            if value[1] - value[0] == 1 and (word := _TRUTH.get(kind, {}).get(fn.word(value[0]))):
                edits.append(fn.edit(*value, word))
        if stmt.kind == "expr" and stmt.hi - stmt.lo >= 4 and fn.word(stmt.hi - 3) == "=":
            kind = fn.type_of(stmt.lo, stmt.hi - 3) or ""
            if word := _TRUTH.get(kind, {}).get(fn.word(stmt.hi - 2)):
                edits.append(fn.edit(stmt.hi - 2, stmt.hi - 1, word))
    if edits:
        yield "truth", edits
    if len(edits) > 1:
        yield from (("truth", [edit]) for edit in edits)


def _min_and_max(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """`a < b ? a : b` as `min(a, b)`, if the text has a `min`. Its two orders compile apart."""
    has = {name: re.search(rf"\b{name}\b", fn.text) is not None for name in ("min", "max")}
    has = {name: found or "#include" in fn.text for name, found in has.items()}
    for _, node in fn.all_nodes():
        test = rewrites_flow.top(fn, node.parts[0]) if node.kind == "ternary" else None
        if test is None or test.kind != "binary" or fn.word(test.op) not in ("<", ">", "<=", ">="):
            continue
        left, right, yes, no = (fn.span(*part) for part in (*test.parts, *node.parts[1:]))
        if {left, right} != {yes, no} or left == right:
            continue
        name = "min" if (fn.word(test.op)[0] == "<") == (yes == left) else "max"
        if has[name]:
            for one, two in ((yes, no), (no, yes)):
                yield "minmax", [fn.edit(node.lo, node.hi, f"{name}({one}, {two})")]


_RULES = (_without_self, _truth_words, _min_and_max, _without_casts, rename_placeholder_locals)


def _weight(source: str, policy: LintPolicy) -> tuple[int, ...]:
    """Less is cleaner: what the lint refuses, casts and `self`, and then the text's length. A
    truth value counts as cleaner than a number, though it is longer."""
    try:
        findings = lint_source(source, policy=policy).findings
    except ValueError:
        findings = ()
    casts = len(re.findall(r"\(\s*(?:const\s+)?[A-Za-z_]\w*(?:\s+\w+)?\s*\**\s*\)\s*[\w(&*]", source))
    aliases = len(re.findall(r"\bself\b", source))
    numbers = len(re.findall(r"(?:\breturn|[^=!<>]=)\s*[01]\s*;", source))
    # Review lint groups hits by line and reason. Two placeholders can share a hit.
    return (len(findings), len(check_source_lint(source)), len(PLACEHOLDER.findall(source)),
            casts + aliases + numbers, len(source.split()))


def clean_up(
    source: str, function: str, verify: Verifier, *,
    policy: LintPolicy = LintPolicy(), max_trials: int = MAX_TRIALS,
) -> CleanupResult:  # fmt: skip
    """Try every rewrite, one after the other. `verify` has the last word on each."""
    trials = 1
    if not verify(source):
        return CleanupResult(source, (), trials, False)
    kept: list[str] = []
    seen = {source}
    for rule in _RULES:
        changed = True
        while changed and trials < max_trials:
            changed = False
            try:
                fn = TypedFunction(source, function)
                proposals = list(rule(fn))
            except (SourceError, IndexError, StopIteration):
                break
            for name, edits in proposals:
                text = fn.with_edits(edits)
                text = text and re.sub(r"^[ \t]+\n(?=[ \t]*\S)", "", text, flags=re.MULTILINE)
                if not text or text in seen or trials >= max_trials:
                    continue
                seen.add(text)
                if _weight(text, policy) >= _weight(source, policy):
                    continue
                trials += 1
                if verify(text):
                    source, changed = text, True
                    kept.append(name)
                    break
    return CleanupResult(source, tuple(kept), trials, True)
