"""Makes a matched function read better without asking a model: small rewrites of the text, each
kept only where every build still has the same bytes and the same relocations.

A rewrite is tried because it is cleaner, and it stays because the compiler says that it changes
nothing. A function that did not match to begin with is not touched.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator, Sequence

from matching import rewrites_flow
from matching.cxx_source import Edit, SourceError
from matching.cxx_types import TypedFunction
from matching.multi_ver import CompileJob, VerdictMemo, verify_builds
from modes.mode_a_lint import LintPolicy, lint_source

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


def builds_verifier(jobs: Sequence[CompileJob], memo: VerdictMemo | None = None) -> Verifier:
    """Compiles a source for every build. One build that differs, or does not compile, is a no."""
    if not jobs:
        raise ValueError("no build to verify a clean-up with")

    def verify(source: str) -> bool:
        outcomes = verify_builds(source.encode("utf-8"), jobs, memo=memo)
        return len(outcomes) == len(jobs) and all(one.verified for one in outcomes.values())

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


_RULES = (_without_self, _truth_words, _min_and_max, _without_casts)


def _weight(source: str, policy: LintPolicy) -> tuple[int, int, int]:
    """Less is cleaner: what the lint refuses, casts and `self`, and then the text's length. A
    truth value counts as cleaner than a number, though it is longer."""
    try:
        findings = lint_source(source, policy=policy).findings
    except ValueError:
        findings = ()
    casts = len(re.findall(r"\(\s*(?:const\s+)?[A-Za-z_]\w*(?:\s+\w+)?\s*\**\s*\)\s*[\w(&*]", source))
    aliases = len(re.findall(r"\bself\b", source))
    numbers = len(re.findall(r"(?:\breturn|[^=!<>]=)\s*[01]\s*;", source))
    return len(findings), casts + aliases + numbers, len(source.split())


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
