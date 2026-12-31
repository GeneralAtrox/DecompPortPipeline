"""The gate that a matched source passes before it may be linked: it has to read like the C++ of its
time, and its file has to be one that the original had.

A match proves the bytes, not the source. Assembler, numbers for places in an object, a decompiler's
names and invented files all match too. What is refused was fixed against real period files, which
must pass: a rule that only sometimes means a fault gives a note for review, not a refusal.
"""
from __future__ import annotations

import difflib
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Mapping, Sequence

from core.cleanroom import assert_clean_room_path
from core.schema import PAD_NAME
from core.worker.policy import SourcePolicy, expanded_refusal
from modes.mode_a import lint_code
from modes.mode_a.lint_facts import AliasScopes, Declared, declared_in, facts_from
from modes.mode_a.lint_flow import casts, jumps
from modes.mode_a.lint_shared_consts import (
    HeaderConstantIndex,
    is_invented_helper_header,
    lint_shared_constants,
)
from modes.mode_a.lint_integration import (
    cross_tu_duplicate_constants,
    cross_tu_duplicate_helpers,
)
from modes.mode_a.lint_steers import ban_findings
from modes.mode_a.lint_scope import dummies
from modes.mode_a.lint_text import Finding, blanked, comments, functions, joined, line_of, views

SOURCES = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".inl"})
HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
_INCLUDED = HEADERS | {".inc"}
EVIDENCE = frozenset({"__FILE__", "RTTI", "PEF"})
# The comments that every project with `strict_no_quirk_comments` may keep: an empty one, a switch of
# the formatter, and addresses or offsets with nothing beside them. Why a line is written as it is
# belongs into the ledger.
_COMMENT = re.compile(
    r"//\s*(?:clang-format (?:on|off)\b.*)?|/\*\s*0x[0-9a-fA-F]+(?:\s*[-,:/]?\s*0x[0-9a-fA-F]+)*\s*\*/", re.DOTALL
)
# What a line needs before the policy for workers can object to it alone.
_DIRECTED = re.compile(r"pragma|_Pragma|__?declspec|__?attribute", re.IGNORECASE)
_LIBRARY = re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+comment[ \t]*\([ \t]*(?:lib|user|compiler)\b[^\n]*", re.MULTILINE)
_INSIDE = r"\s*\((?:[^()]|\([^()]*\))*?"
ANY_COPY_TEXT = "a definition that any other may replace: selectany"
ANY_COPY = re.compile(rf"\b(?:__?declspec|__attribute(?:__)?){_INSIDE}\b_*selectany_*\b")
_NAKED = re.compile(rf"\b(?:__?declspec|__attribute(?:__)?){_INSIDE}\b_*naked_*\b")
_SPLIT_UNIT = re.compile(r"^([^\s:][^:\n]*\.(?:c|cc|cpp|cxx)):", re.MULTILINE)
_CONFIGURED = re.compile(r"[\"']([\w./+ -]+\.(?:c|cc|cpp|cxx))[\"']")


ExtraCheck = Callable[[str, str], Iterable[Finding]]
WaveCheck = Callable[[Mapping[str, str], Mapping[str, set[int]]], Mapping[str, Iterable[Finding]]]


@dataclass(frozen=True)
class LintPolicy:
    """`allow_asm_opcodes` are instructions seen in the target's own slice. `allow_tuning` is for a
    function that was proven to need CodeWarrior's pragmas. `members` maps the name of a member to
    its type, which decides whether a cast of it hides a place in an object. `comments` are regular
    expressions, each for a whole comment, of what the project itself keeps: its version guards, its
    macros, its headings. They only matter with `strict_no_quirk_comments`. Without
    `allow_tu_local_inline` a source may add no inline function of its own. `excuse` knows a finding
    that the rest of the project, which a text does not show, makes a note of."""

    strict_no_quirk_comments: bool = False
    allow_asm_opcodes: frozenset[str] = frozenset()
    allow_tuning: bool = False
    members: Mapping[str, str] = field(default_factory=dict)
    comments: tuple[str, ...] = ()
    extra_checks: tuple[ExtraCheck, ...] = ()
    wave_checks: tuple[WaveCheck, ...] = ()
    allow_tu_local_inline: bool = True
    header_constants: HeaderConstantIndex | None = field(default=None, compare=False)
    excuse: Callable[[Finding], bool] | None = field(default=None, compare=False)
    neighbor_sources: Mapping[str, str] | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class LintReport:
    findings: tuple[Finding, ...]

    @property
    def bans(self) -> tuple[Finding, ...]:
        return tuple(found for found in self.findings if found.severity == "ban")

    @property
    def passed(self) -> bool:
        return not self.bans


@dataclass(frozen=True)
class UnitManifest:
    """The files that the project may hold. `units` come from its splits and its build script,
    `present` are the files it had before the change, and `evidence` maps a new file to how it is
    known, such as ("__FILE__", "C:\\\\Black\\\\Abode.cpp")."""

    units: frozenset[str]
    present: frozenset[str] = frozenset()
    evidence: Mapping[str, tuple[str, str]] = field(default_factory=dict)

    @classmethod
    def read(cls, root: Path, present: Iterable[str] = ()) -> UnitManifest:
        """From `config/*/splits.txt` and `configure.py`. The script is read, not run."""
        root = assert_clean_room_path(root)
        units = set()
        for splits in sorted((root / "config").glob("**/splits.txt")):
            units |= set(_SPLIT_UNIT.findall(splits.read_text(encoding="utf-8", errors="replace")))
        script = root / "configure.py"
        if script.is_file():
            units |= set(_CONFIGURED.findall(script.read_text(encoding="utf-8", errors="replace")))
        return cls(frozenset(map(_plain, units)), frozenset(map(_plain, present)))

    def refusal(self, path: str) -> str | None:
        """Why the project may not have this file, or None."""
        pure = PurePosixPath(path.replace("\\", "/"))
        if pure.is_absolute() or ".." in pure.parts or ":" in path:
            return "it is not a path inside the project"
        plain = _plain(path)
        if plain in self.units or plain in self.present:
            return None
        known = {_plain(name): found for name, found in self.evidence.items()}.get(plain)
        if known is None:
            return "no split, build script or record of the original names this file"
        kind, text = known
        if kind not in EVIDENCE:
            return f"{kind!r} is no evidence for a file; {', '.join(sorted(EVIDENCE))} are"
        if is_invented_helper_header(path) and kind != "__FILE__":
            return "invented *Inline/*Helpers/*Utils/*Constants header requires exact __FILE__ evidence"
        stem = re.escape(pure.stem)
        wanted = re.escape(pure.name) if kind == "__FILE__" else rf"(?<![a-z]){stem}(?![a-z])"
        if not re.search(wanted, text.replace("\\", "/"), re.IGNORECASE):
            return f"its {kind} evidence does not name it: {text[:60]!r}"
        return None


def _plain(path: str) -> str:
    text = PurePosixPath(path.replace("\\", "/")).as_posix().casefold()
    return text.removeprefix("src/")


def _code(text: str) -> tuple[str, str]:
    whole = joined(text)
    return whole, blanked(whole)


def lint_source(
    text: str, path: str = "work.cpp", policy: LintPolicy = LintPolicy(), beside: Iterable[str] = ()
) -> LintReport:
    """Judge one source or header by its text. `beside` are the other texts of the same change: a
    header may hold the name that hides what a source does."""
    return _judged(text, path, policy, [declared_in(_code(other)[1]) for other in beside])


def _judged(
    text: str, path: str, policy: LintPolicy, beside: Iterable[Declared],
    known_headers: Iterable[str] = (),
) -> LintReport:
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    is_header = suffix in HEADERS
    whole, code = _code(text)
    facts = facts_from((*beside, declared_in(code)), scoped_last=True)
    found = list(lint_code.anti_cheat(whole, code, policy.allow_asm_opcodes))
    found += _policy_findings(whole, code, policy, is_header, bool(found))
    for match in re.finditer(rf"\b{PAD_NAME}\w*", code):
        found.append(Finding("dummy-declaration", line_of(code, match.start()), PAD_NAME))
    found += ban_findings(text)
    found += lint_code.identifiers(code)
    found += lint_code.macros(whole)
    for view in views(code):
        defined = list(functions(view))
        scopes = AliasScopes(view, facts, defined)
        found += lint_code.stubs(view, defined)
        if suffix not in _INCLUDED:
            found += lint_code.foreign_inlines(code, view, defined, policy.allow_tu_local_inline)
            found += dummies(whole, view)
        for function in defined:
            found += lint_code.numbered_locals(view, function)
            found += casts(view, function, policy.members, scopes)
            found += jumps(view, function)
    if suffix not in _INCLUDED:
        found += lint_shared_constants(
            whole, path, policy.header_constants, known_headers=tuple(known_headers)
        )
    if policy.strict_no_quirk_comments:
        found += _comment_findings(whole, policy.comments)
    for extra in policy.extra_checks:
        found += extra(text, path)
    order = dict.fromkeys(sorted(found, key=lambda one: (one.line, one.rule, one.text)))
    return LintReport(tuple(order))


def _policy_findings(
    whole: str, code: str, policy: LintPolicy, is_header: bool, has_asm: bool
) -> Iterator[Finding]:
    """What no worker may write, in a header as in a source: a header is read by many. Each line is
    judged alone too, so that one old pragma does not stand for a new one."""
    # Assembler was judged before, with what the target proves; the rest is as for every worker.
    allowed = SourcePolicy(allow_asm=bool(policy.allow_asm_opcodes), allow_tuning=policy.allow_tuning)
    text = _LIBRARY.sub("", whole) if is_header else whole
    said = set()
    for number, line in enumerate(text.split("\n"), 1):
        if _DIRECTED.search(line) and (why := expanded_refusal(line.encode("utf-8", "replace"), allowed)):
            if not (has_asm and why.startswith("inline assembler")):
                said.add(why)
                yield Finding("policy", number, why)
    if (why := expanded_refusal(text.encode("utf-8", "replace"), allowed)) and why not in said:
        if not (has_asm and why.startswith("inline assembler")):  # that has been said
            yield Finding("policy", _line_of_policy(code, why), why)
    for match in ANY_COPY.finditer(code):
        yield Finding("policy", line_of(code, match.start()), ANY_COPY_TEXT)
    if is_header and allowed.allow_asm:
        for match in _NAKED.finditer(code):
            yield Finding("policy", line_of(code, match.start()), "a naked function")


def _line_of_policy(code: str, why: str) -> int:
    """The line of the pragma or word that a refusal speaks of, else the first."""
    for word in re.findall(r"\w+", why)[::-1]:
        if len(word) > 3 and (found := re.search(rf"\b{word}\b", code)):
            return line_of(code, found.start())
    return 1


def _comment_findings(text: str, own: Iterable[str]) -> list[Finding]:
    allowed = [_COMMENT, *(re.compile(pattern, re.DOTALL) for pattern in own)]
    found = []
    for offset, comment in comments(text):
        if not any(pattern.fullmatch(comment.rstrip()) for pattern in allowed):
            found.append(Finding("comment", line_of(text, offset), comment.strip()[:80]))
    return found


def _only_added(
    text: str, old: str, path: str, policy: LintPolicy, beside: Sequence[Declared],
    known_headers: Iterable[str] = (),
) -> tuple[Finding, ...]:
    """What stood on the very same line before the wave is a note; the rest is judged as it is. A
    line that now stands there twice was only there once."""

    def keyed(source: str) -> list[tuple[tuple[str, str, str], Finding]]:
        lines = source.split("\n")
        found = _judged(source, path, policy, beside, known_headers).findings
        return [((one.rule, one.text, " ".join(lines[one.line - 1].split())), one) for one in found]

    left = Counter(key for key, _ in keyed(old))
    result = []
    for key, one in keyed(text):
        if left[key]:
            left[key] -= 1
            one = replace(one, severity="review")
        elif one.severity == "ban" and policy.excuse is not None and policy.excuse(one):
            one = replace(one, severity="review")
        result.append(one)
    return tuple(result)


def _added_lines(old: str, text: str) -> set[int]:
    new_lines = text.replace("\r\n", "\n").split("\n")
    if not old:
        return set(range(1, len(new_lines) + 1))
    old_lines = old.replace("\r\n", "\n").split("\n")
    added: set[int] = set()
    for tag, _, _, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines).get_opcodes():
        if tag in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
    return added


def lint_change(
    files: Mapping[str, str], manifest: UnitManifest, policy: LintPolicy = LintPolicy(),
    before: Mapping[str, str] | None = None,
) -> dict[str, LintReport]:  # fmt: skip
    """Judge every file that a wave changed or added, its place in the project included.

    `before` are the texts from the commit that the wave started from. Take them from the repository,
    never from the worker. A file that is not in it is judged as a whole."""
    reports = {}
    for path in files:
        assert_clean_room_path(Path(path))
    declared = {path: declared_in(_code(text)[1]) for path, text in files.items()}
    known_headers = manifest.present | frozenset(p for p in files if manifest.refusal(p) is None)
    for path, text in files.items():
        old = (before or {}).get(path, "")
        others = [other for name, other in declared.items() if name != path]
        found = _only_added(text, old, path, policy, others, known_headers)
        if old and policy.header_constants is not None:
            diff_hits = [
                one for one in lint_shared_constants(
                    text, path, policy.header_constants, before=old, known_headers=known_headers
                )
                if one.rule == "removed-shared-include"
            ]
            if diff_hits:
                found = tuple(sorted((*found, *diff_hits), key=lambda one: (one.line, one.rule, one.text)))
        if PurePosixPath(path.replace("\\", "/")).suffix.lower() not in SOURCES:
            found = (Finding("invented-file", 1, f"{path}: not a source or a header"),)
        elif why := manifest.refusal(path):
            found = (Finding("invented-file", 1, f"{path}: {why}"), *found)
        reports[path] = LintReport(found)
    added = {p: _added_lines((before or {}).get(p, ""), t) for p, t in files.items()}
    prev_files = {p: (before or {}).get(p, "") for p in files if (before or {}).get(p)}
    prev_dups = (
        {
            (p, one.rule, one.text)
            for extra_map in (
                cross_tu_duplicate_helpers(prev_files, policy.neighbor_sources),
                cross_tu_duplicate_constants(prev_files, policy.neighbor_sources),
            )
            for p, items in extra_map.items()
            for one in items
        }
        if prev_files else set()
    )
    for extra_map in (
        cross_tu_duplicate_helpers(files, policy.neighbor_sources),
        cross_tu_duplicate_constants(files, policy.neighbor_sources),
    ):
        for path, extra_found in extra_map.items():
            if path not in reports or not extra_found:
                continue
            existing = reports[path].findings
            seen = {(one.rule, one.line, one.text) for one in existing}
            duplicates = (
                replace(one, severity="review")
                if one.line not in added[path] and (path, one.rule, one.text) in prev_dups
                else one
                for one in extra_found if (one.rule, one.line, one.text) not in seen
            )
            merged = (*existing, *duplicates)
            reports[path] = LintReport(tuple(sorted(merged, key=lambda one: (one.line, one.rule, one.text))))
    if policy.wave_checks:
        sources = {p: t for p, t in files.items() if PurePosixPath(p.replace("\\", "/")).suffix.lower() in SOURCES}
        added = {p: added[p] for p in sources}
        for wave_check in policy.wave_checks:
            for path, extra_found in wave_check(sources, added).items():
                if path not in reports or not extra_found:
                    continue
                existing = reports[path].findings
                seen = {(one.rule, one.line, one.text) for one in existing}
                merged = (*existing, *(one for one in extra_found if (one.rule, one.line, one.text) not in seen))
                reports[path] = LintReport(tuple(sorted(merged, key=lambda one: (one.line, one.rule, one.text))))
    return reports
