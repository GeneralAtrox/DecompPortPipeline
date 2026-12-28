"""Matched functions of all units, by what they work with: examples for a function whose own unit
has none yet. Kept in `state/idiom_index.json`.

The index proves nothing and holds no function's text. Whatever it names is checked again when it is
asked for: against the ledger, the verdict memo, the hash of the source and the project's headers. An
example is copied by whoever reads it, so one with even a note of the lint is left out.

A verdict's key covers the headers, but the memo keeps the PASS of a key for good, so a PASS does not
say that the headers are still those. The index therefore pins the keys it sees to the headers that
the ledger names for them, which with `dp.py wave --wave` may be old ones. An entry from before the
ledger did so counts for nothing until the function is verified again, unless only one wave of
headers was ever frozen.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Literal

from core.cxx.c_phases import code_readings, included_names
from core.cleanroom import CleanRoomViolation, assert_clean_room_path, refuse_forbidden_names
from core.codec import Record
from core.filelock import atomic_update_json
from core.headers.parse import squeeze, without_comments
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path, read_ledger
from core.wave.orch_types import LedgerEntry, WaveLedger
from core.wave.verdict_memo import VerdictMemo
from core.worker.policy import STRICT, policy_refusal
from matching.dossier import inline_functions
from modes.mode_a.lint_steers import has_match_only_steer
from modes.mode_a.lint import LintPolicy, lint_source

INDEX_SCHEMA = "idiom-index/1"
INDEX_FILE = Path("state", "idiom_index.json")
MAX_CHECKED = 32  # examples looked at for one function
MAX_SNIPPET_BYTES = 160
LOCK_TIMEOUT_S = 300.0  # the first run reads every matched source under the lock
# What a function may have been let through with. Such a match is right, but no example.
_ALLOWANCES = ("allow_asm", "allow_tuning", "allow_tu_local_inline", "provisional_n1_inline")


@dataclass(frozen=True)
class Features(Record):
    types: tuple[str, ...] = ()
    callees: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()  # of its machine code, such as `loop`

    def overlap(self, other: Features) -> int:
        """A type or a callee in common counts more than a likeness of the code."""
        types, callees = set(self.types) & set(other.types), set(self.callees) & set(other.callees)
        return 2 * len(types) + 2 * len(callees) + len(set(self.tags) & set(other.tags))


@dataclass(frozen=True)
class Recipe(Record):
    """The rewrite with which Subtier 6D made a near miss match."""

    compiler: str
    diff_shape: str
    pattern_tag: str
    before: str
    after: str


@dataclass(frozen=True)
class IdiomEntry(Record):
    fn_id: str
    unit: str
    source_sha256: str
    verdict_keys: dict[str, str]
    header_wave_id: str
    features: Features
    recipe: Recipe | None = None
    steer_checked: bool = False


@dataclass(frozen=True)
class Pin(Record):
    """The headers that a function's verdict keys were made with; empty if that is not known."""

    keys_sha256: str
    header_wave_id: str


@dataclass(frozen=True)
class IndexFile(Record):
    schema: Literal["idiom-index/1"] = INDEX_SCHEMA
    header_wave_id: str = ""  # of the last run
    pins: dict[str, Pin] = field(default_factory=dict)  # of every match, admitted or not
    entries: dict[str, IdiomEntry] = field(default_factory=dict)


@dataclass(frozen=True)
class Subject:
    """What the project says of a function. `builds` are the target builds that have it."""

    unit: str
    builds: frozenset[str]
    features: Callable[[], Features]
    compiler: str = ""
    is_capped: bool = False  # its unit can't be proven in Mode A
    starter: Path | None = None  # what the wave began with


class NoExample(ValueError):
    """Why a match may not be shown."""


def _need(condition: object, why: str) -> None:
    if not condition:
        raise NoExample(why)


def _keys_digest(entry: LedgerEntry) -> str:
    text = json.dumps([entry.source_sha256, entry.verdict_keys], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


class LiveMatches:
    """The matches that stand now, whose sources are fit to be copied."""

    def __init__(self, workspace: str | os.PathLike[str], header_wave_id: str | None = None) -> None:
        self._required_headers = header_wave_id
        self.root = assert_clean_room_path(workspace)
        self._sources, self._memo = MatchedSources(self.root), VerdictMemo(self.root / "state" / "verdicts")
        self._state: tuple[int, ...] | None = None
        self._ledger = WaveLedger()
        self._faults: dict[str, str] = {}  # by the hash of a source

    @property
    def ledger(self) -> Mapping[str, LedgerEntry]:
        """As it is on the disk at this moment."""
        try:
            stat = os.stat(ledger_path(self.root))
            state = stat.st_mtime_ns, stat.st_size, stat.st_ino
        except FileNotFoundError:
            state = ()
        if state != self._state:
            self._ledger, self._state = read_ledger(self.root), state
        return self._ledger.functions

    def source(self, name: str) -> str:
        """The text of a match, or NoExample."""
        entry = self.ledger.get(name)
        _need(entry and entry.is_match, "it is no match")
        if self._required_headers is not None:
            _need(entry.header_wave_id == self._required_headers, "it was verified with other headers")
        return self._source(name, entry)

    def _source(self, name: str, entry: LedgerEntry) -> str:
        for flag in _ALLOWANCES:
            _need(not getattr(entry, flag, False), f"it was matched with {flag}")
        try:
            assert_clean_room_path(self.root / entry.matched_source_path)
        except CleanRoomViolation as error:
            raise NoExample(f"clean room: {error}") from error
        data = self._sources.load(entry)
        _need(data, "its source is gone or was changed")
        _need(entry.verdict_keys, "it has no verdict")
        for build, key in entry.verdict_keys.items():
            try:
                known = self._memo.lookup(key)
            except ValueError:
                known = None
            _need(known and known.get("symbol_id") == name, f"no PASS is remembered for {build}")
        if entry.source_sha256 not in self._faults:
            self._faults[entry.source_sha256] = _fault(data)
        _need(not (fault := self._faults[entry.source_sha256]), fault)
        return data.decode("utf-8")


def _fault(data: bytes) -> str:
    """What makes a source that matches a bad example, or empty."""
    try:
        text = data.decode("utf-8")
        for name in included_names(data):
            refuse_forbidden_names(Path(name))
    except (UnicodeDecodeError, CleanRoomViolation) as error:
        return str(error)
    if why := policy_refusal(data, STRICT):
        return why
    for code in code_readings(data):
        code = re.sub(r"\b(?:alignas|__declspec|__attribute__)\s*\((?:[^()]|\([^()]*\))*\)", " ", code)
        if re.search(r"\b(?:struct|class|union)\b[^;{}()]*\{", code):
            return "local type definition"
        if re.search(r'\bextern\b(?:\s*""\s*\{)?[^;{}]*\([^;{}]*;', code):
            return "local extern prototype"
    if has_match_only_steer("", text):
        return "match_only steer"
    if findings := lint_source(text, policy=LintPolicy()).findings:
        return f"lint, {findings[0].severity}: {findings[0].rule}: {findings[0].text}"
    if len(list(inline_functions(without_comments(text)))) != 1:
        return "it defines more than the function, such as an inline function of its own"
    return ""


class IdiomIndex(LiveMatches):
    """`header_wave_id` stands for the headers that count now, by their content."""

    def __init__(self, workspace: str | os.PathLike[str], header_wave_id: str) -> None:
        if not header_wave_id:
            raise ValueError("the index needs to know the headers")
        super().__init__(workspace, header_wave_id)
        self.path, self.header_wave_id = self.root / INDEX_FILE, header_wave_id
        self.refused: dict[str, str] = {}  # by the last `refresh`
        self._show(IndexFile())

    def _show(self, content: IndexFile) -> None:
        self.content = content
        self._holders: dict[tuple[str, str], list[str]] = defaultdict(list)
        for name, entry in sorted(content.entries.items()):
            for kind in ("types", "callees"):
                for key in getattr(entry.features, kind):
                    self._holders[kind, key].append(name)

    def refresh(
        self, subject_of: Callable[[str], Subject | None], target_builds: int, *, is_first_wave: bool = False
    ) -> None:
        """Index the ledger's matches. `is_first_wave` says that no other headers were ever frozen,
        so that even keys for which the ledger names no headers can only belong to these."""

        def renew(data: Any) -> Any:
            try:
                old = IndexFile() if data is None else IndexFile.from_json(data)
            except ValueError:  # another version's
                old = IndexFile()
            is_only = is_first_wave and old.header_wave_id in ("", self.header_wave_id)
            self.refused, pins, entries = {}, {}, {}
            for name, entry in sorted(self.ledger.items()):
                if not entry.is_match:
                    continue
                digest, pin = _keys_digest(entry), old.pins.get(name)
                if entry.header_wave_id:
                    pin = Pin(digest, entry.header_wave_id)
                elif pin is None or pin.keys_sha256 != digest:
                    pin = Pin(digest, self.header_wave_id if is_only else "")
                pins[name] = pin
                known = old.entries.get(name) if old.pins.get(name) == pin else None
                try:
                    entries[name] = self._admit(name, entry, pin, subject_of(name), target_builds, known)
                except NoExample as error:
                    self.refused[name] = str(error)
            return IndexFile(INDEX_SCHEMA, self.header_wave_id, pins, entries).to_json()

        self._show(IndexFile.from_json(atomic_update_json(self.path, renew, timeout_s=LOCK_TIMEOUT_S)))

    def _admit(
        self, name: str, entry: LedgerEntry, pin: Pin, subject: Subject | None, target_builds: int,
        known: IdiomEntry | None,
    ) -> IdiomEntry:  # fmt: skip
        _need(pin.header_wave_id == self.header_wave_id, "it was verified with other headers")
        _need(subject and subject.unit, "no target build has it")
        _need(not subject.is_capped, "its unit is capped below Mode A")
        proven = set(entry.closed_builds) & set(entry.verdict_keys)
        _need(subject.builds and subject.builds <= proven, "it is not proven in every build that has it")
        _need(len(proven) > 1 or target_builds == 1, "it is proven in a single build only")
        text = self._source(name, entry)  # legacy entries are accepted only through a valid pin
        if known and known.steer_checked and known.unit == subject.unit:
            return known
        features = subject.features()
        return IdiomEntry(
            name, subject.unit, entry.source_sha256, dict(entry.verdict_keys), pin.header_wave_id,
            features, _recipe(entry, subject, features, text), steer_checked=True,
        )  # fmt: skip

    def text_of(self, name: str) -> str:
        """The source of a match that was verified with the present headers, or NoExample."""
        entry, pin = self.ledger.get(name), self.content.pins.get(name)
        _need(pin and pin.header_wave_id == self.header_wave_id, "it was verified with other headers")
        _need(entry and _keys_digest(entry) == pin.keys_sha256, "its verdict was replaced since")
        _need(not entry.header_wave_id or entry.header_wave_id == self.header_wave_id, "other headers")
        return self._source(name, entry)

    def nearest(self, function: str, unit: str, wanted: Features) -> Iterator[tuple[str, str]]:
        """The names and sources of matches in other units, those that share the most first. One
        that shares neither a type nor a callee is none."""
        keys = [("types", key) for key in wanted.types] + [("callees", key) for key in wanted.callees]
        entries, ranked = self.content.entries, {}
        for name in {name for key in keys for name in self._holders.get(key, ())} - {function}:
            if entries[name].unit != unit:
                ranked[name] = wanted.overlap(entries[name].features)
        for name in sorted(ranked, key=lambda name: (-ranked[name], name))[:MAX_CHECKED]:
            with suppress(NoExample):
                yield name, self.text_of(name)

    def recipes(self, compiler: str, tags: tuple[str, ...], diff_shape: str | None = None) -> Iterator[Recipe]:
        """The rewrites that closed functions of this compiler with such code."""
        for name, entry in self.content.entries.items():
            found = entry.recipe
            if found is None or found.compiler != compiler or diff_shape not in (None, found.diff_shape):
                continue
            if set(tags) & set(found.pattern_tag.split("+")):
                with suppress(NoExample):
                    if found.after in squeeze(self.text_of(name)):
                        yield found


def _recipe(entry: LedgerEntry, subject: Subject, features: Features, text: str) -> Recipe | None:
    """What 6D changed in the starter, if that is one small place."""
    is_6d = entry.outcome == "MATCHED_6D" and entry.closed_by and features.tags
    if not is_6d or subject.starter is None or not subject.starter.is_file():
        return None
    old = subject.starter.read_text(encoding="utf-8", errors="replace").splitlines()
    new = text.splitlines()
    changed = [c for c in SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if c[0] != "equal"]
    if len(changed) != 1:
        return None
    _, a, b, c, d = changed[0]
    before, after = squeeze("\n".join(old[a:b])), squeeze("\n".join(new[c:d]))
    if not (before and after) or max(len(before.encode()), len(after.encode())) > MAX_SNIPPET_BYTES:
        return None
    return Recipe(subject.compiler, entry.closed_by, "+".join(features.tags), before, after)
