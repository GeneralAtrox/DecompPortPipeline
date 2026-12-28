"""What `dp.py prepare` takes from the headers: which ones to read, frozen ones first, the lean header
of a function's class, and the inline functions and macros that its source may have used."""
from __future__ import annotations

import hashlib
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from arch.base import InsnView
from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from core.headers.free_declarations import (
    TextCache, capped, declarations_of, expanded_specifiers, named_types, specifiers_among,
)  # fmt: skip
from core.headers.index import HeaderTree
from core.headers.members import KEYWORDS, type_refs
from core.headers.parse import UNREAD, Decl, Macro, declarator_names
from core.headers.snapshot import load_snapshot, snapshot_root, verify_snapshot_intact
from core.headers.sources import HeaderSources
from core.wave.idiom_index import Features
from core.headers.lean_select import UnitNotFound, project_classes
from core.onboard.onboard import Workspace
from core.onboard.headers import current_wave, header_roots
from core.onboard.prepare_inputs import scope_of
from matching.dossier import MAX_HINT_BYTES, InlineFunction, inline_functions, inline_hint, macro_hint
from matching.starter.starter import codewarrior_parameters, pretty_name
from matching.starter.signature import is_operator, name_pattern

MAX_TYPE_LINES = 60
MAX_OWN_INLINE_BYTES = 900  # of the bodies that follow a lean header
MAX_OWN_BODY_BYTES = 400  # of one of them, which is one line
MAX_OWN_HINT_BYTES = 240  # what a dossier keeps free for hints holds one of these
MAX_HINTS = 10
MAX_NAMES_BYTES = 200  # of one line that only names inline functions
MAX_NAMED_TYPES = 2
MAX_UNCUT_LINES, MAX_UNCUT_BYTES = 8000, 512 * 1024  # of one class with what it needs
_HUB_FILES, _HUBS = 20, 3  # a type that so many headers name is used everywhere
_ASIDE = ("//", "#i")  # comments and includes say nothing about the class
_WAVE_ID = re.compile(r"[A-Za-z0-9][\w.-]*")
_WORD = re.compile(r"[A-Za-z_]\w*")
_MSVC_TYPE = re.compile(r"(?:[UVT]|W4)([A-Za-z_]\w*)@")
_X86_PLACE = re.compile(r"\[(?!esp|ebp|rsp|rbp)[a-z]\w+(?: \+ [a-z]\w+(?:\*\d)?)?(?: \+ (0x[0-9a-f]+|\d+))?\]")
_RISC_PLACE = re.compile(r"(?<![\w-])(0x[0-9a-f]+|\d+)\((?!r1\)|r2\)|r13\)|\$sp|\$gp)")
# `float X, Y; /* 0x4 */`, or `/* 0x04 */ f32 X, Y;` as other projects have it
_FIELD_AFTER = re.compile(r"([^;{}/\n]+);[ \t]*(?:/\*|//)[ \t]*0x([0-9a-fA-F]+)")
_FIELD_BEFORE = re.compile(r"/\*[ \t]*(?:0x)?([0-9a-fA-F]+)[ \t]*\*/[ \t]*([^;{}/\n]+);")
_USED = re.compile(r"([A-Za-z_]\w*)(?:\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])?")
_COMPARISON = re.compile(r"(?<![<>=!-])(?:[<>]=?|[=!]=)(?![<>=])")
_ALLOCATION = frozenset({"new", "delete", "new[]", "delete[]"})  # every program calls them everywhere


@dataclass(frozen=True)
class Evidence:
    """What a function's name and code say of its source. `words` are the functions that it calls and
    those that an instruction such as `fsin` stands for, `offsets` the places it reads and writes."""

    features: Features = Features()
    offsets: frozenset[int] = frozenset()
    words: frozenset[str] = frozenset()
    comparisons: int = 0


def types_in(symbol: str) -> list[str]:
    """The class of a function, and the types that its mangled name has as parameters."""
    if symbol.startswith("?"):
        found = _MSVC_TYPE.findall(symbol.partition("@@")[2][1:])
    else:
        found = _WORD.findall(" ".join(codewarrior_parameters(symbol) or ()))
    own = scope_of(symbol).rpartition("::")[2]
    return [name for name in dict.fromkeys([own, *found]) if name and name not in KEYWORDS]


def evidence_of(symbol: str, callees: Sequence[str], rows: Sequence[InsnView], va: int = 0) -> Evidence:
    """`callees` are symbols, `rows` the function's instructions, the first of which is at `va`."""
    called = [re.sub(r"\boperator\b\s*", "", pretty_name(name)) for name in dict.fromkeys(callees)]
    types = dict.fromkeys(name for one in (symbol, *callees) for name in types_in(one))
    offsets, tags = set(), set()
    for row in rows:
        name, places = row.mnemonic, row.op_str
        for found in (*_X86_PLACE.finditer(places), *_RISC_PLACE.finditer(places)):
            offsets.add(int(found[1] or "0", 0))
        jump = re.search(r"(0x[0-9a-f]+)$", places) if name[0] in "jb" and name not in ("bl", "bt") else None
        if jump and va <= int(jump[1], 16) <= va + row.offset:
            tags.add("loop")
        if name == "bctr" or name == "jmp" and "*4" in places:
            tags.add("switch")
        if name == "bctrl" or name == "call" and _X86_PLACE.search(places):
            tags.add("virtual-call")
        if name.startswith(("f", "lfs", "lfd", "stfs", "stfd")):
            tags.add("float")
        if name.startswith("rep"):
            tags.add("block-copy")
    words = {name.rpartition("::")[2] for name in called}
    words |= {row.mnemonic[1:] for row in rows if row.mnemonic in ("fsin", "fcos", "fsqrt", "fabs")}
    return Evidence(
        Features(tuple(types), tuple(n for n in called if n not in _ALLOCATION), tuple(sorted(tags))),
        frozenset(offsets), frozenset(words),
        sum(row.mnemonic.startswith(("cmp", "fcom", "fucom", "fcmp", "comis", "ucomis")) for row in rows),
    )  # fmt: skip


@dataclass(frozen=True)
class _Class:
    """`fields` have the name of each field and its offset, `held` the type by the first offset."""

    decl: Decl
    fields: dict[str, int]
    held: tuple[tuple[int, str], ...]
    inlines: tuple[InlineFunction, ...]

    def nearness(self, body: str, seen: Evidence, shift: int = 0) -> float:
        """How much of what the text does stands in the code: it calls the same, and touches the same
        places, of an object that is `shift` bytes into the one that the code has."""
        places = {self.fields[name] + 4 * int(index or "0", 0)
                  for name, index in _USED.findall(body) if name in self.fields}  # fmt: skip
        hits = sum(place + shift in seen.offsets for place in places)
        return 2 * len(seen.words & set(_WORD.findall(body))) + hits * hits / max(len(places), 1)


def _calls_of(kind: str, inlines: Sequence[InlineFunction]) -> list[str]:
    """How the inline functions of a type are called, without its constructors and operators."""
    calls = []
    for one in inlines:
        head, _, rest = one.signature.partition("(")
        name = head.rpartition("::")[2]
        if name.isidentifier() and name != kind:
            calls.append(f"{name}({', '.join(declarator_names(rest.rpartition(')')[0]))})")
    return calls


def _names_line(kind: str, calls: Sequence[str]) -> str:
    line = start = f"// also in {kind}: "
    for call in dict.fromkeys(calls):
        if len(line) + len(call) + 2 > MAX_NAMES_BYTES:
            break
        line += f"{call}, "
    return line.rstrip(", ") if line != start else ""


def _header_id(sources: HeaderSources) -> str:
    digest = hashlib.sha256()
    for name, text in sorted((sources.relative(path), text) for path, text in sources.texts.items()):
        digest.update(f"{name}\0{hashlib.sha256(text.encode('utf-8')).hexdigest()}\n".encode())
    return digest.hexdigest()


def live_header_id(workspace: Workspace) -> str:
    """`Types.header_id` of the project's own headers as they are now, whatever wave is frozen."""
    try:
        roots = header_roots(workspace)
    except SchemaError:  # `type_roots` warns of it
        return ""
    return _header_id(HeaderSources(roots)) if roots else ""


class Types:
    """The lean header of a function's class, as lines for its dossier."""

    def __init__(self, roots: Sequence[Path], defines: dict[str, str]) -> None:
        self._tree = HeaderTree(HeaderSources(roots), defines) if roots else None
        self._known: dict[str, tuple[str, ...]] = {}
        self._uncut = TextCache()
        self._classes: dict[int, _Class] = {}
        self._inlines: dict[str, list[InlineFunction]] = {}

    @cached_property
    def header_id(self) -> str:
        """Stands for the text of all headers, wherever they lie; empty without any."""
        return _header_id(self._tree.sources) if self._tree else ""

    def of(self, name: str) -> tuple[str, ...]:
        """A lean header has no bodies, and a long one is cut. So the class's own inline functions
        follow with theirs, wherever in the class they stand."""
        return self._lines(scope_of(name))

    def header_of(self, name: str) -> tuple[str, ...]:
        """The same header as long as it is, or the declarations of a function without a class. That is
        no text for a dossier: a starter's prototype is looked for in it."""
        if self._tree is None:
            return ()
        if scope := scope_of(name):
            return known if (known := self._uncut.get(scope)) is not None else self._class_text(scope)
        own = pretty_name(name)
        key = f"{own}()"  # a class may have the same name
        if (known := self._uncut.get(key)) is None:
            known = self._uncut.put(key, capped(self._declarations(own)))
        return known

    def _class_text(self, scope: str) -> tuple[str, ...]:
        def fits(lines: list[str]) -> bool:
            return len(lines) <= MAX_UNCUT_LINES and sum(
                len(line.encode("utf-8")) + 1 for line in lines
            ) <= MAX_UNCUT_BYTES

        try:
            lines = project_classes(self._tree, [scope]).text.splitlines()
        except (UnitNotFound, ValueError):
            lines = []
        if not fits(lines):  # then the class alone
            decl = self._tree.find_type(scope.rpartition("::")[2])
            lines = decl.source.replace(UNREAD, " ").splitlines() if decl else []
            if not fits(lines):
                lines = []
        return self._uncut.put(scope, tuple(lines))

    def _declarations(self, own: str) -> list[str]:
        """What declares a function without a class, and the plain types by which overloads differ."""
        word, named, found = "operator" if is_operator(own) else own, re.compile(name_pattern(own)), []
        for path, words in self._tree.sources.words.items():
            if word in words and named.search(code := self._tree.files[path].code):
                macros = {name: macro.body for name, macro in self._tree.files[path].macros.items() if macro.params is None}
                code = expanded_specifiers(code.replace(UNREAD, " "), {**self._specifiers, **specifiers_among(macros)})
                found += capped(declarations_of(code, named))
        found = list(dict.fromkeys(found))
        return [*named_types(self._tree.find_type, found), *found] if len(found) > 1 else found

    @cached_property
    def _specifiers(self) -> dict[str, str]:
        """The macros for words such as `__declspec(dllimport)` that all headers agree about."""
        bodies = {name: {macro.body for _, macro in places} for name, places in self._tree.macros.items()
                  if all(macro.params is None for _, macro in places)}  # fmt: skip
        return specifiers_among({name: found.pop() for name, found in bodies.items() if len(found) == 1})

    def _lines(self, scope: str) -> tuple[str, ...]:
        if self._tree is None or not scope:
            return ()
        if scope not in self._known:
            lines = [x for x in self._class_text(scope) if x.strip() and x.lstrip()[:2] not in _ASIDE]
            if len(lines) > MAX_TYPE_LINES:
                lines = [*lines[:MAX_TYPE_LINES], f"… {len(lines) - MAX_TYPE_LINES} more lines"]
            self._known[scope] = (*lines, *self._own_inlines(scope))
        return self._known[scope]

    def _own_inlines(self, scope: str) -> list[str]:
        found, room = [], MAX_OWN_INLINE_BYTES
        for decl in self._with_bases(scope.rpartition("::")[2])[:1]:
            for one in self._class(decl).inlines:
                line = inline_hint(one, MAX_OWN_BODY_BYTES)
                if one.body and len(line.encode("utf-8")) < room:
                    found.append(line)
                    room -= len(line.encode("utf-8")) + 1
        return found

    # --- inline functions and macros ----------------------------------------------------------

    def hints(self, seen: Evidence) -> tuple[str, ...]:
        """The inline functions of the types that a function works with, and the macros, the ones that
        its code speaks for first. The best macro stands second, and then the names of what else each
        type has: often nothing in the code tells which of them it was. An inline function of the
        class itself comes before all others if anything in the code speaks for it."""
        if self._tree is None:
            return ()
        inlines, macros, names, classes = [], [], [], list(self._classes_of(seen))
        scope = next(iter(seen.features.types), "")
        own, shown_of_own = self._with_bases(scope), "\n".join(self._lines(scope))
        mine: list[str] = []
        for rank, (shift, one) in enumerate(classes):
            near = [(-one.nearness(inline.body, seen, shift), rank, inline) for inline in one.inlines]
            near = sorted((n for n in near if not self._is_called(n[2], seen)), key=lambda n: n[0])
            size = MAX_OWN_HINT_BYTES if one.decl in own[:1] else MAX_HINT_BYTES
            inlines += [(value, rank, inline_hint(inline, size)) for value, rank, inline in near]
            if one.decl in own[:1]:
                mine = [inline_hint(inline, size) for value, _, inline in near if value < 0]
            calls = _calls_of(one.decl.name, [inline for *_, inline in near])
            if one.decl in own:  # what is left of the lean header names the others
                calls = [call for call in calls if f"{call.partition('(')[0]}(" not in shown_of_own]
            if calls:
                names.append((near[0][0], rank, _names_line(one.decl.name, calls)))
        for macro, file in self._macros:
            if value := self._macro_value(macro, file, seen, classes):
                call = f"{macro.name}({', '.join(macro.params)})"
                macros.append((-value, call, macro_hint(call, macro.body)))
        best = [text for *_, text in sorted(inlines, key=lambda one: one[:2])]
        shown = [text for *_, text in sorted(macros)]
        named = [text for *_, text in sorted(names)][:MAX_NAMED_TYPES]
        named.insert(1, _names_line("macros", [call for _, call, _ in sorted(macros)[1:]]))
        found = [*mine[:1], *best[:1], *shown[:1], *named, *best[1:4], *shown[1:3], *best[4:]]
        return tuple(dict.fromkeys(filter(None, found)))[:MAX_HINTS]

    @staticmethod
    def _is_called(inline: InlineFunction, seen: Evidence) -> bool:
        """The compiler did not inline it here, so the starter has it already."""
        name = inline.signature.partition("(")[0].split()[-1].lstrip("*&")
        return name in seen.features.callees

    def _classes_of(self, seen: Evidence) -> Iterator[tuple[int, _Class]]:
        """The function's class with its bases, the types of the fields it touches, each with its
        place in the object, and the other types that its name and its callees' names have."""
        own, *others = seen.features.types or ("",)
        done: set[int] = set()
        found = [(0, decl) for decl in self._with_bases(own)]
        fields = sorted({place for _, decl in found for place in self._class(decl).held})
        starts = [offset for offset, _ in fields]
        for offset in sorted(seen.offsets) if fields else ():
            place, kind = fields[max(bisect_right(starts, offset) - 1, 0)]
            found += [(place, decl) for decl in self._with_bases(kind)]
        found += [(0, decl) for name in others for decl in self._with_bases(name)]
        found += [(0, decl) for decl in self._hubs if "float" in seen.features.tags]
        for shift, decl in found:
            if id(decl) not in done:
                done.add(id(decl))
                yield shift, self._class(decl)

    @cached_property
    def _hubs(self) -> list[Decl]:
        """The types made of floats, such as vectors, that the headers name the most. A function may
        hold one that nothing in its name or its calls tells of."""
        files = Counter(word for words in self._tree.sources.words.values() for word in words)
        found = []
        for name in sorted(self._tree.types, key=lambda name: (-files[name], name)):
            if files[name] < _HUB_FILES or len(found) == _HUBS:
                break
            decl = self._tree.find_type(name)
            if decl.kind == "type" and re.match(r"[\s{]*(?:(?:union|struct)[\s{]*)*float\b", decl.inner):
                found += [decl] if self._class(decl).inlines else []
        return found

    def _with_bases(self, name: str) -> list[Decl]:
        decl = self._tree.find_type(name) if name else None
        decl = decl and self._tree.class_behind(decl)
        if decl is None or decl.kind != "type":
            return []
        found = [decl]
        for one in found:
            found += [base for base in self._tree.bases(one) if base.kind == "type" and base not in found]
        return found

    def _class(self, decl: Decl) -> _Class:
        if id(decl) not in self._classes:
            raw = self._tree.sources.texts[Path(decl.file)][slice(*decl.body)]
            lines = [(text, int(at, 16)) for text, at in _FIELD_AFTER.findall(raw)]
            lines = lines or [(text, int(at, 16)) for at, text in _FIELD_BEFORE.findall(raw)]
            fields, held = {}, []
            for text, offset in lines:
                if "(" not in text and (refs := type_refs(text.strip())):
                    held += [(offset, refs[0].name)] if refs[0].is_whole else []
                for index, name in enumerate(declarator_names(text)):  # several are numbers, of 4 bytes
                    fields.setdefault(name, offset + 4 * index)
            inlines = tuple(one for one in self._inlines_in(decl.file) if one.scope == decl.name)
            self._classes[id(decl)] = _Class(decl, fields, tuple(held), inlines)
        return self._classes[id(decl)]

    def _inlines_in(self, file: str) -> list[InlineFunction]:
        if file not in self._inlines:
            self._inlines[file] = list(inline_functions(self._tree.files[Path(file)].code))
        return self._inlines[file]

    @cached_property
    def _macros(self) -> list[tuple[Macro, str]]:
        """The macros with parameters, each once."""
        found = {name: places[0] for name, places in self._tree.macros.items() if name[0] != "_"}
        return [(macro, str(path)) for path, macro in found.values() if macro.params and macro.body]

    @staticmethod
    def _macro_value(macro: Macro, file: str, seen: Evidence, classes: list[tuple[int, _Class]]) -> float:
        """0 for a macro that nothing in the code speaks for. One that only compares its parameters,
        such as `CLAMP`, is likely where the code compares as often."""
        words = set(_WORD.findall(macro.body))
        if words <= {*macro.params, *KEYWORDS}:
            asked = len(_COMPARISON.findall(macro.body))
            return 1 + asked / 4 if 0 < asked <= seen.comparisons else 0
        value = 3.0 * any(set(name.split("::")) <= words for name in seen.features.callees)
        value += 3.0 * bool(words & _ALLOCATION & seen.words)
        near = [one.nearness(macro.body, seen, shift) for shift, one in classes if one.decl.file == file]
        return value + max(near, default=0)


def frozen_wave(root: Path, wave_id: str) -> Path:
    """The folder of a wave that is asked for, which has to be intact."""
    require(bool(_WAVE_ID.fullmatch(wave_id)), f"wave {wave_id!r} is no plain name")
    folder = assert_clean_room_path(snapshot_root(root) / wave_id)
    problems = verify_snapshot_intact(folder).problems
    require(not problems, f"wave {wave_id}: {'; '.join(problems[:3])}")
    return folder


def type_roots(
    workspace: Workspace, wave_id: str | None, warnings: list[str]
) -> tuple[list[Path], str | None]:
    """The folders to read types from, and the wave they are frozen in. A wave that is asked for
    has to be intact. Without one the last frozen wave is taken, else the project's own headers."""
    if wave_id is not None:
        folder = frozen_wave(workspace.root, wave_id)
    else:
        folder, known = current_wave(workspace)
        if folder is None:
            if known:
                warnings.append("the wave that headers.json names is damaged; read the live headers")
            try:
                return header_roots(workspace), None
            except SchemaError as error:  # types are an extra; a clean-room refusal still raises
                warnings.append(f"no types: {error}")
                return [], None
    snapshot = load_snapshot(folder)
    return snapshot.project_folders(folder), snapshot.wave_id
