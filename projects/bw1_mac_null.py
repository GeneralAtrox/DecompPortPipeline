"""Repo-less BW1 Mac `null`-vs-`inlined` gate, and the rules it shares with `bw1_mac_usage.py`.

Sandman's rule for `// BW1W... BW1M...` annotations:
  - `<8-hex-addr>`: a standalone symbol exists in the Mac binary.
  - `inlined`: a function with no body of its own on Mac, whose callers there contain it.
  - `null`: the item is not in that Mac build at all.

Whether Mac's linker dropped an unused function can't be told from the changed files alone. So a `ban` is only
what they prove by themselves; the rest is a `review`, which `bw1_mac_crosscheck.py` settles with the whole tree.
"""
from __future__ import annotations

import ast
import operator
import re
from collections.abc import Iterable, Iterator, Mapping, Set
from functools import cache
from pathlib import PurePosixPath

from modes.lint_text import Finding, comments, joined, line_of
from projects.bw1_layout import MAC_BUILDS, WINDOWS_BUILDS
from projects.bw1_mac_data_use import is_data_use
from projects.bw1_mac_pe import DLL_BASE
from projects.bw1_mac_source import FUNCTION, Decl, Source, use_word
from projects.bw1_mac_types import plain

HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
_SLOT = re.compile(r"\b(BW1(?:W(?:\d{3}|CI)|M(?:\d{3}|CI119))):?\s+(0x[0-9a-fA-F]{1,8}|[0-9a-fA-F]{8}|null|inlined|purecall)\b")
_HEX = re.compile(r"(?:0x)?[0-9a-fA-F]{1,8}")
_INCLUDE_GUARD = re.compile(r"!\s*defined\s*\(?\s*\w*(?:_H_{0,2}|_HPP|_INCLUDED\w*)\s*\)?", re.IGNORECASE)
_NOT_A_TYPE = re.compile(r"\b(?:return|else|case|new|and|or|not|throw|do)$|&&$|\*\s*$|&$")
_CALL = re.compile(r"\s*(?:<[^<>;(){}]*>\s*)?\(")
_QUALIFIED = re.compile(r"(\w*)(?:<[^<>;(){}]*>)?\s*::\s*$")
_MEMBER_OF = re.compile(r"(\w*)\s*(?:\.|->)\s*$")
_TYPE_AT_END = re.compile(r"[\w>*&]$")
_PP = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
_INLINE_KW = re.compile(r"\b(?:inline|__inline|__forceinline)\b")
_WIN_MACROS = frozenset("_WIN32 WIN32 _WIN64 WIN64 _WINDOWS WINDOWS __WIN32__ __WINDOWS__ _MSC_VER USE_WINDOWS_MESSAGEBOX __RADWIN__ __RADNT__".split())
_MAC_MACROS = frozenset("__APPLE__ MACOS _MACOS TARGET_OS_MAC __MACOS__ __MWERKS__ __RADMAC__ __RADMACOSX__".split())
_VERSION_INDEX = {f"VERSION_{build}": i for i, build in enumerate(WINDOWS_BUILDS)}
_MAC_VERSIONS = frozenset(f"VERSION_{build}" for build in MAC_BUILDS)
_AST_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}
_DEFINED = re.compile(r"\bdefined\s*\(\s*([A-Za-z_]\w*)\s*\)|\bdefined\s+([A-Za-z_]\w*)")


def unit_stem(path: str) -> str:
    return path.replace("\\", "/").casefold().removeprefix("src/").rsplit(".", 1)[0]


def is_windows_only_path(
    path: str, windows: Set[str] = frozenset(), mac: Set[str] = frozenset(),
    names: Set[str] = frozenset(), sources: Iterable[Source] = (),
) -> bool:
    """Require a Windows TU and no Mac TU, class, function, data or import.
    Without checkout evidence a filename alone cannot exclude a declaration.
    """
    unit = unit_stem(path)
    if unit not in windows or unit in mac or unit.split("/")[-1] in names:
        return False
    for source in sources:
        for d in source.decls:
            if d.name.casefold() in names or any(scope.casefold() in names for scope in d.scope):
                return False
    return True


def _eval_pp(expr: str, version: int, *, windows: bool = False) -> bool | None:
    """Evaluate a guard for Mac lint or an actual Windows build. Unknown conditions stay open."""
    text = _DEFINED.sub(lambda m: m[1] or m[2], expr)
    text = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", text)
    text = re.sub(r"!(?!=)", " not ", text.replace("&&", " and ").replace("||", " or ")).strip()
    try:
        root = ast.parse(text, mode="eval").body
    except SyntaxError:
        return None

    def walk(node: ast.AST) -> bool | None:
        if isinstance(node, ast.BoolOp):
            vals = [walk(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return False if False in vals else (True if all(v is True for v in vals) else None)
            return True if True in vals else (False if all(v is False for v in vals) else None)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return None if (v := walk(node.operand)) is None else not v
        if windows and isinstance(node, ast.Constant) and isinstance(node.value, int):
            return bool(node.value)
        if isinstance(node, ast.Name):
            if node.id in _VERSION_INDEX:
                return version == _VERSION_INDEX[node.id]
            if windows:
                return False if node.id in _MAC_VERSIONS else None
            return False if node.id in _WIN_MACROS else (True if node.id in _MAC_MACROS else None)
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and (fn := _AST_OPS.get(type(node.ops[0]))):
            l, r = node.left, node.comparators[0]
            if isinstance(l, ast.Name) and l.id == "BUILD_VERSION" and isinstance(r, ast.Constant) and isinstance(r.value, int):
                return fn(version, r.value)
            if isinstance(r, ast.Name) and r.id == "BUILD_VERSION" and isinstance(l, ast.Constant) and isinstance(l.value, int):
                return fn(l.value, version)
            lv = l.value if isinstance(l, ast.Constant) and isinstance(l.value, int) else walk(l)
            rv = r.value if isinstance(r, ast.Constant) and isinstance(r.value, int) else walk(r)
            if lv is not None and rv is not None:
                return fn(int(lv), int(rv))
        return None

    return walk(root)


def _versions(mac_build: str) -> tuple[int, ...]:
    return (4,) if "CI" in mac_build else (0, 1)


def is_guarded_for(guards: tuple[str, ...], mac_build: str) -> bool:
    """Whether some `#if` around a line keeps it out of `mac_build`."""
    return any(all(_eval_pp(expr, v) is False for v in _versions(mac_build)) for expr in guards)


def is_compiled_for(guards: tuple[str, ...], mac_build: str) -> bool:
    """Whether every `#if` around a line is known to let it into `mac_build`."""
    return all(_INCLUDE_GUARD.fullmatch(expr.strip()) or all(_eval_pp(expr, v) is True for v in _versions(mac_build)) for expr in guards)


def guards_by_line(whole: str) -> tuple[list[tuple[str, ...]], set[int]]:
    """([the `#if` conditions around each line, from line 1], the lines of `#elif`, `#else` and `#endif`)"""
    lines = whole.split("\n")
    guards: list[tuple[str, ...]] = [()] * (len(lines) + 1)
    breaks, stack, around = set(), [], ()
    for num, raw in enumerate(lines, 1):
        guards[num] = around
        if "#" not in raw or not (m := _PP.match(raw)):
            continue
        kw, rest = m[1], re.sub(r"//[^\n]*|/\*.*?\*/", " ", m[2], flags=re.DOTALL).strip()
        if kw in ("ifdef", "ifndef"):
            head = rest.split()[0] if rest.split() else ""
            cond = ("" if kw == "ifdef" else "!") + f"defined({head})" if head else ""
            stack.append((cond, [cond]))
        elif kw == "if":
            stack.append((rest, [rest]))
        elif kw in ("elif", "else") and stack:
            breaks.add(num)
            _, prev = stack[-1]
            prior = " || ".join(f"({p})" for p in prev if p)
            active = f"!({prior}) && ({rest})" if (kw == "elif" and prior) else (rest if kw == "elif" else (f"!({prior})" if prior else ""))
            stack[-1] = (active, [*prev, rest] if kw == "elif" else prev)
        elif kw == "endif" and stack:
            breaks.add(num)
            stack.pop()
        around = tuple(active for active, _ in stack)
    return guards, breaks


def line_guards(source: Source) -> tuple[list[tuple[str, ...]], set[int]]:
    if source.guards is None:
        source.guards = guards_by_line(source.whole)
    return source.guards


def slots(line: str) -> list[tuple[str, str]]:
    """[(build, address or word)] of an address comment."""
    return _SLOT.findall(line)


@cache
def is_header(path: str) -> bool:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower() in HEADERS


def is_out_of_class(d: Decl) -> bool:
    """Whether d is written `Class::Name(...)`."""
    found = FUNCTION.search(d.head)
    return bool(found) and "::" in found["name"]


def is_inline_decl(d: Decl, waddr: str = "") -> bool:
    """Whether a declaration by itself says that callers may contain the function."""
    return (
        waddr == "inlined" or bool(_INLINE_KW.search(d.head)) or d.template or bool(d.tparams)
        or d.body is not None and (is_header(d.path) or bool(d.scope) and not is_out_of_class(d))
    )


def is_pure_virtual_decl(d: Decl, waddr: str = "") -> bool:
    return d.kind == "function" and d.body is None and (waddr == "purecall" or bool(re.search(r"=\s*0\s*$", d.head)))


def _scope(d: Decl) -> tuple[str, ...]:
    return plain(d.scope)


class Corpus:
    """Some files of the project, and who declares and calls a function in them."""

    whole = False  # whether these are all files, so that a name declared once is that one function's

    def __init__(self, sources: Iterable[Source] = ()):
        self.sources = tuple(sources)

    def having(self, word: str) -> Iterable[Source]:
        """The files that contain a word."""
        return [s for s in self.sources if any(word in line for line in s.lines)]

    def named(self, d: Decl) -> list[tuple[Source, Decl]]:
        """Every declaration of d's name, in any class."""
        word = use_word(d)
        return [(s, o) for s in self.having(word) for o in s.declared.get(d.name, ())] if word else []

    def siblings(self, d: Decl) -> list[tuple[Source, Decl]]:
        """Every declaration of d's name in d's own class, d too."""
        return [(s, o) for s, o in self.named(d) if _scope(o) == _scope(d)]

    def is_used(self, d: Decl) -> bool:
        """Whether anything but a declaration spells d's name. Another class's method of that name counts too."""
        word = use_word(d)
        return word is None or any(True for s in self.having(word) for _ in s.uses(d))

    def is_mac_live(self, source: Source, d: Decl, mac_build: str) -> bool:
        """Whether d, or its declaration elsewhere, has an address of its own in `mac_build`."""

        def words(where: Source, one: Decl) -> list[str]:
            return [v for n in one.comments for build, v in slots(where.lines[n - 1]) if build == mac_build]

        if not (found := words(source, d)):
            others = [(s, o) for s, o in self.siblings(d) if o is not d and o.comments]
            same = [(s, o) for s, o in others if (o.params, o.const) == (d.params, d.const)] or others
            found = words(*same[0]) if len(same) == 1 else []
        return any(map(_HEX.fullmatch, found))

    def live_caller(self, d: Decl, mac_build: str) -> str:
        """`Caller() (file:line)` that has a body on Mac and calls d there without an open `#if`, or ''.

        Only what has to be d: the one overload of its name, called by its class or on an object of it."""
        if use_word(d) != d.name:
            return ""  # a constructor, a destructor or an operator: its calls do not name it
        named = [(s, o) for s, o in self.named(d) if o.kind == "function"]
        ours = [o for _, o in named if _scope(o) == _scope(d)]
        inside = [o for o in ours if not is_out_of_class(o)] or ours
        if len({(tuple(o.params or ()), o.const) for o in inside}) > 1 or sum(bool(o.comments) for o in ours) > 1:
            return ""  # overloads, or two address comments that may contradict each other
        sole = self.whole and len(ours) == len(named)
        scopes = {_scope(o) for _, o in named}
        for source in self.having(d.name):
            for at in source.uses(d):
                caller = source.enclosing(at)
                if caller is None or (caller.name, _scope(caller)) == (d.name, _scope(d)) or not self._calls(source, at, d, caller, sole, scopes):
                    continue
                if live := self._on_mac(source, at, caller, mac_build):
                    return live
        return ""

    def live_user(self, d: Decl, mac_build: str) -> str:
        """`Function() (file:line)` that has a body on Mac and uses the data d there without an open `#if`, or ''."""
        if d.kind != "data" or use_word(d) != d.name:
            return ""
        named = self.named(d)
        scopes = {_scope(d), *(_scope(o) for _, o in named)}
        for source in self.having(d.name):
            if not self._sees(source, d, named):
                continue
            for at in source.uses(d):
                caller = source.enclosing(at)
                if caller and is_data_use(source, at, caller, d.name, _scope(d), _scope(caller), scopes, source.path == d.path) and (
                        live := self._on_mac(source, at, caller, mac_build)):
                    return live
        return ""

    def _on_mac(self, source: Source, at: int, caller: Decl, mac_build: str) -> str:
        """The function around an offset, if it has a body in `mac_build` that has the line of the offset; or ''."""
        line = source.line_of(at)
        live = is_compiled_for(line_guards(source)[0][line], mac_build) and self.is_mac_live(source, caller, mac_build)
        return f"{caller} ({source.path}:{line})" if live else ""

    @staticmethod
    def _sees(source: Source, d: Decl, named: list[tuple[Source, Decl]]) -> bool:
        """Whether a file can mean the data d by its name, and not one of another file or of its own."""
        if d.scope or source.path == d.path:
            return True
        others = [(s, o) for s, o in named if o is not d and not o.scope and (s is source or is_header(s.path))]
        if any(re.search(r"\bstatic\b", o.head) for _, o in others):
            return False
        return is_header(d.path) or not re.search(r"\bstatic\b", d.head) and any(re.search(r"\bextern\b", o.head) for _, o in others)

    @staticmethod
    def _calls(source: Source, at: int, d: Decl, caller: Decl, sole: bool, scopes: set[tuple[str, ...]]) -> bool:
        if not source.text.startswith(d.name, at) or not _CALL.match(source.text, at + len(d.name)):
            return False
        before = source.text[max(0, at - 200):at]
        own = _scope(d)[-1] if d.scope else ""
        ends = before.rstrip()
        if ends.endswith("::"):
            return _QUALIFIED.search(before)[1] == own
        if ends.endswith((".", "->")):
            found = _MEMBER_OF.search(before)
            if not own or found[1] == "this":
                return bool(own) and _scope(caller) == _scope(d)
            typed = found[1] and re.search(rf"\b{own}\b[\s*&]*(?:const\b\s*)?\b{found[1]}\b", caller.head + caller.body)
            return sole or bool(typed)
        if (ends != before or ends.endswith(("*", "&"))) and _TYPE_AT_END.search(ends) and not _NOT_A_TYPE.search(ends):
            return False  # a declaration: `Foo name(...)`
        if own or _scope(caller) in scopes:  # in a class with a method of that name, the method is meant
            return _scope(caller) == _scope(d)
        return sole or d.path == source.path


def _annotations(source: Source, whole: str) -> Iterator[tuple[int, dict[str, str], dict[str, str], Decl | None]]:
    """(line, Windows slots, Mac slots, declaration) of each address comment with a Mac slot."""
    attached = {line: d for d in source.decls for line in d.comments}
    breaks = line_guards(source)[1]
    for offset, comment in comments(whole):
        found = slots(comment) if comment.startswith("//") else []
        mac = {build: value for build, value in found if build.startswith("BW1M")}
        if not mac:
            continue
        line = line_of(whole, offset)
        d = attached.get(line) or min((one for one in source.decls if one.start > line), key=lambda one: one.start, default=None)
        if d and (any(line < one < d.start for one in breaks) or line not in d.comments and source.text[
                source.starts[line]:source.starts[d.start - 1]].strip()):
            d = None
        yield line, {build: value for build, value in found if build.startswith("BW1W")}, mac, d


def _null(source: Source, line: int, win: dict[str, str], build: str, d: Decl | None, corpus: Corpus) -> Iterator[Finding]:
    pure = "purecall" in win.values()
    if d and is_pure_virtual_decl(d, "purecall" if pure else ""):
        return
    if d and pure and d.body is not None:
        yield Finding("inline_marked_null", line, f"{build} null on {d}: `purecall`, but it has a body")
        return
    inline = "inlined" in win.values() or d is not None and d.kind == "function" and is_inline_decl(d)
    rule = "inline_marked_null" if inline else "unjustified_null"
    in_dll = any(_HEX.fullmatch(value) and int(value, 16) >= DLL_BASE for value in win.values())  # Mac has no copy of most of them
    if d and d.kind == "function" and not in_dll and (caller := corpus.live_caller(d, build)):
        yield Finding(rule, line, f"{build} null on {d}, but {caller} has a Mac address and calls it: use `inlined` or a Mac address",
                      "ban" if inline else "review")  # as R6a and R7c of `bw1_mac_usage.py`
    elif d and not in_dll and (user := corpus.live_user(d, build)):
        yield Finding("unjustified_null", line, f"{build} null on data {d}, but {user} has a Mac address and uses it: "
                      f"check what {user} reads on Mac", "review")  # a constant may be folded into the code
    elif inline:
        yield Finding(rule, line, f"{build} null on {d or 'an inline declaration'}: `inlined` if anything on Mac calls it", "review")
    else:
        yield Finding(rule, line, f"{build} null without a Windows-only or post-Mac guard: right only if Mac's linker dropped it", "review")


def _inlined(source: Source, line: int, build: str, d: Decl, corpus: Corpus, alone: bool) -> Iterator[Finding]:
    if d.kind != "function":
        return
    headers = [o for s, o in corpus.named(d) if is_header(s.path) and not o.scope]
    if not is_header(source.path) and not d.scope and not headers:
        if use_word(d) and not any(True for _ in source.uses(d)):
            sure = bool(re.search(r"\bstatic\b", d.head))  # else a file that is not here may declare and call it
            yield Finding("inlined_without_use", line, f"{build} inlined on {d}, which its own file never uses"
                          + ("" if sure else ": `null`, unless a file outside the change does"), "ban" if sure else "review")
    elif not alone and not corpus.is_used(d):
        yield Finding("inlined_without_use", line, f"{build} inlined on {d} has no call or reference site in the wave", "review")


def _judge(source: Source, whole: str, corpus: Corpus, added: set[int] | None = None, alone: bool = False) -> tuple[Finding, ...]:
    found: list[Finding] = []
    for line, win, mac, d in _annotations(source, whole):
        if added is not None and line not in added and (d is None or d.start not in added):
            continue
        for build, value in mac.items():
            excluded = is_guarded_for(line_guards(source)[0][line], build)
            if d is None and value in ("null", "inlined"):
                found.append(Finding("unparsed_annotation", line, f"{build} {value} has no readable declaration"))
            elif value == "null" and not excluded:
                found += _null(source, line, win, build, d, corpus)
            elif value == "inlined" and d and d.kind == "data":
                found.append(Finding("data_marked_inlined", line, f"{build} inlined on {d}: data has an address or is `null`"))
            elif value == "inlined" and d and (excluded or is_pure_virtual_decl(d, "purecall" if "purecall" in win.values() else "")):
                found.append(Finding("inlined_on_excluded", line, f"{build} inlined on {d}, which is not compiled there: use `null`"))
            elif value == "inlined" and d:
                found += _inlined(source, line, build, d, corpus, alone)
    return tuple(dict.fromkeys(sorted(found, key=lambda one: (one.line, one.rule, one.text))))


def _read(path: str, text: str) -> tuple[Source, str]:
    whole = re.sub(r"\b(BW1[WM]\w+):", r"\1 ", joined(text))
    return Source(path, whole), whole


def lint_bw1_mac_null(text: str, path: str = "work.cpp") -> tuple[Finding, ...]:
    """What one file shows by itself. Another file may use the rest, so only a `static` can be refused as unused."""
    source, whole = _read(path, text)
    return _judge(source, whole, Corpus([source]), alone=True)


def check_wave_mac_annotations(
    changed_files: Mapping[str, str], added_lines_by_file: Mapping[str, set[int]] | None = None,
) -> dict[str, tuple[Finding, ...]]:
    """What the changed files of a wave show together. With `added_lines_by_file`, only for the lines it names."""
    read = {path: _read(path, text) for path, text in changed_files.items()}
    corpus = Corpus(source for source, _ in read.values())
    return {
        path: _judge(source, whole, corpus, None if added_lines_by_file is None else added_lines_by_file.get(path))
        for path, (source, whole) in read.items()
    }
