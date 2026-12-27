"""The declarations, bodies and address comments of one C++ file, by a scanner that needs no compiler."""
from __future__ import annotations

import bisect
import re
from functools import cached_property, lru_cache
from itertools import accumulate
from typing import NamedTuple

from projects.bw1_mac_declarators import after_macros, brackets, commas, declarators
from projects.bw1_mac_statement import (  # noqa: F401 - FUNCTION is for this module's readers
    CLASS_HEAD,
    ENUM_CLASS,
    FUNCTION,
    PP_ELSE,
    PP_END,
    PP_IF,
    blank,
    close_of,
    inline_bodies,
    mask,
    match_close,
    parse_decl,
    without_bodies,
)
from projects.bw1_mac_types import OPERATORS, base_name, split_args, split_scope

WORDS = ("inlined", "purecall", "null")
MAC_OF = {"BW1WCI": "BW1MCI119"}  # every other Windows version pairs with BW1M119
MAC_VERSIONS = ("BW1M119", "BW1MCI119")
_WIN = r"(?P<win>BW1W(?:\d{3}|CI)|win1\.\d+):?\s+(?P<waddr>\S+)"
COMMENT = re.compile(rf"^\s*//\s*{_WIN}(?P<rest>.*)$")
_SLOT = re.compile(rf"\b(?:{_WIN}|(?P<ver>BW1M(?:CI)?119):?\s+(?P<addr>[0-9a-fA-F]{{8}}|inlined|purecall|null)\b(?:\s*\((?P<mod>[^)]+)\))?)")
VERSION = re.compile(rf"\b(?:{'|'.join(MAC_VERSIONS)})\b")


class Slot(NamedTuple):
    """What an address comment says of one Mac version, and the Windows version and address that it belongs to.
    `word` is an address or one of WORDS; None where the version should be there, or is, but nothing can be read."""

    win: str
    waddr: str
    version: str
    word: str | None
    module: str | None = None


def mac_of(win):
    return MAC_OF.get(win, "BW1M119")


@lru_cache(maxsize=None)  # `git grep` shows them first, and then the files have them
def mac_slots(line):
    """The Mac slots of a line. Each belongs to the Windows version of its game, else to the first one of the line."""
    found = list(_SLOT.finditer(line))
    windows = [(m.start(), m["win"], m["waddr"].lower()) for m in found if m["win"]] or [(0, "", "")]
    slots = []
    for m in found:
        if m["ver"]:
            own = [one for one in windows if mac_of(one[1]) == m["ver"]] or windows[:1]
            _, win, waddr = next((one for one in reversed(own) if one[0] < m.start()), own[0])
            slots.append(Slot(win, waddr, m["ver"], m["addr"].lower(), m["mod"]))
    return tuple(slots)


def comment_slots(line):
    """The Mac slots of an address comment: first those of the version that its Windows version pairs with. What stands
    after a version that can't be read has a slot of its own, beside one of the same version that can be."""
    m, slots = COMMENT.match(line), list(mac_slots(line))
    want = mac_of(m["win"])
    if len(slots) == 1 == line.count("BW1M") and slots[0].version == want:
        return slots  # as nearly all are
    unread = VERSION.findall(_SLOT.sub(lambda one: " " if one["ver"] else one[0], line))
    for version in MAC_VERSIONS:
        if version in unread or version == want and not any(one.version == version for one in slots):
            slots.append(Slot(m["win"], m["waddr"].lower(), version, None))
    return sorted(slots, key=lambda one: one.version != want)


class Decl:
    """A declaration or definition. kind is function, data or other. `scope` is the `within` that the statement stands
    in, and after it what its own name is qualified with. `head` has blanks for the bodies of types that it defines, and for the
    other declarators of its statement."""

    __slots__ = ("path", "within", "start", "head_end", "end", "scope", "name", "params", "const", "kind", "body", "init", "head",
                 "comments", "virtual", "template", "fixed", "tparams", "c_linkage", "offset", "in_class", "anonymous", "local")

    def qualified(self):
        return "::".join((*self.scope, self.name))

    def __str__(self):
        plain = base_name(self.scope[-1]) if self.scope else ""
        name = {"__ct": plain, "__dt": "~" + plain}.get(self.name, self.name)
        if name.startswith("__"):
            name = next((f"operator {op}" if op[0].isalpha() else f"operator{op}" for op, mangled in OPERATORS.items() if mangled == self.name), name)
        params = "(" + ", ".join(self.params) + ")" if self.params is not None else ""
        return "::".join((*self.scope, name)) + params + (" const" if self.const else "")


def use_word(d):
    """The identifier that a use of d has to spell: its class for a constructor, None for an operator."""
    if d.name in ("__ct", "__dt"):
        return base_name(d.scope[-1]) if d.scope else None
    return d.name if IDENTIFIER.fullmatch(d.name) and not ("operator" in d.head and _OPERATOR.search(d.head)) else None


def word_offsets(text, word):
    """Where a whole word stands. `str.find` is many times faster than a pattern that starts with `\\b`."""
    at = text.find(word)
    while at >= 0:
        end = at + len(word)
        if not (at and (text[at - 1].isalnum() or text[at - 1] == "_")) and not (text[end:end + 1].isalnum() or text[end:end + 1] == "_"):
            yield at
        at = text.find(word, end)


BASE = re.compile(r"(?:\b(?:public|private|protected|virtual)\b\s*)*((?:::\s*)?[A-Za-z_][\w:]*)")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_NO_WORD = {code: " " for code in range(128) if not (chr(code).isalnum() or chr(code) == "_")}
_OPERATOR = re.compile(r"\boperator\b")
DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+\w+(?:\([^)]*\))?((?:\\\n|[^\n])*)", re.M)
_TEMPLATE = re.compile(r"\btemplate\s*<")


def template_params(head):
    """The parameter names of the `template <...>` headers in a statement head."""
    names = set()
    for m in _TEMPLATE.finditer(head) if "template" in head else ():
        for param in split_args(head[m.end():match_close(head, m.end() - 1, "<", ">")]):
            name = re.search(r"([A-Za-z_]\w*)\s*$", param.split("=")[0])
            if name:
                names.add(name.group(1))
    return names


class Level(tuple):
    """An open class or namespace: its name's parts, its template parameters, and where the statement of a class starts.
    `Level.of` makes one of all that are open, which has their whole `scope`."""

    start = None
    tparams = frozenset()
    c_linkage = in_class = anonymous = False
    local = None
    scope = ()

    @classmethod
    def of(cls, stack):
        level = cls()
        level.anonymous = any(one.anonymous for one in stack)
        level.scope = tuple(part for one in stack for part in one)
        level.tparams = frozenset().union(*(one.tparams for one in stack))
        level.c_linkage, level.in_class = any(one.c_linkage for one in stack), any(one.in_class for one in stack)
        return level


_MARKS = PP_IF + PP_ELSE + PP_END
_SPACES = " \t\n" + _MARKS
_GOES_ON_AFTER = (",", "=", "*", "&", "|", "+", "-", "?", "<")  # no statement and no macro ends with one of these
_BLANK = re.compile(rf"[\s{_MARKS}]*")
GOES_ON = re.compile(rf"[\s{_MARKS}]*[^\s{_MARKS};}}]")  # `struct Pair {...} g_pair;`
_TOKENS = re.compile(rf"[{{}};({_MARKS}]|(?<!:):(?!:)")  # `public ::Base` is no label
_MARK = re.compile(f"[{_MARKS}]")
_ACCESS = ("public", "private", "protected")
_LABEL = re.compile(r"\b(?:public|private|protected)\s*$")
_BODY_HEAD = re.compile(r"\)\s*(?:const\s*)?$")
_NAMESPACE, _NAMESPACE_NAME = re.compile(r"\bnamespace\b[^()]*$"), re.compile(r"\bnamespace\s+(\w+)")
_C_BLOCK, _C_LINKAGE = re.compile(r"\bextern\s+\"[^\"]*\"\s*$"), re.compile(r"\bextern\s*\"")
_ENUM, _VALUE = re.compile(r"\benum\b[^()]*$"), re.compile(r"(?<![=!<>])=\s*$")
_BASES = re.compile(r"(?<!:):(?!:)")
_SCOPE_OF, _NAMES_CLASS = re.compile(r"\s*::"), re.compile(r"\b(?:class|struct)\s+(?:[A-Z][A-Z_0-9]+\s+)?$")


class Source:
    """The address comments and declarations of one file."""

    def __init__(self, path, text):
        self.path, self.whole, self.lines, self.is_c = path, text, text.split("\n"), path.lower().endswith(".c")
        self.text = mask(text)
        self.starts = list(accumulate((len(line) + 1 for line in self.lines), initial=0))
        self.comments = {}  # line -> regex match
        for number, line in enumerate(self.lines, 1):
            if "//" in line and ("BW1W" in line or "win1." in line):
                m = COMMENT.match(line)
                if m:
                    self.comments[number] = m
        self.decls, self.guards, self.placing = [], None, None  # for `line_guards` and `bw1_mac_missing.places`
        self.bases = {}  # class, as Decl.scope spells it without template arguments -> [(line, name of a direct base)]
        self.scan()

    def line_of(self, offset):
        return bisect.bisect_right(self.starts, offset)

    @cached_property
    def macros(self):
        """[(offset, body)] of each #define, which `text` blanks."""
        return [(m.start(1), m[1]) for m in DEFINE.finditer(self.whole) if m[1].strip()] if "#" in self.whole else []

    def words(self):
        """The identifiers of the code and of the macros, which are all that `uses` and `declared` can find."""
        return set(self.text.translate(_NO_WORD).split()).union(*(body.translate(_NO_WORD).split() for _, body in self.macros))

    @cached_property
    def declared(self):
        """{name: decls of this file}"""
        found = {}
        for d in self.decls:
            found.setdefault(d.name, []).append(d)
        return found

    @cached_property
    def bodies(self):
        return sorted((d.offset + len(d.head), d.offset + len(d.head) + len(d.body), d) for d in self.decls if d.body)

    def enclosing(self, offset):
        """The function whose body holds an offset, or None."""
        at = bisect.bisect_right(self.bodies, offset, key=lambda body: body[0]) - 1
        return self.bodies[at][2] if at >= 0 and offset < self.bodies[at][1] else None

    def uses(self, d):
        """Offsets where the name of d stands, other than as the name that a declaration gives.

        A constructor or destructor is used wherever its class is named as a type."""
        special = d.name in ("__ct", "__dt")
        word = use_word(d)
        if word is None:
            return
        own = set()
        for other in self.declared.get(d.name, ()):
            pattern = rf"\b{re.escape(word)}\b" + (r"(?=\s*\()" if other.kind == "function" else "")
            if m := re.search(pattern, other.head):
                own.add(other.offset + m.start())
        for at in word_offsets(self.text, word):
            if at in own or special and (
                    self.text[at - 1:at] == "~" or _SCOPE_OF.match(self.text, at + len(word))
                    or _NAMES_CLASS.search(self.text[max(0, at - 60):at])):
                continue
            yield at
        for start, body in self.macros:
            for at in word_offsets(body, word):
                yield start + at

    def _comments_of(self, first, start, head_end, bodies):
        """The lines of the address comments in a statement, but for those in the body of a type: they are about members."""
        lines = self.comment_list[bisect.bisect_left(self.comment_list, self.line_of(start)):
                                  bisect.bisect_right(self.comment_list, self.line_of(max(first, head_end - 1)))]
        for open_, close in bodies if lines else ():
            lines = [n for n in lines if not self.line_of(open_) < n <= self.line_of(close)]
        return lines

    def _inside(self, lines, first, head):
        """Of these comments ([those above the declaration], [those between or inside its declarators]). One in brackets
        is neither: it speaks of an element or a parameter."""
        if not lines or self.starts[lines[-1] - 1] < first:
            return lines, []
        above, inside, spans = [], [], brackets(head)
        for n in lines:
            at = self.starts[n - 1] - first
            if at < 0 or not any(open_ < at < close for open_, close in spans):
                goes_on = at > 0 and head[:at].rstrip(_SPACES).endswith(_GOES_ON_AFTER)
                (inside if goes_on else above).append(n)
        return above, [n for n in inside if not above or n > above[-1]]

    def _last_run(self, lines):
        """The last address comments of these that nothing stands between."""
        run = [lines[-1]]
        for n in reversed(lines[:-1]):
            if self.text[self.starts[n]:self.starts[run[-1] - 1]].strip(_SPACES):
                break
            run.append(n)
        return sorted(run)

    def add(self, start, head_end, end, body, level):
        """Every declaration of the statement at `start`, which ends at `head_end` or has its `body` there."""
        first = _BLANK.match(self.text, start, head_end).end()
        head = self.text[first:head_end]
        bodies = inline_bodies(self.text, start, head_end) if "{" in head else []
        for open_, close in bodies:
            head = head[:open_ + 1 - first] + blank(head[open_ + 1 - first:close - first]) + head[close - first:]
        c_linkage = level.c_linkage or self.is_c or '"' in head and bool(_C_LINKAGE.search(head))
        lines, inside = self._inside(self._comments_of(first, start, head_end, bodies), first, head) if self.comment_list else ([], [])
        cut = 0
        if lines:
            # The declaration starts after the last address comment: whatever precedes it is a macro without `;`.
            after = self.starts[lines[-1]]
            if first < after < (bodies[0][0] if bodies else head_end):
                cut = _BLANK.match(self.text, after, head_end).end() - first
            lines = self._last_run(lines)
        whole, more = after_macros(head[cut:], level.scope) if "(" in head else (head[cut:], 0)
        if more and "\n" in head[cut:cut + more]:
            lines = []  # they speak of the macro
        first += cut + more
        after_types = max(0, bodies[-1][1] - first) if bodies else 0
        parts = commas(whole, after_types) if body is None and "," in whole else ()
        if not parts:
            self._declare(whole, first, first, head_end, end, body, lines + inside, level, c_linkage)
            return
        for lo, hi, one in declarators(whole, parts, after_types):
            own = [n for n in inside if (first + lo if lo else 0) <= self.starts[n - 1] < first + hi]
            is_first = hi == parts[0] or hi == len(whole) and not lo
            at = first if is_first else _BLANK.match(self.text, first + lo, head_end).end()
            self._declare(one, first, at, first + hi, end, body, lines + own if is_first else own, level, c_linkage)

    def _declare(self, head, offset, at, head_end, end, body, comments, level, c_linkage):
        """Add what a statement declares by itself. `at` is where the text of its own starts."""
        parsed = parse_decl(head, level.scope)
        if parsed is None:
            return
        d = Decl()
        d.path, d.start, d.head_end, d.end = self.path, self.line_of(at), self.line_of(head_end), self.line_of(end)
        d.kind, d.scope, d.name, d.params, d.const, d.virtual, d.template, d.fixed = parsed
        d.within, d.in_class, d.c_linkage = level.scope, level.in_class, c_linkage
        d.anonymous, d.local = level.anonymous, level.local
        d.head, d.body, d.comments, d.offset = head, body, sorted(comments), offset
        d.tparams = level.tparams | template_params(head)
        self.decls.append(d)
        if body and "static" in body:
            local = Level()
            local.local, local.scope, local.anonymous = d, (*d.scope, d.name), d.anonymous
            for match in re.finditer(r"\bstatic\b[^;{}=]*(?:=[^;]*|\{[^;]*\}\s*)?;", body):
                pos = head_end + match.start()
                start = max(self.text.rfind(mark, head_end, pos) for mark in ";{}") + 1
                stop = head_end + match.end() - 1
                self.add(start, stop, stop, None, local)

    def scan(self):
        self.comment_list = sorted(self.comments)
        text, stack, level = self.text, [], Level()
        begin = at = 0
        saved = []  # of each open `#if`: the classes that are open before it, and the bracket in which it stands

        def close_at(i, bracket, depth=0):
            """The offset of the closing bracket. The `#if`s that begin or end before it are taken in."""
            close, ends, depths = close_of(text, i, *bracket, depth)
            del saved[max(0, len(saved) - ends):]
            saved.extend((list(stack), (bracket, one)) for one in depths)
            return close

        while m := _TOKENS.search(text, at):
            c, i = m.group(), m.start()
            at = i + 1
            if c == PP_IF:
                saved.append((list(stack), None))
            elif c == PP_ELSE:
                if saved:
                    before, within = saved[-1]
                    stack = list(before)
                    level = Level.of(stack)
                    if within:  # the other arm had the end of the body, or of the parentheses, and this one has it too
                        saved.pop()
                        at = close_at(at, *within) + 1
                        saved.append((before, within))
                        begin = at if within[0] == "{}" else begin
                    elif not text[begin:i].strip(_SPACES):
                        begin = at
            elif c == PP_END:
                if saved:
                    saved.pop()
            elif c == "(":
                at = close_at(i, "()") + 1
            elif c == ":":
                if text[begin:i].rstrip().endswith(_ACCESS) and _LABEL.search(text[begin:i]):
                    begin = at
            elif c == ";":
                self.add(begin, i, i, None, level)
                begin = at
            elif c == "}":
                start = stack.pop().start if stack else None
                level = Level.of(stack)
                begin = start if start is not None and GOES_ON.match(text, at) else at
            else:
                head = text[begin:i]
                clean = ENUM_CLASS.sub("enum", without_bodies(_MARK.sub(" ", head)))
                m = CLASS_HEAD.search(clean)
                if m and "(" not in clean[m.end(1):] and not _BODY_HEAD.search(clean):
                    one = Level(split_scope(re.sub(r"\s+", "", m.group(1))))
                    one.start, one.tparams, one.in_class = begin, frozenset(template_params(clean)), True
                    listed = _BASES.search(clean[m.end(1):])
                    parents = split_args(clean[m.end(1) + listed.end():]) if listed else []
                    self.bases.setdefault(tuple(base_name(p) for p in (*level.scope, *one)), []).extend(
                        (self.line_of(i), re.sub(r"\s+", "", found[1])) for p in parents if (found := BASE.match(p)))
                elif _NAMESPACE.search(clean) or _C_BLOCK.search(clean):
                    name = _NAMESPACE_NAME.search(clean)
                    one = Level((name.group(1),) if name else ())
                    one.c_linkage = bool(_C_BLOCK.search(clean))
                    one.anonymous = not (name or one.c_linkage)
                else:
                    close = close_at(i, "{}")
                    at = close + 1
                    if _ENUM.search(clean):
                        continue  # up to the `;`
                    if "(" in clean and not _VALUE.search(clean):
                        self.add(begin, i, close, text[i:close + 1], level)
                        begin = at
                    continue
                stack.append(one)
                level = Level.of(stack)
                begin = at
