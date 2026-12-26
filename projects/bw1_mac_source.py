"""The declarations, bodies and address comments of one C++ file, by a scanner that needs no compiler."""
from __future__ import annotations

import bisect
import re
from functools import cached_property

from projects.bw1_mac_types import (
    FIXED,
    OPERATORS,
    Mangled,
    base_name,
    cpp_type,
    split_args,
    split_scope,
    strip_top_const,
)

WORDS = ("inlined", "purecall", "null")
MAC_OF = {"BW1WCI": "BW1MCI119"}  # every other Windows version pairs with BW1M119
COMMENT = re.compile(r"^\s*//\s*(?P<win>BW1W(?:\d{3}|CI)|win1\.\d+)\s+(?P<waddr>\S+)(?P<rest>.*)$")
MAC_SLOT = re.compile(r"\b(?P<ver>BW1M(?:CI)?\d{3})\s+(?P<addr>[0-9a-fA-F]{8}|inlined|purecall|null)\b(?:\s*\((?P<mod>[^)]+)\))?")


PP_IF, PP_ELSE, PP_END = "\x01", "\x02", "\x03"


def mask(text):
    """Blank comments, literals and preprocessor lines, keeping offsets; #if/#else/#endif leave a marker."""

    def blank(s):
        return re.sub(r"[^\n]", " ", s)

    def repl(m):
        s = m.group()
        if s[0] == "/":
            return blank(s)
        if s[0] in "\"'":
            return s[0] + blank(s[1:-1]) + s[-1] if len(s) > 1 else s
        lead = len(s) - len(s.lstrip())
        word = re.match(r"\s*#\s*(\w*)", s).group(1)
        mark = PP_IF if word.startswith("if") else PP_ELSE if word in ("else", "elif") else PP_END if word == "endif" else " "
        return blank(s[:lead]) + mark + blank(s[lead + 1:])

    return re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
                  r"|(?m:^)[ \t]*#(?:\\\n|/\*.*?\*/|//[^\n]*|[^\n])*", repl, text, flags=re.S)


class Decl:
    """A declaration or definition. kind is function, data or other."""

    __slots__ = ("path", "start", "head_end", "end", "scope", "name", "params", "const", "kind", "body", "init", "head",
                 "comments", "virtual", "template", "fixed", "tparams", "c_linkage", "offset")

    def qualified(self):
        return "::".join((*self.scope, self.name))

    def __str__(self):
        plain = base_name(self.scope[-1]) if self.scope else ""
        name = {"__ct": plain, "__dt": "~" + plain}.get(self.name, self.name)
        name = next((f"operator {op}" if op[0].isalpha() else f"operator{op}" for op, mangled in OPERATORS.items() if mangled == self.name), name)
        params = "(" + ", ".join(self.params) + ")" if self.params is not None else ""
        return "::".join((*self.scope, name)) + params + (" const" if self.const else "")


def use_word(d):
    """The identifier that a use of d has to spell: its class for a constructor, None for an operator."""
    if d.name in ("__ct", "__dt"):
        return base_name(d.scope[-1]) if d.scope else None
    return d.name if re.fullmatch(r"[A-Za-z_]\w*", d.name) and not re.search(r"\boperator\b", d.head) else None


def word_offsets(text, word):
    """Where a whole word stands. `str.find` is many times faster than a pattern that starts with `\\b`."""
    at = text.find(word)
    while at >= 0:
        end = at + len(word)
        if not (at and (text[at - 1].isalnum() or text[at - 1] == "_")) and not (text[end:end + 1].isalnum() or text[end:end + 1] == "_"):
            yield at
        at = text.find(word, end)


def match_close(text, at, open_, close):
    depth, saved = 0, []
    for m in re.compile(f"[{re.escape(open_ + close)}{PP_IF}{PP_ELSE}{PP_END}]").finditer(text, at):
        c = m.group()
        if c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return m.start()
        elif c == PP_IF:
            saved.append(depth)
        elif c == PP_ELSE and saved:
            depth = saved[-1]
        elif c == PP_END and saved:
            saved.pop()
    return len(text) - 1


FUNCTION = re.compile(
    r"(?P<name>(?:[A-Za-z_]\w*(?:<[^()]*?>)?\s*::\s*)*"
    r"(?:operator\s*(?:\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|[^\s\w(]{1,3}|[\w:<>*& ]+?)|~?\s*[A-Za-z_]\w*))\s*\(")
BASE = re.compile(r"(?:\b(?:public|private|protected|virtual)\b\s*)*((?:::\s*)?[A-Za-z_][\w:]*)")
CLASS_HEAD = re.compile(r"\b(?:class|struct|union)\s+(?:__declspec\s*\([^)]*\)\s*|[A-Z][A-Z_0-9]+\s+)?([A-Za-z_][\w:]*(?:<[^{]*?>)?)\s*(?::[^:(][^()]*)?$")


# An enumeration's own `=` starts no value, and none of its names is a variable.
ENUM_BODY = re.compile(r"\benum\b\s*(\w*)[^;{}()=]*\{[^{}]*\}")
# `Room :: Count` as `Room::Count`, but not `int ::Count`, which is no member of `int`.
BUILTIN = frozenset("void bool char short int long float double signed unsigned const volatile static extern __int64".split())
QUALIFIER = re.compile(r"(\w*)(\s*)::\s*")


def join_scopes(text):
    return QUALIFIER.sub(lambda m: m[1] + (m[2] if m[1] in BUILTIN else "") + "::", text)


def parse_decl(head, scope):
    """(kind, scope, name, params, const, virtual, template, fixed) of a statement head, or None."""
    text = re.sub(f"[{PP_IF}{PP_ELSE}{PP_END}]", " ", head)
    text = re.sub(r"^\s*(?:(?:public|private|protected)\s*:\s*)+", "", text)
    text = re.sub(r"__declspec\s*\([^)]*\)|\b(?:__stdcall|__cdecl|__fastcall|__forceinline|WINAPI|CALLBACK)\b", " ", text)
    template = False
    m = re.match(r"\s*template\s*<", text)
    if m:
        template = True
        text = text[match_close(text, m.end() - 1, "<", ">") + 1:]
    text = join_scopes(ENUM_BODY.sub(lambda m: f"enum {m[1]} " if m[1] else "int ", text)).strip()
    if not text or re.match(r"(?:typedef|using|friend|return|static_assert|if|for|while|switch|else|do|case|delete)\b", text):
        return None
    if re.match(r"(?:class|struct|union|enum)\s+[\w:]+\s*$", text):
        return None
    virtual = bool(re.match(r"virtual\b", text))
    m = FUNCTION.search(text)
    equals = re.search(r"(?<![=!<>+\-*/&|^%])=(?!=)", text)
    if m and "operator" not in m.group("name") and equals and equals.start() < m.start():
        m = None
    if m:
        close = match_close(text, m.end() - 1, "(", ")")
        inside = text[m.end():close]
        if re.match(r"\s*(?:[\w:]+\s*::)?\s*\*", inside) and re.match(r"\s*\(", text[close + 1:]):
            name = re.search(r"([\w:]+)\s*(?:\[[^\]]*\]\s*)*$", inside)  # pointer to function
            *parts, last = name.group(1).split("::") if name else ["?"]
            return ("data", (*scope, *filter(None, parts)), last, None, False, False, template, ())
        name = re.sub(r"\s+", "", m.group("name")) if "operator" not in m.group("name") else m.group("name").strip()
        parts, at = [], 0
        depth = 0
        for i, c in enumerate(name):
            depth += (c == "<") - (c == ">") if "operator" not in name[:i + 1] else 0
            if name.startswith("::", i) and depth == 0:
                parts.append(name[at:i])
                at = i + 2
        last = name[at:].strip()
        full = (*scope, *(p for p in parts if p))
        if last.startswith("operator"):
            op = re.sub(r"\s+", "", last[len("operator"):])
            last = OPERATORS.get(op, "__op")
        elif last.startswith("~"):
            last = "__dt"
        elif full and last == base_name(full[-1]):
            last = "__ct"
        elif not text[:m.start()].strip():
            return None  # a macro invocation
        try:
            params = [strip_top_const(cpp_type(p)) for p in split_args(inside)]
        except Mangled:
            params = None
        fixed = tuple(bool(FIXED.search(p)) for p in split_args(inside))
        const = bool(re.match(r"\s*const\b", text[close + 1:]))
        return ("function", full, last, params, const, virtual, template, fixed)
    text = (text[:equals.start()] if equals else text).strip()
    m = re.search(r"(?P<name>[A-Za-z_][\w:]*)\s*(?:\[[^\]]*\]\s*)*(?::\s*\d+\s*)?$", text)
    if not m or not text[:m.start()].strip():
        return None
    parts = m.group("name").split("::")
    return ("data", (*scope, *parts[:-1]), parts[-1], None, False, False, template, ())


IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+\w+(?:\([^)]*\))?((?:\\\n|[^\n])*)", re.M)


def template_params(head):
    """The parameter names of the `template <...>` headers in a statement head."""
    names = set()
    for m in re.finditer(r"\btemplate\s*<", head):
        for param in split_args(head[m.end():match_close(head, m.end() - 1, "<", ">")]):
            name = re.search(r"([A-Za-z_]\w*)\s*$", param.split("=")[0])
            if name:
                names.add(name.group(1))
    return names


class Level(tuple):
    """An open class or namespace: its name's parts, and its template parameters."""

    tparams = frozenset()
    c_linkage = False


class Source:
    """The address comments and declarations of one file."""

    def __init__(self, path, text):
        self.path, self.lines = path, text.split("\n")
        self.text = mask(text)
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)
        self.comments = {}  # line -> regex match
        for number, line in enumerate(self.lines, 1):
            if "//" in line and ("BW1W" in line or "win1." in line):
                m = COMMENT.match(line)
                if m:
                    self.comments[number] = m
        self.decls, self.guards = [], None  # guards: for `bw1_mac_null.line_guards`
        self.bases = {}  # class, as Decl.scope spells it without template arguments -> [(line, name of a direct base)]
        self.scan()

    def line_of(self, offset):
        return bisect.bisect_right(self.starts, offset)

    # -- where a name is used

    @cached_property
    def macros(self):
        """[(offset, body)] of each #define, which `text` blanks."""
        return [(m.start(1), m[1]) for m in DEFINE.finditer("\n".join(self.lines)) if m[1].strip()]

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
        """The function whose body or initialiser list holds an offset, or None."""
        at = bisect.bisect_right(self.bodies, offset, key=lambda body: body[2].offset) - 1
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
                    self.text[at - 1:at] == "~" or re.match(r"\s*::", self.text[at + len(word):at + len(word) + 20])
                    or re.search(r"\b(?:class|struct)\s+(?:[A-Z][A-Z_0-9]+\s+)?$", self.text[max(0, at - 60):at])):
                continue
            yield at
        for start, body in self.macros:
            for at in word_offsets(body, word):
                yield start + at

    def add(self, start, head_end, end, scope, body, orphan_from, tparams=frozenset(), c_linkage=False):
        first = start
        while first < head_end and (self.text[first].isspace() or self.text[first] in PP_IF + PP_ELSE + PP_END):
            first += 1
        comment_lines = self.comment_list[bisect.bisect_left(self.comment_list, self.line_of(orphan_from)):
                                          bisect.bisect_right(self.comment_list, self.line_of(max(first, head_end - 1)))]
        if comment_lines:
            # The declaration starts after the last address comment: whatever precedes it is a macro without `;`.
            after = self.starts[comment_lines[-1]]
            if after < head_end:
                first = after
                while first < head_end and (self.text[first].isspace() or self.text[first] in PP_IF + PP_ELSE + PP_END):
                    first += 1
            run = [comment_lines[-1]]
            for n in reversed(comment_lines[:-1]):
                if not self.text[self.starts[n]:self.starts[run[-1] - 1]].strip(" \t\n" + PP_IF + PP_ELSE + PP_END):
                    run.append(n)
                else:
                    break
            comment_lines = run
        head = self.text[first:head_end]
        parsed = parse_decl(head, scope)
        if parsed is None:
            return
        d = Decl()
        d.path, d.start, d.head_end, d.end = self.path, self.line_of(first), self.line_of(head_end), self.line_of(end)
        d.kind, d.scope, d.name, d.params, d.const, d.virtual, d.template, d.fixed = parsed
        d.head, d.body, d.comments, d.offset = head, body, sorted(comment_lines), first
        d.tparams = tparams | template_params(head)
        d.c_linkage = c_linkage or self.path.lower().endswith(".c") or bool(re.search(r"\bextern\s*\"", self.text[start:head_end]))
        self.decls.append(d)

    def scan(self):
        self.comment_list = sorted(self.comments)
        text, stack, saved = self.text, [], []
        begin = at = 0
        tokens = re.compile(f"[{{}};(:{PP_IF}{PP_ELSE}{PP_END}]")
        while True:
            m = tokens.search(text, at)
            if not m:
                return
            c, i = m.group(), m.start()
            at = i + 1
            scope = tuple(part for level in stack for part in level)
            tparams = frozenset().union(*(level.tparams for level in stack))
            c_linkage = any(level.c_linkage for level in stack)
            if c == PP_IF:
                saved.append(list(stack))
            elif c == PP_ELSE and saved:
                stack = list(saved[-1])
                begin = at if text[begin:i].strip(" \n\t" + PP_IF + PP_ELSE + PP_END) == "" else begin
            elif c == PP_END and saved:
                saved.pop()
            elif c == "(":
                at = match_close(text, i, "(", ")") + 1
            elif c == ":" and not text.startswith("::", i) and (i == 0 or text[i - 1] != ":"):  # `public ::Base` is no label
                if re.search(r"\b(?:public|private|protected)\s*$", text[begin:i]):
                    begin = at
            elif c == ";":
                self.add(begin, i, i, scope, None, begin, tparams, c_linkage)
                begin = at
            elif c == "}":
                if stack:
                    stack.pop()
                begin = at
            elif c == "{":
                head = text[begin:i]
                clean = re.sub(f"[{PP_IF}{PP_ELSE}{PP_END}]", " ", head)
                m = CLASS_HEAD.search(clean)
                if m and "(" not in clean[m.end(1):] and not re.search(r"\)\s*(?:const\s*)?$", clean):
                    stack.append(Level(split_scope(re.sub(r"\s+", "", m.group(1)))))
                    stack[-1].tparams = frozenset(template_params(clean))
                    listed = re.search(r"(?<!:):(?!:)", clean[m.end(1):])
                    parents = split_args(clean[m.end(1) + listed.end():]) if listed else []
                    self.bases.setdefault(tuple(base_name(p) for p in (*scope, *stack[-1])), []).extend(
                        (self.line_of(i), re.sub(r"\s+", "", found[1])) for p in parents if (found := BASE.match(p)))
                    begin = at
                elif re.search(r"\bnamespace\b[^()]*$", clean) or re.search(r"\bextern\s+\"[^\"]*\"\s*$", clean):
                    name = re.search(r"\bnamespace\s+(\w+)", clean)
                    stack.append(Level((name.group(1),) if name else ()))
                    stack[-1].c_linkage = not name
                    begin = at
                else:
                    close = match_close(text, i, "{", "}")
                    at = close + 1
                    if re.search(r"\benum\b[^()]*$", clean):
                        continue  # up to the `;`
                    if "(" in clean and not re.search(r"(?<![=!<>])=\s*$", clean):
                        self.add(begin, i, close, scope, text[i:close + 1], begin, tparams, c_linkage)
                        begin = at
