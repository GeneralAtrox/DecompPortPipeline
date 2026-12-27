"""Whether a method overrides a virtual one of a base class that was there before the change.

An override has to spell its base's parameters: with the types that Mac's symbol has, it would be another function and
the vtable would keep the base's. So where Mac disagrees with such a method, the fault, if there is one, lies in the
base's declaration, and the change that adds the override can't mend it on its own.
"""
from __future__ import annotations

import re

from projects.bw1_mac_null import _eval_pp, _versions, line_guards
from projects.bw1_mac_null import is_compiled_for as is_let_in
from projects.bw1_mac_source import WORDS, Source
from projects.bw1_mac_tree import ours
from projects.bw1_mac_types import base_name

_HEAD = r"\b(class|struct)[[:space:]]+[A-Za-z_]"
_FORWARD = re.compile(r"^\s*(?:friend\s+)?(?:class|struct)\s+[\w:]+\s*;")
_LITERAL = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)[uUlL]*")
_OPERAND = re.compile(r"!.*|defined\b\s*(?:\w+|\(\s*\w+\s*\))|\w+", re.DOTALL)


def _split(expr, operator):
    """The parts of a condition between an operator outside parentheses."""
    parts, depth, start = [], 0, 0
    for at, char in enumerate(expr):
        depth += (char == "(") - (char == ")")
        if depth == 0 and at >= start and expr.startswith(operator, at):
            parts.append(expr[start:at])
            start = at + len(operator)
    return [*parts, expr[start:]]


def _is_wrapped(expr):
    """Whether the first parenthesis closes with the last one."""
    depth = 0
    for at, char in enumerate(expr):
        depth += (char == "(") - (char == ")")
        if depth == 0:
            return expr[:1] == "(" and at == len(expr) - 1
    return False


def truth(expr, version):
    """Whether an `#if` condition holds in a version (0 to 4), or None if nobody can tell.

    `_eval_pp` leaves 0 and 1 open, for a lint that must not take `#if 0` for a platform. Here they count, and one side
    that decides `&&` or `||` does so whatever the other says."""
    expr = expr.strip()
    if _is_wrapped(expr):
        return truth(expr[1:-1], version)
    if len(_split(expr, "?")) > 1:
        return _eval_pp(expr, version)
    for operator, decisive in (("||", True), ("&&", False)):
        if len(parts := _split(expr, operator)) > 1:
            values = [truth(part, version) for part in parts]
            return decisive if decisive in values else None if None in values else not decisive
    if expr[:1] == "!":
        rest = expr[1:].strip()  # `!` binds closer than a comparison
        value = truth(rest, version) if _is_wrapped(rest) or _OPERAND.fullmatch(rest) else None
        return None if value is None else not value
    if number := _LITERAL.fullmatch(expr):
        return re.sub(r"^0[xX]", "", number[1]).strip("0") != ""
    return expr == "true" if expr in ("true", "false") else _eval_pp(expr, version)


def is_left_out(source, line, version):
    """Whether an `#if` keeps a line out of a Mac version, `#if 0` and an `#elif` that is never reached included."""
    return any(all(truth(one, v) is False for v in _versions(version)) for one in line_guards(source)[0][line])


def is_compiled_for(guards, version):
    """Whether every `#if` around a line is known to let it into a Mac version, `#if 1` included."""
    return all(is_let_in((one,), version) or all(truth(one, v) is True for v in _versions(version)) for one in guards)


def signature(d):
    return d.name, d.params, d.const


def plain_scope(d):
    return tuple(base_name(p) for p in d.scope)


class OverrideChecks:
    """The part of `Checker` that looks a method up in the bases of its class."""

    def start_overrides(self):
        self.class_files = None  # {word: files with a class head that has it}
        self.before_sources = {}
        self.inherited = set()

    def before_source(self, path):
        """The file as it was before the change, empty if it was not there."""
        if path not in self.before_sources:
            self.before_sources[path] = Source(path, self.before.text(path))
        return self.before_sources[path]

    def files_of(self, name):
        """The files that may define a class. One search of the tree serves every class."""
        if self.class_files is None:
            self.class_files = {}
            for hit in self.tree.grep("-E", _HEAD):
                path, _, text = hit.partition(":")
                if ours(path) and not _FORWARD.match(text):
                    for word in re.findall(r"\w+", re.split(r"(?<!:):(?!:)|\{", text)[0]):
                        self.class_files.setdefault(word, set()).add(path)
        return sorted(self.class_files.get(name, ()))

    def definitions(self, scope, version):
        """[(source, its direct bases)] for each definition of a class that is compiled into a Mac version."""
        found = []
        for path in self.files_of(scope[-1]):
            source = self.source(path)
            if scope in source.bases:
                found.append((source, [name for line, name in source.bases[scope] if not is_left_out(source, line, version)]))
        return found

    def resolve(self, scope, name, version):
        """The scope of a base class as the class names it: looked for from the innermost enclosing scope outwards,
        or in the global one alone if the name starts with `::`."""
        parts = tuple(base_name(p) for p in name.split("::") if p)
        for depth in (0,) if name.startswith("::") else range(len(scope) - 1, -1, -1):
            if self.definitions((*scope[:depth], *parts), version):
                return (*scope[:depth], *parts)
        return None

    def was_there(self, source, d, version):
        """Whether the Mac version had a virtual declaration before the change: else the change itself could bring the
        base that excuses its override, with a deleted line or an edited `#if` too. So a touched file is compared whole."""
        if self.args.all or source.path not in self.touched:
            return True
        if self.before is None:
            return False
        before, now = self.before_source(source.path), line_guards(source)[0][d.start]
        return any(
            o.virtual and o.kind == "function" and plain_scope(o) == plain_scope(d) and signature(o) == signature(d)
            and not is_left_out(before, o.start, version)
            and ((guards := line_guards(before)[0][o.start]) == now or is_compiled_for(guards, version))  # not one that nobody can tell
            for o in before.declared.get(d.name, ()))

    def overridden(self, d, version):
        """(source, Decl) of the nearest `virtual` declaration that d overrides, or None."""
        if not d.scope or d.params is None or d.template or d.name.startswith("__") or re.search(r"\bstatic\b", d.head):
            return None
        start = plain_scope(d)
        level, seen = [start], {start}
        while level:
            above = []
            for scope in level:
                for _, bases in self.definitions(scope, version):
                    above += [one for name in bases if (one := self.resolve(scope, name, version)) and one not in seen]
            level = list(dict.fromkeys(above))
            seen.update(level)
            for scope in level:
                for source, _ in self.definitions(scope, version):
                    for o in source.declared.get(d.name, ()):
                        if (o.virtual and o.kind == "function" and plain_scope(o) == scope and signature(o) == signature(d)
                                and not o.tparams.intersection(re.findall(r"\w+", " ".join(o.params)))
                                and not is_left_out(source, o.start, version) and self.was_there(source, o, version)):
                            return source, o
        return None

    def is_on_mac(self, source, d, version):
        """Whether the symbol that a declaration's own comment gives has just its signature."""
        for line in d.comments:
            for slot in self.slots(source, line):
                if slot.version == version and slot.word and slot.word not in WORDS:
                    found = self.mac(version).by_address.get((slot.module, int(slot.word, 16)), ())
                    return any(s.function and not s.anonymous and s.name.name == d.name and self.identical(d, s.name) for s in found)
        return False

    def report_signature(self, level, path, line, d, version, why, name, edited):
        """A signature that Mac does not have: an error, or a review where d can't have another one."""
        text = f"{d}: {why}{';' if why[0] == '#' else ','} Mac has {name}"
        if found := self.overridden(d, version):
            source, base = found
            level = "review"
            text += f"; inherited: it overrides `virtual {base}` ({source.path}:{base.start}) and has to have its signature, "
            if self.is_on_mac(source, base, version):
                text += "which Mac has there too: check whether Mac's function here is an overload, with another address for the override"
            else:
                text += "so only a change of the base's declaration, with all its overrides, can follow Mac"
            self.inherited.add((path, line, "signature", text))
        self.report(level, "signature", path, line, text, edited)
