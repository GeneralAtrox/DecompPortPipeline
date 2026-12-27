"""The inline functions and macros of ours that a body calls, and what they call in turn.

CodeWarrior puts them into their caller, so that body has their calls on Mac. A method that a .cpp file defines is one of
them too where the address comment of its declaration says `inlined`.
"""
from __future__ import annotations

import re
from collections import defaultdict
from itertools import groupby
from types import SimpleNamespace

from projects.bw1.mac_null import is_header, is_inline_decl
from projects.bw1.mac_source import match_close
from projects.bw1.mac_tree import HEADER_KINDS, ours, strip_line_comment
from projects.bw1.mac_types import class_of, plain, split_args

CALL = re.compile(r"(?P<qual>(?:[A-Za-z_]\w*(?:<[^<>;(){}]*>)?\s*::\s*)*)(?P<name>~?[A-Za-z_]\w*)\s*(?:<[^<>;(){}=]*>)?\s*\(")
NAMED = re.compile(r"\b(\w+)\s*\(")
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "catch", "new", "delete", "static_cast", "dynamic_cast",
            "reinterpret_cast", "const_cast", "operator", "defined", "offsetof", "else", "case", "throw", "min", "max", "typeid"}
_HEADERS = tuple(f"{root}/*{kind}" for root in ("src", "include") for kind in HEADER_KINDS)


# `inline float SquareRoot(float x) { return (float)sqrt(x); }`: another inline function that spells `sqrt` calls it too.
WRAPPER = re.compile(r"\{\s*return\s*(?:\(\s*\w+\s*\)\s*)?(\w+)\s*\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*;\s*\}")
MACRO = "#define"  # what stands for the class of a macro


def macro_body(found, lines, at):
    """The body of a macro whose #define was matched at line `at`, as far as a comparison of calls needs a Decl."""
    text, name = found.string[found.end():], found[1]
    while text.endswith("\\") and at < len(lines):
        text, at = text[:-1] + "\n" + lines[at].rstrip(), at + 1
    if text.startswith("("):
        text = text[text.find(")") + 1:]
    return SimpleNamespace(name=name, scope=(), head="", body=strip_line_comment(text) if "\n" not in text else text, qualified=lambda: name)


def receivers(d, qualifier, at):
    """The classes that the call at an offset of d's body may be on, as far as its text says; "" is none."""
    if qualifier:
        return {class_of([part for part in re.split(r"\s*::\s*", qualifier) if part])}
    found = re.search(r"(\w*)\s*(?:\.|->)\s*$", d.body[max(0, at - 200):at])
    if not found or found[1] == "this":
        return {class_of(d.scope)}
    if not found[1]:
        return set()
    typed = re.finditer(rf"\b([A-Za-z_]\w*)\s*(?:<[^<>;(){{}}]*>)?[\s*&]+(?:const\s+)?{found[1]}\b", d.head + d.body)
    return {m[1] for m in typed} - KEYWORDS


def may_be(d, site, inline):
    """Whether a call in d's body may be put in from this inline function: one with that many parameters, which is not
    `virtual` unless the call says of which class it is."""
    if inline.head == "" or inline.params is None:
        return True  # a macro
    if inline.virtual and not site[0]:
        return False
    open_ = d.body.index("(", site[1])
    given, wanted = len(split_args(d.body[open_ + 1:match_close(d.body, open_, "(", ")")])), len(inline.params)
    return wanted - inline.head.count("=") <= given <= wanted


def calls_of(d):
    """{name: [(qualifier, offset in the body)]} of what a body calls."""
    calls = defaultdict(list)
    for m in CALL.finditer(d.body):
        calls[m["name"]].append((m["qual"], m.start()))
    return calls


def inline_components(finished, callers):
    """Kosaraju's second pass. Return mutually recursive bodies together, callees before callers."""
    assigned, components = set(), []
    for root in reversed(finished):
        if root in assigned:
            continue
        component, pending = [], [root]
        while pending:
            key = pending.pop()
            if key not in assigned:
                assigned.add(key)
                component.append(key)
                pending.extend(callers[key])
        components.append(component)
    return reversed(components)


def resolve_component(component, graph, seen):
    """Expand bodies with direct calls before those that only forward other bodies' calls.

    This lets a forwarder compare expanded overloads before feeding a tentative
    choice back into them. Each batch reads one snapshot, independent of DFS order.
    An overload outside this cycle already has its final result in seen.

    Shortest alternatives can oscillate indefinitely when their names overlap. Bound
    replacement to a quadratic number of passes, then only add names until stable.
    """
    calls = {key: graph[key][0] for key in component}
    direct = [key for key in component if calls[key]]
    forwarders = [key for key in component if not calls[key]]
    remaining = len(component) ** 2
    while True:
        changed = False
        for batch in (direct, forwarders):
            updates = {}
            for key in batch:
                base, groups = graph[key]
                found = base.copy()
                for group in reversed(groups):
                    if key in group:
                        continue
                    found |= min((calls[o] if o in calls else seen[o] for o in group), key=len)
                if remaining <= 0:
                    found |= calls[key]
                if found != calls[key]:
                    updates[key] = found
            if updates:
                calls.update(updates)
                changed = True
        if not changed:
            seen.update(calls)
            return
        remaining -= 1


class InlineChecks:
    """The part of `Checker` that knows which functions of ours are inline on Mac, and what they call."""

    def says_inlined(self, d):
        """Whether the address comments of a declaration give it no Mac address, but `inlined`."""
        words = {slot.word for n in d.comments for slot in self.slots(self.source(d.path), n)}
        return "inlined" in words

    def is_inline(self, d):
        """Whether Mac has the body of d in those that call it."""
        if id(d) not in self.are_inline:
            self.are_inline[id(d)] = is_inline_decl(d) or d.body is not None and self.says_inlined(d)
        return self.are_inline[id(d)] or id(d) in self.sourced

    def defined_elsewhere(self, decls):
        """The bodies in .cpp files of the functions of which one of these declarations says that they are `inlined`."""
        wanted = [o for o in decls if o.body is None and self.says_inlined(o)]
        if not wanted:
            return []
        if self.args.all:
            defined = [o for name in {o.name for o in wanted} for _, o in self.corpus.declarations(name)]
        else:
            words = "|".join(sorted({rf"\b{class_of(o.scope)}\s*::\s*{o.name}" if o.scope else rf"\b{o.name}" for o in wanted}))
            paths = [p for p in self.tree.grep("-l", "-E", rf"({words})\s*\(", paths=("src/*.cpp", "src/*.c")) if ours(p)]
            self.tree.load(paths)
            defined = [o for path in paths for name in {o.name for o in wanted} for o in self.source(path).declared.get(name, ())]
        found = []
        for d in wanted:
            own = [o for o in defined if o.body and not is_header(o.path) and o.name == d.name and plain(o.scope) == plain(d.scope)]
            same = [o for o in own if (o.params, o.const) == (d.params, d.const)]
            found += same or (own if len(own) == 1 else [])
        self.sourced.update((id(o), o) for o in found)
        return found

    def find_inlines(self, bodies):
        """Fill `inline_named` with each inline function of ours that these bodies call, and with those that they call."""
        while True:
            names = {m["name"] for one in bodies for m in CALL.finditer(one.body)} - KEYWORDS - self.inline_named.keys()
            if not names:
                return
            if self.args.all:
                decls = [o for name in names for _, o in self.corpus.declarations(name)]
            else:
                # Only a line that may start a body, or one below `inlined`, is worth reading its file for.
                hits = self.lines_calling(names, lambda path, line, text: "{" in text or not text.endswith(";") or (path, line) in self.below_inlined())
                self.tree.load(hits)
                decls = [o for path in hits for name in names for o in self.source(path).declared.get(name, ())]
            self.inline_named.update((name, []) for name in names)
            bodies = {id(o): o for o in (*decls, *self.defined_elsewhere(decls)) if o.body and self.is_inline(o)}.values()
            for o in bodies:
                self.inline_named[o.name].append(o)

    def below_inlined(self):
        """{(path, line)} of the lines right below an address comment with `inlined` in a header."""
        if self.inlined_lines is None:
            hits = self.tree.grep("-n", "-E", r"BW1M(CI)?119:?[[:space:]]+inlined", paths=_HEADERS)
            found = (hit.split(":", 2)[:2] for hit in hits)
            self.inlined_lines = {(path, int(line) + below) for path, line in found for below in (1, 2, 3)}
        return self.inlined_lines

    def calls_in(self, d):
        """`calls_of`, once for each body."""
        if id(d) not in self.calls_by_body:
            self.calls_by_body[id(d)] = calls_of(d)
        return self.calls_by_body[id(d)]

    def branches(self, one, mac, known):
        """The out-of-line calls of one body and the alternative inline definitions at each of its other call sites."""
        found, groups = {}, []
        if (id(one), mac.version) not in self.unknown_by_body:
            self.unknown_by_body[id(one), mac.version] = self.unknown_calls(one, mac, ())
        unknown = self.unknown_by_body[id(one), mac.version]
        for name, sites in self.calls_in(one).items():
            if name in known:
                continue
            if inner := self.inline_named.get(name):
                groups.extend(self.choices(one, sites, inner))
            elif name in unknown and self.inline_named.get(name) == []:
                found[name] = f"{unknown[name].label} in our inline {one.qualified()}"
        return found, groups

    def hidden_calls(self, one, mac, known, seen):
        """Expand each reachable body once, then solve its hidden calls with its recursive peers."""
        if id(one) in seen:
            return seen[id(one)]
        graph, callers, finished = {}, defaultdict(list), []
        pending = [(one, False)]
        while pending:
            body, leaving = pending.pop()
            key = id(body)
            if leaving:
                finished.append(key)
                continue
            if key in seen or key in graph:
                continue
            base, groups = self.branches(body, mac, known)
            graph[key] = base, [[id(o) for o in group] for group in groups]
            pending.append((body, True))
            for group in reversed(groups):
                for child in reversed(group):
                    callers[id(child)].append(key)
                    pending.append((child, False))
        for component in inline_components(finished, callers):
            resolve_component(component, graph, seen)
        return seen[id(one)]

    @staticmethod
    def choices(d, sites, inlines, sure=False):
        """Candidate definitions at each call, preferring a matching receiver."""
        for site in sites:
            classes = receivers(d, *site)
            possible = [o for o in inlines if may_be(d, site, o)]
            fitting = [o for o in possible if class_of(o.scope) in classes]
            if possible and (not sure or len(classes) == 1 and fitting):
                yield fitting or possible

    def hidden_in(self, d, sites, inlines, mac, known, seen, sure=False):
        """The same of the calls in d's body that may be of one of these inline functions. Where the text does not tell
        which one, each is good enough that hides nothing; or, with `sure`, none is looked at."""
        found = {}
        for group in self.choices(d, sites, inlines, sure):
            found |= min((self.hidden_calls(o, mac, known, seen) for o in group), key=len)
        return found

    def lines_calling(self, wanted, is_wanted=None):
        """{path: [(line, names)]} of the lines in headers and touched files, and in the bodies that Mac has `inlined`, that
        have a wanted name before a parenthesis."""
        hits = defaultdict(list)
        if self.args.all:  # every file is loaded: one pass over them is far quicker than a search for thousands of names
            for path in self.touched:
                for number, line in enumerate(self.tree.text(path).split("\n"), 1):
                    if "(" in line and (names := wanted.intersection(NAMED.findall(strip_line_comment(line)))):
                        hits[path].append((number, names))
            return hits
        pattern = r"\b(" + "|".join(sorted(wanted)) + r")\s*\("
        paths = (*_HEADERS, *(p for p in self.touched if not p.endswith(HEADER_KINDS)))
        for hit in self.tree.grep("-n", "-E", pattern, paths=paths):
            path, line, text = hit.split(":", 2)
            text = strip_line_comment(text)
            if ours(path) and text and (is_wanted is None or is_wanted(path, int(line), text)):
                hits[path].append((int(line), set(re.findall(pattern, text))))
        for path, bodies in groupby(sorted(self.sourced.values(), key=lambda d: (d.path, d.start)), lambda d: d.path):
            if path not in self.touched and is_wanted is None:
                lines = self.source(path).lines
                numbered = ((n, strip_line_comment(lines[n - 1])) for d in bodies for n in range(d.start, d.end + 1))
                hits[path] += [(n, names) for n, text in numbered if (names := wanted.intersection(NAMED.findall(text)))]
        return hits

    def inline_users(self, wanted):
        """{function: inline functions, macros and file statics of ours whose bodies call it}, and
        {function: (class, name) of those that are sure to be inline}, {(class, name): their Decls, or a macro's body},
        {inline function: the one that it does nothing but call}."""
        inside, inlines, done = defaultdict(set), defaultdict(set), set()
        helpers, wrapped = defaultdict(list), {}
        while wanted := wanted - done:
            done |= wanted
            hits = self.lines_calling(wanted)
            self.tree.load(hits)
            wanted = set()
            for path, lines in hits.items():
                raw = self.tree.text(path).split("\n")
                bodies = None
                for line, names in lines:
                    at = line
                    while at > 1 and raw[at - 2].rstrip().endswith("\\"):
                        at -= 1
                    macro = re.match(r"\s*#\s*define\s+(\w+)", raw[at - 1])
                    if macro:
                        users, sure = {macro.group(1)}, {(MACRO, macro.group(1))}
                        if not helpers[MACRO, macro.group(1)]:
                            helpers[MACRO, macro.group(1)].append(macro_body(macro, raw, at))
                    else:
                        if bodies is None:
                            bodies = [d for d in self.source(path).decls if d.body]
                        around = [(class_of(d.scope) if d.name == "__ct" and d.scope else d.name, d)
                                  for d in bodies if d.start <= line <= d.end]
                        users = {user for user, _ in around}
                        sure = {(class_of(d.scope), user) for user, d in around if self.is_inline(d)}
                        for user, d in around:
                            if self.is_inline(d) and not any(d is one for one in helpers[class_of(d.scope), user]):
                                helpers[class_of(d.scope), user].append(d)
                            if user in names and not d.scope and self.is_inline(d) and (inner := WRAPPER.fullmatch(d.body)):
                                wrapped[user] = inner[1]
                                wanted.add(inner[1])
                    for name in names:
                        inside[name] |= users - {name}
                        inlines[name] |= {one for one in sure if one[1] != name}
                    wanted |= {u for u in users if not u.startswith("__")}
        for name, inner in wrapped.items():
            others = {one for one in inlines[inner] if one[1] != name}
            inlines[name] |= others
            inside[name] |= {user for _, user in others}
        return inside, inlines, helpers, wrapped
