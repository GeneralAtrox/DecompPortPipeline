"""What the Mac body of a function calls against what our body names."""
from __future__ import annotations

import re
from collections import defaultdict
from functools import cache

from projects.bw1_mac_null import is_inline_decl
from projects.bw1_mac_source import WORDS
from projects.bw1_mac_tree import ours, strip_line_comment
from projects.bw1_mac_types import MacName, base_name, class_of


CALL = re.compile(r"(?P<qual>(?:[A-Za-z_]\w*(?:<[^<>;(){}]*>)?\s*::\s*)*)(?P<name>~?[A-Za-z_]\w*)\s*(?:<[^<>;(){}=]*>)?\s*\(")
NAMED = re.compile(r"\b(\w+)\s*\(")
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "catch", "new", "delete", "static_cast", "dynamic_cast",
            "reinterpret_cast", "const_cast", "operator", "defined", "offsetof", "else", "case", "throw", "min", "max", "typeid"}
MAP_COORDS_COPY = {"WholeX", "WholeZ", "Altitude"}  # what CodeWarrior calls to copy a MapCoords
RUNTIME = re.compile(r"^(?:_(?:save|rest)(?:f|g)pr|__(?:nw|nwa|dl|dla|ptmf|dynamic_cast|register|destroy|construct|throw|cvt|div|mod|"
                     r"shl|shr|fix|end_catch|begin_catch|init|ptr_glue|dt|rethrow|unexpected|as|copy))")


# `inline float SquareRoot(float x) { return (float)sqrt(x); }`: another inline function that spells `sqrt` calls it too.
WRAPPER = re.compile(r"\{\s*return\s*(?:\(\s*\w+\s*\)\s*)?(\w+)\s*\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*;\s*\}")
MACRO = "#define"  # what stands for the class of a macro


def transitive(start, following):
    """All that follows from the start, itself left out unless it follows from something else."""
    found, more = set(), [start]
    while more:
        new = set(following(more.pop())) - found
        found |= new
        more += new
    return found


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


class Unknown:
    """A function that ours calls and Mac's body does not, though Mac has one of that name somewhere."""

    def __init__(self, d, label, symbols):
        self.d, self.label, self.on_mac = d, label, {class_of(s.name.scope) for s in symbols}
        self.calls = []  # (qualifier, offset in the body) of each call of it

    def is_inlined(self, inlines):
        """Whether every call of it may be one of those inline functions, given by their classes. Where the text does not
        tell the class of a call, the function that Mac has somewhere has to be such an inline itself."""
        def fits(call):
            classes = receivers(self.d, *call)
            return bool(classes & inlines) or not classes & self.on_mac and bool(self.on_mac & inlines)

        return MACRO in inlines or bool(inlines) and all(map(fits, self.calls))


class CalleeChecks:
    """The part of `Checker` that finds each edited body's Mac function and compares their calls."""

    def find_declaration(self, d):
        """The header (or forward) declaration of a .cpp definition: (source, Decl) or None."""
        options = self.declarations.get((tuple(base_name(p) for p in d.scope), d.name), [])
        options = [o for o in options if o[1] is not d]
        same = [o for o in options if o[1].params == d.params and o[1].const == d.const]
        return (same or (options if len(options) == 1 else [None]))[0]

    def check_definition(self, d, added, deleted, head_edited):
        if d.body is None:
            return
        found = self.find_declaration(d)
        if found and found[1].comments:
            source, decl = found
            if head_edited and decl.start not in self.touched.get(source.path, ((), ()))[0]:
                for line in decl.comments:
                    if line not in self.touched.get(source.path, ((), ()))[0]:
                        self.check_comment(source, line, decl, False, True)
            self.check_body(d, added, deleted, decl.comments, source)
        elif d.comments:
            self.check_body(d, added, deleted, d.comments)

    def check_body(self, d, added, deleted, comments, source=None):
        if self.args.no_callees or d.body is None:
            return
        own = self.source(d.path)
        code = own.text.split("\n") if not hasattr(own, "code") else own.code
        own.code = code
        lines = range(d.start, d.end + 1)
        if not any((n in added and code[n - 1].strip(" \t{}")) or (n in deleted and n < d.end) for n in lines):
            return
        source = source or own
        for line in comments:
            slot = next((one for one in self.slots(source, line) if one.word and one.word not in WORDS), None)
            if slot is None:
                continue
            mac = self.mac(slot.version)
            symbol = next((s for s in mac.by_address.get((slot.module, int(slot.word, 16)), ()) if s.function and s.size), None)
            if symbol:
                self.compare_calls(d, mac, symbol)
            return

    def compare_calls(self, d, mac, symbol):
        result = mac.callees(symbol)
        if result is None:
            self.skipped_callees += 1
            return
        callees, indirect, unknown = result
        body = d.head[d.head.find("("):] + d.body
        names = set(re.findall(r"[A-Za-z_]\w*", body))
        missing, minor = [], []
        mac_methods = set()
        for raw, count in callees.items():
            name = MacName(raw)
            mac_methods.add(name.name)
            label = str(name) + (f" x{count}" if count > 1 else "")
            if name.name == "__ct":
                cls = base_name(name.scope[-1]) if name.scope else ""
                if cls not in names and d.name != "__ct":
                    copy = name.params and len(name.params) == 1 and cls in name.params[0]
                    if name.template or not name.params or copy:
                        minor.append(label)
                    else:
                        missing.append((cls, label))
            elif RUNTIME.match(raw) or name.name.startswith("__"):
                continue
            elif name.name not in names and name.name != d.name:
                if name.template:
                    minor.append(label)
                else:
                    missing.append((name.name, label))
        extra = {}  # name -> Unknown
        seen = set()
        for m in CALL.finditer(d.body):
            name, qualified = m.group("name"), bool(m.group("qual"))
            before = d.body[:m.start()].rstrip()
            if name in extra:
                extra[name].calls.append((m.group("qual"), m.start()))
            if (name in KEYWORDS or name in seen or name.startswith("~") or name in mac_methods or name.isupper()
                    or re.fullmatch(r"[A-Z][A-Z0-9_]+", name)):
                continue
            seen.add(name)
            if re.search(r"(?:[\w>*&]\s+|[*&])$", d.body[:m.start()]) and re.search(r"[\w>*&]$", before) and not re.search(
                    r"\b(?:return|else|case|new|and|or|not)$|&&$|\*\s*$|&$", before):
                continue  # a declaration: `Foo name(...)`
            if not qualified and name in self.virtuals:
                continue
            symbols = [s for s in mac.by_method.get(name.lower(), ()) if s.name.name == name]
            if symbols and (qualified or not any(s.name.template for s in symbols)):  # Get, Set...: receiver unknown
                extra[name] = Unknown(d, f"{m.group('qual')}{name}", symbols)
                extra[name].calls.append((m.group("qual"), m.start()))
        self.bodies.append((d, symbol, names, missing, minor, extra, indirect, unknown))

    def report_calls(self):
        """Callee differences, once calls that sit inside an inline or macro our body does use are set aside."""
        inside, inlines = self.inline_users({name for body in self.bodies for name, _ in body[3]})
        leading = cache(lambda name: transitive(name, lambda one: inside.get(one, ())))
        explaining = cache(lambda name: transitive((None, name), lambda one: inlines.get(one[1], ())))
        for d, symbol, names, missing, minor, extra, indirect, unknown in self.bodies:
            # A function that Mac has out of line and yet does not call is a likely wrong call and no explanation, unless
            # it is an inline of ours that calls what Mac's body calls: then CodeWarrior put it into this one.
            classes = defaultdict(set)
            for owner, name in set().union(*(explaining(name) for name, _ in missing)) if extra else ():
                classes[name].add(owner)
            inlined = {name for name, one in extra.items() if one.is_inlined(classes[name])}
            minor = minor + [extra[name].label for name in extra if name in inlined]
            wrong = set(extra) - inlined
            extra = [extra[name].label for name in extra if name in wrong]
            reach = {name for name, _ in missing if not leading(name).isdisjoint(names - wrong)}
            copies = [(name, label) for name, label in missing if name in MAP_COORDS_COPY]
            if {name for name, _ in copies} == MAP_COORDS_COPY:
                missing = [entry for entry in missing if entry not in copies]
                minor = minor + ["MapCoords copy"]
            minor = minor + [label for name, label in missing if name in reach]
            missing = [label for name, label in missing if name not in reach]
            parts = []
            if missing:
                parts.append("Mac calls, ours does not: " + ", ".join(missing))
            if extra:
                parts.append("ours calls, Mac does not: " + ", ".join(extra))
            if minor and self.args.verbose:
                parts.append("inside an inline or macro of ours, or a container/copy helper: " + ", ".join(minor))
            tail = f" [{indirect} virtual, {unknown} unresolved Mac calls]" if unknown else f" [{indirect} virtual Mac calls]"
            text = f"{d} ({symbol.address:08x})" + "".join(f"\n        {p}" for p in parts) + ("" if not extra else tail)
            entry = (d.path, d.start, "callees", text)
            if entry not in self.reviews:
                (self.reviews if missing or extra else self.notes).append(entry)

    def lines_calling(self, wanted):
        """{path: [(line, names)]} of the lines in headers and touched files that have a wanted name before a parenthesis."""
        hits = defaultdict(list)
        if self.args.all:  # every file is loaded: one pass over them is far quicker than a search for thousands of names
            for path in self.touched:
                for number, line in enumerate(self.tree.text(path).split("\n"), 1):
                    if "(" in line and (names := wanted.intersection(NAMED.findall(strip_line_comment(line)))):
                        hits[path].append((number, names))
            return hits
        pattern = r"\b(" + "|".join(sorted(wanted)) + r")\s*\("
        paths = ("src/*.h", "include/*.h", *(p for p in self.touched if not p.endswith(".h")))
        for hit in self.tree.grep("-n", "-E", pattern, paths=paths):
            path, line, text = hit.split(":", 2)
            if ours(path):
                hits[path].append((int(line), set(re.findall(pattern, strip_line_comment(text)))))
        return hits

    def inline_users(self, wanted):
        """{function: inline functions, macros and file statics of ours whose bodies call it}, three levels deep, and
        {function: (class, name) of those that are sure to be inline}."""
        inside, inlines, done = defaultdict(set), defaultdict(set), set()
        wrapped = {}  # inline function -> the one that it does nothing but call
        for _ in range(3):
            wanted = {w for w in wanted if w not in done}
            if not wanted:
                break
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
                    else:
                        if bodies is None:
                            bodies = [d for d in self.source(path).decls if d.body]
                        around = [(class_of(d.scope) if d.name == "__ct" and d.scope else d.name, d)
                                  for d in bodies if d.start <= line <= d.end]
                        users = {user for user, _ in around}
                        sure = {(class_of(d.scope), user) for user, d in around if is_inline_decl(d)}
                        for user, d in around:
                            if user in names and not d.scope and is_inline_decl(d) and (inner := WRAPPER.fullmatch(d.body)):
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
        return inside, inlines
