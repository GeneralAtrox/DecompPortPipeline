"""Every address comment, declaration and body that a change touches, against the Mac symbols and code."""
from __future__ import annotations

import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import cache

from projects.bw1_mac_absent import WINDOWS_OF, AbsentChecks
from projects.bw1_mac_callees import CalleeChecks
from projects.bw1_mac_missing import MissingChecks
from projects.bw1_mac_source import VERSION, WORDS, Source, comment_slots, mac_of, mac_slots
from projects.bw1_mac_symbols import Mac
from projects.bw1_mac_tree import HEADER_KINDS, is_edited, ours, own_headers, strip_line_comment
from projects.bw1_mac_types import base_name, plain, same_scope
from projects.bw1_mac_usage import NullInlinedChecks
from projects.bw1_mac_virtual import OverrideChecks


# The parentheses of a macro only open its parameters where they follow its name at once.
DEFINE = re.compile(r"\s*#\s*define\s+(\w+)(\([^)]*\))?(.*)")
# What counts in an own header on a line that the change did not edit, and what does only in that of a finished unit.
_ADDRESS_KINDS = {"missing-slot", "bad-address"}
_WORD_KINDS = {"false-null", "unjustified-null", "inline-marked-null", "data-inlined", "inlined-on-excluded"}
_BODY_MAX = 120  # characters of a macro's body in the checklist


class Checker(AbsentChecks, NullInlinedChecks, CalleeChecks, OverrideChecks, MissingChecks):
    """`tree` is what is checked and `before` what the change started from; None where there is no change.
    `units` are the .cpp files that the change edits or marks as Matching, and `finished` those that it marks. In their own
    headers a comment without a Mac address, or with a wrong one, counts on a line that the change did not edit too; in
    those of a finished unit a wrong `null` or `inlined` and a declaration without a comment do so as well."""

    def __init__(self, repo, tree, touched, args, main, before=None, units=(), finished=()):
        self.before, self.units, self.finished_units = before, units, finished
        self.companions, self.finishing = {}, {}  # {own header: the lines that are the unit's, or None if all are}
        self.repo, self.tree, self.touched, self.args, self.main = repo, tree, touched, args, main
        self.errors, self.reviews, self.untouched, self.listed = [], [], [], {}  # listed: the checklist, in order
        self.notes, self.bodies, self.reported = [], [], set()
        self.sources, self.macs, self.windows_symbols, self.by_scope = {}, {}, {}, {}
        self.win_of = dict(WINDOWS_OF)
        self.has_symbols = cache(lambda version: f"config/{version}/symbols.txt" in self.tree.symbol_files(version))
        self.typedefs, self.claimed_by = set(), defaultdict(dict)
        self.skipped_callees = 0
        self.start_usage()
        self.start_overrides()
        self.start_missing()

    def source(self, path):
        if path not in self.sources:
            self.sources[path] = Source(path, self.tree.text(path))
        return self.sources[path]

    def mac(self, version):
        if version not in self.macs:
            self.macs[version] = Mac(self.repo, self.main, version, self.tree)
        return self.macs[version]

    def report(self, level, kind, path, line, text, edited):
        entry = (path, line, kind, text)
        counts = (edited or kind in _ADDRESS_KINDS and self.is_own(self.companions, path, line)
                  or kind in _WORD_KINDS and self.is_own(self.finishing, path, line))
        if not counts:
            if level != "note":
                self.untouched.append(entry)
        elif (level == "error", entry) not in self.reported:
            self.reported.add((level == "error", entry))
            (self.errors if level == "error" else self.reviews).append(entry)

    # -- the own headers of the change's units

    @staticmethod
    def is_own(headers, path, line):
        """Whether a line is one of those that count in these own headers."""
        return path in headers and (headers[path] is None or line in headers[path])

    def own_lines(self, units, paths):
        """{own header of these units: the lines that are theirs}. All are in `Room.h` of `Room.cpp`. In a header that has no
        .cpp file of its name, they are those of the classes that a unit defines something of; in one that has another unit
        for the rest, only those of what this one defines."""
        found, classes = dict.fromkeys(own_headers(units, self.tree)), self.defined_classes(units)
        defined = {(plain(d.scope), d.name) for path in units for d in self.source(path).decls if d.scope and (d.body or d.kind == "data")}
        for path in paths if classes else ():
            if path in found or not path.endswith(HEADER_KINDS):
                continue
            source, lines, spans = self.source(path), set(), {}
            is_shared = any(self.tree.text(p) for p in self.tree.companions(path, (".cpp", ".c")))
            for d in source.decls:
                if d.in_class and (name := base_name(d.scope[0])) in classes and (not is_shared or (plain(d.scope), d.name) in defined):
                    first, last = min((d.start, *d.comments)), d.head_end
                    lines.update(d.comments, range(d.start, last + 1))
                    low, high = spans.get(name, (first, last))
                    spans[name] = min(low, first), max(high, last)
            attached = {line for d in source.decls for line in d.comments}
            lines |= {line for line in source.comments if not is_shared and line not in attached and any(low <= line <= high for low, high in spans.values())}
            if lines:
                found[path] = frozenset(lines)
        return found

    # -- address comments

    def slots(self, source, line):
        """The Mac slots of an address comment: its own version's first, then any other one that it has. The other game's
        are left out of a checkout without its symbols."""
        first, *others = map(self.placed, comment_slots(source.lines[line - 1]))
        return [first, *(one for one in others if one.version == first.version or self.has_symbols(one.version))]

    def placed(self, slot):
        """The slot without what stands in parentheses, if that is a remark and no module: `(found by hand)`. It is one only
        where the main program has the address. Else it may be a module's name with a typo, and is shown with the fault."""
        if slot.module is None or slot.word is None or slot.word in WORDS or not self.has_symbols(slot.version):
            return slot
        mac = self.mac(slot.version)
        is_remark = slot.module not in mac.modules and (None, int(slot.word, 16)) in mac.by_address
        return slot._replace(module=None) if is_remark else slot

    def check_file(self, path):
        added, deleted = self.touched[path]
        source = self.source(path)
        attached = set()
        for d in source.decls:
            head_edited = is_edited(added, d)
            for line in d.comments:
                attached.add(line)
                self.check_comment(source, line, d, line in added, line in added or head_edited)
            if path.endswith(HEADER_KINDS) and d.kind == "function" and d.body and d.comments:
                self.check_body(d, added, deleted, d.comments)
            elif not path.endswith(HEADER_KINDS) and d.kind == "function":
                self.check_definition(d, added, deleted, head_edited)
        for line in source.comments:
            if line not in attached:
                self.check_comment(source, line, None, line in added, line in added)
        self.check_missing(source)
        self.collect_defines(path, added)

    def check_companion(self, path):
        """The addresses in a unit's own header, which the change does not edit. Of a finished unit all is asked."""
        source = self.source(path)
        owners = {line: d for d in source.decls for line in d.comments}
        for line in source.comments:
            for slot in self.slots(source, line) if self.is_own(self.companions, path, line) else ():
                if slot.word not in WORDS or self.is_own(self.finishing, path, line):
                    self.check_slot(source, line, owners.get(line), slot, False, False)
        if path in self.finishing:
            self.check_missing(source)

    def check_comment(self, source, line, d, comment_edited, edited):
        for slot in self.slots(source, line):
            self.check_slot(source, line, d, slot, comment_edited, edited)

    def check_slot(self, source, line, d, slot, comment_edited, edited):
        version, word, module = slot.version, slot.word, slot.module
        if word is None:
            what = str(d) if d else source.lines[line - 1].strip()
            if slot.win.startswith("win") or slot.waddr != "purecall":
                level = "error" if comment_edited else "review"
                lack = f"no {version} slot" if len(VERSION.findall(source.lines[line - 1])) < 2 else f"no {version} slot that can be read in every place"
                self.report(level, "missing-slot", source.path, line,
                            f"{what}: `{source.lines[line - 1].strip()}` has {lack}{self.suggest(d, version)}", edited)
            return
        if d is None:
            if word in ("null", "inlined"):
                self.check_absent(source, line, None, slot, edited)
            elif word not in WORDS and not self.mac(version).by_address.get((module, int(word, 16))):
                self.report("error", "bad-address", source.path, line, f"{version} {word} is no symbol", edited)
            return
        if word == "purecall":
            return
        if word in WORDS:
            self.check_absent(source, line, d, slot, edited)
            if word == "null" and edited and d.kind in ("function", "data"):
                self.listed[("null", source.path, line, str(d))] = None
            return
        self.check_symbol(source.path, line, d, version, word, module, edited)

    def suggest(self, d, version):
        if d is None or d.kind != "function":
            return ""
        exact, _ = self.candidates(d, version)
        return "; Mac has " + ", ".join(self.show(s) for s in exact[:3]) if exact else "; no Mac symbol of that name"

    @staticmethod
    def show(symbol):
        return f"{symbol.address:08x} {symbol.name}" + (f" ({symbol.module})" if symbol.module else "")

    def check_symbol(self, path, line, d, version, word, module, edited):
        mac = self.mac(version)
        address = int(word, 16)
        symbols = mac.by_address.get((module, address), [])
        if not symbols:
            others = [s for m in mac.modules for s in mac.by_address.get((m, address), ()) if m != module]
            hint = f"; {self.show(others[0])} is" if others else ""
            self.report("error", "bad-address", path, line,
                        f"{d}: {version} {word}{f' ({module})' if module else ''} is no symbol{hint}{self.suggest(d, version)}", edited)
            return
        symbol = next((s for s in symbols if s.function), symbols[0])
        if d.kind == "data":
            if symbol.function and not symbol.anonymous and symbol.name.params is not None:
                self.report("error", "bad-address", path, line, f"data {d}: {version} {word} is the function {symbol.name}", edited)
            return
        if not symbol.function:
            self.report("error", "bad-address", path, line, f"function {d}: {version} {word} is data ({symbol.raw}){self.suggest(d, version)}",
                        edited)
            return
        if symbol.anonymous:
            self.report("review", "name", path, line, f"{d}: {version} {word} has no name on Mac ({symbol.raw})", edited)
            return
        name = symbol.name
        if name.params is None and not name.scope:
            if name.name != d.name:
                self.report("error", "name", path, line, f"{d}: {version} {word} is {name.raw}", edited)
            return
        if name.raw.lstrip(".") == d.name:
            return
        if name.name not in (d.name, d.name + "A", d.name + "W") and not (d.name == "__op" and name.name.startswith("__")):
            self.report("error", "name", path, line, f"{d}: {version} {word} is {name}", edited)
            return
        if not same_scope(d.scope, name.scope):
            self.report("error", "name", path, line, f"{d}: another class, {version} {word} is {name}", edited)
            return
        if d.template or name.template or d.params is None or name.params is None:
            if d.const != name.const:
                self.report_signature("error", path, line, d, version, "const", name, edited)
            return
        if d.const != name.const:
            self.report_signature("error", path, line, d, version, "const", name, edited)
        if len(d.params) != len(name.params):
            self.report_signature("error", path, line, d, version, f"{len(d.params)} parameter(s)", name, edited)
            return
        problems = self.type_problems(d, name)
        if problems:
            level = "error" if any(p[0] == "error" for _, p in problems) else "review"
            why = ", ".join(f"#{i} {p[1]}" for i, p in problems)
            self.report_signature(level, path, line, d, version, why, name, edited)

    def collect_defines(self, path, added):
        lines = self.source(path).lines
        for line, text in enumerate(lines, 1):
            if "define" not in text or line not in added or not DEFINE.match(text):
                continue
            end = line
            while text.rstrip().endswith("\\"):
                text = text.rstrip()[:-1] + " " + (lines[end] if end < len(lines) else "")
                end += 1
            name, params, body = DEFINE.match(text).groups()
            body = " ".join(body.split())
            if len(body) > _BODY_MAX:
                body = body[:_BODY_MAX].rstrip() + " ..."
            if not name.endswith("_INCLUDED_H") and (body or params):
                self.listed[("define", path, line, f"{name}{'(...)' if params else ''} {body}".strip())] = None

    def claim(self, line):
        """Which Windows address a comment of the tree gives each of its Mac symbols to."""
        for win, waddr, version, word, module in map(self.placed, mac_slots(line)):
            if word in WORDS:
                continue
            if win and mac_of(win) == version:
                self.live_windows.add((win, waddr))
            self.claimed_by[version].setdefault((module, int(word, 16)), set()).add(waddr or None)

    def defined_classes(self, paths):
        """The outermost scopes of what these .cpp files define."""
        return {base_name(d.scope[0]) for path in paths for d in self.source(path).decls
                if (d.body or d.kind == "data") and d.scope and not path.endswith(HEADER_KINDS)}

    def prepare(self):
        with ThreadPoolExecutor() as pool:
            grep = pool.submit(self.tree.grep, "-h", "-E", "BW1M(CI)?119:?[[:space:]]+[0-9a-fA-F]{8}")
            typedefs = pool.submit(self.tree.grep, "-h", "-E", r"^\s*typedef\b.*;")
            virtual = pool.submit(self.tree.grep, "-h", "-o", "-E", r"\bvirtual\b[^(]*\(")
            versions = ["BW1M119"]
            loads = [pool.submit(self.mac, v) for v in versions]
            self.tree.load({*self.touched, *self.units})
            if self.before:
                self.before.load(self.touched)
            wanted = self.defined_classes({*self.touched, *self.units})  # parses the files, while git still searches
            for load in loads:
                load.result()
            for hit in grep.result():
                self.claim(hit)
            for hit in typedefs.result():
                m = re.search(r"\(\s*(?:\w+\s*)?\*\s*(\w+)\s*\)\s*\(|(\w+)\s*(?:\[[^\]]*\])?\s*;", strip_line_comment(hit))
                if m:
                    self.typedefs.add(m.group(1) or m.group(2))
            self.virtuals = {m.group(1) for m in (re.search(r"(\w+)\s*\($", hit) for hit in virtual.result()) if m}

        # Headers that declare what the touched .cpp files define.
        self.declarations = defaultdict(list)
        paths = set(self.touched)
        if wanted and not self.args.all:
            names = "|".join(sorted(wanted))
            paths |= {p for p in self.tree.grep("-l", "-E", rf"^\s*(class|struct)\s+(\w+\s+)?({names})\s*(:|\{{|$)") if ours(p)}
        self.tree.load(paths)
        self.companions = self.own_lines(self.units, paths) if self.units else {}
        self.finishing = self.own_lines(self.finished_units, paths) if self.finished_units else {}
        for path in sorted(paths):
            source = self.source(path)
            for d in source.decls:
                if d.kind == "function" and (d.comments or d.body is None):
                    self.declarations[tuple(base_name(p) for p in d.scope), d.name].append((source, d))

    def run(self):
        self.prepare()
        for path in sorted(self.touched):
            self.check_file(path)
        for path in sorted(set(self.companions) - set(self.touched)):
            self.check_companion(path)
        self.report_calls()
        seen = {(path, line, kind) for path, line, kind, _ in self.errors + self.reviews}
        # A moved definition and the unit's own header can both visit the same comment.
        self.untouched = [e for e in dict.fromkeys(self.untouched) if e[:3] not in seen]
