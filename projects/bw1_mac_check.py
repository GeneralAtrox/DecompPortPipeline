"""Every address comment, declaration and body that a change touches, against the Mac symbols and code."""
from __future__ import annotations

import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from projects.bw1_mac_absent import AbsentChecks
from projects.bw1_mac_callees import CalleeChecks
from projects.bw1_mac_source import MAC_OF, MAC_SLOT, WORDS, Source
from projects.bw1_mac_symbols import Mac
from projects.bw1_mac_tree import HEADER_KINDS, ours, strip_line_comment
from projects.bw1_mac_types import base_name, same_scope
from projects.bw1_mac_usage import NullInlinedChecks
from projects.bw1_mac_virtual import OverrideChecks


class Checker(AbsentChecks, NullInlinedChecks, CalleeChecks, OverrideChecks):
    """`tree` is what is checked and `before` what the change started from; None where there is no change."""

    def __init__(self, repo, tree, touched, args, main, before=None):
        self.before = before
        self.repo, self.tree, self.touched, self.args, self.main = repo, tree, touched, args, main
        self.errors, self.reviews, self.untouched, self.checklist = [], [], [], []
        self.notes, self.bodies = [], []
        self.sources, self.macs, self.windows_symbols = {}, {}, {}
        self.win_of = {"BW1M119": "BW1W120", "BW1MCI119": "BW1WCI"}
        self.typedefs, self.claimed_by = set(), defaultdict(dict)
        self.skipped_callees = 0
        self.start_usage()
        self.start_overrides()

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
        if not edited:
            if level != "note":
                self.untouched.append(entry)
        elif entry not in (target := self.errors if level == "error" else self.reviews):
            target.append(entry)

    # -- address comments

    def slot(self, m):
        """(Mac version, address word or None, module) of an address comment."""
        want = MAC_OF.get(m.group("win"), "BW1M119")
        found = MAC_SLOT.search(m.group("rest"))
        if not found or found.group("ver") != want:
            return want, None, None
        return want, found.group("addr").lower(), found.group("mod")

    def check_file(self, path):
        added, deleted = self.touched[path]
        source = self.source(path)
        attached = set()
        for d in source.decls:
            head_edited = any(n in added for n in range(d.start, d.head_end + 1))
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
        self.collect_defines(path, added)

    def check_comment(self, source, line, d, comment_edited, edited):
        m = source.comments[line]
        version, word, module = self.slot(m)
        what = str(d) if d else source.lines[line - 1].strip()
        if word is None:
            if m.group("win").startswith("win") or m.group("waddr") != "purecall":
                level = "error" if comment_edited else "review"
                self.report(level, "missing-slot", source.path, line,
                            f"{what}: `{source.lines[line - 1].strip()}` has no {version} slot{self.suggest(d, version)}", edited)
            return
        if d is None:
            if word in ("null", "inlined"):
                self.check_absent(source, line, None, version, word, edited)
            elif word not in WORDS and not self.mac(version).by_address.get((module, int(word, 16))):
                self.report("error", "bad-address", source.path, line, f"{version} {word} is no symbol", edited)
            return
        if word == "purecall":
            return
        if word in WORDS:
            self.check_absent(source, line, d, version, word, edited)
            if word == "null" and edited and d.kind in ("function", "data"):
                self.checklist.append(("null", source.path, line, what))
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
        source = self.source(path)
        for line, text in enumerate(source.lines, 1):
            m = re.match(r"\s*#\s*define\s+(\w+)(\(?)\s*(.*)", text) if line in added else None
            if m and not m.group(1).endswith("_INCLUDED_H") and (m.group(3) or m.group(2)):
                self.checklist.append(("define", path, line, f"{m.group(1)}{m.group(2) and '(...)'} {m.group(3)}".strip()))

    def prepare(self):
        with ThreadPoolExecutor() as pool:
            grep = pool.submit(self.tree.grep, "-h", "-o", "-E", r"(BW1W[0-9CI]+ [0-9a-z]+ )?BW1M(CI)?119 [0-9a-f]{8}( \([^)]*\))?")
            typedefs = pool.submit(self.tree.grep, "-h", "-E", r"^\s*typedef\b.*;")
            virtual = pool.submit(self.tree.grep, "-h", "-o", "-E", r"\bvirtual\b[^(]*\(")
            versions = ["BW1M119"]
            loads = [pool.submit(self.mac, v) for v in versions]
            self.tree.load(self.touched)
            for load in loads:
                load.result()
            for hit in grep.result():
                m = re.match(r"(?:BW1W\S+ (\S+) )?(BW1M\S+) (\S+)(?: \((.*)\))?", hit)
                if m.group(1):
                    self.live_windows.add((hit.split(" ", 1)[0], m.group(1)))
                key = m.group(4) if m.group(4) in self.mac("BW1M119").modules or m.group(2) != "BW1M119" else None, int(m.group(3), 16)
                self.claimed_by[m.group(2)].setdefault(key, set()).add(m.group(1))
            for hit in typedefs.result():
                m = re.search(r"\(\s*(?:\w+\s*)?\*\s*(\w+)\s*\)\s*\(|(\w+)\s*(?:\[[^\]]*\])?\s*;", strip_line_comment(hit))
                if m:
                    self.typedefs.add(m.group(1) or m.group(2))
            self.virtuals = {m.group(1) for m in (re.search(r"(\w+)\s*\($", hit) for hit in virtual.result()) if m}

        # Headers that declare what the touched .cpp files define.
        self.declarations = defaultdict(list)
        wanted = set()
        for path in self.touched:
            for d in self.source(path).decls:
                if d.body and d.scope and not path.endswith(HEADER_KINDS):
                    wanted.add(base_name(d.scope[0]))
        paths = set(self.touched)
        if wanted and not self.args.all:
            names = "|".join(sorted(wanted))
            paths |= {p for p in self.tree.grep("-l", "-E", rf"^\s*(class|struct)\s+(\w+\s+)?({names})\s*(:|\{{|$)") if ours(p)}
        self.tree.load(paths)
        for path in sorted(paths):
            source = self.source(path)
            for d in source.decls:
                if d.kind == "function" and (d.comments or d.body is None):
                    self.declarations[tuple(base_name(p) for p in d.scope), d.name].append((source, d))

    def run(self):
        self.prepare()
        for path in sorted(self.touched):
            self.check_file(path)
        self.report_calls()
        seen = {(path, line, kind) for path, line, kind, _ in self.errors + self.reviews}
        self.untouched = [e for e in self.untouched if e[:3] not in seen]
