"""What the Mac body of a function calls against what our body names."""
from __future__ import annotations

import re
from collections import defaultdict

from projects.bw1_mac_source import WORDS
from projects.bw1_mac_tree import ours, strip_line_comment
from projects.bw1_mac_types import MacName, base_name


CALL = re.compile(r"(?P<qual>(?:[A-Za-z_]\w*(?:<[^<>;(){}]*>)?\s*::\s*)*)(?P<name>~?[A-Za-z_]\w*)\s*(?:<[^<>;(){}=]*>)?\s*\(")
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "catch", "new", "delete", "static_cast", "dynamic_cast",
            "reinterpret_cast", "const_cast", "operator", "defined", "offsetof", "else", "case", "throw", "min", "max", "typeid"}
MAP_COORDS_COPY = {"WholeX", "WholeZ", "Altitude"}  # what CodeWarrior calls to copy a MapCoords
RUNTIME = re.compile(r"^(?:_(?:save|rest)(?:f|g)pr|__(?:nw|nwa|dl|dla|ptmf|dynamic_cast|register|destroy|construct|throw|cvt|div|mod|"
                     r"shl|shr|fix|end_catch|begin_catch|init|ptr_glue|dt|rethrow|unexpected|as|copy))")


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
            version, word, module = self.slot(source.comments[line])
            if word is None or word in WORDS:
                continue
            mac = self.mac(version)
            symbol = next((s for s in mac.by_address.get((module, int(word, 16)), ()) if s.function and s.size), None)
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
        extra = []
        seen = set()
        for m in CALL.finditer(d.body):
            name, qualified = m.group("name"), bool(m.group("qual"))
            before = d.body[:m.start()].rstrip()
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
                extra.append(f"{m.group('qual')}{name}")
        self.bodies.append((d, symbol, names, missing, minor, extra, indirect, unknown))

    def report_calls(self):
        """Callee differences, once calls that sit inside an inline or macro our body does use are set aside."""
        inside = self.inline_users({name for body in self.bodies for name, _ in body[3]})
        for d, symbol, names, missing, minor, extra, indirect, unknown in self.bodies:
            # An inline that Mac has out of line and yet does not call is no explanation, but a likely wrong call.
            wrong = {name.split("::")[-1] for name in extra}
            reached = lambda name: any(user in names - wrong or user in reach for user in inside.get(name, ()))
            reach = set()
            while True:
                more = {name for name in inside if name not in reach and reached(name)}
                if not more:
                    break
                reach |= more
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

    def inline_users(self, wanted):
        """{function: inline functions, macros and file statics of ours whose bodies call it}, three levels deep."""
        inside, done = defaultdict(set), set()
        for _ in range(3):
            wanted = {w for w in wanted if w not in done}
            if not wanted:
                break
            done |= wanted
            pattern = r"\b(" + "|".join(sorted(wanted)) + r")\s*\("
            hits = defaultdict(list)
            for hit in self.tree.grep("-n", "-E", pattern, paths=("src/*.h", "include/*.h", *self.touched)):
                path, line, text = hit.split(":", 2)
                # A declaration is no call: keep lines that call something or sit in a macro.
                if ours(path):
                    hits[path].append((int(line), set(re.findall(pattern, strip_line_comment(text)))))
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
                        users = {macro.group(1)}
                    else:
                        if bodies is None:
                            bodies = [d for d in self.source(path).decls if d.body]
                        users = {base_name(d.scope[-1]) if d.name == "__ct" and d.scope else d.name
                                 for d in bodies if d.start <= line <= d.end}
                    for name in names:
                        inside[name] |= users - {name}
                    wanted |= {u for u in users if not u.startswith("__")}
        return inside
