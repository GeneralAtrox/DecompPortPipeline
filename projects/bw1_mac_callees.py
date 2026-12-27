"""What the Mac body of a function calls against what our body names."""
from __future__ import annotations

import re
from collections import defaultdict
from functools import cache, cached_property

from projects.bw1_mac_inlines import CALL, KEYWORDS, MACRO, InlineChecks, receivers
from projects.bw1_mac_missing import signature
from projects.bw1_mac_source import WORDS
from projects.bw1_mac_tree import HEADER_KINDS, is_edited
from projects.bw1_mac_types import MacName, base_name, class_of


MAP_COORDS_COPY = {"WholeX", "WholeZ", "Altitude"}  # what CodeWarrior calls to copy a MapCoords
_WORDS = re.compile(r"[A-Za-z_]\w*")
_CONSTANT = re.compile(r"[A-Z][A-Z0-9_]+")
_DECLARES = re.compile(r"(?:[\w>*&]\s+|[*&])$"), re.compile(r"[\w>*&]$")  # a declaration: `Foo name(...)`
_USES = re.compile(r"\b(?:return|else|case|new|and|or|not)$|&&$|\*\s*$|&$")
# What CodeWarrior makes instructions of: `fabs` is one, and `sqrt` is `frsqrte` and what makes it exact.
_CRT = frozenset("stricmp strnicmp strdup strlwr strupr strrev strset strnset wcsicmp wcsnicmp wcsdup wcslwr wcsupr "
                 "memicmp itoa ltoa ultoa snprintf vsnprintf getcwd chdir mkdir rmdir unlink access fileno fdopen".split())


def crt_alias(name):
    bare = name.removeprefix("_")
    return (bare if name.startswith("_") else "_" + bare) if bare in _CRT else None


def definition_text(source, d):
    """The original definition, including literals and comments masked by the scanner."""
    return source.whole[d.offset:d.offset + len(d.head) + len(d.body)]


HARDWARE = {"sqrt", "sqrtf", "fabs", "fabsf"}
RUNTIME = re.compile(r"^(?:_(?:save|rest)(?:f|g)pr|__(?:nw|nwa|dl|dla|ptmf|dynamic_cast|register|destroy|construct|throw|cvt|div|mod|"
                     r"shl|shr|fix|end_catch|begin_catch|init|ptr_glue|dt|rethrow|unexpected|as|copy))")


def transitive(start, following):
    """All that follows from the start, itself left out unless it follows from something else."""
    found, more = set(), [start]
    while more:
        new = set(following(more.pop())) - found
        found |= new
        more += new
    return found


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

    def is_other(self, inlines):
        """Whether every call of it is surely of one of these inline functions, whose classes have no such one on Mac."""
        found = [receivers(self.d, *call) for call in self.calls]
        return all(classes and classes <= inlines - self.on_mac for classes in found)


class CalleeChecks(InlineChecks):
    """The part of `Checker` that finds each edited body's Mac function and compares their calls."""

    def find_declaration(self, d):
        """The header (or forward) declaration of a .cpp definition: (source, Decl) or None."""
        options = self.declarations.get((tuple(base_name(p) for p in d.scope), d.name), [])
        options = [o for o in options if o[1] is not d]
        same = [o for o in options if o[1].params == d.params and o[1].const == d.const]
        return (same or (options if len(options) == 1 else [None]))[0]

    @cached_property
    def removed_definitions(self):
        """Definitions lost by a .cpp file, excluding signatures still defined there."""
        removed = defaultdict(list)
        for path, (_, deleted) in self.touched.items():
            if not deleted or not path.lower().endswith(".cpp"):
                continue
            current = {signature(d) for d in self.source(path).decls if d.kind == "function" and d.body is not None}
            for d in self.before_source(path).decls:
                if d.kind == "function" and d.body is not None and signature(d) not in current:
                    removed[signature(d)].append(d)
        return removed

    def moved_definition(self, d):
        """An added head can belong to a definition moved verbatim from another unit."""
        if self.before is None or not d.path.lower().endswith(".cpp"):
            return False
        return any(old.path != d.path and definition_text(self.before_source(old.path), old) == definition_text(self.source(d.path), d)
                   for old in self.removed_definitions.get(signature(d), ()))

    def check_definition(self, d, added, deleted, head_edited):
        if d.body is None:
            return
        found = self.find_declaration(d)
        if found and found[1].comments:
            source, decl = found
            touched = self.touched.get(source.path, (set(), ()))[0]
            if head_edited and not is_edited(touched, decl):
                moved = source.path.endswith(HEADER_KINDS) and not any(n in touched for n in decl.comments) and self.moved_definition(d)
                for line in decl.comments:
                    if line not in touched:
                        self.check_comment(source, line, decl, False, not moved)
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
        names = set(_WORDS.findall(body))
        missing, minor = [], []
        mac_methods = set()
        for raw, count in callees.items():
            name = MacName(raw)
            mac_methods.add(name.name)
            if not name.scope and (alias := crt_alias(name.name)):
                mac_methods.add(alias)
                if alias in names:
                    continue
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
        extra = self.unknown_calls(d, mac, mac_methods)
        self.bodies.append((d, symbol, names, missing, minor, extra, indirect, unknown, mac, mac_methods))

    def unknown_calls(self, d, mac, known):
        """{name: Unknown} of what a body calls that is not among the known names, though Mac has a function of that name."""
        found, seen = {}, set()
        for m in CALL.finditer(d.body):
            name, qualified = m.group("name"), bool(m.group("qual"))
            if name in found:
                found[name].calls.append((m.group("qual"), m.start()))
            if name in KEYWORDS or name in seen or name.startswith("~") or name in known or name.isupper() or _CONSTANT.fullmatch(name):
                continue
            seen.add(name)
            if name in HARDWARE and m["qual"].strip(": ") in ("", "std") and not d.body[:m.start()].rstrip().endswith((".", "->")):
                continue
            start = d.body[max(0, m.start() - 200):m.start()]
            before = start.rstrip()
            if _DECLARES[0].search(start) and _DECLARES[1].search(before) and not _USES.search(before):
                continue
            if not qualified and name in self.virtuals:
                continue
            symbols = [s for s in mac.by_method.get(name.lower(), ()) if s.name.name == name]
            if symbols and (qualified or not any(s.name.template for s in symbols)):  # Get, Set...: receiver unknown
                found[name] = Unknown(d, f"{m.group('qual')}{name}", symbols)
                found[name].calls.append((m.group("qual"), m.start()))
        return found

    def report_calls(self):
        """Callee differences, once calls that sit inside an inline or macro our body does use are set aside."""
        self.inline_named = {}  # {name: the inline functions of ours}, for all that was looked for
        self.sourced, self.inlined_lines, self.are_inline = {}, None, {}
        self.calls_by_body, self.unknown_by_body = {}, {}  # {id: Decl} of the bodies in .cpp files that Mac has `inlined`
        self.find_inlines([body[0] for body in self.bodies])
        inside, inlines, helpers, wrapped = self.inline_users({name for body in self.bodies for name, _ in body[3]})
        self.find_inlines([one for some in helpers.values() for one in some])
        leading = cache(lambda name: transitive(name, lambda one: inside.get(one, ())))
        explaining = cache(lambda name: transitive((None, name), lambda one: inlines.get(one[1], ())))
        for d, symbol, names, missing, minor, extra, indirect, unknown, mac, known in self.bodies:
            # A function that Mac has out of line and yet does not call is a likely wrong call and no explanation, unless
            # it is an inline of ours that calls what Mac's body calls: then CodeWarrior put it into this one.
            classes = defaultdict(set)
            for owner, name in set().union(*(explaining(name) for name, _ in missing)):
                classes[name].add(owner)
            inlined = {name for name, one in extra.items()
                       if one.is_inlined(classes[name]) or one.is_other({class_of(o.scope) for o in self.inline_named.get(name, ())})}
            minor = minor + [extra[name].label for name in extra if name in inlined]
            wrong = set(extra) - inlined
            extra = [extra[name].label for name in extra if name in wrong]
            known = known | {wrapped[name] for name in known if name in wrapped}
            hidden, seen = {}, {id(d): {}}
            for name, sites in self.calls_in(d).items():
                if name in known or name in wrong:
                    continue
                if owners := sorted(classes.get(name, ())):
                    hidden |= self.hidden_in(d, sites, [o for owner in owners for o in helpers[owner, name]], mac, known, seen)
                else:  # one that explains nothing
                    hidden |= self.hidden_in(d, sites, self.inline_named.get(name, ()), mac, known, seen, sure=True)
            extra += [label for name, label in sorted(hidden.items()) if name not in wrong]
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
