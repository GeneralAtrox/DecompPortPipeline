"""Whether a `null` or `inlined` address comment is false: the Mac symbols that could be the same function or data."""
from __future__ import annotations

import re

from projects.bw1_mac_source import mac_of
from projects.bw1_mac_symbols import Windows
from projects.bw1_mac_types import (
    BUILTIN,
    FOREIGN_MODULES,
    GAME_MODULES,
    Demangler,
    Mangled,
    base_name,
    compare_type,
    cpp_type,
    same_scope,
    scope_key,
    similar,
    split_scope,
    strip_top_const,
    template_args,
)


WINDOWS_OF = {"BW1M119": "BW1W120", "BW1MCI119": "BW1WCI"}


class AbsentChecks:
    """The part of `Checker` that compares signatures and judges `null` and `inlined`."""

    @staticmethod
    def type_problems(d, name):
        fixed = d.fixed if len(d.fixed) == len(d.params) else (False,) * len(d.params)
        found = [(i, compare_type(a, b, f)) for i, (a, b, f) in enumerate(zip(d.params, name.params, fixed), 1)]
        return [(i, p) for i, p in found if p]

    def compatible(self, d, symbol):
        """Whether the symbol's parameters could be d's, small spelling differences aside."""
        name = symbol.name
        if d.name == "__op" and not self.converts(d, name):
            return False
        if d.params is None or name.params is None:
            return True
        if len(d.params) != len(name.params):
            return False
        fixed = d.fixed if len(d.fixed) == len(d.params) else (False,) * len(d.params)
        return all(self.type_fits(d, a, b, f) for a, b, f in zip(d.params, name.params, fixed))

    def type_fits(self, d, cpp, mac, fixed=False):
        """Whether two parameter types could be one: T takes any type, Head<T>& only a reference to another Head."""
        own = getattr(d, "tparams", ())
        used = own and set(re.findall(r"[A-Za-z_]\w*", cpp)) & set(own)
        mac = strip_top_const(mac.replace("[]", "*"))
        if cpp.endswith("&") and mac.endswith("&") and cpp.endswith(" const&") != mac.endswith(" const&"):
            return False
        if used:
            shape = re.compile(r"^(.*?)((?: const|[*&])*)$")
            (cpp_base, cpp_tail), (mac_base, mac_tail) = (shape.match(t).groups() for t in (cpp, mac))
            cpp_tail, mac_tail = cpp_tail.replace(" const", ""), mac_tail.replace(" const", "")
            if cpp_base in own:
                return mac_tail.endswith(cpp_tail)
            return cpp_tail == mac_tail and same_scope(split_scope(base_name(cpp_base)), split_scope(base_name(mac_base)))
        problem = compare_type(cpp, mac, fixed)
        if problem and problem[1] == "unresolved typedef?":
            return bool(re.fullmatch(r"[A-Z][A-Z0-9_]+|\w+_t", cpp)) or cpp in self.typedefs
        if problem and problem[1] in ("const", "pointer vs reference"):  # compare_type stops there: MapCell* is no MapCoords&
            problem = compare_type(*(re.sub(r"(?: const| volatile|[*&])*$", "", t) for t in (cpp, mac)), fixed) or problem
        if problem and problem[1] in ("type", "indirection"):
            return False
        a, b = template_args(cpp), template_args(mac)
        return a == b or None in (a, b) and problem is None

    def converts(self, d, name):
        """Whether a Mac `__op<type>` is the conversion operator d."""
        m = re.search(r"\boperator\s+([^()]+)\(", d.head or "")
        try:
            return bool(m) and self.type_fits(d, strip_top_const(cpp_type(m.group(1))), Demangler(name.name[4:]).type())
        except (Mangled, TypeError):
            return False

    def identical(self, d, name):
        """Whether d and a Mac name are one function beyond doubt: same parameters, same const-ness, no template."""
        if name.template or getattr(d, "tparams", ()) or d.params is None or name.params is None:
            return False
        return d.const == name.const and len(d.params) == len(name.params) and not self.type_problems(d, name)

    # -- `null` and `inlined`

    def windows(self, version):
        if version not in self.windows_symbols:
            self.windows_symbols[version] = Windows(self.repo, self.tree, version)
        return self.windows_symbols[version]

    def owners(self, version, symbol):
        """Windows addresses whose comments give this symbol, or its copy in another Mac module; None if none does."""
        claims = self.claimed_by[version]
        copies = [s for s in self.mac(version).by_raw[symbol.raw.lstrip(".")] if s.module != symbol.module]
        found = [claims[s.module, s.address] for s in (symbol, *copies) if (s.module, s.address) in claims]
        return set().union(*found) if found else None

    def lookup(self, version, scope, name, function, c_linkage=None):
        """Mac symbols of this very class and name. c_linkage: whether ours is `extern "C"`, as far as is known."""
        if (by_scope := self.by_scope.get((version, name, function))) is None:
            by_scope = self.by_scope[version, name, function] = {}  # a hundred classes ask for the same `__ct`
            for s in self.mac(version).named(name, function):
                if s.name.name == name or function and name == "__op" and s.name.name.startswith("__op"):
                    by_scope.setdefault(scope_key(tuple(s.name.scope)) if s.name.scope else None, []).append(s)
        out = []
        for s in by_scope.get(scope_key(tuple(scope)) if scope else None, ()):
            mac = s.name
            if not scope and not c_linkage:
                # A bare C name: MD5's Encode is not our Encode(char const*, char*, int), MoreFiles' DeleteDirectory not ours.
                if mac.params is None and (s.module in FOREIGN_MODULES or function and f"_{name}" in self.windows(self.win_of[version]).raw):
                    continue
            out.append(s)
        return out

    def candidates(self, d, version):
        """(unclaimed Mac symbols of this very class::name, unclaimed symbols of a similar name or class)"""
        mac = self.mac(version)
        scope = [base_name(p) for p in d.scope]
        special = d.name.startswith("__")
        exact = [s for s in self.lookup(version, d.scope, d.name, True)
                 if self.owners(version, s) is None and (self.compatible(d, s) or d.scope and not special)]
        if special or exact or d.name.startswith("fn_"):
            return exact, []
        named = [s for s in mac.by_method.get(d.name.lower(), ()) if s.function]
        if not d.scope:  # a file static here, a class's static there
            return exact, [s for s in named if len(named) <= 2 and len(d.name) >= 10 and s.name.name == d.name and s.name.scope
                           and s.module in GAME_MODULES and self.compatible(d, s) and self.owners(version, s) is None]
        near = [s for s in named if not same_scope(d.scope, s.name.scope) and s.name.name.lower() == d.name.lower()
                and s.module in GAME_MODULES and self.compatible(d, s) and self.owners(version, s) is None
                and s.name.scope and (similar(scope[-1], base_name(s.name.scope[-1])) or (len(named) <= 2 and len(d.name) >= 10))]
        if not near and len(d.name) >= 5:
            # ProcessAll here, Process there: one name extends the other in a similar class.
            low = d.name.lower()
            for suffix in ("all", "inline", "s"):
                other = low[:-len(suffix)] if low.endswith(suffix) else low + suffix
                for s in mac.by_method.get(other, ()):
                    if (s.name.scope and similar(scope[-1], base_name(s.name.scope[-1])) and self.owners(version, s) is None
                            and not s.name.template and self.compatible(d, s)):
                        near.append(s)
        return exact, near

    def check_absent(self, source, line, d, slot, edited):
        """A `null` or `inlined` comment: Mac must have neither the declaration's name nor the Windows symbol's."""
        win, address, version, word, _ = slot
        text = d.head if d else source.lines[line].strip() if line < len(source.lines) else ""
        what = str(d) if d else text
        names = self.windows(win).at(address) if win.startswith("BW1W") else []
        self.win_of[version] = win if win.startswith("BW1W") and mac_of(win) == version else WINDOWS_OF[version]
        same = [w for w, _ in names if d and w.name == d.name and same_scope(d.scope, w.scope)]
        hits = []  # (level, symbols)
        if d and d.kind in ("function", "data") and d.name not in BUILTIN | {"?"}:
            hits.append(self.judge(d, version, address, same[0] if same else None))
        if not same:
            # The declaration is unreadable or named otherwise. DLLs overlap: then the name has to be in the source line.
            others = [(w, code) for w, code in names if len(names) == 1 or w.name in re.findall(r"\w+", text)]
            for w, code in others:
                named = self.lookup(version, w.scope, w.name, code, w.c_linkage)
                found = [s for s in named if self.unowned(version, s, address)]
                fits = [s for s in found if d and d.kind == "function" and self.compatible(d, s)]
                sure = bool(fits) or len({s.raw for s in named}) == 1
                if d and d.kind == "function" and d.name == w.name:
                    # Another class's method, inherited or folded with ours by the linker: ours may well be missing.
                    found, sure = fits, False
                hits.append(("error" if sure else "review", fits or found) if found else (None, []))
            if d is None and not others:
                self.report("review", "unparsed", source.path, line, f"`{source.lines[line - 1].strip()}`: cannot tell what `{what}` is", edited)
        level, found = min(hits, key=lambda hit: ("error", "review", None).index(hit[0]), default=(None, []))
        if level:
            self.report(level, "false-null", source.path, line,
                        f"{what} says `{version} {word}`, but Mac has " + ", ".join(self.show(s) for s in found[:3]), edited)
        elif d and d.kind in ("function", "data"):
            near = self.candidates(d, version)[1] if d.kind == "function" else [
                s for s in self.mac(version).named(d.name, False) if len(d.name) >= 5 and s.name.name == d.name
                and bool(s.name.scope) != bool(d.scope) and s.module in GAME_MODULES and self.owners(version, s) is None]
            if near:
                self.report("review", "moved", source.path, line,
                            f"{d} says `{version} {word}`; unclaimed on Mac: " + ", ".join(self.show(s) for s in near[:3]), edited)
        if not level:
            self.check_null_vs_inlined(source, line, d, slot, edited)

    def unowned(self, version, symbol, address):
        """Whether no comment gives the symbol, or only another one of the same Windows address."""
        owners = self.owners(version, symbol)
        return owners is None or bool(re.fullmatch(r"[0-9a-f]{8}", address)) and address in owners

    def judge(self, d, version, address, windows):
        """("error"|"review"|None, Mac symbols that say a `null` or `inlined` on d is false)"""
        function = d.kind == "function"
        found = self.lookup(version, d.scope, d.name, function, windows.c_linkage if windows else getattr(d, "c_linkage", None))
        if not function:
            found = [s for s in found if d.scope or self.unowned(version, s, address)]
            return ("error" if found else None), found
        # A symbol another comment gives is that one's overload, unless class and signature are the very same.
        free = [s for s in found if self.unowned(version, s, address) or d.scope and self.identical(d, s.name)]
        overloads = [o for _, o in self.declarations.get((tuple(base_name(p) for p in d.scope), d.name), ()) if o is not d]
        others = [o for o in overloads if (o.params, o.const) != (d.params, d.const)]
        fits = [s for s in free if self.compatible(d, s)
                and (self.identical(d, s.name) or not any(self.identical(o, s.name) for o in others))]
        if fits:
            instances = [s for s in fits if s.name.template]
            if len(instances) < len(fits):
                return "error", [s for s in fits if not s.name.template]
            args = [template_args(p) for p in windows.scope if "<" in p] if windows else []
            if args:  # the comment's address is one instance: Mac has to have that one
                own = [s for s in instances if [template_args(p) for p in s.name.scope if "<" in p] == args]
                return ("error", own) if own else ("review", instances)
            return "error", instances
        special = d.name.startswith("__")
        if not free or special or getattr(d, "tparams", ()) or d.template or any(s.name.template for s in free):
            return None, []
        if free and all(any(a.endswith("&") and b.endswith("&") and a.endswith(" const&") != b.endswith(" const&")
                            for a, b in zip(d.params or (), s.name.params or ())) for s in free):
            return None, []  # a different reference overload, even if it is the only Mac symbol of this name
        if len({s.raw for s in found}) == 1 and not others:
            # The only one of its name on either side: the same function with a wrong signature.
            ours, mac = d.params or [], free[0].name.params or []
            short = min(len(ours), len(mac))
            if d.scope or free[0].module not in FOREIGN_MODULES and short and ours[:short] == mac[:short]:
                return "error", free
        return ("review", free) if d.scope and len(free) <= 2 and not others else (None, [])
