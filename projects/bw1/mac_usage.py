"""`null` or `inlined`: once Mac has no such symbol, whether anything uses the item tells which one is right.

A function that something on Mac calls, but that has no address there, was `inlined`; one that nothing calls was
dropped by the linker and is `null`. The Windows binary knows every direct call, those of functions not decompiled yet
included. A caller that contains the function has no such call, though, and leaves an uncalled body behind in a build
linked without /OPT:REF: so a call there justifies `inlined`, but the lack of one is a review, never an error.
Data that a function with a Mac address uses should have one too, unless that build folded the constant: a review.
The rules R1 to R8 are named where they are applied.
"""
from __future__ import annotations

import re

from projects.bw1.data_lint import is_number
from projects.bw1.mac_null import (
    Corpus,
    _eval_pp,
    is_guarded_for,
    is_header,
    is_inline_decl,
    is_pure_virtual_decl,
    is_windows_only_path,
    line_guards,
    unit_stem,
)
from projects.bw1.mac_pe import DLL_BASE, DLLS, WindowsImages, Xrefs
from projects.bw1.mac_source import IDENTIFIER, use_word
from projects.bw1.mac_tree import CPP, VENDORED, matching_units, ours
from projects.bw1.mac_types import ALIASES, base_name, plain

SMALL = 100  # fewer Mac symbols than this are no real symbols.txt: a class missing there proves nothing
_ADDRESS = re.compile(r"[0-9a-f]{8}")
_MAC_CLASS = re.compile(r"__(?:Q\d)?(\d+)(?=[A-Za-z_])")
_ABSENT_WORD = re.compile(r"BW1M(?:CI)?119:?\s+(?:null|inlined)")


def folded_number(source, d):
    """A file-local number or a float computed solely from such constants and never written or escaped."""
    if d.local or d.name.startswith("lbl_") or re.search(r"\b(?:extern|volatile)\b", d.head):
        return False
    if is_number(d):
        return True
    if d.in_class or not re.fullmatch(r"\s*static\s+float\s+\w+\s*=[^;]+", d.head):
        return False
    value = d.head.partition("=")[2].strip()
    constants = {o.name for o in source.decls if o.scope == d.scope and is_number(o) and not o.name.startswith("lbl_")}
    parts = re.split(r"\s*[-+*/]\s*", value)
    if not all(p in constants or re.fullmatch(r"(?:\d+\.?\d*|\.\d+)[fF]?", p) for p in parts):
        return False
    for at in source.uses(d):
        left = source.text[:at].rstrip().removesuffix("::").rstrip()
        right = source.text[at + len(d.name):].lstrip()
        # Peel grouping around the lvalue, but keep function arguments as possible escapes.
        while left.endswith("("):
            if re.search(r"\w\s*\($", left) and not re.search(r"\breturn\s*\($", left):
                return False  # a reference argument may escape
            if not right.startswith(")"):
                break
            left, right = left[:-1].rstrip(), right[1:].lstrip()
        if re.search(r"\breturn$", left) and (owner := source.enclosing(at)):
            # Only the return type matters, not reference parameters or a method's trailing const.
            result = owner.head.partition("(")[0]
            if "&" in result and not re.search(r"\bconst\b", result):
                return False
        if re.search(r"&\s*\w+\s*(?:=\s*\{?|\{)$", left):
            return False  # a reference can write later under another name
        if left.endswith(("&", "++", "--", ",")) or re.match(r"\+\+|--|[-+*/%&|^]?=(?!=)", right):
            return False
    return not any(re.search(rf"\b{re.escape(d.name)}\b", body) for _, body in source.macros)


class TreeCorpus(Corpus):
    """The whole checkout. A file is only parsed when a word that is asked for is in it."""

    whole = True

    def __init__(self, checker):
        self.checker, self.paths, self.outside, self.by_name = checker, None, set(), None

    def index(self):
        """Which files have the words that the null and inlined comments of the touched files are about."""
        checker, words = self.checker, set()
        for path in {*checker.touched, *checker.finishing}:
            source = checker.source(path)
            for d in source.decls:
                if any(_ABSENT_WORD.search(source.lines[n - 1]) for n in d.comments) and (word := use_word(d)):
                    words.add(word)
        if not checker.args.all:  # else `declarations` has them all
            words |= checker.missing_words()
        self.paths = {word: [] for word in words}
        if checker.args.all:
            for path in checker.touched:
                for word in words & checker.source(path).words():
                    self.paths[word].append(path)
            self._look_outside(words)
        else:
            self._grep(sorted(words))

    def _look_outside(self, words):
        """The vendored files are not parsed: any mention there is a use."""
        found = [path for path in self.checker.tree.grep("-l", "-I", "-e", ".", paths=VENDORED) if path.lower().endswith(CPP)]
        self.checker.tree.load(found)
        for path in found:
            self.outside |= words.intersection(IDENTIFIER.findall(self.checker.tree.text(path)))

    def _grep(self, words):
        for at in range(0, len(words), 200):  # a command line has its limits
            some = words[at:at + 200]
            hits = self.checker.tree.grep("-o", "-w", "-I", "-E", "|".join(some))
            for path, _, word in {hit.rpartition(":") for hit in hits}:
                if ours(path):
                    self.paths.setdefault(word, []).append(path)
                elif path.lower().endswith(CPP):
                    self.outside.add(word)
            for word in some:
                self.paths.setdefault(word, [])

    def files(self, word):
        if self.paths is None:
            self.index()
        if word not in self.paths:
            self._grep([word])
        self.checker.tree.load(self.paths[word])
        return sorted(self.paths[word])

    def having(self, word):
        return map(self.checker.source, self.files(word))

    def declarations(self, name, around="", word=None, scope=None):
        """Every declaration of a name, operators included, at least of those in the class `around`. `word` is what a
        file that has one has to spell, if not the name. With a `scope` those of another one may be left out."""
        if self.checker.args.all:
            return self._declared(name, scope)
        found = map(self.checker.source, (p for p in self.files(word or name) if around in self.checker.tree.text(p)))
        return [(s, o) for s in found for o in s.declared.get(name, ())]

    def named(self, d):
        return self._declared(d.name) if self.checker.args.all else super().named(d)

    def siblings(self, d):
        return self._declared(d.name, plain(d.scope)) if self.checker.args.all else super().siblings(d)

    def _declared(self, name, scope=None):
        """All of a name, or only those in a scope."""
        if self.by_name is None:
            self.by_name = {}
            for path in self.checker.touched:
                source = self.checker.source(path)
                for one in source.decls:
                    self.by_name.setdefault(one.name, []).append((source, one))
                    self.by_name.setdefault((one.name, plain(one.scope)), []).append((source, one))
        return self.by_name.get(name if scope is None else (name, scope), [])

    def is_used(self, d):
        return super().is_used(d) or use_word(d) in self.outside


class NullInlinedChecks:
    """The part of `Checker` that judges `null` against `inlined` where `check_absent` found no Mac symbol."""

    def start_usage(self):
        self.corpus = TreeCorpus(self)
        self.unit_evidence, self.exclusions = {}, {}
        self.images = WindowsImages(self.repo, self.main)
        self.live_windows = set()  # (Windows version, address) of every comment that also gives a Mac address
        self.finished = None  # the files that configure.py lists as Matching only
        self.skipped_pe, self.classes = {}, {}  # skipped_pe: (file, line) -> what was looked for

    def missing_binaries(self):
        return "no " + ", ".join(sorted(set(self.skipped_pe.values())))

    def mac_classes(self, version):
        """The outermost class of every Mac symbol, or None if there are too few symbols to tell."""
        if version not in self.classes:
            mac, found = self.mac(version), set()
            for raw in mac.by_raw:
                for m in _MAC_CLASS.finditer(raw):
                    found.add(base_name(raw[m.end():m.end() + int(m[1])]))
            self.classes[version] = found if len(mac.symbols) >= SMALL else None
        return self.classes[version]

    def xrefs(self, win, address, d):
        """What refers to a Windows address; `present` is False without a binary that has it."""
        module = None
        if address >= DLL_BASE:
            folders = d.path.split("/")
            module = next((name for name in DLLS if any(one.startswith(name) for one in folders)), None)
            if module is None:
                return Xrefs(None)
        image = self.images.image(win, module) if win.startswith("BW1W") else None
        return Xrefs(image, address, self.windows(win).functions.get(module, []) if image else [])

    def look_up(self, source, line, d, win, waddr, edited):
        """The xrefs of an 8-digit address, else None; a missing binary is noted for the summary."""
        if not _ADDRESS.fullmatch(waddr):
            return None
        found = self.xrefs(win, int(waddr, 16), d)
        if found.present:
            return found
        if edited:
            self.skipped_pe[source.path, line] = f"orig/{win}/" + ("*.dll" if int(waddr, 16) >= DLL_BASE else "*-decrypted.exe")
        return None

    def check_null_vs_inlined(self, source, line, d, slot, edited):
        win, waddr, version, word, _ = slot

        def report(level, kind, why):
            self.report(level, kind, source.path, line, f"{d or source.lines[line - 1].strip()} says `{version} {word}`, but {why}", edited)

        if d is None or d.kind == "data":
            known = self.windows(win).by_address.get(int(waddr, 16), ()) if win.startswith("BW1W") and _ADDRESS.fullmatch(waddr) else ()
            if word == "inlined" and (d or known and not any(code for _, code in known)):
                report("error", "data-inlined", "data can't be inlined: a Mac address, or `null`")  # R1
            elif word == "null" and d and not folded_number(source, d) and not self.is_not_on_mac(source, line, d, version, waddr) and (user := self.corpus.live_user(d, version)):
                report("review", "unjustified-null", f"{user} has a Mac address and reads this data: check what {user} uses on Mac")  # R8
            return
        if d.kind != "function":
            return
        excluded = self.is_excluded(source, line, version) or is_pure_virtual_decl(d, waddr)
        inline = is_inline_decl(d, waddr) or any(
            is_inline_decl(o) for _, o in self.corpus.siblings(d) if o is not d and o.scope == d.scope and o.params == d.params and o.const == d.const)
        if word == "inlined":
            if excluded:
                report("error", "inlined-on-excluded", "that build does not compile it: `null`")  # R2
            else:
                self.check_inlined(source, line, d, version, win, waddr, inline, edited, report)
        elif not excluded and not self.is_not_on_mac(source, line, d, version, waddr):
            self.check_null(source, line, d, version, win, waddr, inline, edited, report)

    def check_inlined(self, source, line, d, version, win, waddr, inline, edited, report):
        refs = self.look_up(source, line, d, win, waddr, edited)
        if refs and (refs.used or refs.is_dll_export):
            return
        if self.is_dead_local(source, d, refs):
            report("error", "inlined-without-use", "its own file never uses it: `null`")  # R3
        elif refs and not inline:
            if self.is_used_on_mac_only(d) or self.corpus.live_caller(d, version):
                return
            sources = ("the sources only show that something of its name is used" if self.corpus.is_used(d)
                       else "no decompiled source calls it")
            report("review", "inlined-without-use", f"nothing in {win} calls its body directly and {sources}: check whether its "  # R4
                   "byte pattern was inlined elsewhere before choosing `inlined` or `null`")
        elif not self.corpus.is_used(d) and not self.is_bare_checkout(d, waddr):
            report("review", "inlined-without-use", "nothing in the sources uses it: `null`, unless a function yet to be decompiled does")  # R4b

    def check_null(self, source, line, d, version, win, waddr, inline, edited, report):
        refs = self.look_up(source, line, d, win, waddr, edited)
        if win == "BW1W120" and _ADDRESS.fullmatch(waddr):
            rows = self.windows(win).by_address.get(int(waddr, 16), ())
            names = {raw for raw, code in rows if code}
            placeholder = f"fn_{waddr}"
            anonymous = names and all(re.match(rf"^_?[?]?{placeholder}(?:@|$)", n, re.I) for n in names)
            if anonymous and refs and refs.ret_stub and not refs.used and not refs.is_dll_export and d.name.lower() != placeholder:
                report("error", "invented-name", f"an unreferenced one-byte ret stub has only the name {placeholder}")
            if (self.survived_opt_ref(win, waddr) is False
                    and not any(_eval_pp(expr, 0) is False and _eval_pp(expr, 2) is True for expr in line_guards(source)[0][d.start])):
                self.report("review", "missing-version-guard", source.path, line,
                            f"{d} is present in BW1W120 and absent from BW1W100: check #ifndef VERSION_BW1W100", edited)
        if inline and (caller := self.corpus.live_caller(d, version)):
            report("error", "inline-marked-null", f"{caller} has a Mac address and calls it: `inlined`")  # R6a
            return
        if inline:
            if refs and refs.rel_callers:
                report("review", "inline-marked-null", f"{len(refs.rel_callers)} call(s) in {win} reach it: "  # R6b
                       "`inlined`, unless Mac has none of the callers")
        elif refs:
            live = [one for one in dict.fromkeys(refs.rel_callers) if one and (win, f"{one:08x}") in self.live_windows]
            live = [one for one in live if not self.is_call_excluded(d, version, win, one)]
            if live:  # else R7a: nothing refers to it, or only what is itself not known to be on Mac
                report("review", "unjustified-null", "functions with a Mac address call it in "  # R7b
                       f"{win}: " + ", ".join(f"{one:08x}" for one in live[:3]))
        elif caller := self.corpus.live_caller(d, version):
            report("review", "unjustified-null", f"{caller} has a Mac address and calls it: `inlined`")  # R7c
        elif self.survived_opt_ref(win, waddr) and not self.corpus.is_used(d):
            report("review", "unjustified-null", "1.00 kept it although its linker dropped what nothing uses: "  # R7c
                   "a function yet to be decompiled calls it")

    # -- what the rules ask

    def evidence(self, version):
        """Use the checked revision's main and module lists, including extern references."""
        if version not in self.unit_evidence:
            units, names = set(), set()
            for path in self.tree.symbol_files(version):
                splits = self.tree.text(path.removesuffix("symbols.txt") + "splits.txt")
                units.update(unit_stem(unit) for unit in re.findall(r"(?im)^([^\s:][^:\n]*\.(?:cpp|c|h)):", splits))
                if version.startswith("BW1M"):
                    text = self.tree.text(path)
                    for raw in re.findall(r"(?m)^\.?(\S+)\s*=", text):
                        names.add(raw.split("__", 1)[0].casefold())
                        for m in _MAC_CLASS.finditer(raw):
                            names.add(raw[m.end():m.end() + int(m[1])].casefold())
                    units.update(unit_stem(p) for p in re.findall(r"(?i)\b(?:src/)?[\w./\\-]+\.(?:cpp|c|h)\b", text))
            self.unit_evidence[version] = units, names
        return self.unit_evidence[version]

    def is_excluded(self, source, line, version):
        if is_guarded_for(line_guards(source)[0][line], version):
            return True
        win = self.win_of.get(version, "BW1W120")
        key = (version, win, unit_stem(source.path))
        if key not in self.exclusions:
            windows, _ = self.evidence(win)
            mac, names = self.evidence(version)
            companions = [self.source(p) for p in self.tree.companions(source.path, CPP)]
            self.exclusions[key] = is_windows_only_path(source.path, windows, mac, names, companions)
        return self.exclusions[key]

    def is_not_on_mac(self, source, line, d, version, waddr):
        """Whether `null` is right without a look at the uses: not compiled there, of a DLL, or of a class unknown there."""
        if self.is_excluded(source, line, version) or _ADDRESS.fullmatch(waddr) and int(waddr, 16) >= DLL_BASE:
            return True
        classes = self.mac_classes(version) if d.scope else None
        return classes is not None and not {base_name(d.scope[0]), ALIASES.get(base_name(d.scope[0]))} & classes  # R5

    def is_finished(self, path):
        """Whether configure.py says that all of a .cpp file is decompiled."""
        if self.finished is None:
            self.finished = matching_units(self.tree)
        return path in self.finished

    def is_dead_local(self, source, d, refs):
        """Whether d can only be used by its own .cpp file, which does not.

        Without `static` that takes a finished file, and a Windows binary without a call from any other file."""
        if is_header(source.path) or d.scope or not use_word(d) or any(True for _ in source.uses(d)):
            return False
        if re.search(r"\bstatic\b", d.head):
            return True
        if refs is None or not self.is_finished(source.path):
            return False
        return not any(is_header(s.path) and not o.scope for s, o in self.corpus.named(d)) and not self.corpus.is_used(d)

    def is_used_on_mac_only(self, d):
        """Whether an `#ifdef __APPLE__` part uses d, which no Windows binary can show."""
        word = use_word(d)
        return word is not None and any(
            any("__APPLE__" in one for one in line_guards(s)[0][s.line_of(at)]) for s in self.corpus.having(word) for at in s.uses(d))

    def is_bare_checkout(self, d, waddr):
        """A handful of symbols and no .cpp file for the header: a missing use of an inline function shows nothing."""
        if waddr != "inlined" or self.args.strict or len(self.mac("BW1M119").symbols) >= SMALL:
            return False
        return not is_header(d.path) or not self.tree.text(re.sub(r"\.\w+$", ".cpp", d.path))

    def is_call_excluded(self, d, version, win, address):
        """Whether the caller's source shows that Mac's version of it does not call d."""
        if re.search(r"\boperator\s*(?:new|delete)\b", d.head):
            return True  # the NEW macro passes a file and a line only on Windows
        word = use_word(d)
        callers = {(tuple(map(base_name, w.scope)), w.name) for w, code in self.windows(win).at(f"{address:08x}") if code}
        if not word or not callers:
            return False
        sites = [(s, at) for s in self.corpus.having(word) for at in s.uses(d)
                 if (one := s.enclosing(at)) and (tuple(map(base_name, one.scope)), one.name) in callers]
        return bool(sites) and all(is_guarded_for(line_guards(s)[0][s.line_of(at)], version) for s, at in sites)

    def survived_opt_ref(self, win, waddr):
        """True if retained, False if absent, None without comparable code symbols."""
        if not win.startswith("BW1W") or not _ADDRESS.fullmatch(waddr):
            return None
        if win == "BW1W100":
            return True
        names = {raw for raw, code in self.windows(win).by_address.get(int(waddr, 16), ()) if code}
        first = self.windows("BW1W100")
        if not names or not first.functions.get(None) or int(waddr, 16) >= DLL_BASE:
            return None
        return not names.isdisjoint(first.raw)
