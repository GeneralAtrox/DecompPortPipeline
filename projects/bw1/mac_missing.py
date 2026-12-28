"""Declarations that a change adds without the address comment that says where the game has them.

`data_lint.py` asks the same of the variables of a source without the checkout. Here the whole tree is there: an
item needs no comment of its own where another declaration of it has one.
"""
from __future__ import annotations

import re
from collections import Counter
from functools import cache

from projects.bw1.data_lint import internal, is_folded, is_variable, null_guarded_builds, unplaced
from projects.bw1.mac_null import is_header, is_out_of_class, line_guards
from projects.bw1.mac_source import use_word
from projects.bw1.mac_tree import is_edited
from projects.bw1.mac_types import class_of, plain

LIBRARIES = ("include/", "src/P5/")  # headers that came with a library, which have no addresses
_NOT_OURS = re.compile(r"\b(?:friend|typedef|dllimport)\b")  # declared by its class, a type, or in another program
_EXTERN = re.compile(r"\bextern\b")
_STATIC = re.compile(r"\bstatic\b")
_OWN_COPY = re.compile(r"\b(?:static|const)\b")  # at file scope in a header: each file that includes it has another one
_PURE = re.compile(r"=\s*0\s*$")


def item(d):
    """What a declaration is about."""
    return d.kind, plain(d.scope), d.name


def signature(d):
    return item(d), tuple(d.params or ()), d.const


def places(source):
    """({signature: how many declarations of it have an address comment, or have none}, the same for each `#if`)"""
    if source.placing is None:
        guards = line_guards(source)[0]
        placed, bare = Counter(), Counter()
        for d in source.decls:
            (placed if d.comments else bare).update((signature(d), (signature(d), guards[d.start])))
        source.placing = placed, bare
    return source.placing


def search_word(d):
    """A word that every declaration of d has to spell."""
    return use_word(d) or class_of(d.scope) or "operator"


def header_level(d, in_class):
    """How surely a header's declaration without a comment is a fault: "error", "review" or None.

    Practically every method and static member of the project has a comment; of the kinds under review many have none."""
    if _NOT_OURS.search(d.head) or is_folded(d):
        return None
    if is_variable(d):
        needed = _STATIC.search(d.head) if in_class else _EXTERN.search(d.head) or not _OWN_COPY.search(d.head)
        return "error" if needed else None
    if d.kind != "function":
        return None
    doubtful = _PURE.search(d.head) or d.template or d.tparams or d.body is not None and (not d.scope or d.name.startswith("__"))
    return "review" if doubtful else "error"


class MissingChecks:
    """The part of `Checker` that looks at declarations without an address comment."""

    def start_missing(self):
        self.bare, self.bare_before = cache(self.bare), cache(self.bare_before)

    def bare(self, path):
        """[(Decl, level)] of the declarations of a file that have no address comment and may need one."""
        return self.bare_of(self.source(path), path)

    @staticmethod
    def bare_of(source, path):
        if path.startswith(LIBRARIES):
            return []
        if not is_header(path):
            externs = [d for d in source.decls if d.kind == "data" and not d.comments and _EXTERN.search(d.head) and "=" not in d.head]
            return [(d, "error") for d in unplaced(source)] + [(d, "review") for d in externs if not _NOT_OURS.search(d.head)]
        decls = [d for d in source.decls if not d.comments and d.kind in ("function", "data")]
        return [(d, level) for d in decls if (level := header_level(d, d.in_class))]

    def missing(self, path):
        """[(Decl, level, why)] of those that the change adds, edits or takes the comment from."""
        added = self.touched.get(path, ((), ()))[0] or set()
        found = []
        for d, level in self.bare(path):
            if is_edited(added, d):
                if self.was_bare(path, d, level):
                    found.append((d, "review", "it had none before either"))
                else:
                    found.append((d, level, ""))
            elif self.lost_comment(path, d):
                found.append((d, level, "the change takes it away"))
            elif level == "error" and self.is_own(self.finishing, path, d.start):
                found.append((d, "review", "configure.py now has its unit as Matching"))
        return found

    def was_bare(self, path, d, level):
        """Whether the change only edits a declaration that lacked its comment before.

        One with the same signature is the same declaration. If there was none, d may be one with another signature by
        now; but every new signature of that name has to come from an old one, those with a comment too: else it is new."""
        if self.before is None:
            return False
        source, before = self.source(path), self.before_source(path)
        same = [o for o in before.declared.get(d.name, ()) if item(o) == item(d)]
        levels = self.bare_before(path)  # one that needed none, as a member that became `static`, did not lack it
        lacking = [o for o in same if levels.get(id(o)) in ("error", level)]
        if any(signature(o) == signature(d) for o in same):
            if not any(signature(o) == signature(d) for o in lacking):
                return False
            (_, was), (_, now) = places(before), places(source)
            keys = signature(d), (signature(d), line_guards(source)[0][d.start])
            return any(0 < now[key] <= was[key] for key in keys)
        ours = [o for o in source.declared[d.name] if item(o) == item(d)]
        kept, known = {signature(o) for o in ours}, {signature(o) for o in same}
        return sum(signature(o) not in kept for o in lacking) >= sum(signature(o) not in known for o in ours)

    def bare_before(self, path):
        """{id of a Decl: its level} of those that lacked a comment before the change."""
        return {id(d): level for d, level in self.bare_of(self.before_source(path), path)}

    def lost_comment(self, path, d):
        """Whether this very declaration had an address comment before the change, however that was spelled. The same
        comment above another declaration does not make up for it."""
        if self.before is None:
            return False
        (was, bare_was), (now, bare_now) = places(self.before_source(path)), places(self.source(path))
        whole, own = signature(d), (signature(d), line_guards(self.source(path))[0][d.start])
        return was[whole] > now[whole] or was[own] > now[own] and bare_now[own] > bare_was[own]

    def missing_words(self):
        """What to look for in the tree at once, for `placed`."""
        return {search_word(d) for path in {*self.touched, *self.finishing} for d, _, _ in self.missing(path)}

    def placed_in_other_windows(self, source, d):
        """Whether a `// BW1W120 null` variable guarded out of BW1W120 matches a data symbol in its active build(s)."""
        builds = null_guarded_builds(source, d)
        if not builds:
            return False
        checked = [build for build in builds if self.has_symbols(build)]
        if not checked:
            return False
        qualified = "::".join((*plain(d.scope), d.name))
        return all(self.windows(build).has_data(source.path, qualified, bool(d.local), bool(d.anonymous)) for build in checked)

    def check_missing(self, source):
        for d, level, why in self.missing(source.path):
            if is_variable(d) and self.placed_in_other_windows(source, d):
                continue
            named = self.corpus.declarations(d.name, class_of(d.scope), search_word(d), plain(d.scope))
            others = [(s, o) for s, o in named if o is not d and self.is_same(source, d, s, o)]
            if self.is_placed(d, [o for _, o in others]):
                continue
            is_member = bool(d.scope[len(d.within):])
            if is_member and not is_header(source.path):
                headers = [(s, o) for s, o in others if is_header(s.path)]
                if any(o is one for s, o in headers if s.path in self.touched or s.path in self.finishing for one, _, _ in self.missing(s.path)):
                    continue  # said there
                if headers:
                    why = why or f"nor has its declaration ({headers[0][0].path}:{headers[0][1].start})"
                else:
                    level = "review"
            elif line_guards(source)[0][d.start] and any(o.comments and s is source for s, o in others):
                level, why = "review", why or "another `#if` has one with an address"
            self.report(level, "missing-address", source.path, d.start,
                        f"{d.qualified() if is_variable(d) else d}: no `// BW1W...` address comment above it" + (f"; {why}" if why else ""), True)

    @staticmethod
    def is_same(source, d, other_source, other):
        """Whether two declarations of one name are of one item. A `static` of another file is not."""
        if d.name != other.name or d.scope != other.scope and plain(d.scope) != plain(other.scope):
            return False
        if d.local or other.local or d.anonymous != other.anonymous:
            return False
        return internal(d) == internal(other) and (not internal(d) or source is other_source)

    @staticmethod
    def is_placed(d, others):
        """Whether another declaration of d has the address. An overload is another function."""
        if is_variable(d):
            return any(o.comments for o in others)
        if any(o.comments and signature(o) == signature(d) for o in others):
            return True
        declared = [o for o in others if not is_out_of_class(o)]  # perhaps by another name of a parameter's type
        return is_out_of_class(d) and len(declared) == 1 and bool(declared[0].comments)
