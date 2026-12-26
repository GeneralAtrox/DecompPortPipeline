"""Declarations that a change adds without the address comment that says where the game has them.

`bw1_data_lint.py` asks the same of the variables of a source without the checkout. Here the whole tree is there: an
item needs no comment of its own where another declaration of it has one.
"""
from __future__ import annotations

import re
from collections import Counter
from functools import cache

from modes.lint_scope import file_scope
from projects.bw1_data_lint import is_folded, is_variable, unplaced
from projects.bw1_mac_null import is_header, is_out_of_class, line_guards
from projects.bw1_mac_source import use_word
from projects.bw1_mac_types import base_name, class_of

LIBRARIES = ("include/", "src/P5/")  # headers that came with a library, which have no addresses
_NOT_OURS = re.compile(r"\b(?:friend|typedef|dllimport)\b")  # declared by its class, a type, or in another program
_EXTERN = re.compile(r"\bextern\b")
_STATIC = re.compile(r"\bstatic\b")
_OWN_COPY = re.compile(r"\b(?:static|const)\b")  # at file scope in a header: each file that includes it has another one
_PURE = re.compile(r"=\s*0\s*$")


@cache
def plain(scope):
    """A scope without its template arguments, which declarations spell in different ways."""
    return tuple(base_name(part) for part in scope)


def item(d):
    """What a declaration is about."""
    return d.kind, plain(d.scope), d.name


def signature(d):
    return item(d), tuple(d.params or ()), d.const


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
        self.bare = cache(self.bare)

    def bare(self, path):
        """[(Decl, level)] of the declarations of a file that have no address comment and may need one."""
        source = self.source(path)
        if path.startswith(LIBRARIES):
            return []
        if not is_header(path):
            externs = [d for d in source.decls if d.kind == "data" and not d.comments and _EXTERN.search(d.head) and "=" not in d.head]
            return [(d, "error") for d in unplaced(source)] + [(d, "review") for d in externs if not _NOT_OURS.search(d.head)]
        outer = ""
        found = []
        for d in source.decls:
            if d.comments or d.kind not in ("function", "data"):
                continue
            in_class = False
            if is_variable(d):  # nothing else asks for it, and it is slow to find out
                outer = outer or file_scope(source.text)
                in_class = outer[d.offset].isspace()
            if level := header_level(d, in_class):
                found.append((d, level))
        return found

    def missing(self, path):
        """[(Decl, level, why)] of those that the change adds, edits or takes the comment from."""
        added = self.touched[path][0]
        found = []
        for d, level in self.bare(path):
            if any(n in added for n in range(d.start, d.head_end + 1)):
                if self.was_bare(path, d):
                    found.append((d, "review", "it had none before either"))
                else:
                    found.append((d, level, ""))
            elif self.lost_comments(path) and any(o.comments and signature(o) == signature(d) for o in self.before_source(path).decls):
                found.append((d, level, "the change takes it away"))
        return found

    def was_bare(self, path, d):
        """Whether the change only edits a declaration that had no comment before."""
        if self.before is None:
            return False
        same = [o for o in self.before_source(path).declared.get(d.name, ()) if item(o) == item(d)]
        bare = [o for o in same if not o.comments]
        if any(signature(o) == signature(d) for o in same):
            return any(signature(o) == signature(d) for o in bare)
        return len(bare) >= sum(item(o) == item(d) and not o.comments for o in self.source(path).declared[d.name])

    def lost_comments(self, path):
        """Whether an address comment of the file as it was is not there any more. No scan: most files keep them all."""
        if self.before is None:
            return False
        before, now = (Counter(line.strip() for line in text.split("\n") if "// BW1W" in line)
                       for text in (self.before.text(path), self.tree.text(path)))
        return bool(before - now)

    def missing_words(self):
        """What to look for in the tree at once, for `placed`."""
        return {search_word(d) for path in self.touched for d, _, _ in self.missing(path)}

    def check_missing(self, source):
        for d, level, why in self.missing(source.path):
            others = [(s, o) for s, o in self.corpus.declarations(d.name, class_of(d.scope), search_word(d)) if o is not d and self.is_same(source, d, s, o)]
            if self.is_placed(d, [o for _, o in others]):
                continue
            is_member = bool(d.scope[len(d.within):])
            if is_member and not is_header(source.path):
                headers = [(s, o) for s, o in others if is_header(s.path)]
                if any(o is one for s, o in headers if s.path in self.touched for one, _, _ in self.missing(s.path)):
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
        return bool(d.scope) or source is other_source or not (_STATIC.search(d.head) or _STATIC.search(other.head))

    @staticmethod
    def is_placed(d, others):
        """Whether another declaration of d has the address. An overload is another function."""
        if is_variable(d):
            return any(o.comments for o in others)
        if any(o.comments and signature(o) == signature(d) for o in others):
            return True
        declared = [o for o in others if not is_out_of_class(o)]  # perhaps by another name of a parameter's type
        return is_out_of_class(d) and len(declared) == 1 and bool(declared[0].comments)
