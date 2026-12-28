"""Recover mixed integer and float argument order in generated EE candidates."""
from itertools import combinations
import re

from matching.ps2_calls import _PROTO


def _arguments(text, start):
    """Parse one generated argument list, preserving nested calls and casts."""
    depth = 0
    items = []
    for i in range(start, len(text)):
        ch = text[i]
        if ch in "\n;{}\"'":
            return
        if not depth and ch in ",)":
            item = text[start:i].strip()
            if not item:
                return
            items.append(item)
            if ch == ")":
                return i, items
            start = i + 1
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return


def _sites(text, decl, count):
    name = decl["name"]
    sites = []
    for match in re.finditer(rf"\b{name}\b", text):
        start = match.end() + 1
        if text[start-1:start] != "(" or (sites and start <= sites[-1][1]):
            return
        result = _arguments(text, start)
        if not result or len(result[1]) != count:
            return
        sites.append((start, *result))
    if len(sites) > 1 and sites[0][0] == decl.start("args"):
        return sites


def _orders(args):
    floats = [i for i, a in enumerate(args) if a == "float"]
    integers = [i for i in range(len(args)) if i not in floats]
    if not floats or not integers:
        return
    for positions in sorted(combinations(range(len(args)), len(floats)),
                            key=lambda p: (abs(p[0]-2), p)):
        f, g = iter(floats), iter(integers)
        order = tuple(next(f if i in positions else g) for i in range(len(args)))
        if order != tuple(range(len(args))):
            yield order


def _apply(text, sites, order):
    for start, end, args in reversed(sites):
        text = text[:start] + ", ".join(args[j] for j in order) + text[end:]
    return text


def mixed_arguments(text):
    """Retain order within each register class and change every use of a name.

    These are per-unit hypotheses. Full object comparison is required, and
    multiple source orders may emit the same instructions.
    """
    for decl in _PROTO.finditer(text):
        args = decl["args"].split(", ")
        if ("float" not in args or len(args) > 8 or any(
                a not in ("int", "unsigned int", "float", "void *", "short",
                          "unsigned short", "signed char", "unsigned char", "bool")
                for a in args)):
            continue
        sites = _sites(text, decl, len(args))
        if sites:
            for order in _orders(args):
                yield decl["name"], order, _apply(text, sites, order)

def align_definition(text, symbol, prototype):
    """Suggest a definition argument order from a caller's register classes.

    Refuse definitions with other uses in this unit. Pointer spelling and
    integer signedness are preserved, so this does not assert type identity.
    """
    if len(re.findall(rf"\b{re.escape(symbol)}\b", text)) != 1:
        return
    sig = re.search(rf"\b{re.escape(symbol)}\(([^()\n]*)\) \{{", text)
    if not sig:
        return
    params = sig[1].split(", ")
    if len(params) != len(prototype) or len(params) > 8:
        return

    def category(ty):
        if ty == "float":
            return "float"
        if ty in ("int", "unsigned int", "unsigned short", "short",
                  "unsigned char", "signed char", "bool"):
            return "integer"
        if re.fullmatch(r"(?:void|struct \w+) \*", ty):
            return "pointer"

    actual = []
    for arg in params:
        m = re.fullmatch(r"(.+?[ *])[af]\d+", arg)
        if not m:
            return
        actual.append(category(m[1].strip()))
    wanted = [category(ty) for ty in prototype]
    if None in actual or None in wanted or "float" not in actual:
        return
    orders = [tuple(range(len(params))), *_orders(actual)]
    for order in orders:
        if [actual[j] for j in order] == wanted:
            return _apply(text, [(sig.start(1), sig.end(1), params)], order)


def reconcile_float_calls(text):
    """Drop an inferred trailing float only when every call omits it.

    This repairs a candidate declaration locally. It cannot establish whether
    the callee actually consumes a float register at entry.
    """
    edits = []
    for decl in _PROTO.finditer(text):
        args = decl["args"].split(", ")
        if len(args) < 2 or args[-1] != "float" or "..." in args:
            continue
        name = decl["name"]
        uses = list(re.finditer(rf"\b{name}\b", text))
        if len(uses) < 2 or uses[0].start() != decl.start("name"):
            continue
        for use in uses[1:]:
            if text[use.end():use.end()+1] != "(":
                break
            parsed = _arguments(text, use.end()+1)
            if not parsed or len(parsed[1]) != len(args)-1:
                break
        else:
            edits.append((decl.start("args"), decl.end("args"), ", ".join(args[:-1])))
    for start, end, replacement in reversed(edits):
        text = text[:start] + replacement + text[end:]
    return text
