#!/usr/bin/env python3
"""Whether bw1-decomp sources spell out min() or max() by hand, as the project's own tools/minmax-scan.py finds them.

That tool only lists: it ends with 0 whatever it finds. Its --verify compiles into the checkout. This one takes its list
and fails on it, and writes nothing.

  python projects/bw1/minmax_check.py --repo C:/path/to/checkout src/Black/Abode.cpp              # the whole file
  python projects/bw1/minmax_check.py --repo C:/path/to/checkout --base origin/main src/Black/Abode.cpp

With --base only what the merge base does not have is a fault. Such a place is not proven to have been a macro: where
the macro gives other bytes, compile both and say so in the review.

Exit codes: 0 none; 1 found; 2 bad input; 4 no verdict: the checkout has no minmax-scan.py that can be asked.
"""
from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from types import ModuleType

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.stamp import short_temp_dir
from projects.base import AdapterError
from projects.bw1.change import Change
from projects.bw1.mac_null import line_guards
from projects.bw1.mac_source import Source, match_close
from projects.bw1.mac_virtual import truth
from projects.bw1.project_copy import git_bytes

SCANNED = frozenset({".c", ".cc", ".cpp", ".cxx"})
BAD_INPUT, NO_VERDICT = 2, 4
_SHOWN = 90

type Place = tuple[str, str, tuple[str, ...]]  # enclosing function, expression, preprocessor branch
type Scan = Callable[[Path], list[tuple[Place, str]]]


def scanned(paths: Sequence[str]) -> tuple[str, ...]:
    """Those of the paths that the check reads. A header has no unit of its own to prove a rewrite with."""
    return tuple(path for path in paths if PurePosixPath(path.replace("\\", "/")).suffix.lower() in SCANNED)


def _load(root: Path) -> ModuleType | None:
    tools = root / "tools"
    script = tools / "minmax-scan.py"
    if not script.is_file():
        return None
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(tools))
    try:
        spec = importlib.util.spec_from_file_location("bw1_minmax_scan", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(tools))
    return module if callable(getattr(module, "scan", None)) else None


_ATOM = r"(?:[A-Za-z_]\w*(?:\s*(?:->|::|\.)\s*\w+|\[[^\];]+\])*|(?:-\s*)?\.?\d[\w.]*)"
_CAST = r"\(\s*(?:(?:unsigned|signed)\s+)?[\w:]+(?:\s*[*&])*\s*\)"
_CPP_CAST = r"(?:static|reinterpret|const)_cast\s*<\s*[\w:][\w:\s*&]*>\s*\("
_OPERAND = rf"(?:(?:{_CPP_CAST}|{_CAST}|\()\s*)*{_ATOM}(?:\s*\))*"
_IF = re.compile(rf"\bif\s*\(\s*({_OPERAND})\s*([<>]=?)\s*({_OPERAND})\s*\)\s*(\{{)?\s*"
                 rf"({_ATOM})\s*=\s*({_OPERAND})\s*;(?(4)\s*\}})")
_SELECT = re.compile(rf"({_OPERAND})\s*([<>]=?)\s*({_OPERAND})\s*\?\s*({_OPERAND})\s*:\s*({_OPERAND})"
                     r"(?=\s*(?:[,;:)\]}]|$))")


def _plain(text):
    """Peel only whole wrappers. A C cast ends before its operand, a named cast after it."""
    text = text.strip()
    while text:
        if cast := re.match(_CPP_CAST, text):
            start = cast.end() - 1
        elif text.startswith("("):
            start = 0
        else:
            break
        # match_close returns the last index for an unmatched opener. Keep that index past the operand.
        if text.endswith(")") and match_close(text + " ", start, "(", ")") == len(text) - 1:
            text = text[start + 1:-1].strip()
        elif not start and (cast := re.match(_CAST + r"(?=\s*[\w.(\-])", text)):
            text = text[cast.end():].lstrip()
        else:
            break
    return "".join(text.split())


def _extra(code):
    """Cast-asymmetric comparisons and adjacent halves, even with an older checkout's scanner."""
    prev = None
    for m in _IF.finditer(code):
        a, b, lhs, rhs = map(_plain, (m[1], m[3], m[5], m[6]))
        if a == b or {a, b} != {lhs, rhs}:
            continue
        lower = (m[2][0] == "<") == (a == lhs)
        if prev:
            start, end, target, bound, raised = prev
            if target == lhs and lower != raised and code[end:m.start()].strip() in ("", "else"):
                lo, hi = (bound, rhs) if raised else (rhs, bound)
                yield start, code[start:m.end()], f"two-sided clamp -> CLAMPED({lhs}, {lo}, {hi})"
        prev = m.start(), m.end(), lhs, rhs, lower
        yield m.start(), m[0], f"clamp -> {'max' if lower else 'min'}({lhs}, {rhs})"
    for m in _SELECT.finditer(code):
        # The first and last tokens may include parentheses around the entire conditional or its caller.
        start, end = m.span()
        for _ in range(m[1].count("(") - m[1].count(")")):
            start = code.index("(", start) + 1
        for _ in range(m[5].count(")") - m[5].count("(")):
            end = code.rindex(")", m.start(5), end)
        if code[start] == "(" and (caller := re.search(r"(\w+|[)\]])\s*$", code[:start])) and caller[1] != "return":
            continue  # f(y) is not a grouped y
        a, b, left, right = map(_plain, (code[start:m.end(1)], m[3], m[4], code[m.start(5):end]))
        if a != b and {a, b} == {left, right}:
            yield start, code[start:end], "conditional min/max"


def _places(source: Source, candidates):
    guards = line_guards(source)[0]
    seen = set()
    for at, original, description in candidates:
        # Some scanners join the preceding store into the candidate. Its RHS is not part of the if.
        if (match := re.search(r"\bif\s*\(", original)) and match.start():
            at += match.start()
            original = original[match.start():]
        line = source.line_of(at)
        branch = guards[line]
        if any(truth(expr, 4) is True and all(truth(expr, v) is False for v in range(4))
               and "VERSION_BW1WCI" in expr for expr in branch):
            continue  # Creature Isle's guarded spelling can be required for its codegen
        expression = "".join(original.split())
        if (at, expression) in seen:
            continue
        seen.add((at, expression))
        owner = source.enclosing(at)
        yield (str(owner or ""), expression, branch), f"{line}: {description}"


def scanner(root: Path) -> Scan | None:
    if (module := _load(root)) is None:
        return None

    def scan(path: Path) -> list[tuple[Place, str]]:
        text, found = module.scan(str(path))
        source = Source(str(path), text)
        candidates = []
        for one in found:
            at = getattr(one, "start", None)
            if at is None:
                at = text.find(one.original, source.starts[one.line - 1])
            if at >= 0:
                candidates.append((at, one.original, f"{one.kind}: {_short(one)}"))
        return list(_places(source, [*_extra(source.text), *candidates]))

    return scan


def _short(one) -> str:
    text = " ".join(one.original.split())
    text = text if len(text) <= _SHOWN else f"{text[:_SHOWN]}..."
    return f"`{text}` -> `{one.replacements[0]}`" if one.replacements else f"`{text}`"


def _at_base(root: Path, commit: str, path: str, scan: Scan) -> Counter[Place]:
    """What the file held in that commit. The scan reads files, so it gets a copy outside of the checkout."""
    if not git_bytes(root, "ls-tree", "--name-only", commit, "--", path).strip():
        return Counter()
    with short_temp_dir("dp-minmax") as folder:
        copy = folder / "before.cpp"
        copy.write_bytes(git_bytes(root, "show", f"{commit}:{path}"))
        return Counter(place for place, _ in scan(copy))


def problems(root: Path, paths: Sequence[str], scan: Scan, base: str | None = None) -> list[str]:
    change = Change.since(root, base) if base is not None else None
    whole = change.canonical("src/" + unit for unit in change.newly_matching) if change else []
    found = []
    for path in dict.fromkeys(scanned((*paths, *whole))):
        file = (root / path).resolve()
        if not file.is_relative_to(root) or not file.is_file():
            raise AdapterError(f"no file of the checkout: {path}")
        name = file.relative_to(root).as_posix()
        known = _at_base(root, change.old, name, scan) if change and name not in whole else Counter()
        for place, text in scan(file):
            if known[place]:
                known[place] -= 1
            else:
                found.append(f"{path}:{text}")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=".", help="the bw1-decomp checkout, which is only read")
    parser.add_argument("--base", metavar="COMMIT", help="only what is not in the merge base with this commit")
    parser.add_argument("paths", nargs="+", help="sources; anything else is skipped")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = Path(args.repo).resolve()
    if (scan := scanner(root)) is None:
        print(f"minmax: no tools/minmax-scan.py with a scan() in {root}", file=sys.stderr)
        return NO_VERDICT
    try:
        found = problems(root, args.paths, scan, args.base)
    except (OSError, AdapterError) as error:
        print(f"minmax: {error}", file=sys.stderr)
        return BAD_INPUT
    for one in found:
        print(one)
    print(f"minmax: {len(found)} hand-written min/max in {len(scanned(args.paths))} files")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
