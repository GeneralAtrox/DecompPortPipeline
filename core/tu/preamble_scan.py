"""Lexical spans for conflict checks and safe top-level hoisting."""
import re

from core.cxx.c_phases import _LEXERS, replace_trigraphs, without_comments


class StitchConflictError(ValueError):
    def __init__(self, kind: str, symbol: str, units: tuple[str, ...], detail: str):
        self.kind, self.symbol, self.units, self.detail = kind, symbol, units, detail
        super().__init__(f"{kind} {symbol} in {', '.join(units)}: {detail}")


# Map logical positions back to physical spans, including CRLF and continued lines.
_PHASE = re.compile(r"(?:\\|\?\?/)[ \t\v\f]*\r?\n|\r\n?|\?\?[=/'()!<>-]")
_LEX = _LEXERS[-1]  # includes delimited raw strings
_PP = re.compile(r"(?m)^[^\S\n]*(?:#|%:)[^\S\n]*(\w*)(.*)")
_OPERATOR = re.compile(r'\b(?:__pragma|_Pragma)\b(?:\s*\(\s*(?:L?"[^"]*"|\w+\s*\([^()]*\))\s*\))?')


def _scan(source):
    pieces, offsets, start = [], [], 0
    for m in _PHASE.finditer(source):
        pieces.append(source[start:m.start()])
        offsets.extend(range(start, m.start()))
        if not m[0].endswith("\n") or m[0] == "\r\n":
            pieces.append("\n" if m[0].startswith("\r") else replace_trigraphs(m[0]))
            offsets.append(m.start())
        start = m.end()
    offsets.extend(range(start, len(source) + 1))
    logical = "".join(pieces) + source[start:]

    def mask(m):
        if m[0].startswith(("//", "/*")):
            return " " * len(m[0])
        return '"' + "_" * (len(m[0]) - 2) + '"'

    return logical, _LEX.sub(mask, logical), offsets


def _pragmas(fn_id, logical, mask, allowed):
    """Check every branch, including inactive ones. Return spans where moving code is unsafe."""
    stack, branches, pragmas, scopes = [], [], [], []
    events = sorted([*_PP.finditer(mask), *_OPERATOR.finditer(mask)], key=lambda m: m.start())
    directive_end = -1
    for m in events:
        directive = m[1] if m.re is _PP else None
        if directive is not None:
            directive_end = m.end()
        raw = logical[m.start():m.end()].strip()
        if directive in ("if", "ifdef", "ifndef"):
            branches.append((m.start(), False))
        elif directive in ("elif", "else", "endif"):
            if not branches or (branches[-1][1] and directive != "endif"):
                raise StitchConflictError("unbalanced_pp", directive, (fn_id,), raw)
            branches.pop()
            if directive != "endif":
                branches.append((m.start(), directive == "else"))
        elif directive in ("pragma", None):
            pragmas.append(raw)
            arg = without_comments(logical[m.start(2):m.end()], _LEX) if directive else (
                without_comments(raw, _LEX).partition("(")[2].rstrip()[:-1].strip()
            )
            if raw.startswith("_Pragma"):
                arg = arg.removeprefix("L").strip('"')
            head = re.match(r"\s*(\w*)", arg)[1]
            if head and head in allowed and head not in ("pack", "warning"):
                scopes.append((m.start(), m.end()))
                continue
            # A macro definition does not execute its operators here. Its uses may
            # push zero or many times, so they cannot balance an adjacent pop.
            if directive is None and m.start() < directive_end:
                raise StitchConflictError("pragma_bleed", head, (fn_id,), raw)
            pair = re.fullmatch(r"\s*(pack|warning)\s*\(\s*(push|pop)\s*(?:,\s*([0-9]+)\s*)?\)\s*", arg)
            if pair and pair[2] == "push":
                stack.append((head, tuple(branches), m.start()))
            elif pair and not pair[3] and stack and stack[-1][:2] == (head, tuple(branches)):
                scopes.append((stack.pop()[2], m.end()))
            elif (any(scope[0] == head for scope in stack)
                  and re.fullmatch(r"\s*(?:pack\s*\(\s*\d+\s*\)|warning\s*\(\s*"
                                   r"(?:disable|enable|error|default|once|suppress|[1-4])\s*:"
                                   r"[\d\s:;a-zA-Z]+\))\s*", arg)):
                continue
            else:
                raise StitchConflictError("pragma_bleed", head, (fn_id,), raw)
    if branches:
        raise StitchConflictError("unbalanced_pp", "#if", (fn_id,), "missing #endif")
    if stack:
        raise StitchConflictError("pragma_bleed", stack[-1][0], (fn_id,), "missing pop")
    return tuple(pragmas), scopes


def spans(fn_id, mask, scopes):
    """Yield (token, start, end, movable, top_level). Keep local and conditional evidence in place."""
    starts = [0]
    delimiters = ""
    branches, has_else = [], []
    blocked = False
    # Operators act as directives for scope movement, but are not part of a following type.
    mask = _OPERATOR.sub(lambda m: " " * len(m[0]), mask)
    for m in re.finditer(_PP.pattern + r"|[{}();\[\]]", mask):
        token, directive = m[0], m[1]
        left, right = starts[-1], m.end()
        movable = len(starts) == 1 and not branches and not blocked
        if directive is not None:
            partial = bool(mask[left:m.start()].strip())
            if directive in ("if", "ifdef", "ifndef"):
                has_else.append(False)
                branches.append((starts.copy(), delimiters, [], blocked or partial))
            elif directive in ("elif", "else", "endif"):
                initial, opening, ends, was_blocked = branches[-1]
                ends.append(delimiters)
                if directive == "endif":
                    branches.pop()
                    if not has_else.pop():
                        ends.append(opening)
                    if len(set(ends)) != 1:
                        raise StitchConflictError("unbalanced_pp", directive, (fn_id,),
                                                  "conditional branches end at different depths")
                    blocked = was_blocked and len(starts) >= len(initial)
                else:
                    starts = initial.copy()
                    delimiters = opening
                    blocked = was_blocked
                    if directive == "else":
                        has_else[-1] = True
                starts[-1] = right
                continue
            if partial and len(starts) == 1:
                blocked = True
            starts[-1] = right
            if directive not in ("include", "define", "undef"):
                continue
            left = m.start()
            movable = movable and not partial and directive != "undef"
        elif token in ("{", "(", "["):
            delimiters += token
            starts.append(right)
            continue
        elif token in ("}", ")", "]"):
            if not delimiters.endswith({"}": "{", ")": "(", "]": "["}[token]):
                raise StitchConflictError("unbalanced_pp", token, (fn_id,), "unexpected closing delimiter")
            delimiters = delimiters[:-1]
            starts.pop()
            if token != "}":
                continue
            left = starts[-1]
            if (re.match(r"\s*typedef\b", mask[left:m.start()])
                    or re.match(r"\s*(?:struct|class|union|enum)\b[^(){};]*\{", mask[left:m.start()])
                    or re.match(r"\s*;", mask[right:])):
                continue
            movable = len(starts) == 1 and not branches and not blocked
            starts[-1] = right
            if len(starts) == 1:
                blocked = False
        else:
            starts[-1] = right
            if len(starts) == 1:
                blocked = False
        movable = movable and not any(a < right and left < b for a, b in scopes)
        left += len(mask[left:right]) - len(mask[left:right].lstrip())
        yield m, left, right, movable, len(starts) == 1
    if len(starts) != 1:
        raise StitchConflictError("unbalanced_pp", "", (fn_id,), "unclosed delimiter")
