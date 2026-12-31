"""Structural and behavioral checks for Mode C. A verdict never promotes an exact match."""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from core.broker_zword import vet_tool
from core.run_scope import compiler_timeout
from core.stamp import short_temp_dir
from matching.cxx_source import BUILTIN
from modes.mode_c.oracle import MIN_COVERAGE, OracleBackend, OracleReport, judge
from modes.mode_c.zword_run import run_tool


@dataclass(frozen=True)
class SemanticPolicy:
    max_cast_ratio: float = 0.25
    max_goto_ratio: float = 0.03
    forbid_registers: bool = True
    forbid_bus_helpers: bool = True
    forbid_opaque: bool = True
    forbid_placeholders: bool = True
    forbid_macros: bool = True


@dataclass(frozen=True)
class SemanticLintReport:
    passed: bool
    violations: tuple[str, ...]
    cast_ratio: float
    goto_ratio: float
    statement_count: int
    cast_count: int
    goto_count: int


@dataclass(frozen=True)
class SemanticVerdict:
    accepted: bool
    reasons: tuple[str, ...]
    lint: SemanticLintReport
    compile_error: str | None = None
    oracle: OracleReport | None = None
    mode: Literal["C"] = field(default="C", init=False)
    exact_match: Literal[False] = field(default=False, init=False)


# Consume a comment or literal as a whole, whichever opens first. Keep a literal operand
# marker for casts. Unlike a preprocessed translation unit, macro bodies are checked too.
_TOKEN = re.compile(
    r'(?P<comment>//[^\n]*|/\*.*?\*/)'
    r'|(?P<literal>(?:u8|u|U|L)?(?:R"(?P<delim>[^()\\\s]{0,16})\(.*?\)(?P=delim)"'
    r'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'))'''
    r"|\d(?:[\w.]|'(?=\w))*|\w+|->|::|\+\+|--|&&|##|%:%:|%:|\S",
    re.DOTALL,
)
_REGISTER = re.compile(
    r"[rf](?:[12]?\d|3[01])|fr(?:\d|1[0-5])|dr(?:\d|1[0-4])"
    r"|r(?:[89]|1[0-5])[dwb]?|[xyz]mm(?:\d|[12]\d|3[01])|mach|macl|fpul|fpscr"
    r"|[er](?:[abcd]x|[sd]i|[bs]p)|[asd][0-7]|v[01]|t\d", re.I,
)
_BUS = re.compile(r"(?:rd|wr|read|write)(?:8|16|32|64)|tc_call|prefetch|service_interrupt|mem_[rw]32")
_OPAQUE = re.compile(
    r"__opaque|__unknown_continuation|(?:CONCAT|SUB|ZEXT|SEXT)\w*|undefined[1248]?"
    r"|(?:unaff_|extraout_|in_stack_)\w*|in_[A-Z]\w*"
)
_LOCAL_PLACEHOLDER = re.compile(r"local_[\da-fA-F]+|(?:LAB|loc)_[0-9a-fA-F]{4,}|[a-z]Var\d+|param_\d+")
_PLACEHOLDER = re.compile(
    r"(?:PTR|unk|dword|qword|word|byte|off|g)_[0-9a-fA-F]{4,}"
    r"|(?:sub|FUN|DAT)_[\da-fA-F]+|" + _LOCAL_PLACEHOLDER.pattern
)
_CPP_CASTS = {"static_cast", "dynamic_cast", "const_cast", "reinterpret_cast"}
_HEADERS = {"if", "for", "while", "switch", "catch"}
_EXPR_PREFIX = {"return", "throw", "case", "co_return", "else", "do"}
_TYPE_NAME = re.compile(r"(?:[us](?:8|16|32|64)|\w+_t|[A-Z]\w*)")


def _tokens(source: str) -> list[str]:
    spliced = re.sub(r"\\(?:\r\n?|\n)", "", source).replace("\r", "\n")
    return ["@" if m["literal"] else m[0] for m in _TOKEN.finditer(spliced) if not m["comment"]]


def _forbidden(words: list[str], policy: SemanticPolicy, allowed: frozenset[str]) -> tuple[str, ...]:
    issues = []
    for i, word in enumerate(words):
        if policy.forbid_macros:
            if word in {"##", "%:%:"}:
                issues.append("macro token pasting ##")
            elif word == "define" and i and words[i - 1] in {"#", "%:"}:
                issues.append("macro definition #define")
        if not word.isidentifier():
            continue
        member = i >= 2 and words[i - 1] in (".", "->")
        owner = words[i - 2] if member else ""
        name = "".join(words[i - 2:i + 1]) if member else word
        if policy.forbid_registers:
            register = bool(_REGISTER.fullmatch(word))
            if owner in ("r", "ctx", "regs"):
                register = register or word.lower() in {"r", "a", "d", "sr", "fr", "dr", "regs"}
            elif member:
                register = False
            if register:
                issues.append(f"raw register {name}")
        if policy.forbid_bus_helpers and (
            _BUS.fullmatch(word) or owner == "host" and (word.startswith(("read", "write")) or word == "tick")
        ):
            issues.append(f"bus helper {name}")
        if policy.forbid_opaque and _OPAQUE.fullmatch(word):
            issues.append(f"opaque intrinsic {word}")
        if policy.forbid_placeholders and _PLACEHOLDER.fullmatch(word) and word not in allowed:
            issues.append(f"placeholder {word}")
    return tuple(dict.fromkeys(issues))


def _c_cast(words: list[str], start: int, end: int, aliases: set[str]) -> bool:
    """Distinguish a type followed by an operand from a call, control header or grouped value."""
    if end <= start + 1 or end + 1 >= len(words):
        return False
    before, after = words[start - 1] if start else "", words[end + 1]
    if before.isidentifier() and before not in _EXPR_PREFIX:
        return False
    first, last = words[start + 1], words[end - 1]
    if not first.isidentifier() or first in {"return", "this", "true", "false", "nullptr"}:
        return False
    # "(name)value" is unambiguous even for a typedef declared in another file.
    # Before a possible binary operator, require evidence that the name is a type.
    if not (after.isidentifier() or after[0].isdigit() or after == "@"):
        if after not in {"(", "*", "&", "!", "~", "+", "-", "++", "--"}:
            return False
        if not (first in BUILTIN or last in aliases or _TYPE_NAME.fullmatch(last) or last in {"*", "&", "&&"}):
            return False
    # Only admit nested parentheses for an abstract pointer declarator. The
    # opening stack in _cast_count already guarantees balanced parentheses.
    inside = words[start + 1:end]
    if "(" in inside:
        i = inside.index("(")
        if inside[i + 1] not in {"*", "&", "&&"}:
            return False
        return all(
            t.isidentifier() or t[0].isdigit() or t in {"*", "&", "&&", "::", "(", ")", "[", "]", ",", "."}
            for t in inside
        )
    return all(t.isidentifier() or t in {"*", "&", "&&", "::"} for t in inside)


def _functional_cast(words: list[str], start: int, end: int, aliases: set[str]) -> bool:
    if not start or start + 1 == end:
        return False
    typ = words[start - 1]
    if typ not in BUILTIN and typ not in aliases and not re.fullmatch(r"[us](8|16|32|64)|\w+_t", typ):
        return False
    # int (*callback)(void), int (*)[4], int (function)(int) and function definitions.
    after = words[end + 1] if end + 1 < len(words) else ""
    if after in {"(", "{"} or (after == "[" and words[start + 1] in {"*", "&", "&&"}):
        return False
    before = words[start - 2] if start >= 2 else ""
    if before in {".", "->"} or before.isidentifier() and before not in _EXPR_PREFIX:
        return False
    if words[start + 1] in BUILTIN and words[start + 2] != "(":
        return False
    return True


def _cast_count(words: list[str]) -> int:
    casts, openings, aliases = 0, [], set()
    depth, typedef_depth = 0, None
    for i, word in enumerate(words):
        if word == "{":
            depth += 1
        elif word == "}":
            depth -= 1
        elif word == "typedef":
            typedef_depth = depth
        elif word == "," and depth == typedef_depth and not openings:
            if i and words[i - 1].isidentifier():
                aliases.add(words[i - 1])
        elif word == ";" and depth == typedef_depth:
            if words[i - 1].isidentifier():
                aliases.add(words[i - 1])
            typedef_depth = None
        elif word == "using" and i + 2 < len(words) and words[i + 2] == "=":
            aliases.add(words[i + 1])
        elif word in {"struct", "class", "enum", "union"} and i + 1 < len(words) and words[i + 1].isidentifier():
            aliases.add(words[i + 1])
        elif word in _CPP_CASTS and i + 1 < len(words) and words[i + 1] == "<":
            casts += 1
        elif word == "(":
            openings.append(i)
        elif word == ")" and openings:
            start = openings.pop()
            if typedef_depth == depth and i == start + 3 and words[start + 1] == "*" and words[i - 1].isidentifier():
                aliases.add(words[i - 1])
            casts += _c_cast(words, start, i, aliases) or _functional_cast(words, start, i, aliases)
    return casts


def _statement_count(words: list[str]) -> int:
    count, headers, empty_body = 0, [], False
    for i, word in enumerate(words):
        previous = words[i - 1] if i else ""
        if word in _HEADERS:
            count += 1
        if word == "(":
            headers.append(previous in _HEADERS)
        if word == ";" and not empty_body and previous not in {"", "{", "}", ";", ":", "else", "do"}:
            # Separators in a for header do not terminate statements.
            if not headers or not headers[-1]:
                count += 1
        empty_body = word == ")" and bool(headers) and headers.pop()
    return count


def check_semantic_cleanliness(
    source: str, policy: SemanticPolicy = SemanticPolicy(), *, allowed_symbols: Collection[str] = (),
) -> SemanticLintReport:
    """Only exact, caller-attested declarations can suppress placeholder findings."""
    if isinstance(allowed_symbols, (str, bytes)):
        raise ValueError("allowed_symbols must be a collection of identifiers")
    allowed = frozenset(allowed_symbols)
    for name in allowed:
        if (not isinstance(name, str) or not name.isascii() or not name.isidentifier()
                or _REGISTER.fullmatch(name) or _OPAQUE.fullmatch(name) or _LOCAL_PLACEHOLDER.fullmatch(name)):
            raise ValueError(f"invalid allowed_symbols entry: {name!r}")
    words = _tokens(source)
    violations = list(_forbidden(words, policy, allowed))
    statements = _statement_count(words)
    casts, gotos = _cast_count(words), words.count("goto")
    cast_ratio, goto_ratio = casts / max(statements, 1), gotos / max(statements, 1)
    if cast_ratio > policy.max_cast_ratio:
        violations.append(f"cast ratio {casts}/{statements} exceeds {policy.max_cast_ratio:g}")
    if goto_ratio > policy.max_goto_ratio:
        violations.append(f"goto ratio {gotos}/{statements} exceeds {policy.max_goto_ratio:g}")
    return SemanticLintReport(not violations, tuple(violations), cast_ratio, goto_ratio, statements, casts, gotos)


def verify_semantic_candidate(
    source: str, backend: OracleBackend, *, policy: SemanticPolicy = SemanticPolicy(),
    compile_strict: Callable[[str], str | None] | None = None,
    allowed_symbols: Collection[str] = (),
) -> SemanticVerdict:
    """Check source, optional strict compilation and behavior, without writing project state."""
    lint = check_semantic_cleanliness(source, policy, allowed_symbols=allowed_symbols)
    if not lint.passed:
        return SemanticVerdict(False, lint.violations, lint)
    if compile_strict is not None:
        error = compile_strict(source)
        if error is not None:
            return SemanticVerdict(False, (f"strict compile failed: {error}",), lint, compile_error=error)
    # Legacy Mode C permits painted stacks and a one-block allowance on small functions.
    if not callable(getattr(backend, "stores", None)):
        return SemanticVerdict(False, ("semantic verification requires store-site coverage via stores()",), lint)
    if not {"zero", "junk"}.issubset(backend.fills):
        return SemanticVerdict(False, ("semantic verification requires zero and junk fills",), lint)
    report = judge(backend, source)
    reasons = report.reasons
    if report.accepted and 100 * report.blocks_hit < MIN_COVERAGE * report.blocks_total:
        reasons = (f"block coverage {report.blocks_hit}/{report.blocks_total} < {MIN_COVERAGE}%",)
    return SemanticVerdict(report.accepted and not reasons, reasons, lint, oracle=report)


def _compiler_env(compiler: Path) -> dict[str, str]:
    # Avoid CL/_CL_ overriding warning flags or directing outputs outside the private directory.
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"CL", "_CL_"}}
    if not env.get("INCLUDE"):
        headers = [compiler.parents[3] / "include"]
        kits = Path(r"C:\Program Files (x86)\Windows Kits\10\Include")
        kit = max((p for p in kits.glob("10.*") if (p / "ucrt").is_dir()), default=None)
        if kit:
            headers.extend(kit / part for part in ("ucrt", "shared", "um"))
        env["INCLUDE"] = os.pathsep.join(map(str, headers))
    return env


def msvc_strict_compiler(
    cl_path: Path, flags: Sequence[str] = ("/W4", "/WX", "/TC", "/c"),
) -> Callable[[str], str | None]:
    """Build a compile-only check. Pass /TP in place of /TC for C++."""
    from modes.mode_c.zword import VISUAL_STUDIO

    options = tuple(flags)
    if "/c" not in options and "-c" not in options:
        options += ("/c",)

    def compile_one(source: str) -> str | None:
        try:
            compiler = vet_tool(cl_path, frozenset({"cl.exe"}), (VISUAL_STUDIO,))
            with short_temp_dir("semantic-strict") as folder:
                (folder / "candidate.c").write_text(source, encoding="utf-8")
                command = [str(compiler), "/nologo", *options, "/Focandidate.obj", "candidate.c"]
                done = run_tool(command, compiler_timeout(), cwd=folder, env=_compiler_env(compiler))
                output = (done.stdout + done.stderr).decode("utf-8", "replace").strip()
                if done.returncode or not (folder / "candidate.obj").is_file() or re.search(
                    r"\bwarning [A-Z]+\d+:", output, re.I
                ):
                    return output or f"MSVC produced no object (exit {done.returncode})"
        except (OSError, subprocess.TimeoutExpired) as error:
            return str(error)
        return None

    return compile_one
