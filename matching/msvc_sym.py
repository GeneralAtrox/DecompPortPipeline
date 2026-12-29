"""Deterministic MSVC 32-bit C++ mangled symbol key extraction for clean-room binding.

Preserves symbol kind (data vs static/free vs member), calling convention, `const`
qualification, and coarse parameter ABI categories so clean-room qualified-name matching
cannot silently accept wrong calling conventions, CV-qualifiers, or parameter types.
"""
from __future__ import annotations

import re

_IDENT_PART = re.compile(r"^[A-Za-z_~][A-Za-z0-9_]*$")
_QUAL_NAME_RE = re.compile(r"([A-Za-z_~][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)*)\s*$")
_CC_MAP = {"A": "cdecl", "G": "stdcall", "I": "fastcall", "E": "thiscall"}
_INT_CODES = frozenset("CDEFGHIJK")
_STD_CCS = frozenset({"cdecl", "stdcall", "fastcall", "thiscall"})


def _skip_scoped_name(tail: str, i: int) -> int | None:
    """Advance past an MSVC `@`-terminated qualified name ending in `@@`."""
    n = len(tail)
    while i < n:
        if tail[i] == "@":
            return i + 1
        if tail.startswith("?$", i):
            # Template name ends with `@` after args; refuse templates to avoid conflation.
            return None
        end = tail.find("@", i)
        if end < 0:
            return None
        i = end + 1
    return None


def _parse_type(tail: str, i: int, backrefs: list[str] | None) -> tuple[str, int] | None:
    """Parse one MSVC mangled type starting at `tail[i]`; return `(abi_tag, next_index)`."""
    n = len(tail)
    if i >= n:
        return None
    ch = tail[i]
    if ch in "0123456789":
        if backrefs is None or int(ch) >= len(backrefs):
            return None
        return backrefs[int(ch)], i + 1
    if ch == "X":
        return "v", i + 1
    if ch == "M":
        return "f", i + 1
    if ch == "N":
        return "d", i + 1
    if ch in _INT_CODES:
        return "i", i + 1
    if ch == "_":
        if i + 1 >= n:
            return None
        return ("i" if tail[i + 1] in "NJKW" else "u"), i + 2
    if ch in "PQRS":  # pointer (P/Q/R/S)
        j = i + 1
        if j < n and tail[j] in "ABCD":
            j += 1
        elif j < n and tail[j] in "678":  # function pointer — skip conservatively
            return None
        inner = _parse_type(tail, j, None)
        if inner is None:
            return None
        if backrefs is not None and len(backrefs) < 10:
            backrefs.append("p")
        return "p", inner[1]
    if ch in "AB":  # reference (A/B)
        j = i + 1
        if j < n and tail[j] in "ABCD":
            j += 1
        inner = _parse_type(tail, j, None)
        if inner is None:
            return None
        if backrefs is not None and len(backrefs) < 10:
            backrefs.append("r")
        return "r", inner[1]
    if ch in "UV":  # struct / class
        end = _skip_scoped_name(tail, i + 1)
        if end is None:
            return None
        if backrefs is not None and len(backrefs) < 10:
            backrefs.append("u")
        return "u", end
    if ch == "W":  # enum (`W4Name@@`)
        end = _skip_scoped_name(tail, i + 2)
        if end is None:
            return None
        if backrefs is not None and len(backrefs) < 10:
            backrefs.append("i")
        return "i", end
    return None


def msvc_qualified_name(name: str) -> str | None:
    """Extract the non-templated C++ qualified name from an MSVC decorated symbol, or None."""
    if not name.startswith("?"):
        return None
    special = None
    if name.startswith("??0"):
        special, rest = "ctor", name[3:]
    elif name.startswith("??1"):
        special, rest = "dtor", name[3:]
    elif name.startswith("??"):
        return None
    else:
        rest = name[1:]
    head, sep, _ = rest.partition("@@")
    if not sep or not head:
        return None
    parts = head.split("@")
    if any(not p or p.startswith("?") or not _IDENT_PART.match(p) for p in parts):
        return None
    if special is not None:
        cls = parts[0]
        parts = [cls if special == "ctor" else f"~{cls}", *parts]
    return "::".join(reversed(parts))


def msvc_cpp_keys(name: str) -> tuple[str, ...]:
    """Return typed clean-room lookup keys for an MSVC mangled symbol (most specific first)."""
    qname = msvc_qualified_name(name)
    if not qname:
        return ()
    _, _, tail = name.partition("@@")
    if not tail:
        return ()
    if tail[0] in "0123":
        return (f"cpp:data::{qname}",)
    if tail[0] in "CKSY":
        kind, const, idx = "static", "nc", 1
    elif tail[0] in "AEIMQU":
        if len(tail) < 3 or tail[1] not in "AB":
            return ()
        kind, const, idx = "member", ("c" if tail[1] == "B" else "nc"), 2
    else:
        return ()
    cc = _CC_MAP.get(tail[idx] if idx < len(tail) else "")
    if not cc:
        return ()
    idx += 1
    if name.startswith(("??0", "??1")):
        if idx >= len(tail) or tail[idx] != "@":
            return ()
        idx += 1
    else:
        ret = _parse_type(tail, idx, None)
        if ret is None:
            return ()
        idx = ret[1]
    if idx >= len(tail):
        return ()
    params: list[str] = []
    if tail[idx] == "X":
        idx += 1
    else:
        backrefs: list[str] = []
        while idx < len(tail) and tail[idx] not in "@Z":
            parsed = _parse_type(tail, idx, backrefs)
            if parsed is None:
                return ()
            params.append(parsed[0])
            idx = parsed[1]
        if idx >= len(tail) or tail[idx] not in "@Z":
            return ()
    psig = "".join(params)
    return (f"cpp:fn:{kind}:{cc}:{const}:{psig}::{qname}", f"cpp:fn:any:{const}:{psig}::{qname}")


def lookup_symbol_vas(vas_of: dict[str, set[int]], name: str) -> set[int] | tuple[int, ...]:
    """Resolve exact symbol VAs, falling back to typed clean-room `cpp:` keys for MSVC symbols."""
    known = vas_of.get(name, ())
    if not known and name.startswith("?"):
        for key in msvc_cpp_keys(name):
            if found := vas_of.get(key, ()):
                return found
    return known


def _split_params(arg_str: str) -> list[str]:
    text = arg_str.strip()
    if not text or text == "void":
        return []
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[start:i].strip())
            start = i + 1
    out.append(text[start:].strip())
    return [p for p in out if p]


def _classify_cpp_param(param: str) -> str | None:
    p = param.strip()
    if not p or "..." in p:
        return None
    if "*" in p:
        return "p"
    if "&" in p:
        return "r"
    low = re.sub(r"\b(?:const|volatile|unsigned|signed|struct|class|enum)\b", "", p).strip()
    if low == "float":
        return "f"
    if low == "double":
        return "d"
    if low in ("int", "long", "short", "char", "bool", "bool32_t", "long long", "__int64", "size_t", "uintptr_t", "intptr_t", "word", "dword", "byte"):
        return "i"
    if low in ("unknown", ""):
        return None
    return "u"


def demangled_cpp_key(
    demangled: str, *, cc: str = "", is_free: str = ""
) -> tuple[str, str] | None:
    """Return `(qname, typed_cpp_key)` from a clean-room demangled signature, or None."""
    head, sep, rest = demangled.partition("(")
    head = head.strip()
    if not head or "<" in head or ">" in head or "[" in head or ";" in head:
        return None
    m = _QUAL_NAME_RE.search(head)
    if not m:
        return None
    qname = m[1]
    if not sep or ")" not in rest:
        return None
    arg_str, _, after = rest.rpartition(")")
    const = "c" if re.search(r"\bconst\b", after) else "nc"
    tags: list[str] = []
    for p in _split_params(arg_str):
        tag = _classify_cpp_param(p)
        if tag is None:
            return None
        tags.append(tag)
    psig = "".join(tags)
    cc_norm = cc.strip().lstrip("_").lower()
    if cc_norm in _STD_CCS:
        free_low = is_free.strip().lower()
        if free_low in ("1", "true", "yes", "static", "free"):
            kind = "static"
        elif free_low in ("0", "false", "no", "member") or cc_norm == "thiscall":
            kind = "member"
        else:
            kind = "static" if "::" not in qname else ""
        if kind:
            return qname, f"cpp:fn:{kind}:{cc_norm}:{const}:{psig}::{qname}"
    if cc_norm and cc_norm not in _STD_CCS:
        return None  # custom/unknown calling convention: require exact mangled symbol in symbols.txt
    return qname, f"cpp:fn:any:{const}:{psig}::{qname}"
