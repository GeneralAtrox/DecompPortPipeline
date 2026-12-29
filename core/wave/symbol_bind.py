"""Clean-room symbol table and shared include-dir binding for `dp.py wave`.

Loads `dtk`-style `symbols.txt` files and optional `PeTables` metadata into `LinkedTarget`
symbol maps while strictly stripping placeholder data/string labels (`str_`, `lbl_`, `flt_`,
`dbl_`, `unk_`, `dat_`, `g_0x`) so anonymous `.rdata` literals always verify by content.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.codec import require
from matching.reloc_compare import stated_address

_DTK_SYM = re.compile(r"^(\S+)\s*=\s*([^:]+):(0x[0-9a-fA-F]+);")
_PLACEHOLDER_PREFIXES = ("str_", "lbl_", "flt_", "dbl_", "unk_", "dat_", "g_0x")
_RODATA_SECTIONS = frozenset({".rdata", ".rodata", ".sdata2", ".rodata.str1.1", ".rodata.str1.4"})
_QUAL_NAME_RE = re.compile(r"([A-Za-z_~][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)*)\s*$")
_NON_GLOBAL_SCOPES = frozenset({"local_static_guard", "func_local_static", "tu_static"})


def normalize_qualified_cpp(signature: str) -> str | None:
    """Extract a non-templated C++ qualified name from a clean-room demangled signature."""
    head = signature.partition("(")[0].strip()
    if not head or "<" in head or ">" in head or "[" in head or ";" in head:
        return None
    m = _QUAL_NAME_RE.search(head)
    if not m:
        return None
    qname = m[1]
    if stated_address(qname) is not None or is_placeholder_data_symbol(qname):
        return None
    return qname


def qualified_cpp_symbols(pe_tables) -> dict[str, tuple[int, ...]]:
    """Map clean-room non-templated C++ qualified names to unique VAs (excluding withdrawn rows)."""
    if pe_tables is None:
        return {}
    withdrawn = getattr(pe_tables, "withdrawn_vas", frozenset())
    found: dict[str, set[int]] = {}
    for va, dem in getattr(pe_tables, "fn_names_by_va", {}).items():
        if va not in withdrawn and (q := normalize_qualified_cpp(dem)):
            found.setdefault(q, set()).add(va)
    for va, info in getattr(pe_tables, "fn_sigs_by_va", {}).items():
        if va not in withdrawn and info and len(info) >= 5 and (q := normalize_qualified_cpp(info[4])):
            found.setdefault(q, set()).add(va)
    owners = getattr(pe_tables, "global_owners", {})
    for va, info in getattr(pe_tables, "globals_by_va", {}).items():
        if va in withdrawn or not info:
            continue
        prop = (info[0] or "").strip()
        owner, scope = owners.get(va, ("", ""))
        if not prop or is_placeholder_data_symbol(prop) or scope in _NON_GLOBAL_SCOPES:
            continue
        if owner and "<" not in owner and _SAFE_IDENT.match(prop):
            found.setdefault(f"{owner}::{prop}", set()).add(va)
        elif not owner and _SAFE_IDENT.match(prop):
            found.setdefault(prop, set()).add(va)
    return {name: (next(iter(vas)),) for name, vas in found.items() if len(vas) == 1}


def is_placeholder_data_symbol(name: str) -> bool:
    """True for synthetic data/string labels that would block `.rdata` content matching."""
    bare = name[1:] if name.startswith("_") and not name.startswith("__") else name
    return bare.startswith(_PLACEHOLDER_PREFIXES)


def parse_dtk_symbols_txt(path: str | Path) -> dict[str, set[int]]:
    """Parse a clean-room `dtk` `symbols.txt` into `{symbol_name: {va, ...}}`."""
    resolved = assert_clean_room_path(Path(path))
    require(resolved.is_file(), f"symbols_txt does not exist: {resolved}")
    out: dict[str, set[int]] = {}
    for line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _DTK_SYM.match(line.strip())
        if not m:
            continue
        name, section, va = m[1], m[2].strip().lower(), int(m[3], 16)
        if is_placeholder_data_symbol(name) and (
            section in _RODATA_SECTIONS or not name.lstrip("_").startswith("lbl_")
        ):
            continue
        out.setdefault(name, set()).add(va)
        # Provide C __cdecl leading-underscore alias for undecorated names.
        if not name.startswith(("?", "_", "@")):
            out.setdefault("_" + name, set()).add(va)
    return out


def merge_cleanroom_symbols(
    base: Mapping[str, Collection[int]],
    *,
    symbols_txt: Sequence[str | Path] = (),
    pe_tables=None,
) -> dict[str, tuple[int, ...]]:
    """Merge base program symbols, `dtk` `symbols.txt`, and non-placeholder `PeTables` globals."""
    merged: dict[str, set[int]] = {}
    for name, vas in base.items():
        if is_placeholder_data_symbol(name):
            continue
        merged.setdefault(name, set()).update(vas)

    for path in symbols_txt:
        for name, vas in parse_dtk_symbols_txt(path).items():
            merged.setdefault(name, set()).update(vas)

    if pe_tables is not None:
        withdrawn = getattr(pe_tables, "withdrawn_vas", frozenset())
        owners = getattr(pe_tables, "global_owners", {})
        for va, info in getattr(pe_tables, "globals_by_va", {}).items():
            if va in withdrawn or not info:
                continue
            prop = (info[0] or "").strip()
            owner, scope = owners.get(va, ("", ""))
            if not prop or is_placeholder_data_symbol(prop) or owner or scope in _NON_GLOBAL_SCOPES:
                continue
            merged.setdefault(prop, set()).add(va)
            if not prop.startswith(("?", "_", "@")):
                merged.setdefault("_" + prop, set()).add(va)
        for qname, vas in qualified_cpp_symbols(pe_tables).items():
            merged.setdefault(f"cpp::{qname}", set()).update(vas)

    return {name: tuple(sorted(vas)) for name, vas in merged.items()}


def shared_include_flags(include_dirs: Sequence[str | Path], family: str) -> tuple[str, ...]:
    """Return compiler include flags for vetted clean-room shared header directories."""
    prefix = "/I" if family in ("msvc", "icl") else "-I"
    flags: list[str] = []
    for raw in include_dirs:
        folder = assert_clean_room_path(Path(raw)).resolve()
        require(folder.is_dir(), f"shared include dir does not exist: {folder}")
        flags.append(f"{prefix}{folder}")
    return tuple(flags)


_SAFE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _global_ctype(hint: str, size: int) -> str:
    h = (hint or "").lower()
    if "float" in h:
        return "float"
    if "double" in h:
        return "double"
    if "char" in h or "ascii" in h:
        return "char*"
    if size == 1:
        return "unsigned char"
    if size == 2:
        return "unsigned short"
    if size == 8:
        return "unsigned __int64"
    return "unsigned int"


def emit_shared_headers(
    out_dir: str | Path,
    *,
    pe_tables=None,
    symbols_txt: Sequence[str | Path] = (),
) -> Path:
    """Emit minimal clean-room C++03 shared header stubs from PeTables and dtk symbols.txt.

    Generated headers keep `extern` declarations out of `.cpp` implementations and provide
    forward/global declarations backed by clean-room tables (excluding withdrawn ABI rows).
    """
    root = assert_clean_room_path(Path(out_dir))
    root.mkdir(parents=True, exist_ok=True)
    withdrawn = getattr(pe_tables, "withdrawn_vas", frozenset()) if pe_tables else frozenset()

    fwd_lines = ["#ifndef CLEANROOM_FWD_INCLUDED_H", "#define CLEANROOM_FWD_INCLUDED_H", ""]
    rtti_sizes = getattr(pe_tables, "rtti_sizes", {}) if pe_tables else {}
    for cls in sorted(rtti_sizes):
        if _SAFE_IDENT.match(cls):
            fwd_lines.append(f"struct {cls};")
    fwd_lines += ["", "#endif /* CLEANROOM_FWD_INCLUDED_H */", ""]
    (root / "cleanroom_fwd.h").write_text("\n".join(fwd_lines), encoding="utf-8")

    glob_lines = [
        "#ifndef CLEANROOM_GLOBALS_INCLUDED_H",
        "#define CLEANROOM_GLOBALS_INCLUDED_H",
        '#include "cleanroom_fwd.h"',
        "",
    ]
    seen_globs: set[str] = set()
    if pe_tables is not None:
        owners = getattr(pe_tables, "global_owners", {})
        for va, info in sorted(getattr(pe_tables, "globals_by_va", {}).items()):
            if va in withdrawn or not info:
                continue
            prop, hint, size = info
            prop = (prop or "").strip()
            owner, scope = owners.get(va, ("", ""))
            if not prop or owner or scope in _NON_GLOBAL_SCOPES:
                continue
            if is_placeholder_data_symbol(prop) or not _SAFE_IDENT.match(prop):
                continue
            if prop in seen_globs:
                continue
            seen_globs.add(prop)
            glob_lines.append(f'extern "C" {_global_ctype(hint, size)} {prop};')
    glob_lines += ["", "#endif /* CLEANROOM_GLOBALS_INCLUDED_H */", ""]
    (root / "cleanroom_globals.h").write_text("\n".join(glob_lines), encoding="utf-8")

    fn_lines = [
        "#ifndef CLEANROOM_FUNCS_INCLUDED_H",
        "#define CLEANROOM_FUNCS_INCLUDED_H",
        "",
    ]
    seen_fns: set[str] = set()
    for path in symbols_txt:
        for name, vas in sorted(parse_dtk_symbols_txt(path).items()):
            if any(va in withdrawn for va in vas):
                continue
            if name.startswith(("?", "_", "@")) or stated_address(name) is not None or not _SAFE_IDENT.match(name):
                continue
            if name in seen_fns or name in seen_globs:
                continue
            seen_fns.add(name)
            fn_lines.append(f'#ifndef DP_DEFINE_{name}\nextern "C" int __cdecl {name}(...);\n#endif')
    fn_lines += ["", "#endif /* CLEANROOM_FUNCS_INCLUDED_H */", ""]
    (root / "cleanroom_funcs.h").write_text("\n".join(fn_lines), encoding="utf-8")

    umbrella = root / "cleanroom_shared.h"
    umbrella.write_text(
        "#ifndef CLEANROOM_SHARED_INCLUDED_H\n"
        "#define CLEANROOM_SHARED_INCLUDED_H\n"
        '#include "cleanroom_fwd.h"\n'
        '#include "cleanroom_globals.h"\n'
        '#include "cleanroom_funcs.h"\n'
        "#endif /* CLEANROOM_SHARED_INCLUDED_H */\n",
        encoding="utf-8",
    )
    return umbrella
