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
from matching.msvc_sym import demangled_cpp_key
from matching.reloc_compare import stated_address

_DTK_SYM = re.compile(r"^(\S+)\s*=\s*([^:]+):(0x[0-9a-fA-F]+);(.*)$")
_PLACEHOLDER_PREFIXES = ("str_", "lbl_", "flt_", "dbl_", "unk_", "dat_", "g_0x")
_RODATA_SECTIONS = frozenset({".rdata", ".rodata", ".sdata2", ".rodata.str1.1", ".rodata.str1.4"})
_NON_GLOBAL_SCOPES = frozenset({"local_static_guard", "func_local_static", "tu_static"})


def qualified_cpp_symbols(pe_tables) -> dict[str, tuple[int, ...]]:
    """Map clean-room typed C++ keys to unique non-withdrawn VAs (counting withdrawn collisions)."""
    if pe_tables is None:
        return {}
    withdrawn = getattr(pe_tables, "withdrawn_vas", frozenset())
    fn_sigs = getattr(pe_tables, "fn_sigs_by_va", {})
    fn_names = getattr(pe_tables, "fn_names_by_va", {})
    # Count ALL VAs per qualified name (including withdrawn rows) so withdrawn overloads
    # never collapse a multi-overload name to false uniqueness.
    qname_vas: dict[str, set[int]] = {}
    key_candidates: list[tuple[str, str, int]] = []

    all_fn_vas = set(fn_names) | set(fn_sigs)
    for va in all_fn_vas:
        dem = fn_names.get(va, "")
        sig = fn_sigs.get(va)
        cc, is_free, proto = (sig[0], sig[1], sig[4]) if sig and len(sig) >= 5 else ("", "", "")
        parsed = demangled_cpp_key(dem, cc=cc, is_free=is_free) if dem else None
        if parsed is None and proto:
            parsed = demangled_cpp_key(proto, cc=cc, is_free=is_free)
        if parsed is None:
            continue
        qname, typed_key = parsed
        if stated_address(qname) is not None or is_placeholder_data_symbol(qname):
            continue
        qname_vas.setdefault(qname, set()).add(va)
        key_candidates.append((qname, typed_key, va))

    out: dict[str, tuple[int, ...]] = {}
    for qname, typed_key, va in key_candidates:
        vas = qname_vas[qname]
        if len(vas) == 1 and va not in withdrawn:
            out[typed_key] = (va,)

    data_vas: dict[str, set[int]] = {}
    owners = getattr(pe_tables, "global_owners", {})
    for va, info in getattr(pe_tables, "globals_by_va", {}).items():
        if not info:
            continue
        prop = (info[0] or "").strip()
        owner, scope = owners.get(va, ("", ""))
        if not prop or is_placeholder_data_symbol(prop) or scope in _NON_GLOBAL_SCOPES:
            continue
        if owner and "<" not in owner and _SAFE_IDENT.match(prop):
            data_vas.setdefault(f"{owner}::{prop}", set()).add(va)
        elif not owner and _SAFE_IDENT.match(prop):
            data_vas.setdefault(prop, set()).add(va)
    for qname, vas in data_vas.items():
        if len(vas) == 1 and vas.isdisjoint(withdrawn):
            out[f"cpp:data::{qname}"] = (next(iter(vas)),)
    return out


def is_placeholder_data_symbol(name: str) -> bool:
    """True for synthetic data/string labels that would block `.rdata` content matching."""
    bare = name[1:] if name.startswith("_") and not name.startswith("__") else name
    return bare.startswith(_PLACEHOLDER_PREFIXES)


def _underscore(arch: str, family: str) -> bool:
    if arch:
        return arch == "x86_32" or arch.startswith(("sh2", "sh4")) and family in ("", "shc")
    return family in ("", "msvc", "icl", "shc")


def parse_dtk_symbols_txt(path: str | Path, *, arch: str = "", family: str = "") -> dict[str, set[int]]:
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
        # Keep the original spelling alongside an ABI-specific C alias.
        if _underscore(arch, family) and not name.startswith(("?", "_", "@")):
            out.setdefault("_" + name, set()).add(va)
    return out


def merge_cleanroom_symbols(
    base: Mapping[str, Collection[int]],
    *,
    symbols_txt: Sequence[str | Path] = (),
    pe_tables=None,
    arch: str = "", family: str = "",
) -> dict[str, tuple[int, ...]]:
    """Merge base program symbols, `dtk` `symbols.txt`, and non-placeholder `PeTables` globals."""
    merged: dict[str, set[int]] = {}
    for name, vas in base.items():
        if is_placeholder_data_symbol(name):
            continue
        merged.setdefault(name, set()).update(vas)

    for path in symbols_txt:
        for name, vas in parse_dtk_symbols_txt(path, arch=arch, family=family).items():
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
            if _underscore(arch, family) and not prop.startswith(("?", "_", "@")):
                merged.setdefault("_" + prop, set()).add(va)
        for typed_key, vas in qualified_cpp_symbols(pe_tables).items():
            merged.setdefault(typed_key, set()).update(vas)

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


def _global_ctype(hint: str, size: int, ms: bool) -> str:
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
        return "unsigned __int64" if ms else "unsigned long long"
    return "unsigned int"


def emit_shared_headers(
    out_dir: str | Path,
    *,
    pe_tables=None,
    symbols_txt: Sequence[str | Path] = (),
    family: str = "", arch: str = "",
) -> Path:
    """Emit minimal clean-room C++03 shared header stubs from PeTables and dtk symbols.txt.

    Generated headers keep `extern` declarations out of `.cpp` implementations and provide
    forward/global declarations backed by clean-room tables (excluding withdrawn ABI rows).
    """
    if not family and arch.startswith(("sh2", "sh4")):
        family = "shc"
    ms = family in ("msvc", "icl") or not family and arch in ("", "x86_32")
    cc = "__cdecl " if ms and arch in ("", "x86_32") else ""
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
            kind = _global_ctype(hint, size, ms)
            decl = f"{kind} {prop}"
            if family == "shc" and kind == "unsigned long long":
                decl = f"unsigned char {prop}[8]"
            glob_lines += ["#ifdef __cplusplus", f'extern "C" {decl};', "#else", f"extern {decl};", "#endif"]
    glob_lines += ["", "#endif /* CLEANROOM_GLOBALS_INCLUDED_H */", ""]
    (root / "cleanroom_globals.h").write_text("\n".join(glob_lines), encoding="utf-8")

    fn_lines = [
        "#ifndef CLEANROOM_FUNCS_INCLUDED_H",
        "#define CLEANROOM_FUNCS_INCLUDED_H",
        "",
    ]
    seen_fns: set[str] = set()
    for path in symbols_txt:
        resolved = assert_clean_room_path(Path(path))
        require(resolved.is_file(), f"symbols_txt does not exist: {resolved}")
        for line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _DTK_SYM.match(line.strip())
            if not m:
                continue
            name, va, tail = m[1], int(m[3], 16), m[4]
            if "type:object" in tail or "type:label" in tail or va in withdrawn:
                continue
            if name.startswith(("?", "_", "@")) or stated_address(name) is not None or not _SAFE_IDENT.match(name):
                continue
            if name in seen_fns or name in seen_globs:
                continue
            seen_fns.add(name)
            fn_lines += [
                f"#ifndef DP_DEFINE_{name}", "#ifdef __cplusplus", f'extern "C" int {cc}{name}(...);',
                "#else", f"extern int {cc}{name}();", "#endif", "#endif",
            ]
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
