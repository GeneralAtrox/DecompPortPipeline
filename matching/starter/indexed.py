"""Self-contained indexed drafts. Never add inferred names to the linker's bindings."""
from __future__ import annotations

import re
import struct
from dataclasses import replace

from arch import get_adapter
from arch.mips import _writes
from core.headers.parse import split_commas
from matching.code_aside import masked, restored
from matching.starter.body import draft_parameters, split_head
from matching.starter.declarator import CALLING
from matching.starter.names import pretty_name

_TEMP = re.compile(r"\b(?:[a-z]{1,3}(?:Var\d+|Stack_[\da-f]+)|param_\d+|(?:extraout|in)_\w+)\b")
_EE = re.compile(r"\bEeBody_(\d+)_([0-9a-f]{8})\b", re.I)
_TYPE = r"(?:u?int(?:8|16|32|64)_t|(?:unsigned |signed )?(?:short|char|int|long)|float|double)"
_DECL = re.compile(rf"\b({_TYPE})\s+(\**)(\w+)\s*;")
_WIDTHS = {8: "char", 16: "short", 32: "int", 64: "long long"}


def _clean(code):
    names, used = {}, set(re.findall(r"\b\w+\b", code))
    for match in _TEMP.finditer(code):
        old = match[0]
        if old in names:
            continue
        stem = "cursor" if old.startswith("p") else "amount" if old.startswith("f") else "local"
        name, n = stem, 2
        while name in used:
            name, n = stem + str(n), n + 1
        names[old] = name
        used.add(name)
    return _TEMP.sub(lambda m: names[m[0]], code)


def _widths(code, win):
    declarations = []
    for width, base in _WIDTHS.items():
        if win and width == 64:
            base = "__int64"
        for prefix, sign in (("u", "unsigned"), ("", "signed")):
            name = f"{prefix}int{width}_t"
            if re.search(rf"\b{name}\b", code) and not re.search(rf"\btypedef\b[^;\n]*\b{name}\b\s*;", code):
                declarations.append(f"typedef {sign} {base} {name};")
    return "\n".join([*declarations, code]) if declarations else code


class IndexedNames(dict):
    """One image and its visible, part-qualified rows. Shared read-only by packet jobs."""

    def __init__(self, names, rows, image, tables=None):
        super().__init__({va: row["name"] for va, row in rows.items()} | names)
        if tables is not None and image.arch == "x86_32":
            from matching.starter.cold_sig_bridge import enrich_cold_callees

            tables = enrich_cold_callees(image, tables)
        self.rows, self.image, self.tables = rows, image, tables

    def typed(self, va, source):
        row = self.rows[va]
        raw = self.image.read_va(va, row["size"])
        win = self.image.arch == "x86_32"
        code, aside = masked(source)
        comments, head, body = split_head(code)
        ahead, params = draft_parameters(head)
        match = re.fullmatch(r"(.*?)\b[\w:]+\s*", CALLING.sub("", ahead), re.S)
        if not match or not body or not match[1].strip():
            return source
        result = match[1].strip()
        if not win and self.image.arch != "mips_32_le":
            name = pretty_name(row["name"])
            if not name.isidentifier():
                return source
            listed = ", ".join(one.text for one in params)
            stub = f"{result} {name}({listed}) {body}"
            return restored(_widths(comments + _clean(stub), False), aside)
        targets = dict.fromkeys(get_adapter(self.image.arch).extract_outgoing_refs(raw, va))
        calls = {at: self.rows[at] for at in targets if at in self.rows}
        def alias(m):
            callee = calls.get(int(m[1], 16))
            return pretty_name(callee["name"]) if callee else m[0]

        body = re.sub(r"\bfn_(?:0x)?([\da-fA-F]{4,8})(?=\s*\()", alias, body)
        if win:
            from matching.starter.win32 import member_draft
            from matching.starter.win32_tables import fallback_win32_draft

            instructions = get_adapter(self.image.arch).disasm(raw, va)
            text = member_draft(row, result, params, body, calls, instructions, tables=self.tables)
            if not text and self.tables is not None:
                text = fallback_win32_draft(row, va, result, params, body, self.tables)
        else:
            text = _ee(row, result, params, body, calls, raw)
        if not text:
            if win:
                updated = _widths(code, True)
                if updated != code:
                    return restored(updated, aside)
            return source
        return restored(_widths(comments + _clean(text), win), aside)


def _live_inputs(body, params, raw):
    """Ghidra calls preserved EE inputs extraout after a jal. Recover moves made
    before the first call, including the independent floating argument bank."""
    registers = {i: i for i in range(4, 12)}
    for word, in struct.iter_unpack("<I", raw):
        if word >> 26 == 3:
            break
        rs, rt = word >> 21 & 31, word >> 16 & 31
        if word >> 26 in (49, 50, 53, 54):
            continue  # coprocessor loads do not write the same-numbered GPR
        dest = _writes(word)
        if dest is None:
            # Coprocessor transfers to a GPR write rt. FP arithmetic leaves GPRs alone.
            if word >> 26 in (16, 17, 18):
                if rs in (0, 1, 2):
                    registers.pop(rt, None)
            else:
                registers.clear()
        elif dest:
            if word & 0xfc0007ff in (0x21, 0x2d, 0x25) and (not rs or not rt):
                registers[dest] = registers.get(rs or rt)
            else:
                registers.pop(dest, None)
    live = {}
    for decl in _DECL.finditer(body):
        name = decl[3]
        if m := re.fullmatch(r"(?:in|extraout)_([at])([0-3])_lo", name):
            reg = registers.get((4 if m[1] == "a" else 8) + int(m[2]))
            if reg is not None:
                live[name] = reg - 4
        elif m := re.fullmatch(r"(?:in|extraout)_f(1[2-9])", name):
            live[name] = 8 + int(m[1]) - 12
    if not live:
        return body, [p.text for p in params]
    # Some drafts list saved f12/f13 as integer parameters while showing
    # a0/a1 as extraout_tN. Their entry moves identify the separate bank.
    saved_fp = sorted({(w >> 11) & 31 for w, in struct.iter_unpack("<I", raw)
                       if w & 0xffff003f == 0x46000006 and 12 <= (w >> 11) & 31 < 20})
    overlap = set(range(len(params))) & set(live.values())
    if overlap and len(params) == len(saved_fp) and len(overlap) == len(params):
        slots = {reg - 4: f"float {p.name}" for reg, p in zip(saved_fp, params)}
    else:
        slots = {i: p.text for i, p in enumerate(params)}
    for old, i in live.items():
        name = slots[i].split()[-1].lstrip("*") if i in slots else f"input{i+1}"
        body = re.sub(rf"\b{_TYPE}\s+{old}\s*;\s*", "", body)
        body = re.sub(rf"\b{old}\b", name, body)
        slots.setdefault(i, ("float " if i >= 8 else "uint32_t ") + name)
    return body, [slots[i] for i in sorted(slots)]


def _argument(expr, kinds):
    expr = expr.strip()
    if re.fullmatch(r"[+-]?\d+\.\d+[fF]", expr):
        return "float"
    if expr.startswith("&"):
        return kinds.get(expr[1:], "void") + "*"
    if found := re.match(rf"\(({_TYPE}\s*\**)\)", expr):
        return found[1]
    if found := re.fullmatch(r"(\w+)\s*(?:\+.*)?", expr):
        return kinds.get(found[1], "int")
    if found := re.match(r"\*(\w+)|(\w+)\[", expr):
        return kinds.get(found[1] or found[2], "int").removesuffix("*")
    if found := re.match(rf"\*\(({_TYPE})\s*\*\)", expr):
        return found[1]
    return "int"


def _common(left, right):
    if left == right:
        return left
    if left.endswith("*") and right.endswith("*") and "void*" in (left, right):
        return "void*"
    for aliases in (("int", "signed int", "int32_t"), ("unsigned int", "uint32_t"),
                    ("short", "int16_t"), ("unsigned short", "uint16_t"),
                    ("signed char", "int8_t"), ("unsigned char", "uint8_t")):
        if left in aliases and right in aliases:
            return aliases[0]
    return None


def _ee(row, result, params, body, calls, raw):
    # A saved a0 cast to a pointer, dereferenced and returned unchanged
    # is a receiver. A 64-bit integer here costs an extra callee-save slot.
    if params and params[0].before == result and result in ("uint64_t", "uint32_t"):
        first = params[0].name
        cast = re.search(rf"\b(\w+)\s*=\s*\(({_TYPE})\s*\*\){first}\s*;", body)
        if cast and re.search(rf"\*{cast[1]}\s*=", body) and re.search(rf"\breturn {first};", body):
            result = cast[2] + "*"
            params = [replace(params[0], before=result), *params[1:]]
    body, listed = _live_inputs(body, params, raw)
    kinds = {d[3]: d[1] + d[2] for d in _DECL.finditer(body)}
    for param in listed:
        if m := re.fullmatch(r"(.+?)(\w+)", param):
            kinds[m[2]] = m[1].strip()
    # The ELF view was built before labels were applied. An overlay's name
    # must not be used for a different overlay at the same address.
    def label(m):
        callee = calls.get(int(m[2], 16))
        if callee and callee["part_number"] == int(m[1]):
            return callee["name"]
        return m[0]

    body = _EE.sub(label, body)
    body = re.sub(r"(?<![\w.])(\d+\.\d+)\b", r"\1f", body)
    decls = {}
    unknown = {}

    def external(m):
        return unknown.setdefault(m[0], f"externalCall{len(unknown)+1}")

    body = re.sub(r"\bfunc_0x[\da-fA-F]+(?=\s*\()", external, body)
    direct = {pretty_name(c["name"]) for c in calls.values()}
    for m in re.finditer(r"\b(\w+)\s*\(((?:[^();]|\([^();]*\))*)\)\s*;", body):
        name, args = m.groups()
        if name == row["name"] or name not in direct and name not in unknown.values():
            continue
        before = body[:m.start()].rstrip()
        out = re.search(r"(\w+)\s*=$", before)
        kind = kinds.get(out[1], "int") if out else result if before.endswith("return") else "void"
        taken = [re.sub(r"\s*\*", "*", _argument(arg, kinds)) for arg in split_commas(args)]
        if name in decls:
            previous, args_before = decls[name]
            if len(args_before) != len(taken):
                return None
            taken = [_common(a, b) for a, b in zip(args_before, taken)]
            if kind == "void":
                kind = previous
            elif previous != "void":
                kind = _common(previous, kind)
            if not kind or None in taken:
                return None
        decls[name] = kind, taken
    prototypes = [f'extern "C" {kind} {name}({", ".join(args)});' for name, (kind, args) in decls.items()]
    head = f'extern "C" {result} {row["name"]}({", ".join(listed)})'
    return "\n".join([*prototypes, head, body])
