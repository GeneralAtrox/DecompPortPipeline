"""Facts of 32-bit x86 functions."""
from __future__ import annotations

import re

import capstone

from symbols.function_facts import Notes

_NUMBER = re.compile(r"0x[0-9a-f]+")
_LOADED = re.compile(r"(dword|qword) ptr \[(0x[0-9a-f]+)\]")
_DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_DECODER.skipdata = True
_LOWEST = 0x10000
_LONGEST_LEAF = 32
_LEAVES = (
    (re.compile(r"xor (?:eax, eax|al, al)$"), "const 0"),
    (re.compile(r"or eax, 0xffffffff$"), "const -1"),
    (re.compile(r"mov (?:eax|al), (0x[0-9a-f]+|\d+)$"), "const"),
    (re.compile(r"mov(?:zx|sx)? \w+, \w+ ptr \[ecx(?: \+ (0x[0-9a-f]+|\d+))?\]$"), "get"),
    (re.compile(r"lea eax, \[ecx \+ (0x[0-9a-f]+|\d+)\]$"), "member"),
    (re.compile(r"mov eax, ecx$"), "empty"),
    (re.compile(r"fld dword ptr \[ecx(?: \+ (0x[0-9a-f]+|\d+))?\]$"), "get"),
    (re.compile(r"fldz ?$"), "float 0"),
)


def _leaf(code: bytes, notes: Notes) -> str:
    insns = [f"{name} {args}" for _, _, name, args in _DECODER.disasm_lite(code, 0)][:3]
    if insns and insns[0].startswith("ret"):
        return "empty"
    if len(insns) < 2 or not insns[1].startswith("ret"):
        return ""
    if loaded := _LOADED.search(insns[0]):
        bits = notes.memory.number(int(loaded[2], 16))
        return f"float {bits}" if insns[0].startswith("fld dword") else ""
    for pattern, kind in _LEAVES:
        if match := pattern.match(insns[0]):
            if " " in kind or not match.re.groups:
                return kind
            value = int(match[1] or "0", 0)
            return "" if kind == "const" and notes.memory.number(value, 1) else f"{kind} {value}"
    return ""


def read_x86(code: bytes, va: int, notes: Notes) -> None:
    if len(code) <= _LONGEST_LEAF:
        notes.leaf = _leaf(code, notes)
    for _, _, mnemonic, args in _DECODER.disasm_lite(code, va):
        if "0x" not in args:
            notes.shape.append(f"{mnemonic} {args}")
            continue
        if mnemonic == "call" and args.startswith("0x"):
            notes.calls.append(int(args, 16))
            notes.shape.append("call")
            continue
        if mnemonic[0] == "j" and args.startswith("0x"):
            target = int(args, 16)
            if not va <= target < va + len(code):
                notes.calls.append(target)  # a call in the last place
                target = 0
            notes.shape.append(f"{mnemonic} {target - va if target else 'out'}")
            continue
        if mnemonic[0] == "f" and (loaded := _LOADED.match(args)):
            notes.load_float(int(loaded[2], 16), 8 if loaded[1] == "qword" else 4)
            notes.shape.append(mnemonic)
            continue
        shape = args
        for text in _NUMBER.findall(args):
            value = int(text, 16)
            if value >= _LOWEST and notes.address(value):
                shape = shape.replace(text, "address")
            else:
                notes.number(value)
        notes.shape.append(f"{mnemonic} {shape}")
