"""Names in symbol files that only say that nobody knows the real one."""
from __future__ import annotations

import re

# With the address in it, so that the name itself says where it is.
STATED = re.compile(r"(?:lbl|fn|sub|FUN|DAT|PTR|dword|unk|loc|data|off|flt|byte)_(?:0x)?(8[0-9A-Fa-f]{7})(?![0-9A-Fa-f])")
_PLACEHOLDER = re.compile(  # with a number, so that `funcAdd` is not one
    r"_*(?:sub|fn|func|function|FUN|lbl|loc|unk|nullsub|thunk|j_sub|j_fn)_?(?:0x)?(?:\d+|(?=[A-Fa-f]*\d)[0-9A-Fa-f]{6,8})"
)


def is_placeholder(name: str) -> bool:
    return bool(STATED.search(name) or _PLACEHOLDER.fullmatch(name))
