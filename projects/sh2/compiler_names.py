"""What the SuperH compilers bring themselves: their headers with the names in them, and the
functions of their runtime libraries that they call without being told to."""
from __future__ import annotations

import re
from typing import Collection

_SYSTEM = "set_imask get_imask set_cr get_cr set_vbr get_vbr sleep"
_USER = (
    "set_gbr get_gbr gbr_read_byte gbr_read_word gbr_read_long gbr_write_byte gbr_write_word "
    "gbr_write_long gbr_and_byte gbr_or_byte gbr_xor_byte gbr_tst_byte tas trapa trapa_svc prefetch "
    "macw macwl macl macll set_fpscr get_fpscr fipr ftrv ftrvadd ftrvsub mtrx4mul mtrx4muladd "
    "mtrx4mulsub ld_ext st_ext add4 sub4"
)
_MATH = (
    "frexp ldexp modf ceil fabs floor fmod acos asin atan atan2 cos sin tan cosh tanh sinh exp log "
    "log10 pow sqrt"
)
_NAMES = {
    "machine.h": f"{_SYSTEM} {_USER}", "smachine.h": _SYSTEM, "umachine.h": _USER,
    "stddef.h": "offsetof", "stdarg.h": "va_start va_arg va_end", "limits.h": "", "float.h": "",
    "string.h": "memcpy memmove strcpy strncpy strcat strncat memcmp strcmp strncmp memchr strchr "
                "strcspn strpbrk strrchr strspn strstr strtok memset strerror strlen",
    "stdlib.h": "atof atoi atol strtod strtol strtoul rand srand calloc free malloc realloc bsearch "
                "qsort abs div labs ldiv abort exit",
    "math.h": _MATH, "mathf.h": " ".join(f"{name}f" for name in _MATH.split()),
    "setjmp.h": "setjmp longjmp setjmp_a longjmp_a",
}  # fmt: skip
# Headers that come with the compilers. They have built-in functions, and no code of a game.
COMPILER_HEADERS = frozenset(_NAMES)
COMPILER_TYPES = frozenset(
    "size_t ptrdiff_t wchar_t va_list __gnuc_va_list jmp_buf div_t ldiv_t".split()
)
_BUILT_IN = re.compile(r"_{1,2}builtin_\w+")
# From the text of SHC's code generator, as C spells the names
_SHC_RUNTIME = re.compile(
    r"_(?:(?:add|sub|mul|div|neg|eq|ne|ge|gt|le|lt|poa|pos|trunc)[sd]|(?:div|sub)dr"
    r"|(?:div|mod)[bwl][su]|(?:div|mod)lsp(?:nm)?|muli|bf[sx][bwl][su]"
    r"|[dfisu]to[dfisu]|[du]2[du]|(?:sta_)?sft(?:l|ra|rl)\d{0,2}|(?:quick|slow)_(?:strcmp1|strcpy)"
    r"|(?:quick_evn|quick_odd|quick|slow)_mvn)"
)
# From libgcc for SuperH, and the three functions that GNU C calls to copy, fill or compare memory
_GNU_RUNTIME = re.compile(
    r"__(?:u?(?:div|mod)|s(?:div|mod)|mul|ash[lr]|lshr|cmp|ucmp|neg|ffs|add|sub|eq|ne|gt|ge|lt|le"
    r"|fix(?:uns)?|float|extend|trunc)(?:[qhsd][if]){1,2}[23]?(?:_i4|_r\d+)?"
    r"|__(?:s|u)divsi3_i4|__mov(?:str|strSI|mem|memSI)\w*|__(?:set_fpscr|fpscr_values|main)"
    r"|memcpy|memset|memcmp"
)


def header_names(headers: Collection[str]) -> frozenset[str]:
    """The functions and macros of those of `headers` that come with the compilers."""
    return frozenset(name for header in headers for name in _NAMES.get(header, "").split())


def is_built_in(name: str) -> bool:
    return bool(_BUILT_IN.fullmatch(name))


def is_runtime(name: str, format_name: str) -> bool:
    """Whether a compiler that writes `format_name` calls `name` by itself."""
    pattern = _SHC_RUNTIME if format_name == "sysrof" else _GNU_RUNTIME
    return bool(pattern.fullmatch(name))
