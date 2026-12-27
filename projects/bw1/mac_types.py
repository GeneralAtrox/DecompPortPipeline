"""Names and types as CodeWarrior mangles them and as C++ spells them, and whether two of them agree."""
from __future__ import annotations

import re
from functools import cache, lru_cache

BUILTIN = {"void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "wchar_t", "__int64"}
TYPEDEFS = {
    "bool32_t": "int", "BOOL": "int", "INT": "int", "int32_t": "int", "UINT": "unsigned int", "uint32_t": "unsigned int",
    "int16_t": "short", "SHORT": "short", "uint16_t": "unsigned short", "WORD": "unsigned short",
    "int8_t": "signed char", "uint8_t": "unsigned char", "BYTE": "unsigned char", "UCHAR": "unsigned char",
    "DWORD": "unsigned long", "ULONG": "unsigned long", "COLORREF": "unsigned long", "LONG": "long",
    "HRESULT": "long", "LPARAM": "long", "WPARAM": "unsigned int", "size_t": "unsigned long", "time_t": "long",
    "char16_t": "wchar_t", "WCHAR": "wchar_t", "int64_t": "long long", "uint64_t": "unsigned long long",
    "CHAR": "char", "FLOAT": "float", "LPSTR": "char*", "LPCSTR": "char const*", "LPVOID": "void*", "HANDLE": "void*",
}
FIXED = re.compile(r"\bu?int32_t\b")
# Mac spellings of a type or class whose Windows name (RTTI, SDK, standard library) is settled and differs.
ALIASES = {"FixedObject": "Fixed", "LHReleasedOSFile": "LHOSFile", "basic_string": "string", "basic_istream": "istream",
           "basic_ostream": "ostream", "basic_fstream": "fstream", "basic_ifstream": "ifstream", "basic_ofstream": "ofstream"}
GAME_MODULES = (None, "LHCombined Release")  # the other fragments are Mac support code
# Modules that hold no code of the game: Apple samples, Metrowerks' runtime, the porting layer. A bare name there
# (DeleteDirectory, Encode) proves nothing without a matching signature or C linkage on both sides.
FOREIGN_MODULES = {"FindErrorLib1", "HMRuntimeMSL Release", "IndirectX 7 Release", "Macdoze Release", "MoreFiles Release", "RezLib",
                   "Sam's Utilities Release", "ZonicLib Release"}
CW_BASE = {"v": "void", "b": "bool", "c": "char", "s": "short", "i": "int", "l": "long", "x": "long long", "f": "float",
           "d": "double", "r": "long double", "w": "wchar_t", "e": "..."}
FNPTR = "<function>"
OPERATORS = {
    "()": "__cl", "[]": "__vc", "=": "__as", "==": "__eq", "!=": "__ne", "<": "__lt", ">": "__gt", "<=": "__le",
    ">=": "__ge", "+": "__pl", "-": "__mi", "*": "__ml", "/": "__dv", "%": "__md", "+=": "__apl", "-=": "__ami",
    "*=": "__amu", "/=": "__adv", "++": "__pp", "--": "__mm", "->": "__rf", "<<": "__ls", ">>": "__rs", "&": "__ad",
    "<<=": "__als", ">>=": "__ars", "%=": "__amd", "->*": "__rm", ",": "__cm", "|": "__or", "^": "__er", "&=": "__aad", "|=": "__aor", "!": "__nt", "~": "__co", "&&": "__aa", "||": "__oo",
    "new": "__nw", "delete": "__dl", "new[]": "__nwa", "delete[]": "__dla",
}


class Mangled(Exception):
    pass


class Demangler:
    """CodeWarrior mangling, as config/BW1M119 has it: name__[class][C]F<params>."""

    def __init__(self, text):
        self.s, self.i = text, 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def name(self):
        m = re.compile(r"\d+").match(self.s, self.i)
        if not m:
            raise Mangled(self.s)
        start, size = m.end(), int(m.group())
        if start + size > len(self.s) or size == 0:
            raise Mangled(self.s)
        self.i = start + size
        return self.s[start:self.i]

    def scope(self):
        if self.peek() == "Q":
            count = self.s[self.i + 1:self.i + 2]
            if not count.isdigit():
                raise Mangled(self.s)
            self.i += 2
            return [self.name() for _ in range(int(count))]
        return [self.name()]

    def type(self):
        c = self.peek()
        self.i += 1
        if c in ("P", "R"):
            return self.type() + ("*" if c == "P" else "&")
        if c == "C":
            inner = self.type()
            return inner if inner.endswith(" const") else inner + " const"
        if c == "V":
            return self.type() + " volatile"
        if c in ("U", "S"):
            base = CW_BASE.get(self.peek())
            self.i += 1
            if base is None:
                raise Mangled(self.s)
            return ("unsigned " if c == "U" else "signed ") + base
        if c in CW_BASE:
            return CW_BASE[c]
        if c == "Q" or c.isdigit():
            self.i -= 1
            return "::".join(self.scope())
        if c == "A":
            m = re.compile(r"\d+_").match(self.s, self.i)
            if not m:
                raise Mangled(self.s)
            self.i = m.end()
            return self.type() + "[]"
        if c == "M":
            self.scope() if self.peek() in "Q0123456789" else None
            self.type()
            return FNPTR
        if c == "F":
            while self.peek() not in ("_", ""):
                self.type()
            if self.peek() == "_":
                self.i += 1
                self.type()
            return FNPTR
        raise Mangled(self.s)


class MacName:
    """A demangled symbol: scope tuple, name (`__ct`, `__dt` and operators as mangled), const, params or None."""

    __slots__ = ("raw", "scope", "name", "const", "params", "template")

    def __init__(self, raw):
        self.raw, self.scope, self.const, self.params = raw, (), False, None
        text = raw[1:] if raw.startswith(".") else raw
        self.name, self.template = text, False
        depth = 0
        for i in range(len(text) - 2):
            c = text[i]
            depth += (c == "<") - (c == ">")
            if depth or i == 0 or c != "_" or text[i + 1] != "_":
                continue
            parser = Demangler(text)
            parser.i = i + 2
            try:
                scope = parser.scope() if parser.peek() in tuple("Q0123456789") else []
                const = parser.peek() == "C"
                parser.i += const
                if parser.peek() == "S":  # static, on some data
                    parser.i += 1
                params = None
                if parser.peek() == "F":
                    parser.i += 1
                    params = []
                    while parser.peek():
                        params.append(parser.type())
                elif parser.peek() or not scope:
                    continue
            except Mangled:
                continue
            self.name, self.scope, self.const = text[:i], tuple(scope), const
            self.params = [] if params == ["void"] else params
            break
        self.template = "<" in self.name or any("<" in part for part in self.scope)
        self.name = base_name(self.name)

    def __str__(self):
        scope = "::".join(self.scope)
        plain = base_name(self.scope[-1]) if self.scope else ""
        name = {"__ct": plain, "__dt": "~" + plain}.get(self.name, self.name)
        name = next((f"operator {op}" if op[0].isalpha() else f"operator{op}" for op, mangled in OPERATORS.items() if mangled == self.name), name)
        params = "" if self.params is None else "(" + ", ".join(self.params) + ")"
        return (scope + "::" if scope else "") + name + params + (" const" if self.const else "")


def base_name(name):
    return name.split("<", 1)[0]


def class_of(scope):
    """The innermost class of a scope without its template arguments, or ""."""
    return base_name(scope[-1]) if scope else ""


@lru_cache(maxsize=None)
def scope_key(scope):
    return re.sub("_+", "_", "_".join(ALIASES.get(base_name(p), base_name(p)) for p in scope))


@cache
def plain(scope):
    """A scope without its template arguments, which declarations spell in different ways."""
    return tuple(base_name(part) for part in scope)


def same_scope(ours, mac):
    """Class names compared without template arguments; CodeWarrior sees some nested classes as Outer_Inner."""
    return scope_key(tuple(ours)) == scope_key(tuple(mac))


def type_name(name):
    name = re.sub(r"^(?:_+|tag)(?=[A-Z])", "", base_name(name))
    return ALIASES.get(name, name)


def template_args(name):
    """Comparable template arguments of a class name, ours (`Foo<Bar *>`) or Mac's (`Foo<P3Bar>`); None if unreadable."""
    at = name.find("<")
    if at < 0 or name.startswith(FNPTR):
        return None
    out = []
    for arg in split_args(name[at + 1:name.rindex(">")]):
        if not re.fullmatch(r"-?\w*", arg) or re.match(r"[PRCQUS]*\d+[A-Za-z_]", arg) or arg in CW_BASE:
            try:
                parser = Demangler(arg)
                kind = parser.type()
                if not parser.peek():
                    arg = kind
            except (Mangled, TypeError):
                pass
        arg = re.sub(r"^const(?=\w)|\bconst\b|\b(?:struct|class|enum)\b|const$", "", arg)
        inner = template_args(arg)
        arg = re.sub(r"\s", "", base_name(arg) if inner is not None else arg)
        base = re.match(r"[\w:]*", arg).group()
        base, tail = TYPEDEFS.get(base, base).replace(" ", "").replace("long", "int"), arg[len(base):]
        out.append(base + (f"<{','.join(inner)}>" if inner is not None else "") + tail)
    return out


TOKEN = re.compile(r"[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_~]\w*)*|\.\.\.|[<>(),*&\[\]=]|\S")


def split_args(text):
    out, depth, start = [], 0, 0
    for i, c in enumerate(text):
        if c in "(<[{":
            depth += 1
        elif c in ")>]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(text[start:i])
            start = i + 1
    out.append(text[start:])
    return [a.strip() for a in out if a.strip() and a.strip() != "void"]


LITERAL = re.compile(r"""(?:[+-]?\s*(?:\d|\.\d)|(?:u8|[LuU])?["'])""")


def cpp_type(param):
    """Canonical type of a C++ parameter, spelled the way Demangler.type spells it."""
    param = re.sub(r"\[[^\]]*\]", "[]", param.split("=", 1)[0]).strip()
    if LITERAL.match(param):
        raise Mangled(param)
    if "(" in param:
        return FNPTR
    if param == "...":
        return param
    # Fold template arguments into the name they follow.
    folded, depth = "", 0
    for c in param:
        depth += c == "<"
        folded += "\0" if depth and c.isspace() else c
        depth -= c == ">"
    tokens = re.findall(r"(?:::\s*)?[A-Za-z_]\w*(?:<[^ ]*>)?(?:\s*::\s*[A-Za-z_]\w*(?:<[^ ]*>)?)*|[*&]|\[\]", folded)
    tokens = [re.sub(r"\s|\0", "", t) for t in tokens if t not in ("struct", "class", "enum", "union", "register", "typename")]
    array = tokens.count("[]")
    tokens = [t for t in tokens if t != "[]"]
    first = next((i for i, t in enumerate(tokens) if t in "*&"), len(tokens))
    head, tail = tokens[:first], tokens[first:]
    const = "const" in head
    names = [t for t in head if t not in ("const", "volatile")]
    if tail:
        while tail and tail[-1] not in ("*", "&", "const"):
            tail.pop()
    if any(t in BUILTIN for t in names):
        words = [t for t in names if t in BUILTIN]
        unsigned, signed = "unsigned" in words, "signed" in words
        core = [w for w in words if w not in ("signed", "unsigned")]
        if "short" in core:
            base = "short"
        elif core.count("long") == 2 or "__int64" in core:
            base = "long long"
        elif "long" in core and "double" not in core:
            base = "long"
        else:
            base = core[0] if core else "int"
        base = ("unsigned " if unsigned else "signed " if signed and base == "char" else "") + base
    elif names:
        base = TYPEDEFS.get(names[0], names[0].lstrip(":"))
    else:
        raise Mangled(param)
    out = base + (" const" if const else "")
    for t in tail:
        out += " const" if t == "const" else t
    return out + "*" * array


def split_scope(name):
    parts, depth, at = [], 0, 0
    for i, c in enumerate(name):
        depth += (c == "<") - (c == ">")
        if depth == 0 and name.startswith("::", i):
            parts.append(name[at:i])
            at = i + 2
    return parts + [name[at:]]


def strip_top_const(t):
    return t[:-6] if t.endswith(" const") else t


def compare_type(cpp, mac, fixed=False):
    """None when they agree, else ("error"|"review", why). fixed: ours is spelled int32_t or uint32_t."""
    cpp, mac = strip_top_const(cpp), strip_top_const(mac.replace("[]", "*"))
    if cpp == mac:
        return None
    shape = re.compile(r"^(.*?)((?: const| volatile|[*&])*)$")
    cpp_base, cpp_tail = shape.match(cpp).groups()
    mac_base, mac_tail = shape.match(mac).groups()
    if FNPTR in (cpp_base, mac_base):
        # Two function types are not compared further, and a typedef may hide one.
        return ("error", "type") if cpp_base != mac_base and cpp_base.split()[-1] in BUILTIN else None
    cpp_known = cpp_base in TYPEDEFS.values() or cpp_base in BUILTIN or cpp_base.split()[-1] in BUILTIN
    mac_known = mac_base.split()[-1] in BUILTIN
    if cpp_tail != mac_tail:
        if not cpp_known and mac_base != cpp_base and "".join(cpp_tail) == "":
            return "review", "unresolved typedef?"
        if cpp_tail.replace(" const", "") == mac_tail.replace(" const", ""):
            return "error", "const"
        if cpp_tail.replace(" const", "").replace("&", "*") == mac_tail.replace(" const", "").replace("&", "*"):
            return "error", "pointer vs reference"
        return "error", "indirection"
    if cpp_known and mac_known:
        if cpp_base.replace("long", "int") == mac_base.replace("long", "int"):
            return ("review", "32-bit typedef for a long") if fixed else ("error", "int vs long")
        return "error", "type"
    if cpp_known != mac_known:
        return "review", "enum or typedef vs built-in type"
    a, b = [type_name(p) for p in split_scope(cpp_base)], [type_name(p) for p in split_scope(mac_base)]
    if "_".join(a) == "_".join(b) or a[-len(b):] == b or b[-len(a):] == a:
        return None  # one side leaves the enclosing class out, or spells template arguments differently
    if mac_base.startswith("@"):
        return None
    return "error", "type"


def words(name):
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", name)]


def similar(a, b):
    """Two class names that share their leading words (PSysSound, PSysSoundsInterface), or one contains the other."""
    if a.lower().lstrip("g") == b.lower().lstrip("g"):
        return True
    short, long_ = sorted((a.lower(), b.lower()), key=len)
    if len(short) >= 5 and short in long_:
        return True
    x, y = words(a), words(b)
    common = 0
    for p, q in zip(x, y):
        if p != q and p.rstrip("s") != q.rstrip("s"):
            break
        common += 1
    return common >= 2 and common >= min(len(x), len(y))
