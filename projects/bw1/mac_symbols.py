"""What the Windows and the Mac symbols.txt name at each address, and what a Mac function calls."""
from __future__ import annotations

import re
import struct
import sys
from collections import Counter, defaultdict

from projects.bw1.mac_pef import Pef
from projects.bw1.mac_tree import Tree
from projects.bw1.mac_types import OPERATORS, MacName, Mangled, base_name

MAC_BINARY = {"BW1M119": "orig/BW1M119/Black & White", "BW1MCI119": "orig/BW1MCI119/Creature Isle"}
_CODE_BASE = 0x01000000  # where decomp-toolkit places the code of each fragment

MSVC_SPECIAL = {
    "0": "__ct", "1": "__dt", "2": "new", "3": "delete", "4": "=", "5": ">>", "6": "<<", "7": "!", "8": "==", "9": "!=", "A": "[]",
    "C": "->", "D": "*", "E": "++", "F": "--", "G": "-", "H": "+", "I": "&", "J": "->*", "K": "/", "L": "%", "M": "<", "N": "<=",
    "O": ">", "P": ">=", "Q": ",", "R": "()", "S": "~", "T": "^", "U": "|", "V": "&&", "W": "||", "X": "*=", "Y": "+=", "Z": "-=",
    "_0": "/=", "_1": "%=", "_2": ">>=", "_3": "<<=", "_4": "&=", "_5": "|=", "_6": "^=", "_E": "__dt", "_G": "__dt", "_U": "new[]",
    "_V": "delete[]",
}
MSVC_BASE = {"C": "signed char", "D": "char", "E": "unsigned char", "F": "short", "G": "unsigned short", "H": "int", "I": "unsigned int",
             "J": "long", "K": "unsigned long", "M": "float", "N": "double", "X": "void", "_N": "bool", "_J": "long long",
             "_K": "unsigned long long", "_W": "wchar_t"}


class MsvcName:
    """Scope and name of an MSVC symbol, spelled as Decl spells them, template arguments included. No parameters."""

    def __init__(self, raw):
        self.s, self.i, self.names = raw, 1, []
        self.c_linkage = not raw.startswith("?")
        self.scope, self.name = (), re.sub(r"^_|@\d+$", "", raw)
        if self.c_linkage:
            return
        try:
            m = re.compile(r"\?(_?[0-9A-Z])").match(raw, 1) if not raw.startswith("??$") else None
            if m:
                self.i = m.end()
                name = MSVC_SPECIAL.get(m.group(1))
                if name is None:
                    raise Mangled(raw)
                name = OPERATORS.get(name, name)
            else:
                name = base_name(self.fragment())
            scope = []
            while self.s[self.i] != "@":
                scope.append(self.fragment())
        except (IndexError, ValueError):
            raise Mangled(raw) from None
        self.scope, self.name = tuple(reversed(scope)), name

    def fragment(self):
        c = self.s[self.i]
        if c.isdigit():
            self.i += 1
            return self.names[int(c)]
        if self.s.startswith("?$", self.i):
            self.i += 2
            outer, self.names = self.names, []
            name, args = self.fragment(), []
            while self.s[self.i] != "@":
                args.append(self.argument())
            self.i += 1
            self.names = outer
            name += f"<{','.join(args)}>"
        elif c == "?":
            raise Mangled(self.s)  # a function's local, an anonymous namespace
        else:
            end = self.s.index("@", self.i)
            name = self.s[self.i:end]
            self.i = end + 1
        if name not in self.names and len(self.names) < 10:
            self.names.append(name)
        return name

    def argument(self):
        m = re.compile(r"[PQA]([A-D])|\?([A-D])|\$0(\?)?(?:(\d)|([A-P]+)@)|W4|[TUV]|_?[A-Z]").match(self.s, self.i)
        if not m:
            raise Mangled(self.s)
        self.i = m.end()
        text = m.group()
        if m.group(1):
            return self.argument() + ("&" if text[0] == "A" else "*")
        if m.group(2):
            return self.argument()
        if text.startswith("$0"):
            value = int(m.group(4)) + 1 if m.group(4) else int("".join(f"{ord(c) - 65:x}" for c in m.group(5)), 16)
            return str(-value if m.group(3) else value)
        if text in ("W4", "T", "U", "V"):
            parts = []
            while self.s[self.i] != "@":
                parts.append(self.fragment())
            self.i += 1
            return "::".join(reversed(parts))
        if text not in MSVC_BASE:
            raise Mangled(self.s)
        return MSVC_BASE[text]


class Windows:
    """The symbols one Windows version names at each address, from the tree that is checked."""

    def __init__(self, repo, tree, version):
        main = f"config/{version}/symbols.txt"
        files = [main] + [file for file in tree.symbol_files(version) if file != main]
        tree.load(files)
        self.by_address, self.raw = defaultdict(list), set()
        self.functions = {}  # {DLL, or None for the program: [(start, end) of its functions, in order]}
        for file in files:
            starts = self.functions[None if file == files[0] else file.split("/")[2]] = []
            for raw, section, address, _, size in SYMBOL.findall(tree.text(file)):
                self.by_address[int(address, 16)].append((raw, section.startswith("text")))
                self.raw.add(raw)
                if section.startswith("text"):
                    starts.append((int(address, 16), int(address, 16) + int(size, 16) if size else 1 << 32))
            starts.sort()

    def at(self, word):
        """[(MsvcName, whether it is code)] of the readable names at an address; DLLs may share one."""
        out = []
        for raw, code in self.by_address.get(int(word, 16), ()) if re.fullmatch(r"[0-9a-f]{8}", word) else ():
            raw = raw[1:] if raw.startswith("_?") else raw
            if not re.match(r"(?:fn|lbl|data|gap|jumptable)_|_\$|\$|__imp_|\?\?_[C7R89]", raw):
                try:
                    out.append((MsvcName(raw), code))
                except Mangled:
                    pass
        return out


# ---------------------------------------------------------------- Mac side


class Symbol:
    __slots__ = ("address", "size", "raw", "function", "module", "_name")

    def __init__(self, address, size, raw, function, module):
        self.address, self.size, self.raw, self.function, self.module, self._name = address, size, raw, function, module, None

    @property
    def name(self):
        if self._name is None:
            self._name = MacName(self.raw)
        return self._name

    @property
    def anonymous(self):
        return self.raw.startswith(("fn_", "lbl_", "data_", "gap_"))


_KEY = re.compile(r"_*[^_<]*(?:_(?!_)[^_<]*)*")
_MANGLED = re.compile(r".__[\dQCF]")
SYMBOL = re.compile(r"^(.+?) = \.(\w+):0x([0-9A-Fa-f]+);(?: // type:(\w+)(?: size:0x([0-9A-Fa-f]+))?)?", re.M)


def code_base(repo, tree=None):
    """What the checkout's tools/mac-disasm.py says, if it has one. It is read, not imported: that leaves no .pyc there."""
    text = (tree or Tree(repo, None)).text("tools/mac-disasm.py")
    found = re.search(r"^CODE_BASE\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*(?:#.*)?$", text, re.M)
    return int(found.group(1), 0) if found else _CODE_BASE


class Mac:
    """Symbols of one Mac version, from the tree that is checked, and its code, from the binary on disk."""

    def __init__(self, repo, main, version, tree=None):
        tree = tree or Tree(repo, None)
        files = tree.symbol_files(version)
        if f"config/{version}/symbols.txt" not in files:  # without it no `null` would be false: that is no verdict
            sys.exit(f"no config/{version}/symbols.txt in {tree.rev or repo}")
        tree.load(files)
        self.version, self.code_base = version, code_base(repo, tree)
        self.symbols = []
        self.by_address = defaultdict(list)  # (module, address) -> symbols
        self.by_method = defaultdict(list)
        self.by_data = defaultdict(list)  # named data; a descriptor without its function (ZLib Release) is in both
        self.by_raw = defaultdict(list)
        self.modules = [None] + [file.split("/")[2] for file in files[1:]]
        self.binary = next((p for p in (repo / MAC_BINARY[version], main / MAC_BINARY[version]) if p.is_file()), None)
        self._pefs, self._toc = None, {}
        for module, file in zip(self.modules, files):
            rows = SYMBOL.findall(tree.text(file))
            code = {raw[1:] for raw, section, *_ in rows if raw.startswith(".") and section.startswith("code")}
            for raw, section, address, kind, size in rows:
                symbol = Symbol(int(address, 16), int(size or "0", 16), raw, section.startswith("code"), module)
                self.by_address[module, symbol.address].append(symbol)
                function = symbol.function and kind == "function"
                if function:
                    self.symbols.append(symbol)
                if symbol.anonymous or not function and raw in code:  # `Foo` beside `.Foo` is its transition vector
                    continue
                text_name = raw[1:] if raw.startswith(".") else raw
                keys = {_KEY.match(text_name).group().lower()}
                if "__" in text_name[1:] and not _MANGLED.search(text_name):
                    keys.add(text_name.lower())  # a C name with `__` inside
                self.by_raw[text_name].append(symbol)
                for key in keys:
                    if function or symbol.size == 8 and not symbol.function and module is not None:
                        self.by_method[key].append(symbol)
                    if not function:
                        self.by_data[key].append(symbol)

    def named(self, name, function):
        """Symbols that may carry a C++ name; a conversion operator (`__op`) is `__op<type>` on Mac."""
        index = self.by_method if function else self.by_data
        if name == "__op":
            return [s for key in index if key.startswith("__op") and key != "__or" for s in index[key]]
        return index.get(name.lower(), [])

    def pef(self, module):
        if self._pefs is None:
            self._pefs = {}
            if self.binary:
                data = self.binary.read_bytes()
                offsets, at = [], data.find(b"Joy!peff")
                while at >= 0:
                    offsets.append(at)
                    at = data.find(b"Joy!peff", at + 8)
                pefs = [Pef(data, offset) for offset in offsets]
                self._pefs[None] = pefs[0]
                for name in self.modules[1:]:
                    # The resource names are not beside the containers: a module's last function ends where its code does.
                    ends = [s.address + s.size - self.code_base for s in self.symbols if s.module == name]
                    if ends:
                        fits = [p for p in pefs[1:] if 0 <= len(p.code) - max(ends)]
                        if fits:
                            self._pefs[name] = min(fits, key=lambda p: len(p.code) - max(ends))
        return self._pefs.get(module)

    def glue_target(self, module, address):
        """The import behind a cross-fragment glue stub (lwz r12, off(r2) ... bctr), or None."""
        pef = self.pef(module)
        at = address - self.code_base
        if at < 0 or at + 24 > len(pef.code):
            return None
        words = struct.unpack_from(">6I", pef.code, at)
        if words[0] >> 16 != 0x8182 or words[5] != 0x4E800420:
            return None
        offset = (words[0] & 0xFFFF) - 0x10000 if words[0] & 0x8000 else words[0] & 0xFFFF
        return pef.slots().get(offset + 0x8000)  # CodeWarrior points r2 0x8000 into the data section

    def callees(self, symbol):
        """(Counter of direct callee MacNames by raw name, virtual or pointer calls, unresolved calls)"""
        pef = self.pef(symbol.module)
        if pef is None:
            return None
        start = symbol.address - self.code_base
        code = pef.code[start:start + symbol.size]
        found, indirect, unknown = Counter(), 0, 0
        for i, word in enumerate(struct.unpack(f">{len(code) // 4}I", code[:len(code) & ~3])):
            if word in (0x4E800421, 0x4E800021):  # bctrl, blrl
                indirect += 1
            if word >> 26 != 18:
                continue
            here = symbol.address + 4 * i
            offset = (word & 0x03FFFFFC) - ((word & 0x02000000) << 1)
            target = offset if word & 2 else here + offset
            if not word & 1 and symbol.address <= target < symbol.address + symbol.size:
                continue  # a branch, not a tail call
            hit = next((s for s in self.by_address.get((symbol.module, target), ()) if s.function), None)
            if hit is not None and not hit.anonymous:
                found[hit.raw.lstrip(".")] += 1
                continue
            name = self.glue_target(symbol.module, target)
            if name:
                found[name.lstrip(".")] += 1
            elif self.virtual_glue(symbol.module, target):
                indirect += 1
            else:
                unknown += 1
        return found, indirect, unknown

    def virtual_glue(self, module, address):
        code = self.pef(module).code
        at = address - self.code_base
        if at < 0 or at + 24 > len(code):
            return False
        words = struct.unpack_from(">6I", code, at)
        return words[0] >> 16 == 0x800C and 0x4E800420 in words  # lwz r0, 0(r12) ... bctr
