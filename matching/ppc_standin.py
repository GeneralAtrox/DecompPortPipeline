"""A stand-in for CodeWarrior's PowerPC compiler, for machines that do not have it.

It compiles small functions on floats and ints to real PowerPC code in a real big-endian ELF file,
so that loader, verifier, Doctor and batches do on it what they do on `mwcceppc`'s output. It takes
from CodeWarrior how `<=` and `>=` on floats become a compare and a `cror`, and that a product and a
sum in one expression are fused. It is no proof of what CodeWarrior does with other code. That a
product kept in a local or behind a cast is not fused is a rule of this stand-in.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from core.stamp import short_temp_dir
from formats import ObjectUnit, load_object
from matching.cxx_source import Node, Range, SourceError, SourceText, Stmt
from matching.cxx_types import TypedFunction
from matching.multi_ver import CompileError

R_PPC_EMB_SDA21 = 109
_BLR = 0x4E800020
_LETTER = {"float": "f", "double": "d", "int": "i"}
_ARITHMETIC = {"*": 25, "+": 21, "-": 20, "/": 18}
# Condition register bits: lt 0, gt 1, eq 2. The bit that decides, and whether `eq` is or-ed in.
_COMPARES = {"<": (0, False), ">": (1, False), "==": (2, False), "<=": (0, True), ">=": (1, True)}


@dataclass
class _Function:
    fn: TypedFunction
    pool: dict[bytes, str]
    words: list[int] = field(default_factory=list)
    relocs: list[tuple[int, str]] = field(default_factory=list)
    registers: dict[str, tuple[str, int]] = field(default_factory=dict)
    used: dict[str, int] = field(default_factory=lambda: {"f": 0, "i": 2})

    def __post_init__(self) -> None:
        fn = self.fn
        self.result = fn.word(fn.first)
        parts = fn.split(fn.params_at + 1, fn.close[fn.params_at], ",")
        params = [one for part in parts for one in fn._declarators(*part)]
        self.kinds = [self._declare(name, kind) for name, kind, _ in params]
        for stmt in fn.body.kids:
            self.statement(stmt)
        if not self.words or self.words[-1] != _BLR:
            self.words.append(_BLR)

    @property
    def symbol(self) -> str:
        return f"{self.fn.name}__F{''.join(_LETTER[kind] for kind in self.kinds) or 'v'}"

    def _fail(self, what: str) -> CompileError:
        return CompileError(f"the stand-in does not know {what}")

    def _declare(self, name: str, kind: str) -> str:
        if kind not in _LETTER:
            raise self._fail(f"the type {kind}")
        self.registers[name] = kind, self._new("i" if kind == "int" else "f")
        return kind

    def _new(self, bank: str) -> int:
        self.used[bank] += 1
        if self.used[bank] > 12:
            raise self._fail("so many values")
        return self.used[bank]

    # --- statements ---

    def statement(self, stmt: Stmt) -> None:
        fn = self.fn
        if stmt.kind == "block":
            for kid in stmt.kids:
                self.statement(kid)
        elif stmt.kind == "decl":
            for name, kind, (lo, hi) in fn.declared(stmt):
                self._declare(name, kind)
                if hi > lo:
                    self.value((lo, hi), kind, self.registers[name][1])
        elif stmt.kind == "return":
            if stmt.hi - stmt.lo > 2:
                into = 3 if self.result == "int" else 1
                self.value((stmt.lo + 1, stmt.hi - 1), self.result, into)
            self.words.append(_BLR)
        elif stmt.kind == "if":
            otherwise = self.condition(stmt.cond, True)
            self.statement(stmt.kids[0])
            if len(stmt.kids) == 2:
                leaves = self.words[-1] == _BLR
                skip = [] if leaves else [self._branch(0x48000000)]
                self._land(otherwise)
                self.statement(stmt.kids[1])
                self._land(skip)
            else:
                self._land(otherwise)
        elif stmt.kind == "expr" and fn.word(stmt.lo) in self.registers and fn.word(stmt.lo + 1) == "=":
            kind, register = self.registers[fn.word(stmt.lo)]
            self.value((stmt.lo + 2, stmt.hi - 1), kind, register)
        else:
            raise self._fail(f"the statement {fn.span(stmt.lo, stmt.hi)}")

    def _branch(self, word: int) -> int:
        self.words.append(word)
        return len(self.words) - 1

    def _land(self, branches: list[int]) -> None:
        """Let branches that were left open lead to the next instruction."""
        for at in branches:
            self.words[at] |= 4 * (len(self.words) - at)

    # --- conditions ---

    def condition(self, part: Range, leave_if_false: bool) -> list[int]:
        """Code that branches away if the condition is false (or true); returns the branches."""
        fn, node = self.fn, next(self.fn.nodes(*part), None)
        if node and node.kind == "not":
            return self.condition(node.parts[0], not leave_if_false)
        op = fn.word(node.op) if node and node.kind == "binary" else ""
        if op in ("&&", "||"):
            one, two = node.parts
            if (op == "&&") == leave_if_false:  # either of the two leaves
                return self.condition(one, leave_if_false) + self.condition(two, leave_if_false)
            stay = self.condition(one, not leave_if_false)
            away = self.condition(two, leave_if_false)
            self._land(stay)
            return away
        is_not = op == "!="
        if op not in _COMPARES and not is_not:
            raise self._fail(f"the condition {fn.span(*part)}")
        bit, with_equal = _COMPARES["==" if is_not else op]
        if {self.kind(p) for p in node.parts} == {"int"}:
            a, b = (self.value(p, "int") for p in node.parts)
            self.words.append(0x7C000000 | a << 16 | b << 11)
            if with_equal:  # one compare decides it: `a <= b` is not `a > b`
                bit, with_equal, is_not = 1 - bit, False, True
        else:
            a, b = (self.value(p, "float") for p in node.parts)
            self.words.append(0xFC000000 | a << 16 | b << 11 | (0 if bit == 2 else 32) << 1)
        if with_equal:
            self.words.append(0x4C000000 | 2 << 21 | bit << 16 | 2 << 11 | 449 << 1)
            bit = 2
        when_set = leave_if_false == is_not
        return [self._branch(0x40000000 | (12 if when_set else 4) << 21 | bit << 16)]

    # --- values ---

    def kind(self, part: Range) -> str:
        names = [self.fn.word(at) for at in range(*part)]
        kinds = {self.registers[name][0] for name in names if name in self.registers}
        kinds |= {"float" for name in names if name[0].isdigit() and "." in name}
        return next((kind for kind in ("double", "float") if kind in kinds), "int")

    def _bare(self, part: Range) -> Range:
        lo, hi = part
        while self.fn.word(lo) == "(" and self.fn.close[lo] == hi - 1:
            lo, hi = lo + 1, hi - 1
        return lo, hi

    def value(self, part: Range, kind: str, into: int | None = None) -> int:
        """The register that holds the value; it is `into` if that is given."""
        fn, (lo, hi) = self.fn, self._bare(part)
        if hi - lo == 1:
            return self._leaf(fn.word(lo), kind, into)
        node = next(fn.nodes(lo, hi), None)
        if node and node.kind == "cast":
            return self.value(node.parts[0], kind, into)
        if not node or node.kind != "binary" or fn.word(node.op) not in _ARITHMETIC:
            raise self._fail(f"the expression {fn.span(lo, hi)}")
        return self._integer(node, into) if kind == "int" else self._real(node, kind, into)

    def _leaf(self, word: str, kind: str, into: int | None) -> int:
        bank = "i" if kind == "int" else "f"
        if word in self.registers:
            register = self.registers[word][1]
            if into is None or into == register:
                return register
            integer = 0x7C000378 | register << 21 | into << 16 | register << 11
            self.words.append(integer if bank == "i" else 0xFC000090 | into << 21 | register << 11)
            return into
        if not word[0].isdigit():
            raise self._fail(f"the name {word}")
        register = into if into is not None else self._new(bank)
        if bank == "i":
            self.words.append(0x38000000 | register << 21 | int(word, 0) & 0xFFFF)
            return register
        layout, load = (">f", 0xC0000000) if kind == "float" else (">d", 0xC8000000)
        constant = struct.pack(layout, float(word.rstrip("fF")))
        name = self.pool.setdefault(constant, f"@{len(self.pool) + 1}")
        self.relocs.append((4 * len(self.words), name))
        self.words.append(load | register << 21)
        return register

    def _integer(self, node: Node, into: int | None) -> int:
        op = self.fn.word(node.op)
        a, b = (self.value(part, "int") for part in node.parts)
        register = into if into is not None else self._new("i")
        forms = {"+": (a, b, 266), "-": (b, a, 40), "*": (a, b, 235)}
        if op not in forms:
            raise self._fail(f"{op} on ints")
        one, two, number = forms[op]
        self.words.append(0x7C000000 | register << 21 | one << 16 | two << 11 | number << 1)
        return register

    def _product(self, part: Range) -> tuple[Range, ...] | None:
        node = next(self.fn.nodes(*self._bare(part)), None)
        is_product = node and node.kind == "binary" and self.fn.word(node.op) == "*"
        return node.parts if is_product else None

    def _real(self, node: Node, kind: str, into: int | None) -> int:
        op, (left, right) = self.fn.word(node.op), node.parts
        family = 0xEC000000 if kind == "float" else 0xFC000000

        def emit(a: int, b: int, c: int, number: int) -> int:
            register = into if into is not None else self._new("f")
            self.words.append(family | register << 21 | a << 16 | b << 11 | c << 6 | number << 1)
            return register

        if op in "+-":
            for product, other, number in (
                (self._product(left), right, 29 if op == "+" else 28),  # fmadds, fmsubs
                (self._product(right), left, 29 if op == "+" else 30),  # fmadds, fnmsubs
            ):
                if product:
                    a, c = (self.value(part, kind) for part in product)
                    return emit(a, self.value(other, kind), c, number)
        a, b = self.value(left, kind), self.value(right, kind)
        return emit(a, 0, b, 25) if op == "*" else emit(a, b, 0, _ARITHMETIC[op])


# --- the object file --------------------------------------------------------------------------


def _padded(data: bytes, unit: int) -> bytes:
    return data + bytes(-len(data) % unit)


def _elf(functions: list[_Function], pool: dict[bytes, str]) -> bytes:
    """Sections: 1 .text, 2 .sdata2, 3 .symtab, 4 .strtab, 5 .rela.text, 6 .shstrtab."""
    code, constants, relocs = b"", b"", b""
    strings, rows, index = b"\0", bytes(16), {}

    def symbol(name: str, at: int, size: int, info: int, section: int) -> None:
        nonlocal strings, rows
        index[name] = len(index) + 1
        rows += struct.pack(">IIIBBH", len(strings), at, size, info, 0, section)
        strings += name.encode() + b"\0"

    for content, name in pool.items():
        constants = _padded(constants, len(content))
        symbol(name, len(constants), len(content), 0x01, 2)
        constants += content
    for function in functions:
        for offset, name in function.relocs:
            info = index[name] << 8 | R_PPC_EMB_SDA21
            relocs += struct.pack(">IIi", len(code) + offset, info, 0)
        symbol(function.symbol, len(code), 4 * len(function.words), 0x12, 1)
        code += struct.pack(f">{len(function.words)}I", *function.words)
    names = b"\0.text\0.sdata2\0.symtab\0.strtab\0.rela.text\0.shstrtab\0"
    sections = [
        (".text", 1, 6, code, 0, 0, 4, 0), (".sdata2", 1, 2, constants, 0, 0, 8, 0),
        (".symtab", 2, 0, rows, 4, len(pool) + 1, 4, 16), (".strtab", 3, 0, strings, 0, 0, 1, 0),
        (".rela.text", 4, 0, relocs, 3, 1, 4, 12), (".shstrtab", 3, 0, names, 0, 0, 1, 0),
    ]  # fmt: skip
    body, table = b"", bytes(40)
    for name, kind, flags, data, link, info, align, entry in sections:
        body = _padded(body, 8)
        fields = names.index(name.encode() + b"\0"), kind, flags, 0, 56 + len(body), len(data)
        table += struct.pack(">10I", *fields, link, info, align, entry)
        body += data
    body = _padded(body, 8)
    header = b"\x7fELF\x01\x02\x01" + bytes(9)
    header += struct.pack(">HHIIIIIHHHHHH", 1, 20, 1, 0, 0, 56 + len(body), 0, 52, 0, 0, 40, 7, 6)
    return _padded(header, 8) + body + table


def compile_ppc(source: str) -> bytes:
    """Every function of a source, as an object file."""
    text, pool, functions = SourceText(source), {}, []
    try:
        at = 0
        while at < len(text.toks):
            after = text.close.get(at + 1, 0) + 1
            if text.toks[at].kind == "name" and text.word(at + 1) == "(" and text.word(after) == "{":
                functions.append(_Function(TypedFunction(source, text.word(at)), pool))
                at = after
            at = text.step(at)
    except SourceError as error:
        raise CompileError(str(error)) from error
    if not functions:
        raise CompileError("there is no function in the source")
    return _elf(functions, pool)


def ppc_object(data: bytes) -> ObjectUnit:
    """Read the object as any other is read: from a file, by `formats.load_object`."""
    with short_temp_dir(data.hex()) as folder:
        path = folder / "work.o"
        path.write_bytes(data)
        return load_object(path, "ppc")


def standin_compile(source: str) -> ObjectUnit:
    return ppc_object(compile_ppc(source))
