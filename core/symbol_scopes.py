"""The qualified name behind a decorated symbol of MSVC or CodeWarrior: `?f@B@@QAEHH@Z` and
`f__1BFi` are (`B`, `f`). Template arguments are left out, and so are a function's parameters.

What can't be read is not guessed at: a None in a path stands for scopes that are not known.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

Path = tuple[str | None, ...]

_MSVC_OPERATORS = dict(zip(
    "2 3 4 5 6 7 8 9 A C D E F G H I J K L M N O P Q R S T U V W X Y Z "
    "_0 _1 _2 _3 _4 _5 _6 _U _V".split(),
    "new delete = >> << ! == != [] -> * ++ -- - + & ->* / % < <= > >= , () ~ ^ | && || *= += -= "
    "/= %= >>= <<= &= |= ^= new[] delete[]".split(),
))  # fmt: skip
_MWCC_OPERATORS = dict(zip(
    "nw dl as rs ls nt eq ne vc rf ml pp mm mi pl ad rm dv md lt le gt ge cm cl co er or aa oo "
    "amu apl ami adv amd ars als aad aor aer nwa dla".split(),
    "new delete = >> << ! == != [] -> * ++ -- - + & ->* / % < <= > >= , () ~ ^ | && || *= += -= "
    "/= %= >>= <<= &= |= ^= new[] delete[]".split(),
))  # fmt: skip
_MSVC_MADE = re.compile(r"\?\?_[7-9A-TW-Z_]")  # tables, literals, type records, deleting destructors
# Behind the scopes of `V& operator=(const V&)`: how it is called, and the same class twice.
_MSVC_ASSIGNS = re.compile(r"[A-Z][EFI]*[A-D][A-Z]A[EFI]*A[TUV](.+)(?:A|\$\$Q)[EFI]*[AB][TUV]\1@Z$")
_MWCC_THUNK = re.compile(r"@(?:\d+@)+")
_MWCC_LOCAL = re.compile(r"(\w+)\$localstatic\d+\$(.+)")
_MWCC_CONVERSION = re.compile(r"__op[CVPR]*(?:[US]?[a-z](?:<.*>)?|\d+\D.*|[QFAM]\d?.*)")
_MWCC_REST = re.compile(r"(?:C?V?F[^_].*)?")


def operator_name(sign: str) -> str:
    """One word for `operator+` and the like. All conversions have the same, with an empty sign."""
    return f"operator@{sign.encode().hex()}"


@dataclass(frozen=True)
class SymbolName:
    """`within` is the function whose static variable this is. `is_implicit` is true of what a
    class has without being told: a constructor, a destructor, an assignment from the same class.
    `is_plain` names have no decoration that says where they belong. `is_start` is the code that
    gives a static member of a template its first value."""

    path: Path
    within: Path | None = None
    is_implicit: bool = False
    is_plain: bool = False
    is_start: bool = False


def symbol_names(symbol: str) -> tuple[SymbolName, ...]:
    """What the symbol may stand for; nothing if only a compiler makes such a one."""
    symbol = re.sub(r"#\d+$", "", symbol)
    if symbol.startswith("?"):
        return () if _MSVC_MADE.match(symbol) else (_msvc_name(symbol),)
    plain = re.sub(r"@\d+$", "", symbol)
    found = [SymbolName((None, one), is_plain=True) for one in {plain, plain[1:]} if one]
    if name := _mwcc_name(_MWCC_THUNK.sub("", symbol, count=1)):
        found.insert(0, name)
    return tuple(found)


# --- MSVC -------------------------------------------------------------------------------------


class _Unreadable(ValueError):
    pass


class _Reader:
    """Reads a symbol from its `?` to the end of its scopes."""

    def __init__(self, text: str, at: int = 0) -> None:
        self.text, self.at, self.known = text, at, []
        self.within: Path | None = None
        self.places = ""  # where in `known` the scopes that were read last are

    def _next(self) -> str:
        if self.at >= len(self.text):
            raise _Unreadable(self.text)
        self.at += 1
        return self.text[self.at - 1]

    def _takes(self, wanted: str) -> bool:
        is_there = self.text.startswith(wanted, self.at)
        self.at += len(wanted) * is_there
        return is_there

    def _until_at(self) -> str:
        end = self.text.find("@", self.at)
        if end < 0:
            raise _Unreadable(self.text)
        word, self.at = self.text[self.at : end], end + 1
        return word

    def name(self) -> SymbolName:
        if not self._takes("?"):
            raise _Unreadable(self.text)
        own = self._own_name()
        scopes = self._scopes()
        if own in ("0", "1"):
            if not scopes:
                raise _Unreadable(self.text)
            own = "~" * int(own) + (scopes[-1] or "")
            return SymbolName((*scopes, own), is_implicit=True)
        is_static = self.within is not None and scopes == self.within
        return SymbolName(
            (*scopes, own), self.within if is_static else None, self._is_assignment(),
            is_start=self.text.endswith("$E"),
        )  # fmt: skip

    def _is_assignment(self) -> bool:
        """Whether this is `operator=` of a class for the same class, told behind its scopes. MSVC
        writes a name out only once: the class is `01@` there, and `0...` inside a function."""
        found = _MSVC_ASSIGNS.search(self.text, self.at)
        if not found or not self.text.startswith("??4"):
            return False
        if self.within is not None:
            return found[1].startswith("0")
        return found.start() == self.at and found[1] == f"{self.places}@"

    def _own_name(self) -> str:
        """`0` and `1` for a constructor and a destructor."""
        if self._takes("?$"):
            return self._template()
        if not self._takes("?"):
            self.known.append(self._until_at())
            return self.known[-1]
        code = self._next()
        if code in "01":
            return code
        code += self._next() if code == "_" else ""
        if code != "B" and code not in _MSVC_OPERATORS:
            raise _Unreadable(self.text)
        return operator_name(_MSVC_OPERATORS.get(code, ""))

    def _template(self) -> str:
        """Behind `?$`. Its arguments have a list of names of their own."""
        known, self.known = self.known, []
        name = self._own_name()
        while not self._takes("@"):
            self._type()
        self.known = [*known, name]
        return name

    def _scopes(self) -> Path:
        """What encloses a name, the outermost first."""
        found: list[str | None] = []
        places = ""
        while not self._takes("@"):
            index = len(self.known)
            if self._takes("?$"):
                found.insert(0, self._template())
            elif self._takes("?A") or self._takes("?%"):
                self._until_at()  # a namespace without a name
                self.known.append("")
                found.insert(0, "")
            elif self._takes("?"):  # the block of a function, whose whole symbol follows
                self._number()
                self._takes("?")
                self.within = _Reader(self.text, self.at).name().path
                return (*self.within, *found)
            elif self.text[self.at : self.at + 1].isdigit():
                index = int(self._next())
                if index >= len(self.known):
                    raise _Unreadable(self.text)
                found.insert(0, self.known[index])
            else:
                self.known.append(self._until_at())
                found.insert(0, self.known[-1])
            places += str(index)
        self.places = places
        return tuple(found)

    def _number(self) -> None:
        self._takes("?")
        if not self._next().isdigit():
            self._until_at()

    def _type(self) -> None:
        """Steps over a type or a number among the arguments of a template."""
        code = self._next()
        if code in "CDEFGHIJKLMNOXZ" or code.isdigit():
            return
        if code == "_":
            self._next()
        elif code in "TUV":
            self._scopes()
        elif code == "W":
            self._next()
            self._scopes()
        elif code in "ABPQRS":
            self._pointed()
        elif code == "?":
            self._next()
            self._type()
        elif code == "Y":
            count = self._next()
            for _ in range(int(count) + 1 if count.isdigit() else 0):
                self._number()
            self._type()
        elif code == "$" and self._takes("0"):
            self._number()
        elif code == "$" and self._takes("$C") and self._next() in "ABCD":  # `const int`
            self._type()
        elif code == "$" and self._takes("$B"):  # an array
            self._type()
        elif code == "$" and self._takes("$A"):  # a function
            self._pointed()
        else:
            raise _Unreadable(self.text)

    def _pointed(self) -> None:
        while self.text[self.at : self.at + 1] in ("E", "F", "I"):  # of 64-bit pointers
            self.at += 1
        if self._takes("6"):
            self._function()
        elif self._takes("8@@"):  # with a `const` behind it, and of no class
            self._next()
            self._function()
        elif self._takes("8"):
            self._scopes()
            self._next()
            self._function()
        elif (code := self._next()) in "ABCDQRST":
            if code in "QRST":  # to a member that is no function
                self._scopes()
            self._type()
        else:
            raise _Unreadable(self.text)

    def _function(self) -> None:
        self._next()  # how it is called
        self._type()
        if not self._takes("X"):
            while not (self._takes("@") or self._takes("Z")):
                self._type()
        self._takes("Z")


def _msvc_name(symbol: str) -> SymbolName:
    try:
        return _Reader(symbol).name()
    except (_Unreadable, RecursionError):  # MSVC 6 itself cuts some short: `?id@?$num_put@...@$E`
        found = re.match(r"\?(?:\?\$)?(\w+)@", symbol)
        return SymbolName((None, found[1] if found else None), is_start=symbol.endswith("$E"))


# --- CodeWarrior ------------------------------------------------------------------------------


def _over_arguments(text: str, at: int) -> int:
    """The place behind the `<...>` that begins at `at`."""
    depth = 0
    for index in range(at, len(text)):
        depth += (text[index] == "<") - (text[index] == ">")
        if not depth:
            return index + 1
    return len(text)


def _mwcc_scopes(text: str) -> tuple[Path, str] | None:
    """The scopes that `Q21N1V` and `4X<i>` give, and what is behind them."""
    many = re.match(r"Q(\d)", text)
    count, at, found = int(many[1]) if many else 1, 2 if many else 0, []
    for _ in range(count):
        size = re.match(r"\d+", text[at:])
        if not size:
            return None if many else ((), text)
        start = at + size.end()
        at = start + int(size[0])
        if at > len(text):
            return None
        word = text[start:at]
        found.append("" if word.startswith("@unnamed@") else re.split(r"[<$]", word)[0])
    return tuple(found), text[at:]


def _mwcc_split(symbol: str) -> tuple[int, Path, str] | None:
    """Where the `__` behind the function's own name is, its scopes, and what is behind them."""
    at = 2 if symbol.startswith("__") else 1
    while at < len(symbol):
        if symbol[at] == "<":
            at = _over_arguments(symbol, at)
            continue
        if symbol.startswith("__", at) and (found := _mwcc_scopes(symbol[at + 2 :])):
            if any(found) and _MWCC_REST.fullmatch(found[1]):
                return at, *found
        at += 1
    return None


def _mwcc_name(symbol: str) -> SymbolName | None:
    if local := _MWCC_LOCAL.fullmatch(symbol):
        inside = _mwcc_name(local[2]) or SymbolName((local[2],))
        return SymbolName((*inside.path, local[1]), inside.path)
    if not (found := _mwcc_split(symbol)):
        return None
    at, scopes, rest = found
    written = symbol[at + 2 : len(symbol) - len(rest)]
    is_same = rest in (f"FRC{written}", f"FR{written}")  # it takes its own class
    return _mwcc_own(symbol[:at], scopes, is_same)


def _mwcc_own(text: str, scopes: Path, takes_itself: bool) -> SymbolName:
    name = text.partition("<")[0]
    if scopes and name in ("__ct", "__dt"):
        return SymbolName((*scopes, "~" * (name == "__dt") + scopes[-1]), is_implicit=True)
    if name.startswith("__") and name[2:] in _MWCC_OPERATORS:
        own = operator_name(_MWCC_OPERATORS[name[2:]])
        return SymbolName((*scopes, own), is_implicit=name == "__as" and takes_itself)
    if scopes and _MWCC_CONVERSION.fullmatch(text):
        return SymbolName((*scopes, operator_name("")))
    return SymbolName((*scopes, name))
