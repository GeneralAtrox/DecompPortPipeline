"""Pieces of a lean header: the lines of a class, and stand-ins for virtual functions."""
from __future__ import annotations

from dataclasses import dataclass, field

from core.headers.members import Member
from core.headers.parse import Decl

SLOT_MACROS = (
    "#define DP_V(n) virtual void dp_slot_##n();",
    "#define DP_V8(n) " + " ".join(f"DP_V(n##{digit})" for digit in range(8)),
    "#define DP_V64(n) " + " ".join(f"DP_V8(n##{digit})" for digit in range(8)),
)


@dataclass(frozen=True)
class KeptClass:
    """A whole class in the text. `functions` are its named virtual functions."""

    name: str
    decl: Decl = field(compare=False, repr=False)
    fields: tuple[str, ...]  # those that `offsetof` can be asked about from outside
    unproven: tuple[str, ...]  # bit fields, references and private members
    functions: tuple[Member, ...]
    dropped: int  # functions without a name in the text


class MemberLines:
    """The members of one class; an access label is written where the access changes."""

    def __init__(self, access: str) -> None:
        self._access, self.text = access, ""

    def add(self, access: str, line: str) -> None:
        if access and access != self._access:
            self._access = access
            self.text += f"{access}:\n"
        self.text += line + "\n"


def slot_placeholders(prefix: str, count: int) -> str:
    """Placeholders for `count` virtual functions, with names that nothing else has."""
    out, number = [], 0
    for size, macro in ((64, "DP_V64"), (8, "DP_V8"), (1, "DP_V")):
        while count >= size:
            out.append(f"{macro}({prefix}{number}_)")
            number, count = number + 1, count - size
    return " ".join(out)
