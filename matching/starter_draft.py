"""The head of a draft whose function has no prototype that is sure.

An operator has to be written as one, whatever else is known of it: `uint32_t +(uint32_t value)` is no
C++. So it gets a prototype out of what its name does say, and of the draft where that says nothing. The
same is done for a function of Visual C++ of which only some types have no words. All others keep the
draft's own head, with a `this` for its first parameter where they are members, and with better names.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import replace

from core.header_parse import squeeze
from core.symbol_types import Type, symbol_signature
from matching.starter_body import WRITTEN, draft_parameters, split_head
from matching.starter_declarator import CALLING, NOT_OUTSIDE, Parameter, is_conversion, read_parameter
from matching.starter_names import _PLAIN_NAMES, _QUALIFIERS, convention_in, name_for, spelled
from matching.starter_places import NOTHING, THIS, Draft, Place, places
from matching.starter_signature import _ALLOCATING, Prototype, calling_of, is_operator, shape_of
from symbols.neutral_names import neutral_name, split_name

_PARAMETER_NAME = re.compile(r"\bparam_\d+\b")
_PLACE_OF_THIS = r"\(\s*((?:%s)*)([A-Za-z_][\w: ]*?[\s*&]+)(%s)\s*(?:,\s*|(?=\)))"
# On the stack it is the first word, whatever registers a draft lists ahead of it.
_THIS_ON_STACK = re.compile(_PLACE_OF_THIS % (r"[^(),]*\b(?:ecx|edx)\s*,\s*", r"[A-Za-z_]\w*"))
_NO_FIRST_WORD = re.compile(r"ecx|edx|this|stack_(?!4$)\w+|param_(?!1$)\d+|arg(?!_?0$)\w+")
_MACHINE_NAME = r"param_\d+|arg_?\d+|stack_[0-9a-f]+"
_REGISTER = (
    r"r(?:[0-9]|10)|arm_r[0-3]|(?:aarch64_|arm64_)?x[0-7]|sh[24]?_r[4-7]"
    r"|a[0-7]|mips(?:32)?_r[4-7]|(?:mips64|r5900)_r(?:[4-9]|1[01])"
    r"|(?:ppc(?:32|64)?|ppu)_r(?:[3-9]|10)|(?:x86_64_)?r(?:cx|dx|di|si|8|9)"
)
_TYPE_WORDS = _QUALIFIERS | _PLAIN_NAMES.keys() | frozenset(
    "union new delete default case switch this operator template register".split()
)
_NAME_AT_END = re.compile(r"(?:\w+\s*::\s*)*(?:operator\b.*|~?[A-Za-z_]\w*)\s*$")
_AROUND = "\ue000"  # a name, while a type is written around it


def drafted_prototype(symbol: str, display: str, code: str, arch: str = "x86_32") -> Prototype | None:
    """What the name says of the function, and the draft of all else. `code` is `masked`. None if the name
    is that of no operator and says too little."""
    scope, own = split_name(display)
    shape = shape_of(symbol) if symbol.startswith("?") else None
    meant = symbol_signature(symbol.lstrip("."))
    kinds = meant.parameters if meant else None
    if not is_operator(own) and (shape is None or kinds is None or neutral_name(symbol) is None):
        return None
    is_member = shape.is_member if shape else bool(scope) and own not in _ALLOCATING
    if is_member and not scope:
        return None
    ahead, listed = draft_parameters(split_head(code)[1])
    result, after = _result(own, scope, meant.result if meant else None, symbol, ahead)
    found = Prototype(
        result, display, tuple(_known(kind, symbol) for kind in kinds or ()),
        " ".join(sorted(meant.cv)) if meant else "", is_member, origin="its name and the draft", after=after,
        calling=calling_of(shape, "..." in (kinds or ())) if shape else "", **(shape.facts if shape else {}),
    )  # fmt: skip
    given = places(Draft(ahead, listed), found, (), arch)
    if kinds is None:
        taken = [one for one, (at, _) in zip(listed, given) if at != THIS and one.name not in ("this", "ecx", "edx")]
        parameters = [replace(one, name="") for one in taken]
    else:
        drafted = {at: one for one, (at, word) in zip(listed, given) if at is not NOTHING and not word}
        parameters = [
            one if one.before else replace(drafted.get(at, Parameter("uint32_t")), name="")
            for at, one in enumerate(found.parameters)
        ]
    if own in _ALLOCATING:
        name, usual = ("size", "unsigned int") if "new" in own else ("data", "void*")
        first = parameters[0] if parameters and parameters[0].kind else Parameter(usual, kind=None)
        parameters[:1] = [replace(first, name=name)]
    return replace(found, parameters=tuple(parameters))


def _known(kind: Type, symbol: str) -> Parameter:
    """The parameter as the symbol has it; one without a text where C++ has no words for that."""
    try:
        called = convention_in(symbol) if "'F'" in repr(kind) else ""
        return read_parameter(spelled(kind, "", called), kind)
    except (TypeError, ValueError):
        return Parameter("", kind=kind)


def _result(own: str, scope: str, kind: Type, symbol: str, ahead: str) -> tuple[str, str]:
    """The type of what is given back, and what of it stands behind the parameters."""
    if own in _ALLOCATING:
        return ("void*" if "new" in own else "void"), ""
    if is_conversion(own):
        return own.removeprefix("operator").strip(), ""
    if scope and own.strip("~") == scope.rpartition("::")[2]:
        return "", ""
    try:
        text = spelled(kind, _AROUND, convention_in(symbol) if "'F'" in repr(kind) else "")
        result, _, after = text.partition(_AROUND)
        return result.rstrip(), after
    except (TypeError, ValueError):
        text = CALLING.sub("", NOT_OUTSIDE.sub("", ahead))
        return squeeze(_NAME_AT_END.sub("", text)) or "uint32_t", ""


def _split_signature(code: str) -> tuple[str, str]:
    head, brace, body = code.partition("{")
    return (head, brace + body) if brace else ("", code)


def give_this(code: str, is_on_stack: bool = False, receiver: str = "") -> str:
    """Make a member function of it: the first parameter becomes `this`. That is one in a register,
    unless the function has it `is_on_stack`."""
    head, body = _split_signature(code)
    register = re.compile(_PLACE_OF_THIS % ("(?!)", re.escape(receiver) if receiver else "param_1|ecx"))
    declared = (_THIS_ON_STACK if is_on_stack else register).search(head)
    if not declared or is_on_stack and _NO_FIRST_WORD.fullmatch(declared[3]):
        return code
    if not receiver and (re.search(r"\bthis\b", head) or not is_on_stack and "__stdcall" in head):
        return code
    kind, name = declared[2].strip(), declared[3]
    head = re.sub(r",\s*\)", ")", f"{head[: declared.start()]}({declared[1]}{head[declared.end() :]}")
    head = re.sub(r"__(?:thiscall|fastcall)\s+", "", head)
    if re.search(WRITTEN.format(name=name), body):  # `this` itself cannot be written
        body = re.sub(rf"\b{name}\b", "cursor", body)
        return head + body.replace("{", f"{{\n  {kind} cursor = ({kind})this;", 1)

    def used(match: re.Match) -> str:
        cast = f"({kind})this"
        return f"({cast})" if body[match.end() :].lstrip().startswith(("[", "->", ".", "(")) else cast

    return head + re.sub(rf"\b{name}\b", used, body)


def _split_types(text: str) -> list[str]:
    """What stands between the commas of a parameter list, those of a template's not counted."""
    parts, depth = [""], 0
    for letter in text:
        depth += (letter in "(<[") - (letter in ")>]")
        if letter == "," and not depth:
            parts.append("")
        else:
            parts[-1] += letter
    return [part.strip() for part in parts if part.strip() not in ("", "void")]


def declared_names(types: Sequence[str], method: str, count: int | None = None) -> tuple[str, ...]:
    """The parameter names of `T::f` in the lines of a header; empty where it does not say. Of
    several functions of that name only those of `count` parameters matter, and where they differ
    in a name none is given."""
    scope, name = split_name(method)
    types = [re.sub(r"(\)\s*(?:const\s*)?)\{.*", r"\1", line) for line in types]  # no calls in bodies
    owner, found = scope.rpartition("::")[2], []
    inside = not scope
    for line in types:
        if opened := re.match(r"\s*(?:class|struct)\s+(\w+)\s*(?::[^:]|\{|$)", line):
            inside = opened[1] == owner
        listed = re.search(rf"(?<![\w~]){re.escape(name)}\s*\(([^;{{]*)\)", line)
        if inside and listed:
            parts = _split_types(listed[1])
            names = [re.match(r"[^=]*?[\w>*&\s][\s*&]+([A-Za-z_]\w*)\s*(?:\[.*\]\s*)?(?:=.*)?$", part)
                     for part in parts]  # fmt: skip
            found.append(tuple(
                "" if match is None or match[1] in _TYPE_WORDS else match[1] for match in names
            ))  # fmt: skip
    if len(found) > 1:
        found = [names for names in found if count is None or len(names) == count]
    if not found or len({len(names) for names in found}) > 1:
        return ()
    return tuple(names[0] if len(set(names)) == 1 else "" for names in zip(*found))


class _Laid:
    """As much of a function without a prototype as `places` has to know."""

    def __init__(self, symbol: str, kinds: Sequence[Type], is_member: bool) -> None:
        shape = shape_of(symbol) if symbol.startswith("?") else None
        self.parameters = tuple(Parameter("..." if kind == "..." else "", kind=kind) for kind in kinds)
        self.is_member = shape.is_member if shape else is_member
        self.gives_object = bool(shape and shape.gives_object)
        self.calling, self.code = "", shape.code if shape else ""
        self.enums = shape.enums if shape else frozenset()


def parameter_places(code: str, symbol: str, reference: str | None, is_member: bool, arch: str) -> dict[str, Place]:
    """For each parameter of the draft and each `param_N` in its body which one of the function it is."""
    _, head, body = split_head(code)
    ahead, listed = draft_parameters(head)
    draft = Draft(ahead, listed)
    more = [name for name in dict.fromkeys(_PARAMETER_NAME.findall(body)) if name not in draft.names]
    meant = symbol_signature((symbol if symbol.startswith("?") else reference or symbol).lstrip("."))
    kinds = meant.parameters if meant else None
    if kinds is None:  # then all that it lists are some
        kinds = ("int",) * (len(listed) + len(more))
    found = places(draft, _Laid(symbol, kinds, is_member), more, arch)
    return dict(zip([*draft.names, *more], found))


def name_parameters(
    code: str, known: Sequence[str], kinds: Sequence[str], local_names: Mapping[str, str],
    given: Mapping[str, Place], arch: str = "x86_32",
) -> str:  # fmt: skip
    """Give each parameter its name: the one from outside, that of the header, else one that says its type.
    `kinds` are the types from a reference symbol; without them the draft's are taken. `given` says which
    parameter each is: a register that only the draft takes for one has no name and no type of theirs."""
    head, _ = _split_signature(code)
    typed = {name: "int" for name, (at, _) in given.items() if at != THIS and _PARAMETER_NAME.fullmatch(name)}
    machine = _MACHINE_NAME if arch == "x86_32" else f"{_MACHINE_NAME}|{_REGISTER}"
    for part in _split_types(head.partition("(")[2].rpartition(")")[0]):
        if found := re.search(rf"\b({machine})(?:\s*\[.*\])?$", part):
            typed[found[1]] = part[: found.start()].strip()
    for old, new in local_names.items():
        code = re.sub(rf"\b{re.escape(old)}\b", new, code)
        typed.pop(old, None)
    taken = set(re.findall(r"[A-Za-z_]\w*", code)) | _TYPE_WORDS
    for old, kind in typed.items():
        at, word = given.get(old, (NOTHING, 0))
        is_one = at is not NOTHING and at >= 0 and not word
        name = known[at] if is_one and at < len(known) else ""
        if not name:
            name = stem = name_for(kinds[at] if is_one and at < len(kinds) else kind)
            number = 2
            while name in taken:
                name, number = f"{stem}{number}", number + 1
        taken.add(name)
        code = re.sub(rf"\b{old}\b", name, code)
    return code
