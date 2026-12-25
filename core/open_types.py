"""How much is left open of whether two types are the same, in the form of `symbol_types`: that of a symbol
and one that a text writes (`overloads`), or two that a text gives to a template (`special_types`).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from core.symbol_types import Arguments, Type, as_parameter, is_free_of_cv, qualified, taken


def _is_open(one: Type) -> bool:
    return one[0] == "?" or one[0] == "Q" and one[2][0] == "?"


def _inward(one: Type) -> Type:
    """An array with its qualifiers at what it holds (C++98 8.3.4/1), where an open `T` may have them too."""
    if one[0] == "Q" and one[2][0] == "A":
        return "A", one[2][1], qualified(tuple(one[1].split()), one[2][2], True)
    return one


def _words(one: Type) -> set[str]:
    return set(one[1].split()) if one is not None and one[0] == "Q" else set()


def held(one: Type) -> Type:
    """What an array holds, or each array in it, with the qualifiers of all of them. Any other type is that itself."""
    while one is not None and (one := _inward(one))[0] == "A":
        one = one[2]
    return one


def length(one: Type) -> int | None:
    """That of an array. It may be a parameter of a template, or a number that is not told."""
    return one[1] if isinstance(one[1], int) else None


def _lacks(one: Type, other: Type) -> bool:
    """Whether an open type has a qualifier that another one has not, so that this is no `const T`. Those of an
    array are at what it holds. Of a function and a reference some are dropped, so of these nothing is told."""
    other = held(other)
    if not (words := _words(one)) or other is None or _is_open(other) or other[0] == "N" or is_free_of_cv(other):
        return False
    return not words <= _words(other)


def open_types(written: Type, meant: Type, is_msvc: bool) -> int | None:
    """How much is left open of whether two types are the same; None if they are not. Two that a text
    leaves open are never known to be the same, though it calls them so: a `Num` may be another
    elsewhere, and the `T` of a template is what each instance has. MSVC 6.5 minds every qualifier."""
    if written is None or meant is None:
        return 1
    written, meant = _inward(written), _inward(meant)
    if _is_open(written) or _is_open(meant):
        return None if _lacks(written, meant) or _lacks(meant, written) else 1
    if (written[0] == "N") != (meant[0] == "N"):  # what the text has as a type may be a number, misread
        return None if written[0] == "N" else 1
    if isinstance(written, str) or isinstance(meant, str) or written[0] != meant[0]:
        return 0 if written == meant else None
    if written[0] == "M":
        led_to = open_types(written[2], meant[2], True) if is_msvc else open_led_to(written[2], meant[2])
        return total([open_types(written[1], meant[1], is_msvc), led_to])
    if written[0] == "C":
        return _open_names(written[1], meant[1], is_msvc)
    if written[0] == "F":
        return total([open_types(written[1], meant[1], is_msvc), open_lists(written[2], meant[2], is_msvc)])
    if written[0] == "N" and None in (written[1], meant[1]):
        return 1
    if written[0] == "A":
        lengths = {length(written), length(meant)}
        if None not in lengths and len(lengths) > 1:
            return None
        return total([int(None in lengths), open_types(written[2], meant[2], is_msvc)])
    if written[1] != meant[1] and written[0] in ("N", "Q"):
        return None
    return 0 if written[0] == "N" else open_types(written[-1], meant[-1], is_msvc)


def open_led_to(written: Type, meant: Type) -> int | None:
    """The same of what two pointers to a member lead to, for CodeWarrior GC 2.6. Whether such a pointer or array
    of pointers has other qualifiers it does not mind, though its symbols tell: `int* S::*` is an `int* const S::*`,
    and so may be a `const T S::*`. Of a `const T` that is an array it minds them."""
    if written is None or meant is None:
        return 1
    written, meant = _inward(written), _inward(meant)
    one, other = (kind[2] if kind[0] == "Q" else kind for kind in (written, meant))
    if "?" in (one[0], other[0]) and not {"M", "P"}.isdisjoint((one[0], other[0])):
        return 1
    if one[0] != other[0] or one[0] not in ("A", "M", "P"):
        return open_types(written, meant, False)
    if one[0] == "A":
        held = open_led_to(one[2], other[2])
        return total([open_types((*one[:2], "int"), (*other[:2], "int"), False), held])
    owners = open_types(one[1], other[1], False) if one[0] == "M" else 0
    return total([int(_words(written) != _words(meant)), owners, open_led_to(one[-1], other[-1])])


def bind(written: Type, given: Type, found: defaultdict[str, set[Type]]) -> None:
    """What each open name in a type stands for if that is the one that is given; None if this isn't told."""
    if not isinstance(written, tuple):
        return
    if _is_open(written):
        names = written[-1][1] if written[0] == "Q" else written[1]
        if len(names) == 1 and names[0][1] is None:
            words = _words(written)
            if given is None or not words <= _words(given):
                given = None
            elif words:
                given = qualified(tuple(_words(given) - words), given[2], True)
            found[names[0][0]].add(given)
        return
    written, given = _inward(written), _inward(given) if given is not None else None
    if given is None or written[0] != given[0]:
        return
    if written[0] == "C":
        for (_, some), (_, others) in zip(written[1][::-1], given[1][::-1]):
            bind_all(some, others, found)
    elif written[0] == "F":
        bind(written[1], given[1], found)
        bind_all(taken(written), taken(given), found)
    elif written[0] == "M":
        bind_all(written[1:], given[1:], found)
    elif written[0] in ("A", "P", "Q", "R"):
        bind(written[-1], given[-1], found)


def bind_all(written: Arguments | None, given: Arguments | None, found: defaultdict[str, set[Type]]) -> None:
    for one, other in zip(written or (), given or ()):
        bind(one, other, found)


def total(counts: list[int | None]) -> int | None:
    return None if None in counts else sum(counts)


def open_lists(written: Arguments | None, meant: Arguments | None, is_msvc: bool) -> int | None:
    if written is None or meant is None:
        return 1
    if len(written) != len(meant):
        return None
    return total([open_types(as_parameter(a), as_parameter(b), is_msvc) for a, b in zip(written, meant)])


def _open_names(written: tuple, meant: tuple, is_msvc: bool) -> int | None:
    """Of two classes. The scopes may be left out, or go by another name; a default argument of a
    template is only in the symbol. None is a scope that can't be told."""
    if written[-1][0] != meant[-1][0]:
        return None
    names = [one[0] for one in written]
    is_other = None in names or names != [one[0] for one in meant]
    pairs = zip(written[::-1], meant[::-1])
    return total([int(is_other), *(open_arguments(a[1], b[1], is_msvc) for a, b in pairs)])


def open_arguments(written: Arguments | None, meant: Arguments | None, is_msvc: bool) -> int | None:
    if written is None or meant is None:
        return int(written != meant)
    return total([int(len(written) != len(meant)), *(open_types(a, b, is_msvc) for a, b in zip(written, meant))])


def parameter(one: Type) -> tuple | None:
    """What tells a parameter of a template from any other, if a type or a number is one: its name, and the class
    that it is one of. So `A::Num` and `B::Num` are not taken for one type, though neither is told."""
    if not isinstance(one, tuple) or one[0] not in ("?", "N") or len(one) < (3 if one[0] == "?" else 4):
        return None
    names, path = one[1:3] if one[0] == "?" else one[2:4]
    return None if names[0][0] is None else (names, path)


def _is_partial(one: Type) -> bool:
    is_one = isinstance(one, tuple) and (one[:1] == ("?",) or one[:1] == ("N",) and parameter(one) is not None)
    return is_one or isinstance(one, tuple) and any(map(_is_partial, one))


def inside(one: Type) -> Iterable[Type]:
    """The types that a type is made of, and the arguments in its names."""
    if not isinstance(one, tuple) or one[0] in ("?", "N"):
        return ()
    if one[0] == "C":
        return [argument for _, arguments in one[1] for argument in arguments or ()]
    if one[0] == "F":
        return one[1], *(taken(one) or ())
    if one[0] == "M":
        return one[1:]
    return one[-1:] if one[0] in ("A", "P", "Q", "R") else ()


def is_dependent(one: Type) -> bool:
    """Whether something in a type is open: a type, a number or the length of an array."""
    if one is None or one[0] == "?" or one[0] in ("A", "N") and length(one) is None:
        return True
    return any(map(is_dependent, inside(one)))
