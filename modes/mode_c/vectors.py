"""Mode C's inputs and what is seen of a run: 48 vectors that a worker may look at, 48 that it never
sees, and the trace that two functions are compared by."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterable, Literal, Mapping, Sequence

from modes.mode_c.memory import LOCAL, Place

SET_SIZE = 48
DEV_SEED, HIDDEN_SEED = "mode_c:dev:1", "mode_c:hidden:1"
JUNK_SEED = b"junk_ram:1"
_TRIES = 64  # for each vector, before a function is said to have too few inputs
# Values that find more faults than random ones do.
_EDGES = (0, 1, 2, 3, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)


class VectorError(ValueError):
    """The vectors are not what Mode C asks for."""


@dataclass(frozen=True)
class Parameter:
    """An integer of `bits`, within `low` and `high` if they are given, or a buffer of `size`."""

    kind: Literal["int", "buffer"]
    bits: int = 32
    size: int = 0
    low: int | None = None
    high: int | None = None


@dataclass(frozen=True)
class Vector:
    """One call. `results` are what its callees return, by name."""

    group: Literal["dev", "hidden"]
    index: int
    arguments: tuple[int | bytes, ...]
    results: tuple[tuple[str, int], ...] = ()

    @property
    def content(self) -> tuple:
        """What makes two vectors the same, whichever set they are in."""
        return self.arguments, self.results


@dataclass(frozen=True)
class Call:
    """`memory` is what the callee finds: all that was written for others before the call, and the
    locals that its arguments lead to. An argument that points at a local is that local's name."""

    target: str
    arguments: tuple[int | str, ...]
    memory: Mapping[Place, int | str] = field(default_factory=dict)


@dataclass(frozen=True)
class Trace:
    """All that a caller can see of a run. `writes` maps a place, such as ("arg0", 4), to its byte.
    `blocks` are the original's basic blocks that ran; a candidate has none. A `fault` is a run
    that did not come to its end. `stores_hit` records original store instruction addresses,
    distinct from the memory locations they wrote."""

    returned: int | None = None
    writes: Mapping[tuple[str, int], int] = field(default_factory=dict)
    calls: tuple[Call, ...] = ()
    extra: tuple[tuple[str, int | str], ...] = ()
    blocks: frozenset[int] = frozenset()
    fault: str | None = None
    stores_hit: frozenset[int] = frozenset()


def difference(wanted: Trace, seen: Trace) -> str | None:
    """The first observable difference, ignoring reference-only coverage metadata."""
    if wanted.fault or seen.fault:
        return f"it failed: {seen.fault or wanted.fault}"
    if wanted.returned != seen.returned:
        return f"returned {_shown(seen.returned)}, not {_shown(wanted.returned)}"
    for number, (ours, theirs) in enumerate(zip(wanted.calls, seen.calls)):
        if (ours.target, ours.arguments) != (theirs.target, theirs.arguments):
            return f"call {number} is {_call(theirs)}, not {_call(ours)}"
        if text := _other_memory(ours.memory, theirs.memory):
            return f"at call {number}, of {ours.target}, {text}"
    if len(wanted.calls) != len(seen.calls):
        return f"{len(seen.calls)} calls, not {len(wanted.calls)}"
    for place in sorted(wanted.writes.keys() | seen.writes.keys()):
        ours, theirs = wanted.writes.get(place), seen.writes.get(place)
        if ours != theirs:
            return f"{place[0]}+{place[1]:#x} is {_shown(theirs)}, not {_shown(ours)}"
    if wanted.extra != seen.extra:
        return f"state {dict(seen.extra)}, not {dict(wanted.extra)}"
    return None


def _other_memory(wanted: Mapping[Place, int | str], seen: Mapping[Place, int | str]) -> str | None:
    """The first byte that a callee finds otherwise. What only the candidate wrote into a local is
    passed over: the original leaves those bytes to chance, or they are another variable's."""
    for place in sorted(wanted.keys() | seen.keys()):
        ours, theirs = wanted.get(place), seen.get(place)
        if ours != theirs and not (ours is None and place[0].startswith(LOCAL)):
            return f"{place[0]}+{place[1]:#x} is {_shown(theirs)}, not {_shown(ours)}"
    return None


def _shown(value: int | str | None) -> str:
    if isinstance(value, str):
        return f"the address of {value}"
    return "nothing" if value is None else f"{value:#x}"


def _call(call: Call) -> str:
    return f"{call.target}({', '.join(a if isinstance(a, str) else hex(a) for a in call.arguments)})"


def junk(size: int) -> bytes:
    """What memory holds that nobody wrote. It is the same in every run."""
    return hashlib.shake_256(JUNK_SEED).digest(size)


def _number(data: bytes, parameter: Parameter) -> int:
    """An edge for every third value or so, else a random one."""
    limit = (1 << parameter.bits) - 1
    value = int.from_bytes(data[1:9], "little") & limit
    if data[0] % 3 == 0:
        value = _EDGES[data[1] % len(_EDGES)] & limit
    if parameter.low is None and parameter.high is None:
        return value
    low = parameter.low or 0
    high = limit if parameter.high is None else parameter.high
    return low + value % (high - low + 1)


def _vector(
    group: Literal["dev", "hidden"], index: int, stream: bytes,
    parameters: Sequence[Parameter], callees: Sequence[str],
) -> Vector:  # fmt: skip
    arguments: list[int | bytes] = []
    for place, parameter in enumerate(parameters):
        own = hashlib.shake_256(stream + f"|a{place}".encode())
        data = own.digest(max(parameter.size, 9))
        is_buffer = parameter.kind == "buffer"
        arguments.append(data[: parameter.size] if is_buffer else _number(data, parameter))
    results = tuple(
        (name, _number(hashlib.shake_256(stream + f"|r{name}".encode()).digest(9), Parameter("int")))
        for name in callees
    )
    return Vector(group, index, tuple(arguments), results)


def make_vectors(
    parameters: Sequence[Parameter], callees: Sequence[str] = (), *,
    dev_seed: str = DEV_SEED, hidden_seed: str = HIDDEN_SEED,
) -> tuple[Vector, ...]:  # fmt: skip
    """48 and 48 vectors, all different. The same seeds always give the same ones."""
    if dev_seed == hidden_seed:
        raise VectorError("the hidden vectors have the seed of the dev vectors")
    seen, found = set(), []
    for group, seed in (("dev", dev_seed), ("hidden", hidden_seed)):
        for index in range(SET_SIZE):
            for attempt in range(_TRIES):
                stream = f"{seed}|{index}|{attempt}".encode()
                vector = _vector(group, index, stream, parameters, callees)
                if vector.content not in seen:
                    break
            else:
                raise VectorError(f"the function has fewer than {2 * SET_SIZE} different inputs")
            seen.add(vector.content)
            found.append(vector)
    return tuple(found)


def check_vectors(vectors: Iterable[Vector]) -> None:
    """Raise VectorError unless there are 48 of each, no two alike, and none in both sets."""
    groups: dict[str, list[Vector]] = {"dev": [], "hidden": []}
    for vector in vectors:
        groups[vector.group].append(vector)
    for name, group in groups.items():
        if len(group) != SET_SIZE:
            raise VectorError(f"{len(group)} {name} vectors, not {SET_SIZE}")
        if len({vector.content for vector in group}) != SET_SIZE:
            raise VectorError(f"two {name} vectors are the same")
    shared = {v.content for v in groups["dev"]} & {v.content for v in groups["hidden"]}
    if shared:
        raise VectorError(f"{len(shared)} hidden vectors are also dev vectors")
