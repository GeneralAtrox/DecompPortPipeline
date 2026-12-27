"""Strict JSON decoding into typed records.

`Record.from_json` rejects unknown keys, missing keys and wrong types, naming the exact field.
Rules that span fields live in each record's `__post_init__`, so they also hold for records built
in code.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import json
import math
import os
import types
import typing
from pathlib import Path
from typing import Any, Literal, NoReturn, Self


class SchemaError(ValueError):
    """A record does not follow its schema."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        raise SchemaError(f"duplicate keys {repeated}")
    return result


def _refuse_constant(name: str) -> NoReturn:
    raise SchemaError(f"{name} is not valid JSON")


def loads_json(data: bytes) -> Any:
    """Parse UTF-8 JSON, with or without a byte-order mark; a repeated key is an error."""
    return json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=_unique_object,
        parse_constant=_refuse_constant,
    )


def load_json_file(path: str | os.PathLike[str]) -> Any:
    try:
        return loads_json(Path(path).read_bytes())
    except RecursionError as error:
        raise SchemaError(f"{path}: JSON nesting too deep") from error
    except ValueError as error:
        raise SchemaError(f"{path}: {error}") from error


def decode_b64(text: str, name: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SchemaError(f"{name} is not valid base64") from error


def _decode(expected: Any, value: Any, where: str) -> Any:
    """Convert a JSON value to the annotated type `expected`, or raise SchemaError."""
    origin, args = typing.get_origin(expected), typing.get_args(expected)
    if origin in (types.UnionType, typing.Union):  # only `X | None` is used
        inner = next(arg for arg in args if arg is not type(None))
        return None if value is None else _decode(inner, value, where)
    if origin is Literal:
        require(value in args, f"{where}: {value!r} is not one of {', '.join(args)}")
        return value
    if origin is tuple:
        require(isinstance(value, (list, tuple)), f"{where}: expected a list")
        return tuple(_decode(args[0], item, f"{where}[{i}]") for i, item in enumerate(value))
    if origin is dict:
        require(isinstance(value, dict), f"{where}: expected an object")
        return {key: _decode(args[1], item, f"{where}.{key}") for key, item in value.items()}
    if dataclasses.is_dataclass(expected):
        return expected.from_json(value, where)
    if expected is float and type(value) is int:
        value = float(value)
    # Exact type match, so that true/false is not accepted as an integer.
    require(
        type(value) is expected,
        f"{where}: expected {expected.__name__}, got {type(value).__name__}",
    )
    require(expected is not float or math.isfinite(value), f"{where}: must be finite")
    return value


def _encode(value: Any) -> Any:
    if isinstance(value, Record):
        return value.to_json()
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    return value


class Record:
    """Base for every JSON record; subclasses are frozen dataclasses."""

    def to_json(self) -> dict[str, Any]:
        """JSON-ready dict; optional fields that are None are omitted."""
        pairs = ((f.name, getattr(self, f.name)) for f in dataclasses.fields(self))
        return {name: _encode(value) for name, value in pairs if value is not None}

    @classmethod
    def from_json(cls, data: Any, where: str | None = None) -> Self:
        where = where or cls.__name__
        require(isinstance(data, dict), f"{where}: expected an object")
        fields = {f.name: f for f in dataclasses.fields(cls)}
        unknown = sorted(set(data) - set(fields))
        require(not unknown, f"{where}: unknown keys {unknown}")
        missing = [
            name
            for name, f in fields.items()
            if name not in data
            and f.default is dataclasses.MISSING
            and f.default_factory is dataclasses.MISSING
        ]
        require(not missing, f"{where}: missing keys {missing}")
        hints = typing.get_type_hints(cls)
        values = {name: _decode(hints[name], data[name], f"{where}.{name}") for name in data}
        try:
            return cls(**values)
        except SchemaError as error:
            raise SchemaError(f"{where}: {error}") from error
