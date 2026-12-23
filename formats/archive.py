"""Members of `ar` archives: Windows .lib, GNU and BSD .a."""
from __future__ import annotations

from typing import Iterator

from formats.base import FormatError, c_string, take

MAGIC = b"!<arch>\n"
THIN_MAGIC = b"!<thin>\n"
_HEADER_SIZE = 60
_INDEXES = {"/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED", "/<ECSYMBOLS>/", "/<XFGHASHMAP>/"}


def _number(text: str | bytes, what: str) -> int:
    try:
        return int(text)
    except ValueError:
        raise FormatError(f"damaged archive: {what} is {text!r}, not a number") from None


def archive_members(data: bytes) -> Iterator[tuple[str, bytes]]:
    """(name, content) of every member except the symbol indexes and the long-name table."""
    if data.startswith(THIN_MAGIC):
        raise FormatError("a thin archive holds only the paths of its members")
    if not data.startswith(MAGIC):
        raise FormatError("not an archive")
    position, long_names = len(MAGIC), b""
    while position < len(data):
        header = take(data, position, _HEADER_SIZE, "archive member header")
        if header[58:] != b"`\n":
            raise FormatError(f"damaged archive member header at {position:#x}")
        name = header[:16].decode("latin-1").rstrip(" ")
        size = _number(header[48:58], "a member's size")
        if size < 0:
            raise FormatError(f"damaged archive: a member of {size} bytes")
        content = take(data, position + _HEADER_SIZE, size, f"archive member {name}")
        position += _HEADER_SIZE + size + (size & 1)
        if name == "//":
            long_names = content
            continue
        if name in _INDEXES:
            continue
        if name.startswith("#1/"):  # BSD: the name comes first in the content
            length = _number(name[3:], "a name's length")
            if not 0 <= length <= size:
                raise FormatError(f"damaged archive: a name of {length} bytes")
            name = content[:length].rstrip(b"\0").decode("utf-8", "surrogateescape")
            content = content[length:]
            if name in _INDEXES:
                continue
        elif name[:1] == "/" and name[1:].isascii() and name[1:].isdigit():
            # GNU ends each long name with "/\n", Windows with a zero byte.
            entry = long_names[int(name[1:]) :].partition(b"\n")[0] + b"\0"
            name = c_string(entry, 0)
        yield name.removesuffix("/"), content
