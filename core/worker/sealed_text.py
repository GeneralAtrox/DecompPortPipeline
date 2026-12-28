"""A file that the host keeps in memory with its hash, and writes afresh wherever a compiler reads it.

Nothing on the disk is trusted: a copy is made from the bytes in memory for every compile, in that
compile's own folder, and looked at again afterwards.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

_PLAIN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


class TamperError(PermissionError):
    """The sandbox or a sealed file was changed, or something outside was asked for."""


@dataclass(frozen=True)
class SealedText:
    name: str
    data: bytes = field(repr=False)
    sha256: str

    def __post_init__(self) -> None:
        if not _PLAIN_NAME.fullmatch(self.name):
            raise ValueError(f"bad name for a sealed file: {self.name!r}")

    @classmethod
    def of(cls, name: str, text: str | bytes) -> SealedText:
        data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        return cls(name, data, hashlib.sha256(data).hexdigest())

    def check(self, data: bytes, when: str) -> None:
        if hashlib.sha256(data).hexdigest() != self.sha256:
            raise TamperError(f"{self.name} is not what was sealed, {when}")

    def write(self, folder: Path) -> None:
        self.check(self.data, "before the compile")
        (folder / self.name).write_bytes(self.data)

    def verify(self, folder: Path) -> None:
        """Whether the copy in `folder` is still the one that was written there."""
        try:
            data = (folder / self.name).read_bytes()
        except OSError as error:
            raise TamperError(f"{self.name} cannot be read after the compile: {error}") from error
        self.check(data, "after the compile")
