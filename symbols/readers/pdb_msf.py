"""The multi-stream container of PDB files: MSF 7.00, and MSF 2.00 of MSVC 6 and earlier."""
from __future__ import annotations

import struct

from formats.base import take
from symbols.readers.debug_model import DebugFormatError

MAGIC_7 = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
MAGIC_2 = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0"
_PAGE_SIZES = {512, 1024, 2048, 4096, 8192, 16384, 32768}
_NIL = 0xFFFFFFFF
_MAX_STREAMS = 0x10000


class MsfFile:
    """The streams of one file, read on demand."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if data.startswith(MAGIC_7):
            self.version, self._sizes, self._pages = "msf7", *self._directory_7()
        elif data.startswith(MAGIC_2):
            self.version, self._sizes, self._pages = "pdb2", *self._directory_2()
        else:
            raise DebugFormatError("not an MSF 7.00 or 2.00 program database")

    def _page_count(self, size: int) -> int:
        return (size + self.page_size - 1) // self.page_size

    def _join(self, pages: tuple[int, ...], size: int) -> bytes:
        parts = []
        for page in pages:
            if not 0 < page < self.page_total:
                raise DebugFormatError(f"MSF page {page} is outside the file's {self.page_total}")
            parts.append(take(self.data, page * self.page_size, self.page_size, "MSF page"))
        if len(parts) * self.page_size < size:
            raise DebugFormatError("MSF stream has fewer pages than its size needs")
        return b"".join(parts)[:size]

    def _check_header(self, page_size: int, page_total: int) -> None:
        if page_size not in _PAGE_SIZES:
            raise DebugFormatError(f"MSF page size {page_size} is not valid")
        self.page_size, self.page_total = page_size, page_total
        if page_total * page_size > len(self.data):
            raise DebugFormatError(
                f"truncated: the header claims {page_total} pages of {page_size} bytes"
            )

    def _directory_7(self) -> tuple[list[int], list[tuple[int, ...]]]:
        header = take(self.data, len(MAGIC_7), 24, "MSF 7.00 superblock")
        page_size, _, page_total, dir_bytes, _, map_page = struct.unpack("<6I", header)
        self._check_header(page_size, page_total)
        if dir_bytes > len(self.data):
            raise DebugFormatError("MSF directory is larger than the file")
        count = self._page_count(dir_bytes)
        listing = take(self.data, map_page * page_size, 4 * count, "MSF directory map")
        directory = self._join(struct.unpack(f"<{count}I", listing), dir_bytes)
        (streams,) = struct.unpack_from("<I", directory)
        if streams > _MAX_STREAMS:
            raise DebugFormatError(f"MSF directory claims {streams} streams")
        sizes = list(struct.unpack_from(f"<{streams}I", directory, 4))
        sizes = [0 if size == _NIL else size for size in sizes]
        at, pages = 4 + 4 * streams, []
        for size in sizes:
            number = self._page_count(size)
            pages.append(struct.unpack_from(f"<{number}I", directory, at))
            at += 4 * number
        return sizes, pages

    def _directory_2(self) -> tuple[list[int], list[tuple[int, ...]]]:
        header = take(self.data, len(MAGIC_2), 16, "MSF 2.00 header")
        page_size, _, page_total, dir_bytes, _ = struct.unpack("<IHHII", header)
        self._check_header(page_size, page_total)
        count = self._page_count(dir_bytes)
        listing = take(self.data, len(MAGIC_2) + 16, 2 * count, "MSF 2.00 root pages")
        directory = self._join(struct.unpack(f"<{count}H", listing), dir_bytes)
        (streams,) = struct.unpack_from("<H", directory)
        sizes = [struct.unpack_from("<I", directory, 4 + 8 * i)[0] for i in range(streams)]
        sizes = [0 if size == _NIL else size for size in sizes]
        at, pages = 4 + 8 * streams, []
        for size in sizes:
            number = self._page_count(size)
            pages.append(struct.unpack_from(f"<{number}H", directory, at))
            at += 2 * number
        return sizes, pages

    def __len__(self) -> int:
        return len(self._sizes)

    def stream(self, index: int) -> bytes:
        if not 0 <= index < len(self._sizes):
            raise DebugFormatError(f"MSF has no stream {index}")
        return self._join(self._pages[index], self._sizes[index])
