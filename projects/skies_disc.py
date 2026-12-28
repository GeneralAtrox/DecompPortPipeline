"""Read the US Dreamcast program from the original GDI data track in memory."""
from pathlib import Path

from formats import FormatError


def disc_program(track: Path) -> bytes:
    """Skies US disc 1, track 3, 2352-byte Mode 1 sectors starting at LBA 45000."""
    with track.open("rb") as stream:
        def read(lba: int, size: int) -> bytes:
            if lba < 45000 or not 0 < size <= 16 * 1024 * 1024:
                raise FormatError("invalid Dreamcast extent")
            stream.seek((lba - 45000) * 2352)
            count = (size + 2047) // 2048
            data = stream.read(count * 2352)
            if len(data) != count * 2352:
                raise FormatError("truncated Dreamcast extent")
            return b"".join(data[i+16:i+2064] for i in range(0, len(data), 2352))[:size]

        def extent(record: bytes) -> bytes:
            return read(int.from_bytes(record[2:6], "little"), int.from_bytes(record[10:14], "little"))

        volume = read(45016, 2048)
        if volume[:7] != b"\x01CD001\x01" or volume[40:72].rstrip() != b"SKIES_OF_ARCADIA_DISC1":
            raise FormatError("expected the Skies of Arcadia US disc 1 volume")
        directory = extent(volume[156:])
        at = 0
        while at < len(directory):
            size = directory[at]
            if not size:
                at += 2048 - at % 2048
                continue
            record = directory[at:at + size]
            if len(record) < 34:
                raise FormatError("short ISO directory record")
            if record[33:33 + record[32]] == b"1ST_READ.BIN;1":
                return extent(record)
            at += size
    raise FormatError("missing Dreamcast program")
