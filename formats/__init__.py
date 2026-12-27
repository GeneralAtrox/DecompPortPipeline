"""Binary loaders. `load_object`, `load_archive` and `load_binary` recognise the format; the caller
of `load_flat_image` says what the file is.

Files are only ever read, and never from a clean-room repository.
"""
from __future__ import annotations

import os
import struct
from typing import Callable, TypeVar

from elftools.common.exceptions import ELFError
from pefile import PEFormatError

from core.cleanroom import assert_clean_room_path
from formats.apple import is_macho, is_pef, parse_macho, parse_pef
from formats.archive import MAGIC as ARCHIVE_MAGIC, THIN_MAGIC, archive_members
from formats.base import (
    BinaryImage as BinaryImage,
    FormatError as FormatError,
    SectionView as SectionView,
    SymbolDef as SymbolDef,
)
from formats.coff_ppc import LtcgObjectError as LtcgObjectError
from formats.elf import MAGIC as ELF_MAGIC, parse_elf_archive, parse_elf_image, parse_elf_object
from formats.flat_image import FlatSpec as FlatSpec, load_flat_image as load_flat_image
from formats.md_rom import has_md_magic, is_smd, parse_md_rom
from formats.nintendo import is_dol, is_rel, is_rpx, parse_dol, parse_rel, parse_rpx
from formats.object_unit import ObjectUnit as ObjectUnit
from formats.pe_coff import parse_coff_object, parse_lib, parse_pe
from formats.psx_exe import MAGIC as PSX_MAGIC, parse_psx_exe
from formats.sh_coff import is_sh_coff, parse_sh_coff_object
from formats.sysrof import is_sysrof, parse_sysrof_object
from formats.xbox_xbe_xex import (
    XexUnsupportedError as XexUnsupportedError,
    is_xbe,
    is_xex,
    parse_xbe,
    parse_xex,
)

T = TypeVar("T")


def _parse(
    path: str | os.PathLike[str], build_id: str, choose: Callable[[bytes], Callable[..., T]]
) -> T:
    source = assert_clean_room_path(path)
    data = source.read_bytes()
    try:
        return choose(data)(data, source.name, build_id)
    except XexUnsupportedError as error:  # keeps the metadata it carries
        raise XexUnsupportedError(f"{source}: {error}", error.metadata) from error
    except LtcgObjectError as error:  # its caller has to link the object first
        raise LtcgObjectError(f"{source}: {error}") from error
    except FormatError as error:
        raise FormatError(f"{source}: {error}") from error
    except (struct.error, IndexError, KeyError, ValueError, OverflowError, ELFError, PEFormatError) as error:
        raise FormatError(f"{source}: damaged file: {error!r}") from error


def _object_parser(data: bytes) -> Callable[..., ObjectUnit]:
    if data.startswith((ARCHIVE_MAGIC, THIN_MAGIC)):
        raise FormatError("an archive holds many objects; use load_archive")
    if data.startswith(ELF_MAGIC):
        return parse_elf_object
    if is_sysrof(data):
        return parse_sysrof_object
    return parse_sh_coff_object if is_sh_coff(data) else parse_coff_object


def _archive_parser(data: bytes) -> Callable[..., list[ObjectUnit]]:
    is_elf = any(content.startswith(ELF_MAGIC) for _, content in archive_members(data))
    return parse_elf_archive if is_elf else parse_lib


def _binary_parser(data: bytes) -> Callable[..., BinaryImage]:
    if data.startswith(PSX_MAGIC):
        return parse_psx_exe
    for matches, parser in (
        (is_pef, parse_pef),
        (is_macho, parse_macho),
        (is_xbe, parse_xbe),
        (is_xex, parse_xex),
    ):
        if matches(data):
            return parser
    if data.startswith(b"MZ"):
        return parse_pe
    if data.startswith(ELF_MAGIC):
        return parse_rpx if is_rpx(data) else parse_elf_image
    if is_dol(data):
        return parse_dol
    if is_rel(data):
        return parse_rel
    if has_md_magic(data) or is_smd(data):
        return parse_md_rom
    raise FormatError("not a program format that is recognised")


def load_object(path: str | os.PathLike[str], build_id: str = "") -> ObjectUnit:
    """One COFF, ELF or SYSROF object file."""
    return _parse(path, build_id, _object_parser)


def load_archive(path: str | os.PathLike[str], build_id: str = "") -> list[ObjectUnit]:
    """Every object in a .lib or .a."""
    return _parse(path, build_id, _archive_parser)


def load_binary(path: str | os.PathLike[str], build_id: str = "") -> BinaryImage:
    """One linked program or module: PE, ELF, .dol, .rel, .rpx, PEF, Mach-O, .xbe, .xex
    PS-X EXE or a Mega Drive cartridge."""
    return _parse(path, build_id, _binary_parser)
