"""Read GC 1.2.5n compiler output without changing what the linker receives."""
from __future__ import annotations

import hashlib
import io
import struct
import time

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_PPC

from arch.ppc import compatible_instruction
from core.stamp import short_temp_dir
from formats import FormatError, ObjectUnit
from formats.elf import parse_elf_object
from matching.multi_ver import CompileError, run_compiler
from projects.dtk.mwcc import Compiled, SourceCompiler


def mwcc_view(data: bytes) -> bytes:
    """MWCC records SDA21 at the low halfword. The verifier expects its instruction.

    Convert only executable RELA sites from this compiler. Keep the raw object
    intact for mwldeppc, and let the normal loader reject overlaps and bad fields.
    """
    elf = ELFFile(io.BytesIO(data))
    if (elf.elfclass != 32 or elf.little_endian or elf["e_machine"] != "EM_PPC"
            or elf["e_type"] not in ("ET_REL", "ET_EXEC")):
        raise FormatError("expected big-endian PowerPC ELF")
    linked = elf["e_type"] == "ET_EXEC"
    view = bytearray(data)
    for table in elf.iter_sections():
        if table["sh_type"] != "SHT_RELA":
            continue
        section = elf.get_section(table["sh_info"])
        if not section["sh_flags"] & 4:  # SHF_EXECINSTR
            continue
        start = table["sh_offset"]
        for at in range(start, start + table["sh_size"], 12):
            offset, info = struct.unpack_from(">II", data, at)
            if info & 255 != ENUM_RELOC_TYPE_PPC["R_PPC_EMB_SDA21"] or offset % 4 != 2:
                continue
            relative = offset - (section["sh_addr"] if linked else 0)
            if not 2 <= relative <= section["sh_size"] - 2:
                raise FormatError("MWCC SDA21 outside code")
            word, = struct.unpack_from(">I", data, section["sh_offset"] + relative - 2)
            if not compatible_instruction("R_PPC_EMB_SDA21", word, linked=linked):
                raise FormatError(f"MWCC SDA21 on incompatible instruction at {offset:#x}")
            struct.pack_into(">I", view, at, offset - 2)
    return bytes(view)


def mwcc_object(data: bytes) -> ObjectUnit:
    return parse_elf_object(mwcc_view(data))


class WaveCompiler(SourceCompiler):
    def _run(self, source: str, text: bytes) -> Compiled:
        if not source.startswith("src/"):
            return super()._run(source, text)
        started = time.perf_counter()
        with short_temp_dir(f"gc:{source}:{hashlib.sha256(text).hexdigest()}") as folder:
            try:
                data = run_compiler(self.compilers[source], text, folder).read_bytes()
                unit = mwcc_object(data)
            except (CompileError, FormatError) as error:
                return Compiled(None, time.perf_counter() - started, str(error))
        return Compiled(unit, time.perf_counter() - started, data=data)
