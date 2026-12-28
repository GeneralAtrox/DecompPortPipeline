"""The PEF containers of the Mac executable, read as data: their code and the imports that it calls."""
from __future__ import annotations

import struct


class Pef:
    """One PEF container of the Mac executable: its code, and the imports its glue stubs call."""

    def __init__(self, data, offset):
        self.data, self.offset = data, offset
        count = struct.unpack_from(">H", data, offset + 0x20)[0]
        self.sections = [struct.unpack_from(">iIIIIIB", data, offset + 40 + 28 * i) for i in range(count)]
        code = next(s for s in self.sections if s[6] == 0)
        self.code = data[offset + code[5]:offset + code[5] + code[4]]
        self._slots = None

    def slots(self):
        """{offset in the data section: imported symbol name}, by running the loader's relocation program."""
        if self._slots is not None:
            return self._slots
        self._slots = slots = {}
        loader = next((s for s in self.sections if s[6] == 4), None)
        if loader is None:
            return slots
        base, d = self.offset + loader[5], self.data
        _, _, _, _, _, _, libs, imports, relocs, instrs, strings = struct.unpack_from(">iIiIiIIIIII", d, base)[:11]
        names = []
        for k in range(imports):
            at = base + strings + (struct.unpack_from(">I", d, base + 56 + 24 * libs + 4 * k)[0] & 0xFFFFFF)
            names.append(d[at:d.index(b"\0", at)].decode("latin-1"))
        for k in range(relocs):
            section, _, total, first = struct.unpack_from(">HHII", d, base + 56 + 24 * libs + 4 * imports + 12 * k)
            words = struct.unpack_from(f">{total}H", d, base + instrs + first)
            if self.sections[section][6] != 0:
                self.relocate(words, names, slots)
        return slots

    @staticmethod
    def relocate(words, names, slots):
        where = index = 0

        def bind(i):
            nonlocal where
            if i < len(names):
                slots[where] = names[i]
            where += 4

        def run(lo, hi):
            nonlocal where, index
            pc = lo
            while pc < hi:
                w = words[pc]
                start = pc
                pc += 1
                if w >> 14 == 0:  # BySectDWithSkip
                    where += 4 * ((w >> 6) & 0xFF) + 4 * (w & 0x3F)
                elif w >> 13 == 2:  # run group
                    sub, length = (w >> 9) & 0xF, (w & 0x1FF) + 1
                    if sub in (0, 1):
                        where += 4 * length
                    elif sub == 2:
                        where += 12 * length
                    elif sub == 3:
                        where += 8 * length
                    elif sub == 4:
                        where += 8 * length
                    elif sub == 5:
                        for _ in range(length):
                            bind(index)
                            index += 1
                elif w >> 13 == 3:  # small index group
                    if (w >> 9) & 0xF == 0:
                        i = w & 0x1FF
                        bind(i)
                        index = i + 1
                    elif (w >> 9) & 0xF in (1, 2):
                        pass
                    else:
                        where += 4
                elif w >> 12 == 8:  # IncrPosition
                    where += (w & 0xFFF) + 1
                elif w >> 12 == 9:  # SmRepeat
                    blocks, times = ((w >> 8) & 0xF) + 1, (w & 0xFF) + 1
                    for _ in range(times):
                        run(start - blocks, start)
                elif w >> 10 == 0x28:  # SetPosition
                    where = ((w & 0x3FF) << 16) | words[pc]
                    pc += 1
                elif w >> 10 == 0x29:  # LgByImport
                    i = ((w & 0x3FF) << 16) | words[pc]
                    pc += 1
                    bind(i)
                    index = i + 1
                elif w >> 10 == 0x2C:  # LgRepeat
                    blocks, times = ((w >> 6) & 0xF) + 1, ((w & 0x3F) << 16) | words[pc]
                    pc += 1
                    for _ in range(times):
                        run(start - blocks, start)
                elif w >> 10 == 0x2D:  # LgSetOrBySection
                    if (w >> 6) & 0xF == 0:
                        where += 4
                    pc += 1
                else:
                    return

        run(0, len(words))
