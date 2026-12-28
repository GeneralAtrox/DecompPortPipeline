"""Infer guarded virtual getters and their consumers from x86 call sites."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _pad, _table


@dataclass(frozen=True)
class Getter:
    slot: int
    guard: int | None
    arguments: int
    result: str
    consumer: int
    zeros: int = 0
    excluded: int | None = None

    def source(self):
        names = [f"a{i}" for i in range(self.arguments)]
        params = ", ".join("int " + n for n in names)
        test = "enabled" if self.guard is not None else "get()"
        field = _pad(self.guard-4) + "int enabled;" if self.guard else ""
        result = self.result
        if result in ("void", "forward"):
            result = "void" if result == "void" else "int"
            target = _table({self.consumer: f"{result} apply({params})"})
            args = names[:self.arguments-self.zeros] + ["0"] * self.zeros
            expr = f"get()->apply({', '.join(args)})"
        else:
            ty = "float" if result == "float" else "int"
            target = f"struct Target {{ {_pad(self.consumer)}{ty} value; }};\n"
            expr = "get()->value"
            if self.excluded is not None:
                target += 'extern "C" unsigned char flag;\n'
                test += f" && get()->value != {self.excluded}"
                expr = "flag"
        if result == "float":
            target += 'extern "C" float fallback;\n'
            body = f"if (!{test}) return fallback; return {expr};"
        elif result == "void":
            body = f"if ({test}) {expr};"
        else:
            body = f"if ({test}) return {expr}; return 0;"
        table = _table({self.slot: "Target *get()"}).replace("struct Target", "struct Self")
        return (target + table.removesuffix("};\n") + f" {field} {result} run({params});\n}};\n"
                f"{result} Self::run({params}) {{ {body} }}\n")


def identify(s):
    if len(s) < 8 or s[-1].mnemonic != "ret":
        return
    size = s[-1].operands[0].imm if s[-1].operands else 0
    if size % 4 or not 0 <= size <= 64:
        return
    calls = [i for i in s if i.mnemonic == "call"]
    if len(calls) not in (1, 2) or calls[0].address != s[3].address:
        return
    slot = _field(s[3], 0, "eax")
    if slot is None or slot > 4096:
        return
    guard = None
    if len(calls) == 2:
        if (_field(calls[1], 0, "edx") != slot or s[4].mnemonic != "test"
                or s[4].op_str != "eax, eax" or s[5].mnemonic not in ("je", "jne")):
            return
    else:
        if s[0].mnemonic != "cmp" or s[1].mnemonic != "je":
            return
        guard = _field(s[0], 0, "ecx")
        if not guard:
            return
    prefix = slot//4, guard, size//4
    rest = s[next(j for j,i in enumerate(s) if i.address == calls[-1].address)+1:]
    jumps = [i for i in rest if i.mnemonic == "jmp"]
    if len(jumps) == 1:
        offset = _field(jumps[0], 0, "edx")
        if offset is None or offset > 4096:
            return
        zeros = sum(i.mnemonic == "mov" and i.op_str.startswith("dword ptr [esp")
                    and i.op_str.endswith(", 0") for i in rest)
        if zeros > size//4:
            return
        kind = "forward" if any(i.op_str == "eax, eax" and i.mnemonic == "xor"
                                for i in rest) else "void"
        return Getter(*prefix, kind, offset//4, zeros), {}
    if not rest:
        return
    use = rest[0]
    if use.mnemonic == "mov" and use.op_str.startswith("eax, "):
        off = _field(use, 1, "eax")
        if off is not None:
            return Getter(*prefix, "int", off), {}
    if use.mnemonic == "fld" and s[6].mnemonic == "fld":
        off = _field(use, 0, "eax")
        src = s[6].operands[0]
        if off is not None and src.type == 3 and not src.mem.base and not src.mem.index:
            return Getter(*prefix, "float", off), {"_fallback": src.mem.disp}
    if use.mnemonic == "cmp" and len(rest) > 2 and rest[2].mnemonic == "mov":
        off = _field(use, 0, "eax")
        src = rest[2].operands[1]
        if (off is not None and use.operands[1].type == 2 and src.type == 3
                and src.size == 1 and not src.mem.base and not src.mem.index):
            model = Getter(*prefix, "unsigned char", off, excluded=use.operands[1].imm)
            return model, {"_flag": src.mem.disp}
