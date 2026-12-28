"""VC71 lookup followed by conditional construction. Require a linked-body match."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Lookup:
    name: int
    slot: int
    head: int
    size: int
    calls: tuple[int, ...]
    flag: tuple[int, int] | None = None
    callback: int | None = None
    allocation: tuple[int, int] | None = None

    def source(self):
        """Bind all absolute addresses, including constructor metadata."""
        if not 8 <= self.size <= 65536 or self.size % 4 or self.slot % 4:
            raise ValueError("invalid object or slot layout")
        if len(self.calls) not in (6, 7):
            raise ValueError("missing lookup helpers")
        read, decode, find, allocate, *init = self.calls
        targets = {"?read@Name@@QAEIXZ": read, "_decode": decode, "_find": find,
                   "_name": self.name, "_slot": self.slot, "_head": self.head}
        declarations = ['extern "C" char head[];']
        members = ["  char *table;"]
        args = ""
        if self.allocation is None:
            targets["??2@YAPAXI@Z"] = allocate
        else:
            file, line = self.allocation
            if not 0 < line <= 0x7fffffff:
                raise ValueError("invalid allocation line")
            declarations.append('extern "C" char file[];')
            members.append("  static void *operator new(unsigned, char *, int);")
            args = f"(file,{line})"
            targets.update({"_file": file, "??2Item@@SAPAXIPADH@Z": allocate})
        extent = self.size - 4
        if self.callback is not None:
            declarations.append('extern "C" void callback();')
            targets["_callback"] = self.callback
            extent -= 4
        if extent <= 0:
            raise ValueError("insufficient flag storage")
        members.append(f"  unsigned char flags[{extent}];")
        if self.callback is not None:
            members.append("  void (*handler)();")
        flag = None
        if self.flag is not None:
            offset, mask = self.flag
            if not 4 <= offset < extent+4 or not 1 <= mask <= 255:
                raise ValueError("invalid flag")
            flag = f"flags[{offset-4}] |= {mask};"
        if self.allocation:
            if len(init) != 2 or self.callback is not None or not flag:
                raise ValueError("unexpected tagged allocation")
            kind = "tagged"
            body = ["init(name.read(),0);", flag, "table=head;"]
            targets["?init@Item@@QAEXIH@Z"] = init[1]
        elif self.callback is None:
            if len(init) != 3 or not flag:
                raise ValueError("unexpected flag initialization")
            kind = "flag"
            body = ["init(name.read(),0);", "table=head;", "extra();", flag]
            targets.update({"?init@Item@@QAEXIH@Z": init[1], "_extra": init[2]})
        elif flag:
            if len(init) != 2:
                raise ValueError("unexpected base initialization")
            kind = "base"
            body = ["base();", flag, "table=head;", "handler=callback;", "extra();"]
            targets.update({"?base@Item@@QAEXXZ": init[0], "_extra": init[1]})
        else:
            if len(init) != 3:
                raise ValueError("unexpected callback initialization")
            kind = "callback"
            body = ["start(name.read());", "table=head;", "finish();", "handler=callback;"]
            targets.update({"?start@Item@@QAEXI@Z": init[1], "?finish@Item@@QAEXXZ": init[2]})
        if kind != "base" and init[0] != read:
            raise ValueError("name helpers disagree")
        if not all(isinstance(x, int) and 0 < x <= 0xffffffff for x in targets.values()):
            raise ValueError("invalid binding")
        lines = [
            "typedef unsigned U;",
            "struct Name { U read(); };",
            'extern "C" Name name;',
            'extern "C" void extra();',
            *declarations,
            "struct Item {", *members,
            "  Item(); void init(U,int); void start(U); void finish(); void base();",
            "};",
            'extern "C" U decode(U);',
            'extern "C" Item *find(U);',
            'extern "C" Item *slot;',
            "inline Item::Item() {", *("  "+s for s in body), "}",
            'extern "C" Item *run() {',
            "  slot=find(decode(name.read()));",
            f"  if (!slot) slot=new {args} Item;",
            "  return slot;",
            "}",
        ]
        offsets = {n: (0,) for n in ("_name", "_slot", "_head", "_callback", "_file") if n in targets}
        return kind, "\n".join(lines)+"\n", targets, offsets


def lookup_candidate(seq):
    """Extract lookup, allocation and constructor operands from decoded x86."""
    if (len(seq) < 25 or seq[-1].mnemonic != "ret" or seq[-1].op_str
            or [i.mnemonic for i in seq[:10]] != [
                "mov", "call", "push", "call", "push", "call", "add", "test", "mov", "jne"]):
        return None
    names, slots, stores, calls, pushes, flags = [], [], {}, [], [], []
    for i in seq:
        ops = i.operands
        if i.mnemonic == "call":
            if ops[0].type != 2:
                return None
            calls.append(ops[0].imm)
        elif i.mnemonic == "push" and ops[0].type == 2 and len(calls) == 3:
            pushes.append(ops[0].imm)
        elif i.mnemonic == "mov":
            dst, src = ops
            if i.op_str.startswith("ecx, ") and src.type == 2:
                names.append(src.imm)
            if dst.type == 3:
                if dst.mem.index or dst.mem.segment or dst.size != 4:
                    return None
                if not dst.mem.base and i.op_str.endswith(", eax"):
                    slots.append(dst.mem.disp)
                elif i.reg_name(dst.mem.base) == "esi" and src.type == 2 and dst.mem.disp not in stores:
                    stores[dst.mem.disp] = src.imm
                else:
                    return None
        elif i.mnemonic == "or":
            dst, src = ops
            if (dst.type != 3 or dst.size != 1 or src.type != 2 or dst.mem.index
                    or dst.mem.segment or i.reg_name(dst.mem.base) != "esi"):
                return None
            flags.append((dst.mem.disp, src.imm))
    if (len(pushes) not in (1, 3) or len(slots) != 3 or len(set(slots)) != 1
            or len(set(names)) != 1 or len(flags) > 1 or 0 not in stores):
        return None
    size = pushes[-1]
    callback = stores.pop(size-4, None)
    if len(stores) != 1 or 0 not in stores or len(names) != (1 if flags and callback else 2):
        return None
    return Lookup(names[0], slots[0], stores[0], size, tuple(calls),
                  flags[0] if flags else None, callback,
                  (pushes[1], pushes[0]) if len(pushes) == 3 else None)
