"""VC71 guarded table initializers. Validate candidates against linked bytes."""

TABLE_OFFSETS = {"_bits": (0,), "_ready": (0,), "_table": (0, 4, 8, 12, 16, 36, 40, 44)}


def table_source(address, bits, ready, header, count, names, calls, predicate=None):
    """A once-cleared block and a second initialization guard are independent."""
    if not (0 < address <= 0xffffffff - 68 and address % 4 == 0
            and 0 < bits <= 0xfffffffc and bits % 4 == 0 and 0 < ready <= 0xffffffff):
        raise ValueError("invalid table layout")
    if (address <= ready < address + 68 or address <= bits < address + 68
            or bits <= ready < bits + 4):
        raise ValueError("overlapping guards")
    start = int(predicate is not None)
    if (len(names) not in (1, 2) or len(calls) != len(names) + 1 + start
            or len(set(calls[start:-1])) != 1):
        raise ValueError("inconsistent lookup calls")
    if any(not 0 < n <= 0xffffffff for n in (*names, *calls, header, count)):
        raise ValueError("invalid table constants")
    targets = {"_bits": bits, "_ready": ready, "_table": address,
               "?read@Name@@QAEIXZ": calls[start], "_parent": calls[-1]}
    lines = [
        "typedef unsigned U;",
        'extern "C" void *memset(void *, int, unsigned);',
        "struct Name { U read(); };",
        "struct Table {",
        "  U parent, reserved, header, first, second;",
        "  char gap[16];",
        "  U initialized, count;",
        "  char enabled, tail[23];",
        "};",
        'extern "C" U bits;',
        'extern "C" char ready;',
        'extern "C" Table table;',
        'extern "C" U parent();',
    ]
    value = "1"
    if predicate is not None:
        if not 0 < predicate <= 0xffffffff:
            raise ValueError("invalid predicate argument")
        lines.append('extern "C" char check(U);')
        targets["_check"] = calls[0]
        value = f"check({predicate:#x}u)"
    lines.extend([
        'extern "C" Table *run() {',
        "  if (!(bits & 1)) {",
        "    bits |= 1;",
        "    memset(&table, 0, sizeof(table));",
        "  }",
        "  if (!ready) {",
        "    ready = 1;",
        "    table.initialized = 1;",
        f"    table.enabled = {value};",
        f"    table.header = {header:#x}u;",
    ])
    if len(names) == 2:
        lines.append(f"    table.first = ((Name*){names[0]:#x}u)->read();")
    lines.extend([
        f"    table.second = ((Name*){names[-1]:#x}u)->read();",
        "    table.reserved = 0;",
        "    table.parent = parent();",
        f"    table.count = {count};",
        "  }",
        "  return &table;",
        "}",
    ])
    return "\n".join(lines) + "\n", targets


def table_candidate(seq):
    if (len(seq) < 20 or seq[0].op_str != "edx, 1" or seq[1].mnemonic != "test"
            or seq[7].mnemonic != "mov" or not seq[7].op_str.startswith("edi, 0x")
            or seq[8].mnemonic != "rep stosd" or seq[10].mnemonic != "cmp"
            or seq[-1].mnemonic != "ret"):
        return None
    address = seq[7].operands[1].imm
    bits = seq[1].operands[0].mem.disp
    ready = seq[10].operands[0].mem.disp
    stores, calls, names, arguments = {}, [], [], []
    for i in seq[12:]:
        if i.mnemonic == "call":
            if i.operands[0].type != 2:
                return None
            calls.append(i.operands[0].imm)
        elif i.mnemonic == "push" and i.operands[0].type == 2:
            arguments.append(i.operands[0].imm)
        elif i.mnemonic == "mov" and i.operands[1].type == 2:
            if i.op_str.startswith("ecx, "):
                names.append(i.operands[1].imm)
            elif i.op_str.startswith("dword ptr [0x"):
                stores[i.operands[0].mem.disp - address] = i.operands[1].imm
    if len(arguments) > 1 or 8 not in stores or 40 not in stores:
        return None
    return table_source(address, bits, ready, stores[8], stores[40], names, calls, *arguments)
