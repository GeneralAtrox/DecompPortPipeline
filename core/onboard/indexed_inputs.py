"""Opt-in external function tables. A synthetic name is a stable work ID, never an ABI claim."""
from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from core.broker_zword import elf_view
from core.cleanroom import assert_clean_room_path
from core.codec import require
from core.filelock import atomic_write_bytes, read_json
from core.onboard.onboard import Binary, open_binary
from core.schema import BuildSpec
from formats.ps2 import overlays_in, parse_program


def starter_symbols(program, programs):
    """Exactly the scope visible to wave_project. Sibling overlays can overlap."""
    from matching.starter.indexed import IndexedNames

    binary = program.binary
    if binary.indexed is None:
        return program.names
    visible = {}
    if binary.part and not binary.primary:
        for other in programs:
            if other.binary.build == binary.build and other.binary.primary:
                visible.update(other.binary.indexed)
    visible.update(binary.indexed)
    return IndexedNames(program.names, visible, binary.image, getattr(binary, "pe_tables", None))


def rows(path, fields):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        table = csv.DictReader(stream, delimiter="\t")
        require(set(fields.split()) <= set(table.fieldnames or ()), f"wrong columns in {path}")
        for row in table:
            require(None not in row and None not in row.values(), f"bad row in {path}")
            yield row


def address(row):
    va, size = int(row["address"], 0), int(row["size"])
    require(0 < size <= 0x1000000 and 0 <= va < va + size <= 2**32, "invalid function range")
    return va, size


def by_address(path, fields):
    found = {}
    for row in rows(path, "address size " + fields):
        va, _ = address(row)
        require(va not in found, f"duplicate {va:#x} in {path}")
        found[va] = row
    return found


def windows(files):
    starts = by_address(files["starts"], "end grade kind")
    checks = by_address(files["returns"], "verdict")
    inventory = read_json(files["inventory"])
    require(isinstance(inventory, dict), "expected a function inventory")
    found = {}
    signatures = by_address(files["signatures"], "demangled grade kind")
    for va, check in checks.items():
        require(va in signatures and signatures[va]["size"] == check["size"],
                f"return evidence at {va:#x} disagrees with signatures")
    for va, row in signatures.items():
        start = starts.get(va)
        size = int(row["size"])
        require(start and int(start["size"]) == size and int(start["end"], 0) == va + size,
                f"signature at {va:#x} disagrees with the function list")
        if va in checks or row["kind"] != "game" or start["grade"] != "proven" or start["kind"] != "function":
            continue
        state = inventory.get(hex(va))
        require(isinstance(state, str), f"missing inventory at {va:#x}")
        if state in ("binary-renderware", "excluded-range", "end mismatch") or state.startswith("candidate"):
            continue
        prior = state == "baseline-source" or state.startswith("verified")
        require(prior or state == "generated" or state.startswith("refused "), f"unknown status {state}")
        signature = row["demangled"]
        unit = signature.partition("(")[0].rpartition("::")[0] or "global"
        found[va] = dict(name=f"WinBody_{va:08X}", size=size, unit=unit, prior=prior, signature=signature,
                         hint=f"Mac signature hint ({row['grade']}, ABI unverified): {signature}")
    return found


def ee_rows(files, program):
    bounds = {(row["part"], *address(row)): row["state"] for row in
              rows(files["discovery"], "part address size state")}
    result = {p.name: {} for p in program.parts}
    for row in rows(files["worklist"], "part address size key stage source"):
        va, size = address(row)
        part = program.at(va, row["part"])
        lo, hi = part.text or (part.va, part.stored_end)
        require(lo <= va < va + size <= hi and not (va | size) & 3, f"bad EE range {va:#x}")
        require(row["key"] == f"{part.number}_{va:x}", f"wrong overlay key at {va:#x}")
        require((part.name, va, size) in bounds, f"unknown EE range {va:#x}")
        found = result[part.name]
        require(va not in found, f"duplicate {va:#x} in {part.name}")
        prior = row["stage"] != "open"
        require(bool(row["source"]) == prior, f"inconsistent worklist at {va:#x}")
        if bounds[part.name, va, size] == "sure":
            found[va] = dict(name=f"EeBody_{part.number}_{va:08X}", size=size, part_number=part.number,
                             unit=part.name, prior=prior, hint=f"EE part {part.name}, overlay {part.number}")
    return result


def open_build(root: Path, build: BuildSpec) -> list[Binary]:
    raw = [open_binary(root, build, i) for i in range(len(build.binaries))]
    if build.function_inputs is None:
        return raw
    files = {k: assert_clean_room_path(root / v) for k, v in build.function_inputs.items()}
    labels = files.pop("labels", None)
    require((build.format, build.arch) in {("pe", "x86_32"), ("ps2", "mips_32_le")},
            f"unsupported indexed function inputs for {build.format}/{build.arch}")
    if build.format == "pe":
        from core.onboard.pe_tables import PE_TABLE_KEYS, load_cleanroom_pe

        require(len(raw) == 1 and raw[0].data.startswith(b"MZ"),
                "invalid PE function inputs")
        if set(files) == {"starts", "signatures", "returns", "inventory"}:
            raw[0].indexed = windows(files)
        else:
            require(bool(files) and set(files) <= PE_TABLE_KEYS
                    and ("signatures" in files or "section_map" in files),
                    "invalid PE function inputs")
            raw[0].indexed, raw[0].pe_tables = load_cleanroom_pe(files, raw[0].image)
        return labelled(raw, labels)
    require(set(files) == {"worklist", "discovery"}, "invalid PS2 function inputs")
    require(all(b.spec.sha1 for b in raw), "PS2 inputs must be pinned")
    program = parse_program(raw[0].data, (part for b in raw[1:] for part in overlays_in(b.data)))
    indexes = ee_rows(files, program)
    result = []
    for part in program.parts:
        index = indexes[part.name]
        if not index:
            continue
        va, end = part.text or (part.va, part.stored_end)
        symbols = [(r["name"], a, r["size"]) for a, r in sorted(index.items())]
        data = elf_view(va, part.read(va, end - va), symbols, ee=True)
        path = assert_clean_room_path(root / ".work/views" / (hashlib.sha256(data).hexdigest() + ".elf"))
        if not path.exists() or path.read_bytes() != data:
            atomic_write_bytes(path, data)
        result.append(Binary(f"{build.id}/{part.number}", build, raw[0].spec, path, data,
                             part.number == 0, part.name, index))
    require(result and result[0].primary, "no indexed PS2 main program")
    return labelled(result, labels)


def labelled(binaries, path):
    """Use reviewed working names where available. Never infer an address from a spelling."""
    if path is None:
        return binaries
    owners = {(b.part or "main", va): row for b in binaries for va, row in b.indexed.items()}
    used = set()
    for label in rows(path, "part address name"):
        key = label["part"], int(label["address"], 0)
        name = label["name"]
        require(key in owners and key not in used, f"unknown or repeated function {key}")
        if name.startswith("?") and binaries[0].build.format == "pe":
            check_member(name, owners[key], binaries[0].image, key[1], binaries[0].indexed)
        else:
            require(name.isascii() and name.isidentifier(), f"invalid C++ label {name}")
        used.add(key)
        owners[key]["name"] = name
    require(len({row["name"] for row in owners.values()}) == len(owners), "ambiguous function labels")
    return binaries


def check_indexed_source(build, source):
    from matching.multi_ver import CompileError
    from matching.ps2.source import lint_problems

    problems = lint_problems(source.decode("utf-8", "replace"), build.job.source_name, {
        text.name: text.data.decode("utf-8", "replace") for text in build.job.sealed_files
    })
    if problems:
        raise CompileError("not accepted: " + problems[0].message)


def original_files(root, build):
    result = []
    for spec in build.binaries:
        path = assert_clean_room_path(root / spec.path)
        data = path.read_bytes()
        require(spec.sha1 and hashlib.sha1(data).hexdigest() == spec.sha1, "PS2 inputs must be pinned")
        result.append((str(path), hashlib.sha256(data).hexdigest()))
    return tuple(result)


def confirm_ee(build, unit, symbol, report):
    """The analysis view is not evidence. Check ownership and relocations on the original program."""
    from dataclasses import replace
    from formats.base import FormatError
    from matching.ps2.verify import verify_function

    require(build.job.target.arch == "mips_32_le", "EE verification requires mips_32_le")
    program = build.program
    inputs = []
    for path, digest in program.originals:
        data = assert_clean_room_path(path).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise FormatError("original PS2 input changed")
        inputs.append(data)
    if not inputs:
        raise FormatError("missing original PS2 program")
    ee = parse_program(inputs[0], (p for data in inputs[1:] for p in overlays_in(data)))
    part = ee.at(build.va, program.part)
    if (program.key.rsplit("/", 1)[-1] != str(part.number)
            or part.read(build.va, build.size) != build.job.target.raw_bytes):
        raise FormatError("PS2 analysis view differs from original")
    known = {name: frozenset(vas) for name, vas in program.symbols.items()}
    check = verify_function(unit, symbol, ee, build.va, build.size, known, part.name)
    if check.accepted and not check.unproven:
        return report
    problems = [p.message for p in check.problems[:4]]
    problems.extend(f"unproven binding {n}" for n in check.unproven)
    return replace(report, verified=False, exact_relocs=False,
                   reloc_mismatches=(*report.reloc_mismatches, *problems))


def _stack_bytes(shape, parameters):
    # ECX holds this for fastcall, leaving EDX for the first eligible argument.
    registers = (2 - int(shape.is_member)) if shape.code == "I" else 0
    size = 4 if shape.is_member and shape.code == "G" else 0
    for kind in parameters:
        while isinstance(kind, tuple) and kind[0] == "Q":
            kind = kind[-1]
        require((isinstance(kind, str) and kind not in ("void", "..."))
                or isinstance(kind, tuple) and kind[0] in ("P", "R")
                or kind in shape.enums, "unknown argument width")
        if kind in ("double", "long double", "long long", "unsigned long long"):
            size += 8
        elif registers and kind != "float":
            registers -= 1
        else:
            size += 4
    return 0 if shape.code == "A" else size


def _cleanup(image, va, size, rows):
    """Propagate returns across direct tail jumps, never assume an unknown jump pops zero."""
    from arch import get_adapter

    adapter = get_adapter(image.arch)
    pending, seen, pops = [(va, size)], set(), set()
    while pending:
        start, length = pending.pop()
        if start in seen:
            continue
        seen.add(start)
        code = image.read_va(start, length)
        insns = adapter.disasm(code, start)
        require(insns and insns[-1].offset + insns[-1].size == length, "incomplete member code")
        for ins in insns:
            if ins.mnemonic == "ret":
                pops.add(int(ins.op_str or "0", 0))
            elif ins.mnemonic.startswith("j"):
                require(ins.op_str.startswith("0x"), "unconfirmed indirect exit")
                target = int(ins.op_str, 16)
                if start <= target < start + length:
                    continue
                if target in rows:
                    pending.append((target, rows[target]["size"]))
                else:
                    # A bare return thunk may be outside the indexed worklist.
                    op = image.read_va(target, 1)
                    require(op in (b"\xc3", b"\xc2"), "unknown tail destination")
                    pending.append((target, 1 if op == b"\xc3" else 3))
    return pops


def check_member(name, row, image, va, rows=None):
    """Check the reviewed VC71 convention against the method and all observed exits."""
    from core.cxx.symbol_types import _Typed, symbol_signature
    from matching.starter.names import spelled
    from matching.starter.signature import shape_of
    from symbols.neutral_names import neutral_name

    sig, shape = symbol_signature(name), shape_of(name)
    display = neutral_name(name)
    # A namespace-qualified free function (Y) is not a static class method.
    reader = _Typed(name)
    if shape and not shape.is_member:
        reader.name()
        require(reader._next() != "Y", f"not a member at {va:#x}")
    require(shape and shape.code in ("A", "E", "G", "I") and not shape.gives_object
            and (shape.is_member or shape.code != "E" and display and "::" in display)
            and sig and sig.parameters is not None, f"unsupported member ABI at {va:#x}")
    expected = _stack_bytes(shape, sig.parameters)
    args = ", ".join(spelled(t) for t in sig.parameters)
    signature = f"{display}({args}) " + " ".join(sorted(sig.cv))
    require(signature.rstrip() == row["signature"], f"member signature mismatch at {va:#x}")
    pops = _cleanup(image, va, row["size"], rows or {})
    require(pops == {expected}, f"unconfirmed stack cleanup at {va:#x}")
