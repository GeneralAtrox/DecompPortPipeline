"""Standalone: python -m modes.mode_c.cli --plant, or --job job.json [--output report.json].

Example job (paths relative to the JSON, addresses decimal or 0x strings):
{"target":"program.exe","va":"0x401000","size":7,"arch":"x86_32","abi":"cdecl",
 "source":"work.cpp","symbol":"_work","function":"work","compiler":"msvc7.1",
 "parameters":[{"kind":"int"}],"returns":32,"seed":1}

Optional fields: optimization (/O1, /O2 or /Od on Win32), floats (binary32 parameter indices),
gp, names (object symbol to address), buffers at 0x71000000 + parameter index * 0x10000,
regions and patches (address to hex bytes), nullable_patches (buffer field address to pointer,
null when the original low bit is clear), stubs (address to {name, arity, abi, floats, returns}).
A stub can map nonzero results to a fixed pointer or declare preserved MIPS registers with
preserve_gpr and preserve_fpr. Results are vector-supplied words or raw FP bits. The object
is recompiled for every source mutation. The report exposes no hidden vector contents.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path

from compilers.registry import load_registry
from core.broker_zword import VERSION, ZWORD_DEFAULT, ZWORD_NAMES, elf_view, vet_binary, vet_tool
from core.cleanroom import assert_clean_room_path
from core.filelock import atomic_write_bytes
from core.run_scope import plant_run
from core.stamp import short_temp_dir
from formats import FormatError, load_binary, load_object
from matching.multi_ver import CompileError, CompileJob, CompilerUnavailable, run_compiler
from modes.mode_c.mips import Mips, ee_instruction, linked_mips
from modes.mode_c.mutants import c_mutants
from modes.mode_c.oracle import MIN_COVERAGE, CandidateError, OracleError, judge_mode_c
from modes.mode_c.vectors import SET_SIZE, Parameter, make_vectors
from modes.mode_c.x86 import BUFFER, MASK, Contract, Frame, Stub, X86
from modes.mode_c.x86_box64 import INTERP_DEFAULT, X86Box64, vet_interp
from modes.mode_c.zword_run import run_tool

ARCHES = {"x86_32": "i386", "mips32": "mips32le", "r5900": "mips32le",
          "mips_32_le": "mips32le", "mips_r5900": "mips32le"}
ENGINE = (f"Zword {VERSION} instructions-at + dp-x86-interp (box64 MIT) / MIPS scalar interpreter"
          if INTERP_DEFAULT.is_file() else f"Zword {VERSION} instructions-at + local scalar interpreter")


class Decoder:
    """Zword emulate explicitly refuses i386 and mips32le. Use its bounded decoder instead."""

    def __init__(self, scratch, *, x86_native: bool | None = None):
        self.tool, self.root = vet_tool(ZWORD_DEFAULT, ZWORD_NAMES), scratch
        use_native = INTERP_DEFAULT.is_file() if x86_native is None else x86_native
        self.x86_tool = vet_interp(INTERP_DEFAULT) if use_native else None
        self.cache = {}
        self.env = os.environ | {"ZWORD_STATE_DIR": str(scratch / "state")}
        self.env.pop("ZWORD_SYMBOL_PATH", None)
        if not self._tool("--version").startswith(f"zword {VERSION} "):
            raise OracleError("unexpected Zword version")

    def _tool(self, *args):
        try:
            done = run_tool([str(self.tool), *args], 30, cwd=self.root, env=self.env)
        except subprocess.TimeoutExpired as e:
            raise OracleError("Zword timeout") from e
        if done.returncode:
            raise OracleError(done.stderr.decode("utf-8", "replace")[-300:])
        return done.stdout.decode()

    def _query(self, *args):
        try:
            return json.loads(self._tool(*args, "--store", str(self.root / "store")))
        except ValueError as e:
            raise OracleError("invalid Zword reply") from e

    def model(self, arch, va, code):
        key = (arch, va, code)
        if key not in self.cache:
            rows = self._decode(arch, va, code)
            if arch == "x86_32":
                self.cache[key] = X86Box64(rows, self.x86_tool, self.root) if self.x86_tool else X86(rows)
            else:
                self.cache[key] = Mips(rows, ee=arch in ("r5900", "mips_r5900"))
        return self.cache[key]

    def _decode(self, arch, va, code):
        if not 0 < len(code) <= 65536 or not 0 < va <= MASK-len(code):
            raise OracleError("invalid 32-bit function bounds")
        view = bytearray(elf_view(va, code, [("work", va, len(code))], ee=True))
        if arch == "x86_32":
            view[18:20] = b"\x03\0"  # EM_386
            view[36:40] = bytes(4)
        elif arch not in ("r5900", "mips_r5900"):
            view[36:40] = (0x50001001).to_bytes(4, "little")  # MIPS32, O32, noreorder
        digest = hashlib.sha256(view).hexdigest()
        path = self.root / "slice.elf"
        path.write_bytes(view)
        if self._query("import", str(path)).get("binary_id") != digest:
            raise OracleError("Zword imported a different slice")
        rows, off = [], 0
        while off < len(code):
            page = self._query("instructions-at", digest, hex(va+off), "--count", "64")
            if page.get("binary_id") != digest or page.get("architecture") != ARCHES[arch]:
                raise OracleError("wrong Zword image or architecture")
            before = off
            for row in page.get("instructions", []):
                raw = bytes.fromhex(row["bytes"])
                if (not raw or len(raw) != row["size"] or int(row["address"], 16) != va+off
                        or code[off:off+len(raw)] != raw):
                    raise OracleError("Zword instruction boundary or byte mismatch")
                rows.append((va+off, raw, row["instruction"]))
                off += len(raw)
            hole = page.get("undecoded")
            if hole and arch in ("r5900", "mips_r5900"):
                raw = code[off:off+4]
                text = ee_instruction(int.from_bytes(raw, "little"))
                if (text and len(raw) == 4 and (va+off) % 4 == 0 and isinstance(hole, dict)
                        and hole.get("address") == hex(va+off) and hole.get("size") == 4
                        and hole.get("bytes") == raw.hex()):
                    rows.append((va+off, raw, text))
                    off += 4
                    continue
            if before == off or hole:
                raise OracleError(f"Zword {page.get('reason')} at {va+off:#x}: {code[off:off+4].hex()}")
        return rows


def linked_object(path, symbol, arch, va, names, gp, regions=None):
    """A fully bound function slice. Never guess an unresolved external or constant."""
    record = load_object(path).slice_symbol(symbol)
    if ARCHES.get(record.arch) != ARCHES[arch]:
        raise OracleError(f"object architecture {record.arch} differs from {arch}")
    for site in record.relocs:
        if site.target_kind == "self":
            names = {**names, site.target_name: va}
        elif (arch == "x86_32" and site.target_kind == "const" and site.target_const_bytes_b64
              and not site.target_relocs and site.kind == "IMAGE_REL_I386_DIR32" and not site.addend
              and site.target_name in names and regions is not None):
            expected = base64.b64decode(site.target_const_bytes_b64, validate=True)
            if regions.get(names[site.target_name]) != expected:
                raise OracleError(f"wrong bytes for {site.target_name}")
        elif site.target_kind not in ("extern", "function", "bss", "data") or site.target_const_bytes_b64:
            raise OracleError(f"cannot bind {site.target_kind} relocation for {site.target_name}")
    if arch != "x86_32":
        return linked_mips(record.raw_bytes, va, record.relocs, names, gp)
    data, used = bytearray(record.raw_bytes), set()
    for s in record.relocs:
        at = s.offset
        if (s.target_name not in names or not 0 <= at <= len(data)-4
                or used.intersection(range(at, at+4))):
            raise OracleError(f"invalid/unresolved {s.kind} {s.target_name} at +{at:#x}")
        used.update(range(at, at+4))
        value = names[s.target_name] + s.addend
        if s.kind == "IMAGE_REL_I386_REL32":
            value -= va + at + 4
        elif s.kind != "IMAGE_REL_I386_DIR32":
            raise OracleError(f"unsupported {s.kind}")
        data[at:at+4] = (value & MASK).to_bytes(4, "little")
    return bytes(data)


class Backend32:
    """compile(source) returns linked bytes. Only compilation failures may skip a mutant."""

    fills = ("zero", "junk")

    def __init__(self, decoder, arch, va, original, spec, parameters, function, compile):
        self.decoder, self.arch, self.va = decoder, arch, va
        self.original, self.spec, self.parameters = original, spec, parameters
        self.function, self.compile, self.code = function, compile, {}
        self.counts, self.coverage = {}, (0, 0)
        self.subject = None
        if arch not in ARCHES or spec.returns not in (0, 8, 16, 32, "float", "double"):
            raise OracleError("unknown architecture or return type")
        if arch != "x86_32" and spec.returns == "double":
            raise OracleError("MIPS double return unsupported")
        if len(parameters) > 64 or any(i not in range(len(parameters)) for i in spec.floats):
            raise OracleError("invalid parameter list")
        for i, p in enumerate(parameters):
            if i in spec.floats and (p.kind != "int" or p.bits != 32):
                raise OracleError("binary32 arguments require 32-bit words")
            if p.kind == "buffer" and 0 < p.size <= 65536:
                continue
            if (p.kind != "int" or not 1 <= p.bits <= 32 or p.size
                    or not 0 <= (p.low or 0) <= (MASK if p.high is None else p.high) <= MASK):
                raise OracleError("expected a word or a bounded buffer")
        if len({s.name for s in spec.stubs.values()}) != len(spec.stubs):
            raise OracleError("duplicate stub name")
        for stub in spec.stubs.values():
            if not 0 <= stub.arity <= 64 or any(i not in range(stub.arity) for i in stub.floats):
                raise OracleError("invalid stub parameters")
            if stub.returns not in (0, 32, "float", "double") or arch != "x86_32" and stub.returns == "double":
                raise OracleError("unsupported stub result")
            if stub.pointer is not None and (stub.returns != 32 or not 0 < stub.pointer <= MASK):
                raise OracleError("invalid stub pointer")
            if (any(i not in (*range(1, 16), 24, 25) or i == 2 for i in stub.preserve_gpr)
                    or any(i not in range(1, 20) for i in stub.preserve_fpr)
                    or arch == "x86_32" and (stub.preserve_gpr or stub.preserve_fpr)):
                raise OracleError("invalid stub preservation")

    def vectors(self):
        stubs = {s.name: s for s in self.spec.stubs.values() if s.returns}
        vectors = make_vectors(self.parameters, sorted(stubs))
        # Check uniqueness after fixing pointers, since a patch can erase the only entropy.
        prepared = []
        for v in vectors:
            frame = Frame(v, "zero", self.spec)
            for at, pointer in self.spec.nullable_patches.items():
                name, data, off = frame.home(at, 4)
                if not name.startswith("arg") or not 0 < pointer <= MASK:
                    raise OracleError("invalid nullable buffer field")
                data[off:off+4] = (pointer if data[off] & 1 else 0).to_bytes(4, "little")
            results = []
            for name, result in v.results:
                stub = stubs[name]
                if stub.pointer is not None and result:
                    result = stub.pointer
                if stub.returns == "double":
                    key = f"mode_c:double:{v.group}:{v.index}:{name}".encode()
                    result |= int.from_bytes(hashlib.shake_256(key).digest(4), "little") << 32
                results.append((name, result))
            args = tuple(bytes(frame.home(BUFFER + i * 0x10000, len(a))[1]) if isinstance(a, bytes)
                         else a for i, a in enumerate(v.arguments))
            prepared.append(replace(v, arguments=args, results=tuple(results)))
        return tuple(prepared)

    def blocks(self):
        return frozenset(self.decoder.model(self.arch, self.va, self.original).blocks.values())

    def _run(self, who, code, vectors, fill):
        try:
            model = self.decoder.model(self.arch, self.va, code)
            if hasattr(model, "run_batch"):
                frames = [Frame(vector, fill, self.spec) for vector in vectors]
                results = model.run_batch(frames)
                self.counts[who, fill] = self.counts.get((who, fill), 0) + len(results)
                return results
            results = []
            for vector in vectors:
                results.append(model.run(Frame(vector, fill, self.spec)))
                self.counts[who, fill] = self.counts.get((who, fill), 0) + 1
            return results
        except OracleError as e:
            raise OracleError(f"{who}: {e}") from e

    def reference(self, vectors, fill):
        results = self._run("original", self.original, vectors, fill)
        if fill == "zero":
            blocks = self.blocks()
            hit = frozenset().union(*(trace.blocks for trace in results))
            self.coverage = len(hit & blocks), len(blocks)
        return results

    def candidate(self, source, vectors, fill):
        hit, total = self.coverage
        # The shared judge normally grants one missed block to small functions.
        if total and 100 * hit < MIN_COVERAGE * total:
            raise OracleError(f"{hit} of {total} blocks, below {MIN_COVERAGE}%")
        if self.subject is None:
            self.subject = source
        who = "candidate" if source == self.subject else "mutant"
        return self._run(who, self.identity(source), vectors, fill)

    def identity(self, source):
        if source not in self.code:
            self.code[source] = self.compile(source)
        return self.code[source]

    def mutants(self, source):
        try:
            return c_mutants(source, self.function)
        except ValueError as e:
            raise OracleError(str(e)) from e


def behavioral_verdict(backend, source, seed=1):
    """Wave-facing JSON. Deliberately has no exact-match or closure fields."""
    backend.subject, backend.coverage = source, (0, 0)
    backend.counts.clear()
    report = judge_mode_c(backend, source, seed=seed)
    hit, total = backend.coverage
    return {"mode": "C", "engine": ENGINE, "function": backend.function, "arch": backend.arch,
            "behavioral_accepted": report.accepted, "reasons": report.reasons,
            "requested_vectors": {"dev": SET_SIZE, "hidden": SET_SIZE},
            "blocks_hit": hit, "blocks_total": total, "seed": seed, "mutants": dict(report.mutants),
            "completed": {f"{k}_{f}": n for (k, f), n in backend.counts.items()},
            "dev_failing": report.agent_view()["dev_failing"]}


def number(n):
    return int(n, 0) if isinstance(n, str) else n


def run_job(job, base, config=None):
    """Compile from the local trusted registry and read only the declared target slice."""
    arch, va = job["arch"], number(job["va"])
    target = load_binary(vet_binary(base / job["target"])).slice_va(va, number(job["size"]), job["function"])
    if ARCHES.get(target.arch) != ARCHES[arch]:
        raise OracleError(f"target architecture {target.arch} differs from {arch}")
    source = assert_clean_room_path(base / job["source"]).read_text(encoding="utf-8")
    registry = load_registry(config=config) if config else load_registry()
    compiler = registry.resolve(job["compiler"])
    win = arch == "x86_32"
    if compiler.kind != "local" or compiler.spec.family != ("msvc" if win else "mwcc_ps2"):
        raise OracleError(f"need local compiler for {arch}: {compiler.reason}")
    optimization = job.get("optimization", "/O2" if win else "-O3,p")
    if optimization not in (("/O1", "/O2", "/Od") if win else ("-O3,p",)):
        raise OracleError(f"unsupported optimization for {arch}")
    flags = (("/nologo", optimization, "/G7", "/Gy", "/arch:SSE2", "/c", "/Fo{obj}", "{src}") if win
             else ("-c", optimization, "-Cpp_exceptions", "off", "{src}", "-o", "{obj}"))
    task = CompileJob(compiler.toolchain, flags, "", target)
    names = {n: number(v) for n, v in job.get("names", {}).items()}
    stubs = {number(v): Stub(**{**s, "pointer": number(s.get("pointer"))})
             for v, s in job.get("stubs", {}).items()}

    def memory(key):
        return {number(v): bytes.fromhex(raw) for v, raw in job.get(key, {}).items()}

    spec = Contract(job["abi"], job.get("returns", 32), job.get("floats", ()), stubs,
                    memory("regions"), memory("patches"), number(job.get("gp", Contract.gp)),
                    {number(k): number(v) for k, v in job.get("nullable_patches", {}).items()})
    params = [Parameter(**p) for p in job["parameters"]]

    def compile_one(text):
        with short_temp_dir("mode-c32-compile") as folder:
            try:
                path = run_compiler(task, text.encode(), folder)
                return linked_object(path, job["symbol"], arch, va, names, spec.gp, spec.regions)
            except (CompilerUnavailable, FormatError) as e:
                raise OracleError(str(e)) from e
            except CompileError as e:
                raise CandidateError(str(e)) from e

    with short_temp_dir("mode-c32") as folder:
        backend = Backend32(Decoder(folder), arch, va, target.raw_bytes, spec, params, job["function"], compile_one)
        # Ensure the advertised candidate really compiled, even if reference decoding stops.
        backend.identity(source)
        result = behavioral_verdict(backend, source, job.get("seed", 1))
        result.update(va=hex(va), compiler=job["compiler"], optimization=optimization,
                      original_bytes=len(target.raw_bytes), candidate_bytes=len(backend.identity(source)))
        return result


def add_mode_c_command(commands):
    parser = commands.add_parser("mode-c", help="96-vector behavioral oracle", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--plant", action="store_true")
    group.add_argument("--job", type=Path)
    parser.add_argument("--config", type=Path, help="trusted local compiler registry")
    parser.add_argument("--output", type=Path, help="write Mode C JSON")
    return parser


def run_mode_c(args, parser=None):
    try:
        if args.plant:
            from modes.mode_c.plants_mode_c_x86_mips import run_plants

            with plant_run():
                report = run_plants()
            passed = report.passed
            result = {"mode": "C", "passed": passed, "rejected": report.rejected, **asdict(report)}
        else:
            path = assert_clean_room_path(args.job)
            result = run_job(json.loads(path.read_text(encoding="utf-8")), path.parent, args.config)
            passed = result["behavioral_accepted"]
    except (OSError, KeyError, TypeError, ValueError, FormatError, OracleError, CandidateError) as e:
        result = {"mode": "C", "behavioral_accepted": False, "reasons": [f"no verdict: {e}"]}
        passed = False
    text = json.dumps(result, indent=2)
    if args.output:
        output = assert_clean_room_path(args.output)
        if output.suffix.lower() != ".json" or output.resolve() in {
            p.resolve() for p in (args.job, args.config) if p
        }:
            print("Choose a separate .json verdict file.", file=sys.stderr)
            return 1
        atomic_write_bytes(output, (text + "\n").encode())
    print(text)
    return 0 if passed else 1


if __name__ == "__main__":
    root = argparse.ArgumentParser()
    add_mode_c_command(root.add_subparsers(dest="command"))
    sys.exit(run_mode_c(root.parse_args(["mode-c", *sys.argv[1:]])))
