"""Small, generated PE sections, an editable seed, and faulted trial snapshots."""
from dataclasses import replace
from time import perf_counter

from core.headers.canary import Canary, Refused
from core.headers.declaration import ChangeRefused
from core.headers.edit import edit_header
from core.headers.header_plants import request
from core.headers.index import HeaderTree
from core.headers.lean_proof import Layout
from core.headers.mock import mock_compiler
from core.headers.promote_wave import WaveProof
from core.headers.promotion import Caller
from core.headers.snapshot import PchSource, create_snapshot
from core.headers.sources import HeaderSources
from core.headers.type_facts import Fact, TypeFacts
from core.stamp import short_temp_dir
from core.worker.sandbox import CheckResult
from symbols.cold.bridge import _eligible, _guarded, cold_header_requests, seed_cold_headers
from symbols.cold.emit import emit_cold_header
from symbols.plant_report import PlantReport, judge_plants
from symbols.readers.debug_fixtures import CODE_VA, DATA_VA, image, msvc_rtti_program


def target():
    """Two virtual methods accessing +8, and a 16-byte allocation with a vptr store."""
    code = bytes.fromhex("8b4108c3 894108c3 9090909090909090 6a10 e819000000 83c404 c700")
    code += (DATA_VA + 0x80).to_bytes(4, "little") + b"\xc3"
    code = code.ljust(48, b"\xcc") + b"\xc3"
    return image(code, msvc_rtti_program().sections[1].data)


class _Packed(Canary):
    def _refuse_lean(self, trees, layouts):
        # Exercise the full snapshot comparison even when the lean alignment probe fails first.
        pass

    def _edit(self, requests, layouts):
        trees, [(req, edit)] = super()._edit(requests, layouts)
        # Keep sizeof unchanged so the planted fault must be caught by offset.
        text = edit.text.replace("};", "char tail[3]; };")
        packed = "#pragma pack(push, 1)\n" + text + "\n#pragma pack(pop)\n"
        return {b: tree.with_changes({edit.path: packed}) for b, tree in trees.items()}, [
            (req, replace(edit, text=packed))
        ]


class _Packet:
    def sealed_builds(self):
        return ()


class _Scores(WaveProof):
    """Inject compile outcomes only. Keep the real candidate selection and decision."""
    def _trial(self, caller, trial, snapshot, types, deadline):
        return {b"broken": CheckResult(0), b"exact": CheckResult(1, verified=True),
                b"better": CheckResult(.8, compared=True)}[caller.source.split(b"(")[0]]


def _trial_plants(root, faults, controls):
    inc = root / "inc"
    inc.mkdir()
    (inc / "C.h").write_text("struct C { char tag; int stable; int field_0x08; };\n")
    source = PchSource(mock_compiler(root, "V1", inc, "C.h"), "mock")
    parent = create_snapshot(root, "wave-001", [inc], [source])
    canary = _Packed(root, parent, [source], perf_counter() + 15)
    try:
        canary.attempt([request("pack", "int magic", "0x8", "C")], "wave-002")
    except Refused as error:
        if "stable" not in str(error):
            raise
        faults["packed offset"] = False
    else:
        faults["packed offset"] = True

    ref = "C", 8, "int", 4
    body = b"(C *p) { return p->magic; }"
    callers = tuple(Caller(n, b"better" + body, (), .5, references=(ref,)) for n in ("a", "b"))

    def takes(candidate, others):
        proof = _Scores(lambda *_: None, others, specs={"fetch": _Packet()}, defines={},
                        parent=parent, members={ref: "magic"}, pending={("fetch", "C", 8): candidate + body})
        try:
            proof.corroborate(parent, [("fetch", ref)], perf_counter() + 10)
        except ChangeRefused:
            return False
        return True

    faults["broken staged source"] = takes(b"broken", callers)
    faults["one improving caller"] = takes(b"better", ())
    controls["verified staged source"] = takes(b"exact", ())
    controls["two improving callers"] = takes(b"better", callers[:1])


def run_cold_bridge_plants() -> PlantReport:
    faults, controls = {}, {}
    with short_temp_dir("cold-bridge") as root:
        binary = target()
        result = seed_cold_headers(binary, root, build_id="V1")
        one, = result.program.classes
        field, = one.fields
        tree = HeaderTree(HeaderSources([root]))
        padded = result.path.read_text().replace("uint32_t field_0x08", "uint8_t pad_0x08[4]")
        earlier = tree.with_changes({result.path: padded})

        def requests(cls, img=binary):
            return cold_header_requests(replace(result.program, classes=(cls,)), img,
                                        build_id="V1", existing_types=earlier, wave_id="wave-001")

        change, = requests(one)
        facts = TypeFacts(classes={"Foo": {"field_0x08": Fact("field", 8)}})
        edited = edit_header(replace(change, proposed_c_decl="unsigned int magic"),
                             tree, Layout({}, types=facts))
        header = result.path.read_text()
        controls["editable seed"] = (one.has_rtti and one.size_source == "alloc" and one.size == 16
                                     and "pad_0x04[4]" in header and "field_0x08;" in header
                                     and "#pragma pack" not in header and "magic;" in edited.text
                                     and edited.removed == "field_0x08" and len(change.evidence) == 1
                                     and int(change.evidence[0].va, 16) == CODE_VA)

        def render(cls):
            return emit_cold_header([replace(cls, fields=_guarded(cls, 2))], placeholder_compatible=True)

        for rival in (replace(field, type_name="void*"),
                      replace(field, offset=10, size=2, type_name="uint16_t")):
            first = replace(field, type_name="float")
            mixed = replace(one, fields=(first,), observations=(first, rival))
            faults["alias " + rival.type_name] = (
                "pad_0x08[4]" not in render(mixed) or bool(requests(mixed))
            )
        dominant = replace(field, seen=6)
        clear = replace(one, observations=(dominant, replace(field, size=2, type_name="uint16_t")))
        controls["dominant access"] = bool(requests(clear)) and "field_0x08" in render(clear)
        # Two virtual methods load [ecx+8], then dereference [eax+4]. No allocation.
        method = bytes.fromhex("8b4108 8b5004 c3")
        data = bytearray(binary.sections[1].data)
        data[0x84:0x88] = (CODE_VA + len(method)).to_bytes(4, "little")
        lower = seed_cold_headers(image(method * 2, bytes(data)), root / "lower", build_id="V1")
        cls, = lower.program.classes
        text = lower.path.read_text()
        faults["access closes class"] = _eligible(cls, binary) or "struct Foo {" in text
        controls["forward declaration"] = cls.size_source == "access" and "struct Foo;" in text
        controls["dereferenced pointer"] = (
            [(f.offset, f.size, f.type_name, len(f.witnesses)) for f in _guarded(cls, 2)]
            == [(8, 4, "void*", 2)]
        )
        table, = one.tables
        ambiguous = replace(one, has_rtti=False, tables=(table, replace(table, va=table.va + 4)))
        faults["unproved table merge"] = _eligible(ambiguous, binary)
        for kind, raw in (("lea", "8d4108"), ("index", "8b448108"), ("offset", "8b4104")):
            data = bytes.fromhex(raw).ljust(4, b"\x90") * 2
            faults[kind] = bool(requests(one, image(data, binary.sections[1].data)))
        _trial_plants(root, faults, controls)
    return judge_plants(faults, controls)
