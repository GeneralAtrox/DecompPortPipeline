"""Planted faults for what a source has at file scope, and for data that a wave breaks."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from core.schema import RelocSite
from core.stamp import short_temp_dir
from formats.base import SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from modes.mode_a.lint_text import Finding
from modes.mode_a.matched_items import matched_items
from modes.mode_a.lint import LintPolicy, UnitManifest, lint_change, lint_source
from modes.mode_a.linked import LinkedWave, Matched, judge_mode_a
from modes.mode_a.plants_mode_a import _BEFORE, _NAME, _VERSIONS, _Project
from symbols.plant_report import PlantReport, judge_plants

_STRICT = LintPolicy(allow_tu_local_inline=False)
_UNIT = "src/Black/Thing.cpp"
_PLAIN = "int Get(int k)\n{\n    return k;\n}\n"
_SQUARE = "int Square(int k)\n{\n    return k * k;\n}\n"

INLINES = {
    "static inline helper": "static inline " + _SQUARE,
    "inline helper": "inline " + _SQUARE,
    "__forceinline helper": "__forceinline " + _SQUARE,
    "inline helper by a macro": "#define FAST __inline\nstatic FAST " + _SQUARE,
    "helper that only its prototype calls inline": "inline int Square(int k);\n" + _SQUARE,
    "inline helper in a namespace": "namespace\n{\ninline " + _SQUARE + "}\n",
    "inline template": "template <class T>\ninline T Twice(T k)\n{\n    return k + k;\n}\n",
}
DUMMIES = {
    "static UnusedStatic": "static int UnusedStatic;\n",
    "static unused with a value": "static const float unused = 1.0f;\n",
    "numbered dummy": "static int dummy2;\n",
    "array of dummies": "char g_dummy[12];\n",
    "dummy in a namespace": "namespace\n{\nint UnusedInt = 3;\n}\n",
    "dummy with arguments": "static LHPoint s_unusedPoint(0.0f, 0.0f, 0.0f);\n",
    "dummy below a comment that says no address": "// keeps the order\nstatic int UnusedStatic;\n",
    "dummy below a number that is no address": "// added on 20010822\nstatic int UnusedStatic;\n",
    "dummy below a date behind a word": "// added 20010822\nstatic int UnusedStatic;\n",
    "dummy below a date before a word": "// 20010822 added\nstatic int UnusedStatic;\n",
    "dummy below a size": "// 12345678 bytes reserved in original\nstatic int UnusedStatic;\n",
    "dummy below a size behind a version": "// BW1W120 12345678 bytes reserved\nstatic int UnusedStatic;\n",
    "dummy below a version and a date behind a word": "// BW1W120 null added 20010822\nstatic int UnusedStatic;\n",
    "dummy below a version alone": "// BW1W120 null BW1M119\nstatic int UnusedStatic;\n",
    "dummy below a word of hex letters": "// BW1W120 deadbeef\nstatic int UnusedStatic;\n",
    "dummy that the versions do not have": "// BW1W100 null BW1W120 null BW1M119 null\nstatic int UnusedStatic;\n",
    "address above a blank line": "// BW1W120 00cc62a8 BW1M119 null\n\nstatic int UnusedStatic;\n",
    "address above another variable": "// BW1W120 00cc62a8 BW1M119 null\nstatic int Count;\nstatic int UnusedStatic;\n",
    "address above a guarded variable": (
        "// BW1W120 00cc62a8\n#ifdef VERSION_BW1W120\nstatic int Count;\n#endif\nstatic int UnusedStatic;\n"),
    "guard without an address": "#ifdef VERSION_BW1W120\nstatic int UnusedStatic;\n#endif\n",
}
PERIOD = {
    "static function": "static " + _SQUARE,
    "inline method of a class of the source": "class Box\n{\n    inline int Get()\n    {\n        return k;\n    }\n    int k;\n};\n",
    "parameter and local with the name": "int Get(int unused)\n{\n    int dummy = 1;\n    return dummy;\n}\n",
    "member with the name": "struct Header\n{\n    int unused;\n    int dummy[2];\n};\n",
    "the SDK's DummyCommandBlock": "static DVDCommandBlock DummyCommandBlock;\n",
    "extern of one": "extern int UnusedStatic;\n",
    "one with its address": "// BW1W120 0x00c4f1a0\nstatic int UnusedStatic;\n",
    "one with the project's own address comment": "// BW1W120 00d9d37c BW1M119 null\nstatic uint32_t UnusedStatic[2] = {0};\n",
    "one with an address in the Mac build alone": "// BW1W120 null BW1M119 01b137a8\nstatic int UnusedStatic;\n",
    "one with an address in the third of four versions": (
        "// BW1W100 null BW1W110 null BW1W120 00d9d37c BW1M119 null\nstatic int UnusedStatic;\n"),
    "one with an address in the last of three versions": "// BW1W100 null BW1W110 inlined BW1W120 00d9d37c\nstatic int UnusedStatic;\n",
    "one with its address and the module of it": (
        "// BW1W120 00d9d37c BW1M119 01b137a8 (LHCombined Release)\nstatic int UnusedStatic;\n"),
    "one with colons behind the versions": "//BW1W120: 00d9d37c  BW1M119: null\nstatic int UnusedStatic;\n",
    "one with an address and no version": "// 00cc62a8\nstatic int UnusedStatic;\n",
    "one with a comment for each version": (
        "// BW1W120 00cc62a8 BW1M119 null\n// BW1WCI 00d1a2b4 BW1MCI119 null\n// clang-format off\nstatic int UnusedStatic;\n"),
    "one with a guard below its address": (
        "// BW1W120 00cc62a8 BW1M119 null\n#ifdef VERSION_BW1W120\nstatic int UnusedStatic;\n#endif\n"),
    "one with the end of a guard below its address": (
        "#ifdef VERSION_BW1W120\n// BW1W120 00cc62a8\n#else\n// BW1WCI 00d1a2b4\n#endif\nstatic int UnusedStatic;\n"),
    "function with the name": "static void UnusedReport(int k)\n{\n}\n",
}


def _passes(text: str, path: str = _UNIT, old: str | None = None, policy: LintPolicy = _STRICT) -> bool:
    if old is None:
        return lint_source(text, path, policy).passed
    manifest = UnitManifest(frozenset({"black/thing.cpp"}))
    return all(one.passed for one in lint_change({path: text}, manifest, policy, {path: old}).values())


def run_scope_plants() -> PlantReport:
    helper, dummy = INLINES["static inline helper"], DUMMIES["static UnusedStatic"]

    def excuse(found: Finding) -> bool:
        return found.rule == "dummy-declaration"

    faults = {name: _passes(text) for name, text in (INLINES | DUMMIES).items()}
    faults |= {
        "helper added to a source that has one": _passes(helper + helper.replace("Square", "Cube"), old=helper),
        "dummy added below old code": _passes(_PLAIN + dummy, old=_PLAIN),
        "second dummy of the same line": _passes(dummy + dummy, old=dummy),
        "inline helper that another rule's excuse covers": _passes(helper + dummy, old=_PLAIN, policy=replace(_STRICT, excuse=excuse)),
    }
    controls = {name: _passes(text) for name, text in PERIOD.items()}
    controls |= {
        "inline helper in a header": _passes(helper, "src/Black/Thing.h"),
        "inline helper, where the project allows it": _passes(helper, policy=LintPolicy()),
        "old helper and old dummy in a changed file": _passes(helper + dummy + _PLAIN, old=helper + dummy),
        "dummy that the project excuses": _passes(dummy + _PLAIN, old=_PLAIN, policy=replace(_STRICT, excuse=excuse)),
    }
    return judge_plants(faults, controls)


# --- data that a wave breaks -------------------------------------------------------------------

_SECTIONS = {".text": 1, ".data": 2, ".rdata": 3, ".rdata$r": 4, ".bss": 5}
_ITEMS = {
    "?Get@@YAHH@Z": (".text", bytes.fromhex("8b442404c3")),
    "?Count@@3HA": (".data", b"\x05\0\0\0"),
    "?Name@@3PBDB": (".data", b"\0\0\0\0"),  # holds the address of a string
    "?Step@@3MB": (".rdata", b"\0\0\x80?"),
    "??_R0?AVBox@@@8": (".rdata$r", b"box\0"),
    "?Table@@3PAHA": (".bss", 16),
}
type Items = dict[str, tuple[str, bytes | int]]


def _object(items: Items = _ITEMS, points_at: str = "?Text@@3PBDB") -> ObjectUnit:
    held = {name: bytearray() for name in _SECTIONS}
    symbols, relocs = [], {}
    for name, (section, content) in items.items():
        data, index = held[section], _SECTIONS[section]
        size = content if isinstance(content, int) else len(content)
        if name == "?Name@@3PBDB":
            relocs[index] = (RelocSite(len(data), "IMAGE_REL_I386_DIR32", "extern", points_at),)
        symbols.append(SymbolDef(name, section, index, len(data), 0, size, "external", section == ".text"))
        data += b"\0" * size if isinstance(content, int) else content
    symbols.append(SymbolDef(points_at, None, None, 0, 0, 0, "external"))
    sections = tuple(
        SectionView(index, name, 0, len(held[name]), 0, b"" if name == ".bss" else bytes(held[name]),
                    executable=name == ".text", readonly=name.startswith(".rdata"), bss=name == ".bss")
        for name, index in _SECTIONS.items()
    )  # fmt: skip
    return ObjectUnit("coff", "x86_32", "little", sections, tuple(symbols), relocs, "V1", "unit.o")


def _with(name: str, section: str, content: bytes | int) -> Items:
    return _ITEMS | {name: (section, content)}


def _accepts(before: Matched, after: Matched | None) -> bool:
    """Whether Mode A takes a wave whose link and functions are all right."""
    with short_temp_dir("modes plants items") as folder:
        project = _Project(Path(folder) / "p")
        wave: LinkedWave = replace(project.wave, items_before=before)
        functions = {version: _BEFORE | {_NAME} for version in _VERSIONS}
        items = None if after is None else lambda: after
        return judge_mode_a(wave, lambda: functions, run=project.link, items_after=items).accepted


def run_item_plants() -> PlantReport:
    target = _object()
    whole = matched_items(target, target)
    broken = {
        "a variable with another value": _object(_with("?Count@@3HA", ".data", b"\x06\0\0\0")),
        "a constant with another value": _object(_with("?Step@@3MB", ".rdata", b"\0\0\0@")),
        "a pointer to another string": _object(points_at="?Other@@3PBDB"),
        "a type descriptor with another name": _object(_with("??_R0?AVBox@@@8", ".rdata$r", b"bax\0")),
        "a table of another size": _object(_with("?Table@@3PAHA", ".bss", 32)),
        "a variable that became a constant": _object(_with("?Count@@3HA", ".rdata", b"\x05\0\0\0")),
        "a variable that lost its value": _object(_with("?Count@@3HA", ".bss", 4)),
        "a variable that is gone": _object({k: v for k, v in _ITEMS.items() if k != "?Count@@3HA"}),
        "bytes behind a variable": _object(_with("?Count@@3HA", ".data", b"\x05\0\0\0\x01\0\0\0")),
        "a function with another byte": _object(_with("?Get@@YAHH@Z", ".text", bytes.fromhex("8b442408c3"))),
    }
    faults = {}
    for name, compiled in broken.items():
        after = matched_items(target, compiled)
        faults[name] = after == whole or _accepts({"V1": whole}, {"V1": after})
    faults |= {
        "items that nobody compared again": _accepts({"V1": whole}, None),
        "a version whose items are missing": _accepts({"V1": whole, "V2": whole}, {"V1": whole}),
    }
    numbered = _object(_ITEMS | {"$SG123": (".data", b"text")})
    padded = _object(_with("?Count@@3HA", ".data", b"\x05\0\0\0\0\0\0\0"))
    controls = {
        "every item of the unit is found": len(whole) == len(_ITEMS),
        "the same items after the wave": _accepts({"V1": whole}, {"V1": whole}),
        "more items after the wave": _accepts({"V1": frozenset({"_"})}, {"V1": whole | {"_"}}),
        "a caller that names no items": _accepts({}, None),
        "zeros that align the next variable": matched_items(target, padded) == whole,
        "names that the compiler numbers": matched_items(numbered, numbered) == whole,
    }
    return judge_plants(faults, controls)
