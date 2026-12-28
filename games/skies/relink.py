"""The retail DOL of Ground B, split by dtk and linked again by mwldeppc, in a temp folder.

The split is that of an earlier study in the workspace. To it come the units of the wave whose
object is all code and all exact; only such an object can take the place of the original's.
"""
from __future__ import annotations

import json
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from core.run_scope import compiler_timeout
from core.stamp import hash_file
from formats import FormatError, ObjectUnit, load_object
from matching.fast_verify import verify_object_against_target
from modes.mode_a_linked import LinkedWave, LinkStep, Matched, hash_problems
from modes.mode_a_lint import UnitManifest
from projects.base import AdapterError, GateCheck
from projects.dtk.tools import DTK, toolchain
from projects.wave_judge import (
    Claim,
    WaveOutcome,
    claimed,
    execute,
    judge_in_rounds,
    mutated,
    objects_of,
    same_functions,
    without_bodies,
)

# The original leaves this much for the debugger's stack, by the addresses in its __init_registers
# and OSInit. dtk writes the usual 0x2000 into its linker script.
_USUAL_STACK, _DEBUG_STACK = "(_stack_addr + 0x2000)", "(_stack_addr + 0x5000)"
# In .dtors, and no object refers to it: without this word the linker leaves it out.
_UNUSED, _KEPT = "FORCEACTIVE\n{", "FORCEACTIVE\n{\n    __destroy_global_chain_reference"
_IGNORED = (".rel", ".symtab", ".strtab", ".shstrtab", ".comment", ".mwcats", ".debug", ".line", ".note")
_TIMEOUT_S = 60.0


def split_name(source: str) -> str:
    """How splits.txt names the unit: its path below the last `src`."""
    return source.rpartition("src/")[2]


def unit_path(source: str) -> str:
    """As the judge looks for the unit's object among the linked ones."""
    return str(Path(source.removeprefix("src/")).with_suffix("")).replace("\\", "/")


@dataclass
class DolLink:
    """`ground` is a `skies_holdout.Ground`. `units` are the wave's objects, by source."""

    ground: object
    folder: Path
    units: Mapping[str, ObjectUnit]
    objects: dict[str, Path] = field(default_factory=dict)  # source -> what can be linked
    unlinkable: dict[str, str] = field(default_factory=dict)  # source -> why

    def __post_init__(self) -> None:
        self.build = self.ground.version.build_id
        self.dol = self.folder / "build" / self.build / "main.dol"
        self.linker = Path(toolchain(str(self.ground.version.compiler)).command[0]).with_name("mwldeppc.exe")

    # --- the split ---

    def _text_range(self, source: str, unit: ObjectUnit) -> tuple[int, int] | str:
        """Where the original has the whole object, or why it does not."""
        defined = [s for s in unit.symbols if s.is_function and s.section_index]
        sections = {s.section for s in unit.symbols if s.section and not s.section.startswith(_IGNORED)}
        places, exact = set(), 0
        for symbol in defined:
            va = self.ground.names.get(symbol.name)
            if va is None:
                continue
            size = self.ground.functions.get(va, ("", symbol.size))[1]
            try:
                report = verify_object_against_target(self.ground.target, unit, symbol.name, va=va, size=size)
            except FormatError:
                continue
            exact += report.verified
            places.add(va - symbol.offset)
        if exact < len(defined):
            return f"{exact} of the {len(defined)} functions of its unit are the original's: the unit cannot be linked"
        if sections - {".text"}:
            # Other code of the original refers to this data by names that no source has.
            data = ", ".join(sorted(sections - {".text"}))
            return f"the unit has data of its own ({data}), which the split cannot name"
        if len(places) != 1:
            return "the original has the unit's functions in another order"
        start = places.pop()
        return start, start + max(s.offset + s.size for s in defined)

    def prepare(self, data: Mapping[str, bytes]) -> DolLink:
        """Split the DOL. `data` are the files of `units`."""
        config = self.ground.version.symbols[-1].parent
        shutil.copytree(config, self.folder / "config")
        path, digest = self.ground.version.binaries[0]
        shutil.copyfile(path, self.folder / "original.dol")
        splits = self.folder / "config/splits.txt"
        text = splits.read_text(encoding="utf-8")
        for source, unit in self.units.items():
            name = split_name(source)
            found = self._text_range(source, unit)
            if isinstance(found, str):
                self.unlinkable[source] = found
                continue
            if f"\n{name}:\n" not in text:
                text += f"\n{name}:\n\t.text       start:0x{found[0]:08X} end:0x{found[1]:08X}\n"
            made = self.folder / "o" / f"{unit_path(source)}.o"
            made.parent.mkdir(parents=True, exist_ok=True)
            made.write_bytes(data[source])
            self.objects[source] = made
        splits.write_text(text, encoding="utf-8")
        lines = ["object: original.dol", f"hash: {digest}", "symbols: config/symbols.txt", "splits: config/splits.txt"]
        (self.folder / "config.yml").write_text("\n".join([*lines, ""]))
        self.hash_list = self.folder / "config" / self.build / "build.sha1"
        self.hash_list.parent.mkdir(parents=True)
        self.hash_list.write_text(f"{digest}  build/{self.build}/main.dol\n")
        command = [DTK, "--no-color", "dol", "split", "config.yml", "build"]
        code, output = execute(command, self.folder, compiler_timeout(_TIMEOUT_S))
        if code:
            raise AdapterError(f"dtk dol split gave code {code}: {output[-300:]}")
        script = self.folder / "build/ldscript.lcf"
        text = script.read_text(encoding="utf-8")
        if _USUAL_STACK not in text or _UNUSED not in text:
            raise AdapterError("dtk's linker script has another form")
        script.write_text(text.replace(_USUAL_STACK, _DEBUG_STACK).replace(_UNUSED, _KEPT), encoding="utf-8")
        listed = json.loads((self.folder / "build/config.json").read_text(encoding="utf-8"))
        self.split = [(unit["name"], unit["object"].replace("\\", "/")) for unit in listed["units"]]
        return self

    # --- the link ---

    def step(self, sources: Sequence[str], instead: Mapping[str, Path] | None = None) -> LinkStep:
        """The link with the wave's objects of these sources, and the split original for the rest."""
        ours = {split_name(s): (instead or {}).get(s, self.objects[s]) for s in sources if s in self.objects}
        missing = ours.keys() - {name for name, _ in self.split}
        if missing:
            raise AdapterError(f"dtk split no {', '.join(sorted(missing))}")
        listed = self.folder / "objects.rsp"
        listed.write_text("\n".join(
            ours[name].relative_to(self.folder).as_posix() if name in ours else path for name, path in self.split
        ))  # fmt: skip
        elf = self.dol.with_suffix(".elf")
        elf.parent.mkdir(parents=True, exist_ok=True)
        flags = ("-fp", "hard", "-nodefaults", "-lcf", "build/ldscript.lcf")
        commands = (
            (str(self.linker), *flags, "-o", str(elf), "@objects.rsp"),
            (str(DTK), "elf2dol", str(elf), str(self.dol)),
        )
        return LinkStep(self.build, commands, self.hash_list, hash_file(self.hash_list), compiler_timeout(_TIMEOUT_S))

    def link_problem(self, sources: Sequence[str], instead: Mapping[str, Path] | None = None) -> str | None:
        """Link outside of the judge: None if it gives the original DOL."""
        self.dol.unlink(missing_ok=True)
        step = self.step(sources, instead)
        for command in step.commands:
            code, output = execute(command, self.folder, step.timeout_s)
            if code:
                return f"{Path(command[0]).name} gave code {code}: {output[-200:]}"
        return "; ".join(hash_problems(self.folder, step)) or None

    def matched(self) -> Matched:
        places = {name: (va, size) for va, (name, size) in self.ground.functions.items() if size}
        return {self.build: same_functions(self.ground.target.image, places, self.dol)}

    def refuses_a_mutant(self) -> GateCheck:
        """One bit of one of the wave's objects, and the DOL has to be another."""
        source = min(self.objects)
        data, unit = self.objects[source].read_bytes(), load_object(self.objects[source])
        one = next(s for s in unit.symbols if s.is_function and s.section_index)
        copy = self.folder / "mutant.o"
        copy.write_bytes(mutated(data, unit.slice_symbol(one.name).raw_bytes))
        problem = self.link_problem(list(self.objects), {source: copy})
        is_refused = problem is not None and "is not the original file" in problem
        return GateCheck("a mutated object is refused", is_refused, f"{split_name(source)}: {problem}")

    # --- the judge ---

    def judge(self, claims: Sequence[Claim], texts: Mapping[str, str]) -> WaveOutcome:
        known = (*self.units, *(unit.source for unit in self.ground.layout.units))
        manifest = UnitManifest(frozenset(source.casefold().removeprefix("src/") for source in known))
        baseline = self.link_problem([])
        if baseline is not None:
            raise AdapterError(f"the split original does not link to itself: {baseline}")
        standing = self.matched()

        def wave(left: Sequence[Claim]) -> LinkedWave:
            files = {path: texts[path] for path in dict.fromkeys(claim.path for claim in left)}
            before = {
                path: without_bodies(text, [claim.symbol for claim in left if claim.path == path])
                for path, text in files.items()
            }
            return LinkedWave(
                self.folder, (self.build,), files, manifest, claimed(left, (self.build,)), objects_of(left),
                (self.step(list(self.objects)),), standing, self.ground.adapter.lint_policy(), (), before,
            )  # fmt: skip

        def isolate(left: Sequence[Claim]) -> dict[str, str]:
            wrong = {path: self.link_problem([path]) for path in dict.fromkeys(c.path for c in left)}
            return {claim.symbol: why for claim in left if (why := wrong[claim.path])}

        found = judge_in_rounds(claims, texts, wave, self.matched, execute, isolate)
        why = {
            claim.symbol: self.unlinkable[claim.path] for claim in claims
            if claim.symbol in found.refused and claim.path in self.unlinkable
        }  # fmt: skip
        return replace(found, refused={**found.refused, **why})
