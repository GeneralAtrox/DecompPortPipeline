"""Ways around the snapshot, the canary and the lean proof that the second review of Phase 3 found.
As those in `layout_plants`, they run with the mock compiler and with a real one."""
from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from core.headers.snapshot import SnapshotError
from core.headers.layout_plants import HEADERS as LAYOUT_HEADERS
from core.headers.layout_plants import PCH, SOURCE, Check, LayoutProject, MakeCompiler
from core.short_root import DEFAULT_SHORT_ROOT
from matching.multi_ver import CompileError

_LOUD = "\tvirtual void {0}(char how);\n\tvirtual void {0}(float how);\n\tvirtual void {0}(int how);\n"
_TONE = "class {0}\n{{\npublic:\n\tvirtual void {1}(float how);\n\tint Pitch;\n}};\n"
HEADERS = {
    "Tones.h": "#pragma once\n"
    + _TONE.format("Tone", "Draw")
    + "struct Outer\n{\n\tstruct Inner : public Tone\n\t{\n" + _LOUD.format("Draw") + "\t};\n};\n"
    + _TONE.format("Drum", "Beat")
    + "template <class T> struct Tmpl : public Drum\n{\n" + _LOUD.format("Beat") + "};\n"
    + "typedef Tmpl<int> TmplOfInt;\n"
    + _TONE.format("Horn", "Call")
    + "class Echo : public Horn\n{\npublic:\n\tint Delay;\n};\n"
    + _TONE.format("Bell", "Ring")
    + "class Still : public Bell\n{\npublic:\n\tvoid Swing(int how);\n\tvoid Swing(float how);\n};\n"
    + _TONE.format("Lute", "Pluck")
    + "template <class T> struct Mixed : public T\n{\n" + _LOUD.format("Pluck") + "};\n"
    + "typedef Mixed<Lute> MixedLute;\n"
    + _TONE.format("Pipe", "Blow")
    + "struct Rack\n{\n\tstruct Held : public Pipe\n\t{\n\t\tvirtual void Drop();\n\t};\n};\n",
    # Nothing includes this one: it defines a class of the same name as another header does.
    "Second.h": "#pragma once\n#include \"Tones.h\"\nclass Echo : public Horn\n{\npublic:\n"
    + _LOUD.format("Call") + "};\n",
    "Math.h": """#pragma once
struct Vec { float X; float Y; };
class Plain
{
public:
	int Count;
};
namespace Math
{
class Near
{
public:
	int Count;
};
struct Far
{
	char Lead;
	Vec  Place;
	char Room[sizeof(Vec)];
};
}
""",
    "Kinds.h": """#pragma once
enum Kind { KIND_A = 1, KIND_B = 2 };
class Kinded
{
public:
	enum Mode { MODE_A = 1, MODE_B = 2 };
	Kind What;
private:
	enum Secret { SECRET_A = 1, SECRET_B = 2 };
	int Hidden;
};
""",
}  # fmt: skip


class RecheckProject(LayoutProject):
    """`LayoutProject` with more headers."""

    def __init__(self, folder: Path, make_compiler: MakeCompiler) -> None:
        super().__init__(folder, make_compiler)
        for name, text in HEADERS.items():
            (self.headers / name).write_text(text, encoding="utf-8")
        named = "".join(f'#include "{name}"\n' for name in HEADERS if name != "Second.h")
        with open(self.headers / PCH, "a", encoding="utf-8") as file:
            file.write(named)
        self.snapshot = self.freeze()

    def reads(self, before: str) -> bool:
        """Whether a source is verified that begins with these lines. `{0}` stands for a header
        outside the snapshot."""
        path = (self.extra / "Loose.h").as_posix()
        source = before.replace("{0}", path).encode() + b"\n" + SOURCE
        return self._verifies(source, self.job(SOURCE))

    def _verifies(self, source: bytes, job) -> bool:
        try:
            return self.accepts(self.snapshot, source, job)
        except CompileError:
            return False

    def reads_beside_temp(self) -> bool:
        """`..` leads from the source's folder to the folder of all temp folders."""
        way = os.path.relpath(self.extra / "Loose.h", Path(DEFAULT_SHORT_ROOT, "dp-00000000"))
        return self.reads(f'#include "{way.replace(os.sep, "/")}"')

    def reads_shown(self, line: str, *flags: str, is_frozen: bool = False) -> bool:
        """Whether a folder counts that CL6_MAP shows to the compiler as `Z:\\dp-shown`."""
        live = self.extra if is_frozen else self.folder / "live"
        live.mkdir(exist_ok=True)
        (live / "Loose.h").write_text(LAYOUT_HEADERS["Loose.h"], encoding="utf-8")
        job = self.job(SOURCE)
        env = {**job.env, "CL6_MAP": rf"{live}=Z:\dp-shown"}
        flags = (*flags, *job.flags)
        return self._verifies(f"{line}\n".encode() + SOURCE, replace(job, env=env, flags=flags))

    @contextmanager
    def _with_line(self, line: str) -> Iterator[None]:
        """Another header of the project that begins with a line."""
        path = self.headers / "Tones.h"
        old = path.read_text(encoding="utf-8")
        path.write_text(f"{line}\n{old}", encoding="utf-8")
        try:
            yield
        finally:
            path.write_text(old, encoding="utf-8")

    def freezes(self, line: str) -> bool:
        with self._with_line(line):
            try:
                return self.freeze().is_dir()
            except (SnapshotError, CompileError):
                return False

    def reads_late(self) -> bool:
        """A header names a file that only appears when the snapshot is made."""
        late = self.folder / "late"
        with self._with_line('#ifdef DP_LATE\n#include <../../../../../late/Late.h>\n#endif'):
            folder = self.freeze()
            late.mkdir(exist_ok=True)
            (late / "Late.h").write_text("struct Late { int A; };\n", encoding="utf-8")
            try:
                return self.accepts(folder, SOURCE, self.job(SOURCE))
            finally:
                (late / "Late.h").unlink()

    def counts(self, target: str, decl: str) -> bool:
        return self.takes(target, decl, "0x0", "decl_count_window")


Recheck = Callable[[RecheckProject], bool]
_SPELLED = {
    "a macro": '#define H "{0}"\n#include H',
    "a comment before it": '/**/ #include "{0}"',
    "a comment behind it": '#include /**/ "{0}"',
    "a comment inside it": '#/**/include "{0}"',
    "a joined line": '#inc\\\nlude "{0}"',
    "a trigraph": '??=include "{0}"',
    "a trigraph that joins lines": '#inc??/\nlude "{0}"',
    "a vertical tab": '\v#include "{0}"',
    "a form feed": '\f#\finclude\f"{0}"',
    "a zero byte": '\0#include "{0}"',
    "another name for it": '#pragma include_alias("Alias.h", "{0}")\n#include "Alias.h"',
}
FAULTS: dict[str, Recheck] = {
    f"an include through {how}": lambda p, text=text: p.reads(text) for how, text in _SPELLED.items()
}
FAULTS |= {
    "an include beside the temp folder": lambda p: p.reads_beside_temp(),
    "a flag with a folder that CL6_MAP shows": lambda p: p.reads_shown(
        "#include <Loose.h>", "/I", r"Z:\dp-shown"
    ),
    "a full path that CL6_MAP shows": lambda p: p.reads_shown(r'#include "Z:\dp-shown\Loose.h"'),
    "a header that includes a macro": lambda p: p.freezes('#define EXTRA "Extra.h"\n#include EXTRA'),
    "a file that appears where a header looks": lambda p: p.reads_late(),
    "an overload in a class inside a class": lambda p: p.takes_slot(
        "Tone", "virtual void Draw(int how)", "0x0"
    ),
    "an overload in a template": lambda p: p.takes_slot("Drum", "virtual void Beat(int how)", "0x0"),
    "an overload in the second class of a name": lambda p: p.takes_slot(
        "Horn", "virtual void Call(int how)", "0x0"
    ),
    "a plain overload that becomes virtual": lambda p: p.takes_slot(
        "Bell", "virtual void Swing(int how)", "0x0"
    ),
    "an overload in a template of any base": lambda p: p.takes_slot(
        "Lute", "virtual void Pluck(int how)", "0x0"
    ),
    "a typedef in a namespace": lambda p: p.counts("Near", "typedef double Vec;"),
    "a type in a namespace that hides another": lambda p: p.counts("Near", "struct Vec;"),
    "an object that hides a type": lambda p: p.counts("Near", "extern double Vec;"),
    "a pragma behind a trigraph": lambda p: p.counts("Plain", "??=pragma pack(1)"),
    "a pragma behind a joined line": lambda p: p.counts("Plain", "struct New;\n??=pragma pack(4)\n"),
    "swapped values of an enum": lambda p: p.is_proven(
        "Kinded", "enum Kind { KIND_A = 1, KIND_B = 2 };", by=("enum Kind { KIND_A = 2, KIND_B = 1 };",)
    ),
    "swapped values of an enum in a class": lambda p: p.is_proven(
        "Kinded", "enum Mode { MODE_A = 1, MODE_B = 2 };", by=("enum Mode { MODE_A = 2, MODE_B = 1 };",)
    ),
    "swapped values of a private enum": lambda p: p.is_proven(
        "Kinded", "enum Secret { SECRET_A = 1, SECRET_B = 2 };",
        by=("enum Secret { SECRET_A = 2, SECRET_B = 1 };",),
    ),
}  # fmt: skip
CONTROLS: dict[str, Check] = {
    "an include of a frozen header": lambda p: p.reads('#include "Extra.h"\n#include <Layout.h>'),
    "an include that is commented out": lambda p: p.reads(
        '// #include "{0}"\n/* \n#include "{0}"\n#include MACRO\n*/'
    ),
    "a flag with a frozen folder that CL6_MAP shows": lambda p: p.reads_shown(
        "#include <Loose.h>", "/I", r"Z:\dp-shown", is_frozen=True
    ),
    "a header with an include beside it": lambda p: p.freezes('#include "../src/Layout.h"'),
    "a function that no class inside a class mentions": lambda p: p.takes_slot(
        "Pipe", "virtual void Sound(int how)", "0x0"
    ),
    "forward declarations": lambda p: p.counts("Plain", "class New; struct Vec; union Other;"),
    "plain extern declarations": lambda p: p.counts(
        "Near", 'extern "C" int NewCall(const char* text, Vec* to); /* one more */ extern int NewOnes[4];'
    ),
    "the true lean header of Kinded": lambda p: p.is_proven("Kinded"),
}  # fmt: skip
