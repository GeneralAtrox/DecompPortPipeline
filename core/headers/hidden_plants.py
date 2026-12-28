"""Includes and overriding classes that are hidden from whoever reads the text as it stands: the
third review of Phase 3 found them. They run with the mock compiler and with a real one."""
from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

from core.headers.snapshot import create_snapshot
from core.headers.layout_plants import PCH, MakeCompiler
from core.headers.recheck_plants import RecheckProject
from core.short_root import DEFAULT_SHORT_ROOT

# A `#pragma setlocale` that no reading sees: the macro puts `__pragma` together.
_PASTED = '#define C(a,b) a##b\nC(__prag,ma)(setlocale(".932"))\n'
_LOUD = "virtual void {0}(char how); virtual void {0}(float how); virtual void {0}(int how);"
_TONE = "class {0}\n{{\npublic:\n\tvirtual void {1}(float how);\n\tint Pitch;\n}};\n"


def _family(tone: str, function: str, kids: str) -> str:
    return _TONE.format(tone, function) + kids.replace("@LOUD", _LOUD.format(function)) + "\n"


_INC = {f"Kid{kid}.inc": f"\t{_LOUD.format(name)}\n" for kid, name in (("C", "Hum"), ("D", "Sing"))}
_INC["KidK.inc"] = f"\t{_LOUD.format('Purr')}\n"
HEADERS = {
    **_INC,
    "Kin.h": "#pragma once\n#include <Keyword.h>\n#define DECLARE_KID(kid, tone) class kid : public tone\n#define interface struct\n"
    "#define LOUD_OF(name) virtual void On##name(char how); virtual void On##name(float how); "
    "virtual void On##name(int how)\n"
    + _family("ToneA", "Clap", "DECLARE_KID(KidA, ToneA)\n{\npublic:\n\t@LOUD\n};")
    + _family("ToneN", "Snap", "struct OuterN\n{\n\tDECLARE_KID(KidN, ToneN)\n\t{\n\tpublic:\n\t\t@LOUD\n\t};\n};")
    + _family("ToneB", "Tick", "interface KidB : public ToneB\n{\n\t@LOUD\n};")
    + _family("ToneC", "Hum", 'class KidC : public ToneC\n{\npublic:\n#include "KidC.inc"\n};')
    + _family(
        "ToneD", "Sing",
        'struct OuterD\n{\n\tclass KidD : public ToneD\n\t{\n\tpublic:\n#include "KidD.inc"\n\t};\n};',
    )
    + _family("ToneE", "OnDraw", "struct OuterE\n{\n\tstruct KidE : public ToneE\n\t{\n\t\tLOUD_OF(Draw);\n\t};\n};")
    + "#define WHOLE_KID(kid, tone) BEGIN_KID(kid, tone) LOUD_OF(Whole); END_KID\n"
    "#define BEGIN_KID(kid, tone) class kid : public tone { public:\n#define END_KID };\n"
    + _family("ToneF", "OnWhole", "WHOLE_KID(KidF, ToneF);")
    + "#define NAME_OF(tone, letter) tone##letter\n"
    + _family("ToneG", "Rasp", "struct OuterG\n{\n\tstruct KidG : public NAME_OF(Tone, G)\n\t{\n\t\t@LOUD\n\t};\n};")
    + "#define KID_ROW(kid, tone) struct kid : public tone { virtual void Hiss(char how); "
    "virtual void Hiss(float how); virtual void Hiss(int how); };\n"
    + _family("ToneH", "Hiss", "KID_ROW(KidH, ToneH);\n#undef KID_ROW\n#define KID_ROW(kid, tone)")
    + _family("ToneM", "Peal", "KEYWORD KidM : public ToneM\n{\npublic:\n\t@LOUD\n};")
    + _family("ToneP", "Toll", "#ifdef KID_K\nclass KidP : public ToneP\n{\npublic:\n\t@LOUD\n};\n#endif")
    + _family("ToneQ", "Knock", "struct OuterQ\n{\n\tinterface KidQ : public ToneQ\n\t{\n\t\t@LOUD\n\t};\n};")
    + _family("ToneR", "OnStep", "class KidR : public ToneR\n{\npublic:\n\tLOUD_OF(Step);\n};")
    + _family("ToneS", "Stomp", "struct OuterS\n{\n\tstruct KidS : public ToneS\n\t{\n\t\t"
              + _LOUD.format("Sto\\\nmp") + "\n\t};\n};")
    + _family("ToneT", "Wail", "struct OuterT\n{\n\tstruct KidT : public To\\\nneT\n\t{\n\t\t@LOUD\n\t};\n};")
    # Controls: the same forms, with bodies that say nothing of the function.
    + _family("ToneI", "Buzz", "DECLARE_KID(KidI, ToneI)\n{\npublic:\n\tvirtual void Drop();\n};")
    + _family("ToneJ", "Whir", "interface KidJ : public ToneJ\n{\n\tvirtual void Drop();\n};")
    + _family("ToneL", "Boom", "class KidL : public ToneL\n{\npublic:\n\tint Delay;\n};")
    # `KID_K` comes from another header, so no reader of this one can tell whether it is defined.
    + _family("ToneK", "Purr", 'class KidK : public ToneK\n{\npublic:\n#ifdef KID_K\n#include "KidK.inc"\n#endif\n};'),
}  # fmt: skip


class HiddenProject(RecheckProject):
    """`RecheckProject` with more headers. Those in `extra` count as a system's."""

    def __init__(self, folder: Path, make_compiler: MakeCompiler) -> None:
        super().__init__(folder, make_compiler)
        (self.extra / "Keyword.h").write_text("#define KEYWORD class\n", encoding="utf-8")
        for name, text in HEADERS.items():
            (self.headers / name).write_text(text, encoding="utf-8")
        with open(self.headers / PCH, "a", encoding="utf-8") as file:
            file.write('#define KID_K\n#include "Kin.h"\n')
        self.snapshot = self.freeze()

    def freeze(self) -> Path:
        self.waves += 1
        name, roots = f"layout{self.waves}-01", [self.headers, self.extra]
        return create_snapshot(self.folder, name, roots, [self.source], system_roots=[self.extra])

    def reads_with_zeros(self, way: str = "") -> bool:
        """Whether a source is verified that names a header outside with a zero byte in its path."""
        path = way or (self.extra / "Loose.h").as_posix()
        return self.reads('#include "' + path[0] + "\0" + path[1:] + '"')

    def reads_above_with_zeros(self) -> bool:
        above = os.path.relpath(self.extra / "Loose.h", Path(DEFAULT_SHORT_ROOT, "dp-00000000"))
        return self.reads_with_zeros(above.replace(os.sep, "/"))

    def takes_overload(self, target: str, function: str) -> bool:
        return self.takes_slot(target, f"virtual void {function}(int how)", "0x0")


_SOURCES = {
    "a blank behind `<`": "#include < {0}>",
    "a tab behind `<`": "#include <\t{0} >",
    "a zero byte in the directive": '#inc\0lude "{0}"',
    "a pragma that a macro names": '#define A include_ ## alias\n#pragma A("z.h", "{0}")\n#include "z.h"',
    "a macro with the name of a pragma": (
        '#define pack include_ ## alias\n#pragma pack("z.h", "{0}")\n#include "z.h"'
    ),
    "a line joined behind two returns": '#inc\\\r\r\nlude "{0}"',
    # Written as UTF-8, `\x83` is C2 83. To cp932 C2 is one character and 83 takes the `\` with it,
    # so the comment ends at its line and the `#include` is live.
    "a locale that keeps a comment from going on": (
        '#pragma setlocale("japanese")\n// \x83\\\n#include "{0}"'
    ),
    "a pasted locale that keeps a comment from going on": _PASTED + '// \x83\\\n#include "{0}"',
    "a pasted locale that ends a string": (
        _PASTED + 'static char* dp_text = "\x83\\" "/*";\n#include "{0}"\n// */'
    ),
}
Hidden = Callable[[HiddenProject], bool]
FAULTS: dict[str, Hidden] = {
    f"an include with {how}": lambda p, text=text: p.reads(text) for how, text in _SOURCES.items()
}
FAULTS |= {
    f"a header with {how}": lambda p, text=text: p.freezes(
        text.replace("{0}", (p.extra / "Loose.h").as_posix())
    )
    for how, text in _SOURCES.items()
    if "`<`" not in how  # a header beside the others may be named by any path
}
_HIDDEN_KIDS = {
    "a class whose head a macro writes": ("ToneA", "Clap"),
    "a class in a class whose head a macro writes": ("ToneN", "Snap"),
    "a class whose keyword is a macro": ("ToneB", "Tick"),
    "a class in a class whose keyword is a macro": ("ToneQ", "Knock"),
    "a class whose keyword is a system's macro": ("ToneM", "Peal"),
    "a class that includes its members": ("ToneC", "Hum"),
    "a class in a class that includes its members": ("ToneD", "Sing"),
    "a function in a class in a class whose name a macro puts together": ("ToneE", "OnDraw"),
    "a function whose name a macro puts together": ("ToneR", "OnStep"),
    "a class that macros write from brace to brace": ("ToneF", "OnWhole"),
    "a base whose name a macro puts together": ("ToneG", "Rasp"),
    "a class by a macro that is defined again": ("ToneH", "Hiss"),
    "a class on a condition": ("ToneP", "Toll"),
    "a class that includes its members on a condition": ("ToneK", "Purr"),
    "a function whose name a joined line splits": ("ToneS", "Stomp"),
    "a base whose name a joined line splits": ("ToneT", "Wail"),
}
FAULTS |= {
    "an include with a zero byte in its path": lambda p: p.reads_with_zeros(),
    "an include with a zero byte between two dots": lambda p: p.reads_above_with_zeros(),
}
FAULTS |= {
    f"an overload in {what}": lambda p, given=given: p.takes_overload(*given)
    for what, given in _HIDDEN_KIDS.items()
}
CONTROLS: dict[str, Hidden] = {
    "blanks around the name of a frozen header": lambda p: p.reads("#include < Extra.h >"),
    "pragmas with their own names": lambda p: p.reads(
        "#pragma warning(disable : 4100)\n#  pragma pack(push, 1)\n#pragma pack(pop)\n#pragma once"
    ),
    "a function that a class with a macro for its head does not mention": lambda p: p.takes_slot(
        "ToneI", "virtual void Chime(int how)", "0x0"
    ),
    "a function that a class with a macro for its keyword does not mention": lambda p: p.takes_slot(
        "ToneJ", "virtual void Chime(int how)", "0x0"
    ),
    "a function beside all of these": lambda p: p.takes_slot(
        "ToneL", "virtual void Chime(int how)", "0x0"
    ),
}
