"""What `test_bw1_mac_crosscheck.py` puts into a small bw1-decomp checkout, and the comments that it falsifies."""
from __future__ import annotations

import struct

LINKED = "LHLinkedListIterator<P8LHPlayer>"
MODULES = "config/BW1M119/{}/symbols.txt"
CI_MODULES = "config/BW1MCI119/{}/symbols.txt"

# file -> (name, address, size) of its functions, and of its data after None
SYMBOLS = {
    "config/BW1M119/symbols.txt": [
        (".Caller__5GuardFv", 0x01000000, 12), (".Helper__5GuardFv", 0x01000010, 4), (".Other__5GuardFv", 0x01000014, 4),
        (".__ct__9MapCoordsFRC7LHPoint", 0x0106CBB0, 0x48), (".Set__9MapCoordsFRC7LHPoint", 0x0106CAD0, 0xB0),
        (".__ct__9MapCoordsFllf", 0x01052840, 0x28),
        (".__ct__9MapCoordsFUsUs", 0x01057B30, 0x38), (".Set__9MapCoordsFRC9MapCoords", 0x01007700, 0x58),
        (".FootballCrowdGoalScored__8VillagerFv", 0x010AC2C0, 0x88), (".__eq__7Point2DCFRC7Point2D", 0x010EB770, 0x30),
        (".__dt__8LH3DHairFv", 0x011122D0, 0x6C), (f".__ct__32{LINKED}FRC32{LINKED}", 0x011155A0, 0xC),
        (f".__pp__32{LINKED}Fi", 0x01392390, 0x20), (".IsTouching__8VillagerFP6Objectf", 0x0114FD60, 0x20),
        (".__dt__Q211FireGraphic9SpritePosFv", 0x01158AE0, 0x60), (".__ct__9LHJoypadsFv", 0x0115DC40, 0x40),
        (".WriteSafe__10GameOSFileFR7LHPoint", 0x01305E60, 0x80),
        (".WriteSafe__10GameOSFileFR7TSphere", 0x013048A0, 0x80), (".WriteSafe__10GameOSFileFR5GData", 0x01303BE0, 0x2A4), (".__opPw__10LHSPrintfWFv", 0x01393400, 8),
        (".Encode__11GSFunctionsFPCcPci", 0x013001B0, 0x1D8), None,
        ("CreatureList__8Creature", 0x01A7E57C, 12), ("caca_color_hair__8LH3DHair", 0x01A80000, 4)],
    MODULES.format("Black & White Support"): [(".LoadInFlying__8VillagerFR10GameOSFile", 0x0100E910, 8)],
    MODULES.format("LHCombined Release"): [
        (".__ct__8LH3DHairFv", 0x01042800, 0x3C), (".LHSyslog__FPCce", 0x010027A0, 0x40), (".Encode", 0x011A81C0, 0xA0),
        None, ("g_mat_p4", 0x012B3728, 4)],
    MODULES.format("MoreFiles Release"): [(".DeleteDirectory", 0x01002D30, 0x1A4)],
    MODULES.format("ZLib Release"): [None, ("gzread", 0x0100C7A4, 8)],
    "config/BW1MCI119/symbols.txt": [
        (".FootballCrowdGoalScored__8VillagerFv", 0x010BD8A0, 0x88), (".__ct__9LHJoypadsFv", 0x0116DC40, 0x40), None,
        ("CheckSum3D__8Creature", 0x01B114D4, 4)],
    CI_MODULES.format("Creature Isle Support"): [(".SaveInFlying__8VillagerFR10GameOSFile", 0x0100E950, 8)],
    CI_MODULES.format("LibJPEG Release"): [
        None, ("jpeg_start_compress", 0x01024104, 8), ("jpeg_write_scanlines", 0x010240FC, 8)],
    "config/BW1W120/symbols.txt": [
        ("?FootballCrowdGoalScored@Villager@@QAEIXZ", 0x00423DA0, 0x72), ("?Reset@CreatureVisionState@@QAEXXZ", 0x004D0390, 0x20),
        ("?DeleteDirectory@@YAXPAD@Z", 0x00545630, 0x50), ("?IsTouching@Villager@@UAEHPAVObject@@M@Z", 0x0055C9A0, 0x20),
        ("?Encode@@YAXPBDPADH@Z", 0x00599550, 0xC0), ("_Encode", 0x0088F8C0, 0x50)],
    "config/BW1WCI/symbols.txt": [
        ("?FootballCrowdGoalScored@Villager@@QAEIXZ", 0x00425040, 0x72), ("_jpeg_start_compress", 0x008BB7C0, 0x75)],
}
# file -> what it declares, each with the comment that is right
DECLARED = {
    "src/Black/Villager.h": ("Villager", [
        ("BW1W120 00423da0 BW1M119 010ac2c0", "uint32_t FootballCrowdGoalScored();"),
        ("BW1W120 0055c9a0 BW1M119 0114fd60", "virtual bool32_t IsTouching(Object* other, float radius);")]),
    "src/Black/Creature.h": ("Creature", [
        ("BW1W120 00c5fcf8 BW1M119 01a7e57c", "static LHLinkedList<Creature*> CreatureList;")]),
    "src/Black/Guard.h": ("Guard", [("BW1W120 00401000 BW1M119 01000000", "void Caller();")]),
    "src/Lionhead/LH3DLib/development/LH3DHair.h": ("LH3DHair", [
        ("BW1W120 00846680 BW1M119 01042800 (LHCombined Release)", "LH3DHair();"),
        ("BW1W120 00845b90 BW1M119 011122d0", "~LH3DHair();"),
        ("BW1W120 00ef752c BW1M119 01a80000", "static uint32_t caca_color_hair;")]),
    "src/Lionhead/LHLog/ver4.0/LHLogger.h": ("", [
        ("BW1W120 100279e0 BW1M119 010027a0 (LHCombined Release)", "void LHSyslog(const char* format, ...);")]),
    "src/Lionhead/LHLib/ver5.0/LHJoypad.h": ("LHJoypads", [
        ("BW1W120 inlined BW1M119 0115dc40 BW1WCI inlined", "LHJoypads();")]),
}
GUARD = "#include \"Guard.h\"\n\nvoid Guard::Caller()\n{\n\tHelper();\n}\n"

# Comments of the tree, falsified in place: (file, comment line, its replacement).
FALSIFIED = [
    ("src/Black/Villager.h", r"BW1W120 00423da0 BW1M119 \S+", "BW1W120 00423da0 BW1M119 inlined"),  # FootballCrowdGoalScored
    ("src/Black/Villager.h", r"BW1W120 0055c9a0 BW1M119 \S+", "BW1W120 0055c9a0 BW1M119 null"),  # IsTouching(Object*, float)
    ("src/Lionhead/LH3DLib/development/LH3DHair.h", r"BW1W120 00846680 BW1M119 .*", "BW1W120 00846680 BW1M119 null"),  # LH3DHair()
    ("src/Lionhead/LH3DLib/development/LH3DHair.h", r"BW1W120 00845b90 BW1M119 .*", "BW1W120 00845b90 BW1M119 inlined"),  # ~LH3DHair()
    ("src/Lionhead/LH3DLib/development/LH3DHair.h", r"BW1W120 00ef752c BW1M119 .*", "BW1W120 00ef752c BW1M119 null"),  # caca_color_hair
    ("src/Lionhead/LHLog/ver4.0/LHLogger.h", r"BW1W120 100279e0 BW1M119 .*", "BW1W120 100279e0 BW1M119 inlined"),  # LHSyslog
    ("src/Lionhead/LHLib/ver5.0/LHJoypad.h", r"BW1W120 inlined BW1M119 0115dc40 .*", "BW1WCI inlined BW1MCI119 null"),  # LHJoypads()
    ("src/Black/Creature.h", r"BW1W120 00c5fcf8 BW1M119 .*", "BW1W120 00c5fcf8 BW1M119 null"),  # Creature::CreatureList
]
# The Windows name is still a placeholder at this address: only the declaration can tell.
PLACEHOLDER = ("config/BW1W120/symbols.txt", "?FootballCrowdGoalScored@Villager@@QAEIXZ", "fn_00423DA0")

FALSE_LABELS = """
class Villager
{
	// BW1WCI 00425040 BW1MCI119 inlined
	uint32_t FootballCrowdGoalScored();
	// BW1W120 inlined BW1M119 null
	void LoadInFlying(GameOSFile& file);
	// BW1WCI inlined BW1MCI119 null
	void SaveInFlying(GameOSFile& file);
	// BW1W120 00423da0 BW1M119 null
	uint32_t fn_00423DA1(int wrong);
};
class Creature
{
	// BW1WCI null BW1MCI119 null
	static uint32_t CheckSum3D;
	// BW1W120 004d0390 BW1M119 inlined
	static LHLinkedList<Creature*> CreatureList;
};
class FireGraphic
{
	class SpritePos
	{
		// BW1W120 inlined BW1M119 inlined
		~SpritePos();
	};
};
struct Point2D
{
	// BW1W120 inlined BW1M119 null
	bool operator==(const Point2D& other) const;
};
class LHSPrintfW
{
	// BW1W120 inlined BW1M119 null
	operator wchar_t*();
};
template <class T>
class LHLinkedListIterator
{
	// BW1W120 inlined BW1M119 inlined
	LHLinkedListIterator(const LHLinkedListIterator<T>& other);
	// BW1W120 inlined BW1M119 null
	LHLinkedNode<T>* operator++(int);
};
// BW1W120 inlined BW1M119 null
extern LH3DMaterial* g_mat_p4;
// BW1W120 inlined BW1M119 null
extern "C" int gzread(gzFile file, void* buffer, unsigned int length);
// BW1WCI 008bb7c0 BW1MCI119 null
void jpeg_start_compress(j_compress_ptr info, int write_all_tables);
extern "C" {
// BW1WCI inlined BW1MCI119 inlined
unsigned int jpeg_write_scanlines(j_compress_ptr info, unsigned char** lines, unsigned int count);
}
"""

LEGITIMATE = """
template <class T>
class LHLinkedListIterator
{
	// BW1W120 inlined BW1M119 inlined
	LHLinkedListIterator(LHLinkedNode<T>* node);
};
class MapCoords
{
	// BW1W120 inlined BW1M119 null
	MapCoords(MapCell* cell);
	// BW1W120 inlined BW1M119 null
	void Set(MapCell* cell);
};
class GameOSFile
{
	// BW1W120 inlined BW1M119 inlined
	void WriteSafe(LHMatrix& matrix);
};
class JoypadSpells
{
	// BW1WCI inlined BW1MCI119 null
	JoypadSpells();
};
class _AFX_DLL_MODULE_STATE
{
	// BW1W120 inlined BW1M119 null
	_AFX_DLL_MODULE_STATE();
};
// BW1W120 00599550 BW1M119 null
void Encode(const char* in, char* out, int length);
// BW1W120 inlined BW1M119 null
bool32_t DeleteDirectory(char* path);
// BW1W120 inlined BW1M119 null
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved);
// BW1W120 inlined BW1M119 null
void fn_0054B181();
// BW1W120 inlined BW1M119 null
static uint32_t UnusedStatic = 0;
// BW1W120 inlined BW1M119 null
bool operator==(LHPTR<const GSpellSeedInfo> a, LHPTR<const GSpellSeedInfo> b);
"""

# --- `null` against `inlined`: PR #2397 and its neighbours ---------------------------------------

TOTEM = "src/Black/TotemStatue.h"
UNIT = "src/Black/TotemStatue.cpp"
PROGRAM = "orig/BW1W120/runblack-decrypted.exe"
TOTEM_SYMBOLS = {
    "config/BW1W100/symbols.txt": [("?GetWorshipSpeed@TotemStatue@@QAEMXZ", 0x006C0000, 0x10)],
    "config/BW1W120/symbols.txt": [
        ("?HasNonNeutralPlayer@TotemStatue@@QAEHXZ", 0x00738240, 0x20), ("?LiveInlinedHelper@TotemStatue@@QAEHXZ", 0x00738300, 0x20),
        ("?Process@TotemStatue@@UAEIXZ", 0x00738400, 0x40)],
}


def totem(neutral: str = "null", helper: str = "inlined") -> dict[str, str]:
    """TotemStatue with these Mac words. No C++ calls either function; Process() is not decompiled yet."""
    header = (
        "class TotemStatue\n{\n"
        f"\t// BW1W120 00738240 BW1M119 {neutral}\n\tbool32_t HasNonNeutralPlayer();\n"
        f"\t// BW1W120 00738300 BW1M119 {helper}\n\tbool32_t LiveInlinedHelper();\n"
        "\t// BW1W120 00738400 BW1M119 0154e000\n\tvirtual uint32_t Process();\n};\n"
    )
    unit = "".join(f"bool32_t TotemStatue::{name}()\n{{\n\treturn true;\n}}\n" for name in ("HasNonNeutralPlayer", "LiveInlinedHelper"))
    return {TOTEM: header, UNIT: unit}


def only_neutral(word: str) -> str:
    """The header without its other functions: their Mac addresses are in no symbols.txt here."""
    return "\n".join([*totem(neutral=word)[TOTEM].split("\n")[:4], "};", ""])


def windows_program(calls: dict[int, int], stored: tuple[int, ...] = ()) -> bytes:
    """A PE32 file that is only good for reading: `calls` are {place: target} in .text, `stored` the words of .rdata."""
    base, code, size = 0x400000, 0x738000, 0x1000
    text = bytearray(b"\xcc" * size)
    for place, target in calls.items():
        text[place - code:place - code + 5] = b"\xe8" + struct.pack("<i", target - place - 5)
    words = struct.pack(f"<{len(stored)}I", *stored).ljust(0x200, b"\0")
    optional = struct.pack("<H", 0x10B).ljust(28, b"\0") + struct.pack("<I", base)
    optional = optional.ljust(92, b"\0") + struct.pack("<I", 16) + bytes(128)
    header = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    header += struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, len(optional), 0x102) + optional
    at = 0x400
    for name, address, content, flags in ((b".text", code, text, 0x60000020), (b".rdata", code + size, words, 0x40000040)):
        header += struct.pack("<8s4I12xI", name, len(content), address - base, len(content), at, flags)
        at += len(content)
    return header.ljust(0x400, b"\0") + bytes(text) + words


GUARD_H = "class Guard\n{{\n\t// BW1W120 00401000 BW1M119 01000000\n\tvoid Caller();\n\t// BW1W120 00401040 BW1M119 {}\n\tvoid Helped() {{}}\n}};\n"
# kind -> the files that have the fault. Each is an error with the Windows binary and without it.
CERTAIN = {
    "data-inlined": {UNIT: "// BW1W120 00935910 BW1M119 inlined\nstatic const float RadiusScale = 1.0f;\n"},
    "inlined-on-excluded": {UNIT: "#ifdef VERSION_BW1W130\n// BW1W130 00738300 BW1M119 inlined\nvoid Glove() {}\n#endif\nvoid Use() { Glove(); }\n"},
    "inlined-without-use": {UNIT: "// BW1W120 00738340 BW1M119 inlined\nstatic void Unused() {}\n"},
    "inline-marked-null": {"src/Black/Guard.h": GUARD_H.format("null"), "src/Black/Guard.cpp": "void Guard::Caller()\n{\n\tHelped();\n}\n"},
}
# The same places, with the word that is right.
CERTAIN_RIGHT = {
    "data-inlined": {UNIT: "// BW1W120 00935910 BW1M119 null\nstatic const float RadiusScale = 1.0f;\n"},
    "inlined-on-excluded": {UNIT: "#ifdef VERSION_BW1W130\n// BW1W130 00738300 BW1M119 null\nvoid Glove() {}\n#endif\nvoid Use() { Glove(); }\n"},
    "inlined-without-use": {UNIT: "// BW1W120 00738340 BW1M119 inlined\nstatic void Used() {}\nvoid Use() { Used(); }\n"},
    "inline-marked-null": {**CERTAIN["inline-marked-null"], "src/Black/Guard.h": GUARD_H.format("inlined")},
}

_CALLS_IT = "uint32_t {}()\n{{\n\treturn HasNonNeutralPlayer();\n}}\n"
_LOCAL = "// BW1W120 {} BW1M119 inlined\nint Local(int value);\nint Local(int value)\n{{\n\treturn value;\n}}\n"
_UNIT_IS = "    GameCodeObject({}, \"Black/TotemStatue.cpp\"),\n"
# What is marked `inlined` without a use that is certain -> (files, level of `inlined-without-use`, part of its text).
# The Windows binary calls 00738300, but neither 00738240 nor 00738340.
UNCALLED = {
    "nothing calls it": (totem("inlined"), "REVIEW", "check whether its byte pattern was inlined elsewhere"),
    "a live caller contains it": ({**totem("inlined"), UNIT: _CALLS_IT.format("TotemStatue::Process")}, None, ""),
    "a caller not known to be on Mac": ({**totem("inlined"), UNIT: _CALLS_IT.format("TotemStatue::Other")}, "REVIEW", "something of its name is used"),
    "local, finished file": ({UNIT: _LOCAL.format("00738340"), "configure.py": _UNIT_IS.format("Matching")}, "ERROR", "its own file never uses it"),
    "local, unfinished file": ({UNIT: _LOCAL.format("00738340"), "configure.py": _UNIT_IS.format("NonMatching")}, "REVIEW", "no decompiled source calls it"),
    "local, called on Windows": ({UNIT: _LOCAL.format("00738300"), "configure.py": _UNIT_IS.format("Matching")}, None, ""),
    "static, called on Windows": ({UNIT: _LOCAL.format("00738300").replace("int Local", "static int Local")}, None, ""),
}
