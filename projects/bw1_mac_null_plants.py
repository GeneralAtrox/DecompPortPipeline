"""Planted faults and positive controls for the BW1 Mac `null`-vs-`inlined` gate.

Every fault must be found by the exact rule it violates, as a `ban` where the changed files prove it.
Every positive control must pass: without a finding, or without a ban where only the whole tree can tell.
"""
from __future__ import annotations

from modes.mode_a_lint import UnitManifest, lint_change
from projects.bw1_adapter import Bw1Adapter
from projects.bw1_mac_null import check_wave_mac_annotations, lint_bw1_mac_null
from symbols.plant_report import PlantReport, judge_plants

_HDR = "src/Black/Point.h"
_CPP = "src/Black/Point.cpp"
_MANIFEST = UnitManifest(frozenset({"black/point.h", "black/point.cpp"}))


def _single_rules(text: str, path: str = _HDR) -> frozenset[str]:
    return frozenset(f.rule for f in lint_bw1_mac_null(text, path))


def _wave_rules(files: dict[str, str], added: dict[str, set[int]] | None = None) -> frozenset[str]:
    found = check_wave_mac_annotations(files, added)
    return frozenset(f.rule for fs in found.values() for f in fs)


def _bans(files: dict[str, str]) -> frozenset[str]:
    found = check_wave_mac_annotations(files)
    return frozenset(f.rule for fs in found.values() for f in fs if f.severity == "ban")


def _only_review(files: dict[str, str], rule: str, why: str) -> bool:
    """Whether the wave shows this one finding, for this reason, and Mode A refuses nothing for the rule."""
    found = [f for fs in check_wave_mac_annotations(files).values() for f in fs]
    return [(f.rule, f.severity) for f in found] == [(rule, "review")] and why in found[0].text and rule not in _lint_wave_bans(files)


def _lint_wave_bans(files: dict[str, str], before: dict[str, str] | None = None) -> frozenset[str]:
    policy = Bw1Adapter().lint_policy()
    reports = lint_change(files, _MANIFEST, policy, before)
    return frozenset(b.rule for r in reports.values() for b in r.bans)


# PR #2397: no build calls it directly, and `null` is right. The changed files can't show that, nor can the lack of a
# call alone: a function that its callers contain has an uncalled body too. So neither word is ever refused.
_TOTEM = {
    "src/Black/TotemStatue.h": "class TotemStatue\n{\npublic:\n\t// BW1W120 00738240 BW1M119 null\n\tbool32_t HasNonNeutralPlayer();\n"
                               "\t// BW1W120 00738260 BW1M119 0154e950\n\tfloat GetWorshipSpeed();\n};\n",
    "src/Black/TotemStatue.cpp": "bool32_t TotemStatue::HasNonNeutralPlayer()\n{\n\treturn true;\n}\n"
                                 "float TotemStatue::GetWorshipSpeed()\n{\n\treturn WorshipSpeed;\n}\n",
}


def _totem(old: str, new: str) -> dict[str, str]:
    return {path: text.replace(old, new) for path, text in _TOTEM.items()}


def _called(comment: str, body: str, caller: str = "01000000", guard: str = "") -> dict[str, str]:
    """A header whose `Helper` has this comment and body, and a function with that Mac word that calls it."""
    call = f"#ifdef {guard}\n\tHelper();\n#endif\n" if guard else "\tHelper();\n"
    return {
        _HDR: f"class Point\n{{\npublic:\n\t// {comment}\n\tvoid Helper(){body}\n\t// BW1W120 00401000 BW1M119 {caller}\n\tvoid Run();\n}};\n",
        _CPP: f"void Point::Run()\n{{\n{call}}}\n",
    }


def _data_user(body: str, *, params: str = "", before: str = "", comment: str = "BW1WCI 00906bb4 BW1MCI119 null",
               caller: str = "01633410", declared: str = "const float Tolerance = 0.8f;", path: str = "src/Black/Die.cpp") -> str:
    """Why a wave refers a `null` on data to a function that uses it, as PR #2281's Die::GetRotationsFromAngle did, or ''."""
    files = {
        "src/Black/Die.h": f"class Die\n{{\npublic:\n\t// BW1WCI 00528f00 BW1MCI119 {caller}\n\tlong GetRotations({params});\n}};\n",
        path: f"{before}// {comment}\n{declared}\nlong Die::GetRotations({params})\n{{\n{body}\n}}\n",
    }
    found = [f for fs in check_wave_mac_annotations(files).values() for f in fs if "has a Mac address and uses it" in f.text]
    if any((f.rule, f.severity) != ("unjustified_null", "review") for f in found) or "unjustified_null" in _lint_wave_bans(files):
        return "not a review"
    return found[0].text if found else ""


def _data_faults() -> dict[str, bool]:
    """`null` on data that a function with a Mac address uses: each is a review that names the function."""
    static = {"comment": "BW1WCI 00906bb8 BW1MCI119 null", "declared": "const int Die::MinRolls = 4;"}
    uses = {
        "read": _data_user("\treturn 1.0f - Tolerance;"),
        "table": _data_user("\treturn Values[1][2];", declared="const long Values[4][4] = {\n\t{1, 5, 6, 2},\n};"),
        "factor, not a pointer": _data_user("\tfloat low = 2.0f, high = low * Tolerance;\n\treturn high;"),
        "factor in an initialiser": _data_user("\tfloat all[] = {x * Tolerance, x};\n\treturn all[0];", params="float x"),
        "after the block of a local": _data_user("\t{\n\t\tfloat Tolerance = 1.0f;\n\t}\n\treturn Tolerance;"),
        "past a local of the same name": _data_user("\tfloat Tolerance = 1.0f;\n\treturn ::Tolerance;"),
        "&& a call in if": _data_user("\tif (Tolerance && Check(x)) return 1;\n\treturn 0;"),
        "&& a comparison in if": _data_user("\tif (Tolerance && x == 1.0f) return 1;\n\treturn 0;"),
        "product compared in if": _data_user("\tif (Tolerance * x == 1.0f) return 1;\n\treturn 0;"),
        "factor of a call in if": _data_user("\tif (Tolerance * Check(x) > 1.0f) return 1;\n\treturn 0;"),
        "mask of a call in switch": _data_user("\tswitch (Tolerance & Flags(x)) {}\n\treturn 0;"),
        "&& a call in while": _data_user("\twhile (Tolerance && Step()) {}\n\treturn 0;"),
        "product compared in for": _data_user("\tfor (Tolerance * x == 1.0f; x < 4;) {}\n\treturn 0;"),
        "product compared in a statement": _data_user("\tTolerance * x == 1.0f;\n\treturn 0;"),
        "&& a call in a statement": _data_user("\tTolerance && Check(x);\n\treturn 0;"),
        "global, qualified": _data_user("\treturn ::Tolerance;"),
        "global, after a comparison": _data_user("\treturn x < 4 && x > ::Tolerance;"),
        "global, after a comparison in a ternary": _data_user("\treturn cond ? x < f(1) : y > ::Tolerance;"),
        "global, after a comparison of two numbers": _data_user("\treturn 1 < 2 && x > ::Tolerance;"),
        "global, after a shift and a comparison": _data_user("\treturn x << 2 > ::Tolerance;"),
        "global, after a comparison alone": _data_user("\treturn x > ::Tolerance;"),
        "after a pointer to const of that type": _data_user("\tconst Tolerance* p = Get();\n\treturn Tolerance;"),
        "after a reference to const of that type": _data_user("\tstatic const Tolerance& r = Get();\n\treturn Tolerance;"),
        "after an object of that struct": _data_user("\tstruct Tolerance limit;\n\treturn Tolerance;"),
        "after a pointer to const in if": _data_user("\tif (const Tolerance* p = Get()) return 1;\n\treturn Tolerance;"),
        "global, after a cast": _data_user("\treturn (long)::Tolerance;"),
        "class static, bare": _data_user("\treturn MinRolls;", **static),
        "class static, qualified": _data_user("\treturn Die::MinRolls;", **static),
        "class static, of a nested template": _data_user("\treturn Die<Box<int> >::MinRolls;", **static),
        "class static, of a template with <": _data_user("\treturn Die<1 < 2>::MinRolls;", **static),
        "class static, of a template with <<": _data_user("\treturn x < Die<1 << 4>::MinRolls;", **static),
    }
    return {f"null data used on Mac: {name}": "Die::GetRotations(" not in why or "check what" not in why for name, why in uses.items()}


def _data_controls() -> dict[str, bool]:
    """`null` on data that no function with a Mac address is shown to use."""
    use = "\treturn Tolerance;"
    static = {"comment": "BW1WCI 00906bb8 BW1MCI119 null", "declared": "const int Die::MinRolls = 4;"}
    uses = {
        "unused": _data_user("\treturn 0;"),
        "in a comment and a string": _data_user('\t// Tolerance\n\treturn Find("Tolerance");'),
        "caller is null too": _data_user(use, caller="null"),
        "caller is inlined": _data_user(use, caller="inlined"),
        "data under _WIN32": _data_user(use, before="#ifdef _WIN32\n", declared="const float Tolerance = 0.8f;\n#endif"),
        "use under _WIN32": _data_user("#ifdef _WIN32\n\tFind(Tolerance);\n#endif\n\treturn 0;"),
        "Windows-only file": _data_user(use, path="src/Win32/Die.cpp"),
        "data of a DLL": _data_user(use, comment="BW1WCI 10008c70 BW1MCI119 null"),
        "local variable": _data_user("\tfloat Tolerance = 1.0f;\n\treturn Tolerance;"),
        "second local of a statement": _data_user("\tfloat low = Find(1, 2), *Tolerance;\n\treturn *Tolerance;"),
        "loop variable": _data_user("\tfor (int Tolerance = 0; Tolerance < 4; Tolerance++) {}\n\treturn 0;"),
        "parameter": _data_user(use, params="float Tolerance"),
        "member of an object": _data_user("\treturn die->Tolerance + die.Tolerance + this->Tolerance;", params="Die& die"),
        "static of another class": _data_user("\treturn Ball::Tolerance;"),
        "static of a nested template": _data_user("\treturn Foo<Bar<int> >::Tolerance;"),
        "static of a nested template, closed by >>": _data_user("\treturn Foo<Bar<int>>::Tolerance;"),
        "static of a deeper template": _data_user("\treturn Foo<A<B<int>, 2>, (3 > 2)>::Tolerance;"),
        "static of a nested template, from ::": _data_user("\treturn ::Foo<Bar<int> >::Tolerance;"),
        "static of a nested template in a class": _data_user("\treturn Outer::Inner<A<B> >::Tolerance;"),
        "static of a template with <": _data_user("\treturn Foo<1 < 2>::Tolerance;"),
        "static of a template with <=": _data_user("\treturn Foo<1 <= 2>::Tolerance;"),
        "static of a template with <<": _data_user("\treturn Foo<1 << 4>::Tolerance;"),
        "static of a template with >>": _data_user("\treturn Foo<16 >> 2>::Tolerance;"),
        "static of a template with < in a class": _data_user("\treturn Outer::Inner<1 < 2>::Tolerance;"),
        "static of a template with < in a template": _data_user("\treturn Foo<Bar<1 < 2> >::Tolerance;"),
        "static of a template with sizeof and <": _data_user("\treturn Foo<sizeof(int) < 8>::Tolerance;"),
        "static of a template of two types": _data_user("\treturn Map<int, float>::Tolerance + Map<A<1>, B>::Tolerance;"),
        "static of a template of sizeof and a number": _data_user("\treturn Foo<sizeof(int), 2>::Tolerance;"),
        "static of a class that a macro names": _data_user("\treturn CLASS(Foo)::Tolerance;"),
        "pointer declared in if": _data_user("\tif (Tolerance* p = Get()) return 1;\n\treturn 0;"),
        "reference declared in while": _data_user("\twhile (Tolerance& r = Next()) {}\n\treturn 0;"),
        "pointer to const declared in if": _data_user("\tif (const Tolerance* p = Get()) return 1;\n\treturn 0;"),
        "pointer to a struct declared in if": _data_user("\tif (struct Tolerance* p = Get()) return 1;\n\treturn 0;"),
        "reference to const declared in while": _data_user("\twhile (const Tolerance& r = Next()) {}\n\treturn 0;"),
        "pointer to const declared": _data_user("\tconst Tolerance* p = Get();\n\treturn 0;"),
        "const local variable": _data_user("\tconst float Tolerance = 1.0f;\n\treturn Tolerance;"),
        "pointer declared in for": _data_user("\tfor (Tolerance* p = Get(); p; p++) {}\n\treturn 0;"),
        "reference to a pointer declared": _data_user("\tTolerance*& r = Next();\n\treturn 0;"),
        "type of that name": _data_user("\tstruct Tolerance limit;\n\treturn Find((Tolerance*)limit);"),
        "size only": _data_user("\treturn sizeof(Tolerance);"),
        "member of the class": _data_user(use, before="class Die\n{\n\tfloat Tolerance;\n};\n"),
        "class static of another object": _data_user("\treturn ball->MinRolls + Ball::MinRolls;", **static),
        "class static of another nested template": _data_user("\treturn Foo<Die<int> >::MinRolls + ::MinRolls;", **static),
    }
    return {f"null data not shown to be used on Mac: {name}": not why for name, why in uses.items()}


def _certain_faults() -> dict[str, bool]:
    """What the changed files prove by themselves: a ban, not a review."""
    static = "// BW1W120 00401000 BW1M119 inlined\nstatic void Unused() {}\n"
    return {
        "data marked inlined is a ban": "data_marked_inlined" not in _bans(
            {_CPP: "// BW1W120 00935910 BW1M119 inlined\nstatic const float RadiusScale = 1.0f;\n"}),
        "inlined on a pointer after a type macro is a ban": "data_marked_inlined" not in _bans(
            {_CPP: "// BW1W120 00935910 BW1M119 inlined\nstatic EXPORT(float) (*Hook)(int) = 0;\n"}),
        "inlined under VERSION_BW1W130 is a ban": "inlined_on_excluded" not in _bans(
            {_CPP: f"#ifdef VERSION_BW1W130\n{static}#endif\nvoid Run() {{ Unused(); }}\n"}),
        "inlined in a Windows-only file is a ban": "inlined_on_excluded" not in _bans({"src/Win32/Main.cpp": static}),
        "inlined on a pure virtual is a ban": "inlined_on_excluded" not in _bans(
            {_HDR: "class A {\n    // BW1W120 purecall BW1M119 inlined\n    virtual void F() = 0;\n};\n"}),
        "purecall on a body is a ban": "inline_marked_null" not in _bans(
            {_HDR: "class A {\n    // BW1W120 purecall BW1M119 null\n    virtual void F() {}\n};\n"}),
        "null inline function that a Mac function calls is a ban": "inline_marked_null" not in _bans(_called("BW1W120 inlined BW1M119 null", " {}")),
        "unused static marked inlined is a ban": "inlined_without_use" not in _bans({_CPP: static}),
        "unused static marked inlined is a ban without its wave": not any(
            f.rule == "inlined_without_use" and f.severity == "ban" for f in lint_bw1_mac_null(static, _CPP)),
    }


def _uncertain_controls() -> dict[str, bool]:
    """What must not be refused, because the changed files can't settle it."""
    overload = _called("BW1W120 00402000 BW1M119 null", ";\n\t// BW1W120 00403000 BW1M119 01000040\n\tvoid Helper(int count);")
    hidden = _called("BW1W120 00402000 BW1M119 01000040", ";")
    return {
        "#2397 null has no ban": not _bans(_TOTEM) and "unjustified_null" not in _lint_wave_bans(_TOTEM),
        "#2397 null is a review": _wave_rules(_TOTEM) == {"unjustified_null"},
        "#2397 inlined is a review, not a ban": _wave_rules(_totem("null", "inlined")) == {"inlined_without_use"}
        and not _bans(_totem("null", "inlined")),
        "null function that a Mac function calls is a review": _only_review(
            _called("BW1W120 00402000 BW1M119 null", ";"), "unjustified_null", "has a Mac address and calls it"),
        "unused inlined function that is not static is a review": _only_review(
            {_CPP: "// BW1W120 00401000 BW1M119 inlined\nvoid Helper() {}\n"}, "inlined_without_use", "unless a file outside the change does"),
        "null function whose only caller is null too": not _bans(_called("BW1W120 00402000 BW1M119 null", ";", "null")),
        "null function called under VERSION_BW1W130": not _bans(_called("BW1W120 00402000 BW1M119 null", ";", guard="VERSION_BW1W130")),
        "null function with another overload": not _bans(overload),
        "null function hidden by a method of its name": not _bans(
            {**hidden, _CPP: "// BW1W120 00404000 BW1M119 null\nstatic void Helper();\n" + hidden[_CPP]}),
        "null function of a DLL": not _bans(_called("BW1W120 10008c70 BW1M119 null", ";")),
    }


def run_bw1_mac_null_plants() -> PlantReport:
    """Planted faults for every rule, plus valid positive controls."""
    # --- Planted faults (accepted == True means the fault SURVIVED, which fails the gate) ---
    faults: dict[str, bool] = {
        "inline getter marked BW1M119 null": "inline_marked_null" not in _single_rules(
            "// BW1W120 00401000 BW1M119 null\ninline float X() { return x; }\n", _CPP
        ),
        "BW1W120 inlined paired with BW1M119 null": "inline_marked_null" not in _single_rules(
            "// BW1W120 inlined BW1M119 null\nfloat GetX();\n", _HDR
        ),
        "BW1WCI inlined paired with BW1MCI119 null under VERSION_BW1WCI": "inline_marked_null" not in _single_rules(
            "#ifdef VERSION_BW1WCI\n// BW1WCI inlined BW1MCI119 null\nstatic inline void Record() {}\n#endif\n", _CPP
        ),
        "in-class header method body marked null": "inline_marked_null" not in _single_rules(
            "class Point {\npublic:\n    float x;\n    // BW1W120 00401000 BW1M119 null\n    float X() { return x; }\n};\n",
            _HDR,
        ),
        "in-class virtual method body marked null": "inline_marked_null" not in _single_rules(
            "class Cam {\npublic:\n    // BW1W120 0044a370 BW1M119 null\n    virtual ~Cam() {}\n};\n",
            _HDR,
        ),
        "__forceinline helper marked null": "inline_marked_null" not in _single_rules(
            "// BW1W120 00401000 BW1M119 null\n__forceinline int Clamp(int v) { return v; }\n", _HDR
        ),
        "unguarded non-Win32 function marked null": "unjustified_null" not in _single_rules(
            "// BW1W120 004046b0 BW1M119 null\nuint32_t GetMaxVillagers();\n", _HDR
        ),
        "unguarded global data marked null": "unjustified_null" not in _single_rules(
            "// BW1W120 00c59968 BW1M119 null\nextern int g_Flag;\n", _HDR
        ),
        "ifdef _WIN32 closed before null annotation": "unjustified_null" not in _single_rules(
            "#ifdef _WIN32\nvoid WinOnly();\n#endif\n// BW1W120 004046b0 BW1M119 null\nvoid CrossPlatform();\n",
            _HDR,
        ),
        "else branch of ifdef _WIN32 is not Windows-only": "unjustified_null" not in _single_rules(
            "#ifdef _WIN32\nvoid WinImpl();\n#else\n// BW1W120 004046b0 BW1M119 null\nvoid OtherImpl();\n#endif\n",
            _HDR,
        ),
        "_WIN32 OR __APPLE__ guard still compiles on Mac": "unjustified_null" not in _single_rules(
            "#if defined(_WIN32) || defined(__APPLE__)\n// BW1W120 004046b0 BW1M119 null\nvoid Both();\n#endif\n",
            _HDR,
        ),
        "non-Win32 path Windmill.h does not excuse null": "unjustified_null" not in _single_rules(
            "// BW1W120 004046b0 BW1M119 null\nvoid Spin();\n", "src/Black/Windmill.h"
        ),
        "purecall comment on inline body still refused as inline_marked_null": "inline_marked_null" not in _single_rules(
            "class A {\n    // BW1W120 purecall BW1M119 null\n    virtual void F() {}\n};\n", _HDR
        ),
        "dead uncalled BW1M119 inlined helper in wave": "inlined_without_use" not in _wave_rules(
            {
                _HDR: "class Point {\npublic:\n    float x;\n    // BW1W120 inlined BW1M119 inlined\n    inline float X() { return x; }\n};\n",
                _CPP: "float Zero() { return 0.0f; }\n",
            }
        ),
        "BW1M119 inlined mentioned only in a comment is still dead": "inlined_without_use" not in _wave_rules(
            {
                _HDR: "class Point {\npublic:\n    // BW1W120 00401000 BW1M119 inlined\n    void Helper();\n};\n",
                _CPP: "void Point::Helper() {}\nvoid Use() { /* Helper() */ }\n",
            }
        ),
        "dead BW1M119 inlined refused through Mode A lint_change": "inlined_without_use" not in _lint_wave_bans(
            {
                _HDR: "class Point {\npublic:\n    float x;\n};\n",
                _CPP: "// BW1W120 inlined BW1M119 inlined\nstatic float X(Point* p) { return p->x; }\nfloat Use(Point* p) { return p->x; }\n",
            }
        ),
    }

    # --- Valid positive controls (accepted == True means the control PASSED) ---
    old_hdr = "class Point {\npublic:\n    // BW1W120 00401000 BW1M119 null\n    void Legacy();\n};\n"
    new_hdr = old_hdr.replace("};", "    // BW1W120 00402000 BW1M119 01031900\n    void Fresh();\n};")
    controls: dict[str, bool] = {
        "standalone Mac hex address": not _single_rules(
            "// BW1W120 0083a140 BW1M119 0111ca90 (LHCombined Release)\nvoid Draw();\n", _HDR
        ),
        "a Mac address on a pointer after a type macro": not _single_rules(
            "// BW1W120 00935910 BW1M119 0111ca90\nstatic EXPORT(float) (*Hook)(int) = 0;\n", _CPP
        ),
        "used inline helper marked BW1M119 inlined": not _wave_rules(
            {
                _HDR: "class Point {\npublic:\n    float x;\n    // BW1W120 inlined BW1M119 inlined\n    inline float X() { return x; }\n};\n",
                _CPP: "float ReadX(Point* p) { return p->X(); }\n",
            }
        ),
        "used out-of-line BW1M119 inlined method": not _wave_rules(
            {
                _HDR: "class Point {\npublic:\n    // BW1W120 00401000 BW1M119 inlined\n    void SetZero();\n};\n",
                _CPP: "void Point::SetZero() {}\nvoid Reset(Point* p) { p->SetZero(); }\n",
            }
        ),
        "null under ifdef _WIN32": not _single_rules(
            "#ifdef _WIN32\n// BW1W120 00401000 BW1M119 null\ninline int WinTick() { return 1; }\n#endif\n", _HDR
        ),
        "null under ifdef VERSION_BW1W130": not _single_rules(
            "#ifdef VERSION_BW1W130\n// BW1W120 null BW1M119 null\nstatic int GloveCue;\n#endif\n", _HDR
        ),
        "null under BUILD_VERSION >= 3": not _single_rules(
            "#if BUILD_VERSION >= 3\n// BW1W130 00401000 BW1M119 null\nvoid Patch130Only();\n#endif\n", _HDR
        ),
        "null under !defined(__APPLE__)": not _single_rules(
            "#if !defined(__APPLE__)\n// BW1W120 00401000 BW1M119 null\nvoid NonApple();\n#endif\n", _HDR
        ),
        "null under else branch of ifdef __APPLE__": not _single_rules(
            "#ifdef __APPLE__\nvoid MacImpl();\n#else\n// BW1W120 00401000 BW1M119 null\nvoid WinImpl();\n#endif\n",
            _HDR,
        ),
        "null under VERSION_BW1W120 || VERSION_BW1W130": not _single_rules(
            "#if defined(VERSION_BW1W120) || defined(VERSION_BW1W130)\n"
            "// BW1W120 00404960 BW1M119 null\nvoid CheckForCompleteNewTown();\n#endif\n",
            _HDR,
        ),
        "null in Windows-only path Win32/DirectX/D3D/LHWin": all(
            not _single_rules("// BW1W120 00401000 BW1M119 null\ninline void Init() {}\n", p)
            for p in (
                "src/Win32/Main.cpp",
                "src/DirectX/Audio.h",
                "src/Black/D3DDevice.cpp",
                "src/Lionhead/LHLib/ver5.0/LHWin.h",
            )
        ),
        "purecall virtual with BW1M119 purecall": not _single_rules(
            "class Base {\n    // BW1W120 purecall BW1M119 purecall\n    virtual void Process() = 0;\n};\n", _HDR
        ),
        "purecall virtual with BW1W120 purecall BW1M119 null": not _single_rules(
            "class Base {\n    // BW1W120 purecall BW1M119 null\n    virtual void Process() = 0;\n};\n", _HDR
        ),
        "untouched pre-existing null in wave diff is not a ban": not _lint_wave_bans(
            {_HDR: new_hdr}, before={_HDR: old_hdr}
        ),
    }
    return judge_plants(faults | _certain_faults() | _data_faults(), controls | _uncertain_controls() | _data_controls())
