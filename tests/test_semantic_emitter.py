"""Static SH-4 and Zword controls. Only compilers run, never the resulting code."""
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

import pytest

from matching.semantic import emit_semantic_c, lift_sh4, recover_magic_div, simplify_semantic_c
from matching.semantic import semantic_plants as plants
from matching.semantic.emitter import FieldInfo
from matching.semantic.semantic_plants import words
from modes.mode_c.semantic_gate import check_semantic_cleanliness


@pytest.mark.parametrize("case", plants.MAGIC)
def test_exact_magic(case):
    d, signed, m, s, add = case
    assert recover_magic_div(m, s, signed=signed, add_x=add) == d


@pytest.mark.plant
@pytest.mark.parametrize("case", plants.MAGIC)
def test_multiplier_fault(case):
    _, signed, m, s, add = case
    assert recover_magic_div(m+1, s, signed=signed, add_x=add) is None


@pytest.mark.plant
@pytest.mark.parametrize("signed,m,s,add", [
    (True, 0x66666667, 0, False), (False, 0xCCCCCCCD, 1, False),
    (True, 0x92492493, 1, True), (False, 0x24924925, 1, True),
])
def test_shift_fault(signed, m, s, add):
    assert recover_magic_div(m, s, signed=signed, add_x=add) is None


def test_small_domain_exhaustive():
    # Independent oracle including every negative operand and last partial period.
    for signed in (True, False):
        xs = range(-32, 32) if signed else range(64)
        for add in (True, False):
            for s in range(6):
                for word in range(64):
                    d = recover_magic_div(word, s, 6, signed, add)
                    if d is None:
                        continue
                    m = word-64 if signed and word >= 32 else word
                    for x in xs:
                        hi = x*m >> 6
                        if add:
                            hi += x if signed else (x-hi)//2
                        assert (hi >> s) + (x < 0) == int(x/d)


@pytest.mark.parametrize("src,expected", [
    ("(int)((((int64_t)x * 0x55555556LL) >> 32) - (x >> 31))", "x / 3"),
    ("((uint64_t)x * 0xCCCCCCCDULL) >> 34", "x / 5"),
    ("((uint64_t)x * 0xCCCCCCCDULL) >> 35", "x / 10"),
    ("(int)(((((int64_t)x * -1840700269LL) >> 32) + x >> 2) - (x >> 31))", "x / 7"),
    ("((((uint64_t)x * 0x24924925ULL) >> 32) + ((x - (((uint64_t)x * 0x24924925ULL) >> 32)) >> 1)) >> 2", "x / 7"),
    ("x - (int)((((int64_t)x * 0x55555556LL) >> 32) - (x >> 31)) * 3", "x % 3"),
    ("(int)(int)x", "(int)x"), ("(float)(float)x", "(float)x"),
    ("!!cond", "cond != 0"), ("(x & 0xF0) >> 4", "(x >> 4) & 15"),
    ("x + 0", "x"), ("x * 1", "x"),
    ("*(int*)(base + 0x14)", "base->field_0x14"),
    ("*(float*)((char*)base + 20)", "base->field_0x14"),
])
def test_source_idioms(src, expected):
    assert expected in simplify_semantic_c(src, {("base", 20): "field_0x14"})


@pytest.mark.plant
@pytest.mark.parametrize("src", [
    "((uint64_t)x * 0xCCCCCCCEULL) >> 34",
    "(int)((((int64_t)x * 0x55555556LL) >> 32) - (y >> 31))",
    "(int)((((int64_t)x * 0x55555556LL) >> 32) + (x >> 31))",
    "x + 0 * f()", "float x; return x + 0;", "!!x++", "!!p->f",
    "/* x + 0 */ puts(\"arg1 + 0\");", "int value1 = v1;", "p->v1 = 1;",
    "*(int*)((char*)other + 20)", "x - (x / 5) * 3",
    "uint64_t x; return ((uint64_t)x * 0xCCCCCCCDULL) >> 35;",
    "unsigned x; return (int)((((int64_t)x*0x55555556LL)>>32)-(x>>31));",
    "volatile int x; return (int)((((int64_t)x*0x55555556LL)>>32)-(x>>31));",
])
def test_unproven_rewrites_stay(src):
    assert simplify_semantic_c(src, {("base", 20): "field_0x14"}) == src


def lift(code, **kw):
    fn = lift_sh4(0x1000, code, **kw)
    assert not fn.unsupported_opcodes
    return fn


@pytest.mark.plant
def test_rts_slot_and_dead_frame():
    saved = words(0x4F22, 0x2F86, 0x7FF8, 0x6843, 0x6083, 0x7F08, 0x68F6, 0x4F26, 0x000B, 0x7001)
    before = emit_semantic_c(lift(plants.RETURN_NOP))
    after = emit_semantic_c(lift(plants.RETURN_DELAY))
    assert before != after and "+ (uint32_t)1" in after
    assert emit_semantic_c(lift(saved)) == after


def test_spill_and_mixed_result_registers():
    spill = words(0x7FFC, 0x2F42, 0x60F2, 0x000B, 0x7F04)
    assert emit_semantic_c(lift(spill)) == emit_semantic_c(lift(plants.RETURN_NOP))
    convert = words(0xF04C, 0xF03D, 0x000B, 0x005A)
    fn = lift(convert)
    assert fn.return_kind == "int" and "INT32_MAX" in emit_semantic_c(fn)
    store = lift(words(0xE010, 0x000B, 0xF447))
    assert store.return_kind == "void" and store.field_accesses == {("r4", 16)}


@pytest.mark.plant
@pytest.mark.parametrize("code,call", [(plants.CALL_DELAY, "target(5)"), (plants.CALL_OVERWRITE, "target()"),
                                       (plants.JUMP_OVERWRITE, "target()")])
def test_transfer_capture(code, call):
    fn = lift(code)
    assert fn.callees == {0x8C001234}
    assert call in emit_semantic_c(fn, callee_names={0x8C001234: "target"})


def test_conditional_slot_and_bra():
    text = emit_semantic_c(lift(plants.FLAG_DELAY))
    assert "if ((param > 0))" in text and text.index("return 1;") < text.index("return 0;")
    code = words(0xA001, 0xE005, 0xFFFF, 0x000B, 0x0009)
    assert "return 5;" in emit_semantic_c(lift(code))
    assert "sub_1008(5)" in emit_semantic_c(lift(words(0xB002, 0xE405, 0x000B, 9)))
    internal = words(0xD101, 0x412B, 0xE101, 0xFFFF, 0x100C, 0, 0x000B, 0x6013)
    assert "return 1;" in emit_semantic_c(lift(internal))


@pytest.mark.plant
@pytest.mark.parametrize("code,expected", [(plants.UNSIGNED_DIV, "/ 5u"), (plants.SIGNED_DIV, "/ 3")])
def test_direct_high_multiply(code, expected):
    assert expected in emit_semantic_c(lift(code))
    broken = code[:-4] + (int.from_bytes(code[-4:], "little")+1).to_bytes(4, "little")
    bad = emit_semantic_c(lift(broken))
    assert expected not in bad and ">> 32" in bad


def test_ordered_memory_snapshots_and_global_names():
    # Load the old word, overwrite it in the slot, return the original.
    fn = lift(words(0x5044, 0x000B, 0x1454))
    src = emit_semantic_c(fn, field_map={("r4", 16): "old"})
    assert src.index("= obj->old;") < src.index("obj->old =") < src.index("return local1;")
    fn = lift(words(0xD101, 0x000B, 0x6012, 9, 0x1234, 0x8C00))
    assert "= counter;" in emit_semantic_c(fn, global_names={0x8C001234: "counter"})


@pytest.mark.parametrize("op,check", [
    (0x3000, "=="), (0x3002, ">="), (0x3003, ">="), (0x3006, ">"), (0x3007, ">"),
    (0x200C, "||"), (0x2008, "&"), (0xF004, "=="), (0xF005, ">"),
])
def test_t_bit_comparisons(op, check):
    fn = lift(words(op | 0x0450, 0x000B, 0x0029))
    assert check in emit_semantic_c(fn)


def arith_cases():
    for op in (0x305C, 0x3058, 0x2059, 0x205A, 0x205B, 0x6057, 0x6058, 0x6059, 0x605B,
               0x605C, 0x605D, 0x605E, 0x605F, 0x4000, 0x4001, 0x4008, 0x4009, 0x4018,
               0x4019, 0x4020, 0x4021, 0x4028, 0x4029):
        yield words(0x6043, 0x000B, op)
    for op in (0xF050, 0xF051, 0xF052, 0xF053, 0xF04D, 0xF05D, 0xF08D, 0xF09D):
        yield words(0xF04C, 0x000B, op)
    yield words(0x0457, 0x000B, 0x001A)
    yield words(0x445A, 0x000B, 0xF02D)
    yield words(0xF43D, 0x000B, 0x005A)
    yield words(0x445A, 0x000B, 0xF00D)
    yield words(0xF41D, 0x000B, 0x005A)
    for load, store in [(0x6040, 0x2450), (0x6041, 0x2451), (0x6042, 0x2452),
                        (0x8444, 0x8044), (0x8544, 0x8144), (0xF048, 0xF45A)]:
        yield words(load, 0x000B, store)


def test_msvc_operations():
    cases = [*arith_cases(), plants.SIGNED_DIV, plants.UNSIGNED_DIV]
    sources = [clean(emit_semantic_c(lift(code), f"operation{i}")) for i, code in enumerate(cases)]
    compile_only("".join(sources))


@pytest.mark.parametrize("va", [0x1000, 0x1002])
def test_literal_pool(va):
    code = words(0xD001, 0x000B, 9)
    data = words(0xFFFF, 0x1234)
    calls = []

    def read(addr, size):
        calls.append((addr, size))
        return data

    fn = lift_sh4(va, code, read)
    assert calls == [(0x1008, 4)]
    assert fn.pool_words == {0x1008, 0x100A}
    assert f"return {0x1234FFFF};" in emit_semantic_c(fn)
    inline = code.ljust(0x1008-va, b"\xff") + data
    assert emit_semantic_c(lift_sh4(va, inline)) == emit_semantic_c(fn)
    assert "return -4;" in emit_semantic_c(lift_sh4(va, words(0x9001, 0x000B, 9, 0xFFFC)))


@pytest.mark.plant
@pytest.mark.parametrize("code", [plants.UNKNOWN, words(0x000B, 0xFFFF), words(0x000B),
                                   words(0xD010, 0x000B, 9), words(0x9000, 9, 0x000B, 9)])
def test_unsupported_blocks_emission(code):
    fn = lift_sh4(0, code)
    assert fn.unsupported_opcodes
    if code == plants.UNKNOWN:
        assert (0, 0xFFFF) in fn.unsupported_opcodes
    with pytest.raises(ValueError):
        emit_semantic_c(fn)


META = dict(field_map={("r4", 16): "field_0x10"}, param_types={"r4": "Obj *"})
HEADER = "typedef struct Obj { int pad[4]; float field_0x10; } Obj;\n"


def clean(text):
    assert not re.search(r"\b(?:f?r\d+|[er]ax|rd32|wr32|arg\d+|v\d+)\b", text)
    return text


def zword():
    return emit_semantic_c(plants.ZWORD, field_map={("arg1", 16): "field_0x10"},
                           param_types={"arg1": "Obj *"})


def test_zword_fields_and_division():
    text = zword()
    assert "raw register eax" in check_semantic_cleanliness(text).violations
    assert "Obj * obj" in text and "obj->field_0x10" in text and "x / 3" in text
    assert "0x55555556" not in text


@pytest.mark.parametrize("reg", ["rcx", "ecx", "r3", "a0", "x0"])
def test_zword_register_families(reg):
    src = f"uint32_t sub_10(uint64_t {reg}) {{ return sub_20(rd32({reg} + 16)) + g_3000; }}"
    text = clean(emit_semantic_c(src, field_map={(reg, 16): "count"},
                                 callee_names={32: "adjust"}, global_names={0x3000: "bias"}))
    assert "adjust(obj->count) + bias" in text and reg not in text


def test_float_structure_and_loop():
    add = lift(plants.FLOAT_ADD)
    assert add.field_accesses == {("r4", 16)}
    assert add.param_regs == ("r4", "fr4") and add.return_kind == "float"
    assert "obj->field_0x10" in clean(emit_semantic_c(add, **META))
    store = clean(emit_semantic_c(lift(plants.FLOAT_STORE), **META))
    assert "if (" in store and "obj->field_0x10 =" in store
    assert "while (" in clean(emit_semantic_c(lift(plants.LOOP)))


def compile_only(source):
    """Compile all candidates in one disposable translation unit. Do not link."""
    command = "cl.exe /nologo /std:c11 /TC /W4 /WX /c candidate.c"
    if not shutil.which("cl.exe"):
        vcvars = next(Path("C:/Program Files/Microsoft Visual Studio").glob("*/*/VC/Auxiliary/Build/vcvars64.bat"), None)
        if not vcvars:
            pytest.skip("MSVC unavailable")
        command = f'call "{vcvars}" && {command}'
    with TemporaryDirectory() as folder:
        Path(folder, "candidate.c").write_text(source, encoding="utf-8")
        result = subprocess.run(command, shell=True, cwd=folder, capture_output=True, text=True,
                                env=dict(os.environ, TMP=folder, TEMP=folder), timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr + source


def test_msvc_synthetic():
    cases = [plants.FLOAT_STORE, plants.FLOAT_ADD, plants.LOOP, plants.FLAG_DELAY, plants.CALL_DELAY]
    sources = [clean(emit_semantic_c(lift(c), f"sample{i}", **(META if i < 2 else {}))) for i, c in enumerate(cases)]
    src = "uint32_t access_word(uint64_t r4, uint32_t r5){wr32(r4+0x10, r5); return rd32(r4+0x10);}"
    sources.append(clean(emit_semantic_c(src, field_map={("r4", 16): "word"})))
    sources.append(emit_semantic_c(plants.ZWORD, "inferred", field_map={("arg1", 16): "data"}))
    compile_only(HEADER + zword() + "".join(sources))


def test_msvc_real_shc():
    from compilers.sh2 import drivers
    from core.stamp import short_temp_dir
    from core.wave.project import compile_flags
    from formats import load_object
    from matching.multi_ver import CompileJob, Toolchain, run_compiler

    cc, reason = drivers.find_compiler("shc_5.1_r04")
    if not cc:
        pytest.skip(reason)
    job = CompileJob(Toolchain(cc.files), compile_flags(cc.dreamcast_flags(), "shc"), "", None)
    sources = {}
    for name, source in plants.SHC_CASES.items():
        with short_temp_dir("semantic") as folder:
            obj = load_object(run_compiler(job, (source+"\n").encode(), folder)).slice_symbol("foo")
            fn = lift(obj.raw_bytes)
        sources[name] = clean(emit_semantic_c(fn, name, **(META if fn.field_accesses else {})))
    assert "obj->field_0x10" in sources["offset"]
    assert "if (" in sources["positive"] and "while (" in sources["accumulate"]
    compile_only(HEADER + "".join(sources.values()))


@pytest.mark.plant
def test_call_prefixes_and_exact_arity():
    for code in (plants.CALL_SECOND, plants.CALL_PREDECESSOR):
        fn = lift(code)
        assert fn.param_regs == ("r4",) and "(param, 2)" in emit_semantic_c(fn)
    floating = lift(words(0xB010, 0xF59D, 11, 9))
    assert floating.param_regs == ("fr4",) and "(value, 1.0f)" in emit_semantic_c(floating)
    exact = lift(plants.CALL_SECOND, callee_arities={0x1024: (1, 1)})
    assert "sub_1024(param, value)" in emit_semantic_c(exact)
    assert "sub_1024()" in emit_semantic_c(lift(plants.CALL_SECOND, callee_arities={0x1024: 0}))


@pytest.mark.plant
def test_call_kills_volatiles_and_selects_one_return_bank():
    text = emit_semantic_c(lift(plants.CALL_TWICE))
    assert "sub_1026(5, 2);" in text and "sub_102E(1);" in text
    with pytest.raises(ValueError, match="caller-saved"):
        lift(words(0xB010, 0xE502, 11, 0x6053))
    with pytest.raises(ValueError, match="ambiguous"):
        lift(words(0xB010, 9, 0x6103, 0xF19D, 11, 0xF010))
    fn = lift(plants.CALL_FLOAT)
    text = emit_semantic_c(fn)
    assert not fn.param_regs and "extern float sub_1024(void);" in text
    assert "local1 = sub_1024();" in text and "return (local1 + 1.0f);" in text
    compile_only(text)


@pytest.mark.plant
@pytest.mark.parametrize("before,after", [
    (0xE101, 0x6013), (0xE701, 0x6073), (0xFB9D, 0xF0BC), (0x0018, 0x0029),
    (0x345D, 0x000A), (0x345D, 0x001A), (0x445A, 0x005A),
])
def test_call_clobbers_survive_block_boundaries(before, after):
    with pytest.raises(ValueError, match="caller-saved"):
        lift(words(0xB010, before, 0xA000, 9, 11, after))


@pytest.mark.plant
@pytest.mark.parametrize("code", [
    plants.MIXED_SPILL, words(0x2F46, 0x60F0, 11, 0x7F04), words(0x2F46, 0x60F1, 11, 0x7F04),
    words(0x3F38, 11, 9), words(0x64F3, 0xB010, 0x7404, 11, 9), words(11, 0x24F2),
    words(11, 0x0029), words(11, 0x000A), words(11, 0x001A), words(11, 0x005A),
    words(0x7FFC, 0x60F2, 11, 0x7F04), words(0x4F22, 11, 0x60F6),
])
def test_unmodelled_frame_and_hardware_inputs_refused(code):
    with pytest.raises(ValueError):
        emit_semantic_c(lift_sh4(0x1000, code))


@pytest.mark.plant
def test_stack_adjustments_do_not_alias_saved_word():
    assert emit_semantic_c(lift(plants.SAVE_SUB)) == emit_semantic_c(lift(plants.RETURN_NOP))
    assert "return value;" in emit_semantic_c(lift(words(0xFF4B, 11, 0xF0F9)))


@pytest.mark.plant
def test_precedence_and_declaration_proof():
    for bad in (
        *(f"(x & 3) & 1 {op} y" for op in ("==", "!=", "<", ">", "<=", ">=", "+", "<<")),
        "int64_t f(int x, int64_t y) { return y - (((int64_t)x * 0x55555556LL) >> 32) - (x >> 31); }",
        "int64_t f(int x, int64_t y) { return y * (((int64_t)x * 0x55555556LL) >> 32) - (x >> 31); }",
        "int f(int x, int y) { return y == (x & 3) & (1); }", "int f(int x) { return !(x & 3) & (1); }",
        "int f(int x) { return (uint8_t)(x & 0x300) >> (8); }",
    ):
        assert simplify_semantic_c(bad) == bad
    assert simplify_semantic_c("(x & 3) & 1 && y") == "(x & 1) && y" and simplify_semantic_c("a && (x & 3) & 1") == "a && (x & 1)"
    assert "x / 3" in simplify_semantic_c("int64_t f(int x, int64_t y) { return y - ((((int64_t)x * 0x55555556LL) >> 32) - (x >> 31)); }")
    magic = "((uint64_t)x * 0xCCCCCCCDULL) >> 35"
    for typ in ("uint64_t", "WideAlias", "int32_t", "uint32_t"):
        assert ("x / 10" in simplify_semantic_c(f"int f(int y) {{ {typ} a = 0, x = y; return {magic}; }}")) == (typ == "uint32_t")
    assert "x / 10" not in simplify_semantic_c(f"int f(void) {{ return {magic}; }}") and "x / 10" in simplify_semantic_c("int f(Wide x) { return " + magic.replace("x *", "(uint32_t)x *") + "; }")


@pytest.mark.plant
@pytest.mark.parametrize("field", [("word", "bytes"), ("word", "float"), FieldInfo("word", "int", True)])
def test_typed_memory_never_decays_or_converts(field):
    fields = {("r4", 8): field}
    fn = lift(words(0x5042, 11, 0x1452))
    src = "int read(int r4) { wr32(r4 + 8, 1); return *(int32_t *)(r4 + 8); }"
    for hir in (fn, src):
        text = emit_semantic_c(hir, field_map=fields, param_types={"r4": "Obj *"})
        assert "->word" not in text and text.count("(uintptr_t)obj + 8") == 2
    interior = simplify_semantic_c("*(int16_t *)(r4 + 10)", fields)
    assert interior == "*(int16_t *)((uintptr_t)r4 + 10)"


@pytest.mark.plant
def test_zword_body_registers_are_visible_to_lint():
    src = "int sum(int r8) { return r8 + rcx + eax; }"
    text = emit_semantic_c(src)
    assert "param + rcx + eax" in text
    assert {"raw register rcx", "raw register eax"} <= set(check_semantic_cleanliness(text).violations)


@pytest.mark.plant
def test_pointer_integer_contexts_msvc():
    sources = [emit_semantic_c(lift(code), f"pointer{i}") for i, code in enumerate(plants.POINTER_OPS)]
    assert all("(uintptr_t)obj" in text.split("return ")[1] for text in sources)
    compile_only("".join(sources))
