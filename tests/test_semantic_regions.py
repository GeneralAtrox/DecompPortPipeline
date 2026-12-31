"""Static controls for register operations, region selection and exact edge transfers."""
from ctypes import c_float
import math
import re

import pytest

from matching.semantic import emit_semantic_c, lift_sh4, semantic_plants as plants
from matching.semantic.regions import dominators, natural_loops
from matching.semantic.semantic_plants import words
from matching.semantic.sh4_hir import Block, Sh4HirFunction
from matching.semantic.sh4_ops import Value, const
from modes.mode_c.semantic_gate import check_semantic_cleanliness
from test_semantic_emitter import compile_only


@pytest.fixture(scope="module")
def emit():
    """Compile every positive control once, without linking or executing anything."""
    units = []

    def render(code, **kwargs):
        fn = lift_sh4(0x1000, code) if isinstance(code, bytes) else code
        text = emit_semantic_c(fn, f"sample{len(units)}", **kwargs)
        units.append(text)
        return text

    yield render
    compile_only("".join(units))


def graph(edges):
    cond = Value("param", ("r4",))
    blocks = {p: Block(p, edges=ds, condition=cond if len(ds) == 2 else None,
                       result=None if ds else const(p)) for p, ds in edges.items()}
    return Sh4HirFunction(next(iter(edges)), blocks, ("r4",), return_kind="int")


def merge(fn, pc, *pairs):
    value = Value("phi", tuple(pairs))
    fn.blocks[pc].values.append(value)
    return value


@pytest.mark.parametrize("op,expr", [(0xF06D, "sqrtf(value)"), (0xF07D, "(1.0f / sqrtf(value))")])
def test_float_roots(emit, op, expr):
    assert f"return {expr};" in emit(words(0xF04C, 11, op))


def test_sincos_even_pair(emit):
    text = emit(plants.SINCOS)
    assert "(float)(param & 65535) * (6.283185307179586f / 65536.0f)" in text
    assert "sinf(local1) + cosf(local1)" in text
    assert "cosf(" in emit(words(0x445A, 0xFEFD, 11, 0xF0FC))
    assert lift_sh4(0, words(0x445A, 0xF1FD, 11, 9)).unsupported_opcodes


def test_fsca_uses_only_fpul_low_half(emit):
    text = emit(words(0x445A, 0xF0FD, 11, 9))
    assert "return sinf(((float)(param & 65535) * (6.283185307179586f / 65536.0f)));" in text
    mask, tau, period = re.search(r"param & (\d+)\) \* \(([\d.]+)f / ([\d.]+)f", text).groups()
    step = c_float(c_float(float(tau)).value / float(period)).value
    angle = c_float((0x80010040 & int(mask)) * step).value
    result = c_float(math.sin(angle)).value
    assert result == pytest.approx(math.sin(64 * math.tau / 65536), abs=1e-9)


def test_pref_does_not_invent_an_input(emit):
    fn = lift_sh4(0, words(0x0483, 11, 0xE003))
    assert not fn.param_regs
    assert "return 3;" in emit(fn)


@pytest.mark.parametrize("size", range(3))
def test_auto_update(emit, size):
    typ = f"int{8 << size}_t"
    text = emit(plants.POST_LOADS[size])
    assert text.index(f"= *({typ} *)(uintptr_t)obj;") < text.index(f"obj + {1 << size}) =")
    same = emit(words(0x6043, 11, 0x6004 + size))
    assert f"= *({typ} *)(uintptr_t)obj;" in same and "+" not in same
    text = emit(plants.PRE_STORES[size])
    assert text.index(f"param - {1 << size}u") < text.index(f"*({typ} *)(uintptr_t)local1")
    assert "param2;" in text and "return local1;" in text
    same = emit(words(0x6243, 0x2224 + size, 11, 0x6023))
    assert re.search(r"\*\(int\d+_t \*\)\(uintptr_t\)local1 = (?:\(int\d+_t\))?param;", same)


def test_carry_in_and_out(emit):
    text = emit(plants.ADD_CARRY)
    assert "uint64_t local1;" in text
    assert "(uint64_t)(uint32_t)param + (uint64_t)(uint32_t)param2 + (uint64_t)1u" in text
    assert "(int32_t)local1" in text and "((local1 >> 32) != 0)" in text
    chained = emit(words(0x0008, 0x345E, 0x6043, 11, 0x305E))
    assert chained.count(">> 32") == 1 and "0u" in chained
    with pytest.raises(ValueError, match="non-ABI"):
        lift_sh4(0, words(0x6043, 11, 0x305E))


@pytest.mark.parametrize("op", [0x405C, 0x405D])
def test_dynamic_shifts(emit, op):
    text = emit(words(0x6043, 11, op))
    assert "param2 >= 0" in text and "<< (param2 & 31)" in text
    assert "0u - param2" in text and "& 31u" in text
    if op == 0x405C:
        assert "param >> 31" in text and "param >> ((" in text
    else:
        assert "(uint32_t)param >>" in text and ": 0)" in text


def test_register_save_restore(emit):
    fn = lift_sh4(0, plants.SAVE_PR)
    assert fn.param_regs == ("r4",)
    assert "return param;" in emit(fn)
    spilled = words(0x022A, 0x2F26, 0x62F6, 0x422A, 11, 0x6043)
    assert "return param;" in emit(spilled)
    across = words(0x022A, 0xA000, 9, 0x422A, 11, 0x6043)
    assert "return param;" in emit(across)


@pytest.mark.plant
@pytest.mark.parametrize("code", plants.BAD_PR)
def test_unproven_pr_rejected_during_lift(code):
    with pytest.raises(ValueError, match="procedure register"):
        lift_sh4(0x1000, code)


@pytest.mark.parametrize("code", plants.CALL_SAVED_PR)
def test_restore_entry_link_after_call(emit, code):
    assert "sub_1012();" in emit(code)


def test_pr_across_predecessors(emit):
    # Both paths reach the same RTS with the original link, one via a restore.
    code = words(0x082A, 0x2448, 0x8902, 0xB006, 9, 0x482A, 11, 9)
    assert "sub_1016(param);" in emit(lift_sh4(0x1000, code, return_kind="void"))


@pytest.mark.plant
def test_inner_postdominator_cannot_cross_outer_stop(emit):
    adj = {0: (10, 20), 10: (40, 30), 20: (40, 60), 30: (50,), 40: (50,), 50: (), 60: ()}
    text = emit(graph(adj))
    assert "goto" not in text and "return 50;" in text and "return 60;" in text


@pytest.mark.plant
@pytest.mark.parametrize("code", [
    words(0x022A, 11, 0x2422), words(0x042A, 0xB010, 9, 11, 9), words(0x022A, 11, 0x6023),
    words(0x442A, 11, 9), words(0x022A, 0xB010, 9, 0x422A, 11, 9),
    words(0x0423, 9), words(0x6043, 11, 0x6F06), words(11, 0x60F4), words(11, 0x2F45),
    words(0x7FFC, 0x2F42, 0xF0F9, 11, 9),
])
def test_unsafe_transfers_refused(code):
    with pytest.raises(ValueError):
        emit_semantic_c(lift_sh4(0, code))


def test_early_return_and_nested_diamond(emit):
    text = emit(plants.FLAG_DELAY)
    assert "} else" not in text and "return 1;\n    }\n    return 0;" in text
    fn = graph({0: (10, 20), 10: (30, 40), 20: (50,), 30: (), 40: (50,), 50: ()})
    fn.blocks[50].result = merge(fn, 50, (20, const(7)), (40, const(8)))
    text = emit(fn)
    assert text.count("if (") == 2 and "goto" not in text
    assert "return 30;" in text and text.count("return local1;") == 1
    assert "local1 = 7;" in text and "local1 = 8;" in text
    assert check_semantic_cleanliness(text).passed


def test_natural_loop_multiple_exits(emit):
    text = emit(plants.MULTI_EXIT)
    assert text.count("while (") == 1 and "goto" not in text
    assert text.index("break;") < text.index("return -1;") < text.index("continue;") < text.index("return local")
    assert check_semantic_cleanliness(text).passed


def test_distinct_secondary_exit_and_shared_tail(emit):
    fn = graph({0: (10,), 10: (20, 40), 20: (30, 50), 30: (10,), 40: (60,), 50: (60,), 60: ()})
    fn.blocks[60].result = merge(fn, 60, (40, const(4)), (50, const(5)))
    text = emit(fn)
    assert "break;" in text and "goto L_32;" in text
    assert text.count("local1 = 4;") == text.count("local1 = 5;") == 1
    assert text.count("return local1;") == 1
    assert text.index("L_32:") < text.index("local1 = 5;") < text.index("goto L_3C;")


def test_addresses_do_not_define_dominance(emit):
    fn = graph({100: (80, 10), 80: (10,), 10: ()})
    dom, preds = dominators(fn.blocks, fn.va)
    assert dom == {100: {100}, 80: {100, 80}, 10: {100, 10}}
    assert natural_loops(dom, preds) == {}
    fn.blocks[10].result = merge(fn, 10, (80, const(4)), (100, const(5)))
    text = emit(fn)
    assert "while" not in text and "goto" not in text and text.count("return ") == 1
    loop = graph({100: (80, 10), 80: (100,), 10: ()})
    assert natural_loops(*dominators(loop.blocks, loop.va)) == {100: {100, 80}}
    assert "while (1)" in emit(loop)


def test_irreducible_edges_copy_before_transfer(emit):
    fn = graph({0: (10, 20), 10: (20, 30), 20: (10, 40), 30: (), 40: ()})
    first = merge(fn, 10, (0, const(1)), (20, const(2)))
    second = merge(fn, 20, (0, const(3)), (10, const(4)))
    fn.blocks[30].result, fn.blocks[40].result = first, second
    text = emit(fn)
    assert "while" not in text
    for i in range(1, 5):
        assert text.count(f"local{1 if i <= 2 else 2} = {i};") == 1
    assert re.search(r"local2 = 4;\s+goto L_14;", text)
    assert text.count("L_14:") == text.count("return local1;") == text.count("return local2;") == 1


def test_loop_parallel_swap(emit):
    fn = graph({0: (1,), 1: (2, 3), 2: (1,), 3: ()})
    first, second = merge(fn, 1), merge(fn, 1)
    first.args = ((0, fn.blocks[1].condition), (2, second))
    second.args = ((0, const(2)), (2, first))
    fn.blocks[1].condition, fn.blocks[3].result = first, second
    text = emit(fn)
    assert re.search(r"edge(\d+)_local1 = local2;\s+int32_t edge\1_local2 = local1;", text)
    assert text.index("local2 = edge") < text.index("continue;")


@pytest.mark.parametrize("code", [
    plants.LOOP, plants.FLAG_DELAY, plants.MULTI_EXIT, plants.RETURN_DELAY,
    *(words(0x6043, 11, op) for op in (0x305C, 0x3058, 0x2059, 0x205A, 0x205B)),
    words(0x0457, 11, 0x001A), words(0x3457, 11, 0x0029),
    *(words(0x6043, 0x305C, op, 11, 0x0029) for op in (0x3060, 0x3067, 0x3066, 0x3062)),
])
def test_clean_arithmetic(emit, code):
    text = emit(code)
    report = check_semantic_cleanliness(text)
    assert report.cast_ratio <= 0.25 and report.passed, text


def test_named_prototypes_and_pointer_arguments(emit):
    text = emit(plants.CALL_DELAY, callee_names={0x8C001234: "adjust"})
    assert text.count("extern int32_t adjust(int32_t);") == 1 and "= adjust(5);" in text
    text = emit(plants.CALL_FLOAT, callee_names={0x1024: "measure"})
    assert "extern float measure(void);" in text
    text = emit(words(0xB010, 0x2442, 11, 9), callee_names={0x1024: "consume"})
    assert "extern int32_t consume(int32_t);" in text and "consume((int32_t)(uintptr_t)obj)" in text


@pytest.mark.plant
@pytest.mark.parametrize("slot,signature", [
    (0xE405, ()), (0xE405, ("int", "int")), (0xE405, ("float",)), (0xF49D, ("int",)),
])
def test_callee_signature_must_match_arity_and_bank(slot, signature):
    fn = lift_sh4(0x1000, words(0xB010, slot, 11, 9))
    with pytest.raises(ValueError, match="call signature"):
        emit_semantic_c(fn, callee_sigs={0x1024: signature})


@pytest.mark.plant
@pytest.mark.parametrize("arity", [0, (0, 1)])
def test_recursive_signature_must_match_definition(arity):
    code = words(0x2448, 0x8901, 0xBFFC, 0xF49D, 11, 9)
    fn = lift_sh4(0x1000, code, callee_arities={0x1000: arity}, return_kind="void")
    with pytest.raises(ValueError, match="call signature"):
        emit_semantic_c(fn)


def test_sparse_float_prefix(emit):
    fn = lift_sh4(0x1000, words(11, 0xF05C))
    assert fn.param_regs == ("fr4", "fr5")
    text = emit(fn)
    assert "(void)value;" in text and "return value2;" in text


def test_typed_pointer_results(emit):
    assert "return (int32_t *)(uintptr_t)(uint32_t)param;" in emit(plants.RETURN_NOP, return_type="int32_t *")
    assert "return (int32_t *)obj;" in emit(words(0x2452, 11, 0x6043), return_type="int32_t *")


@pytest.mark.parametrize("op", [0x406C, 0x406D])
def test_unsigned_shift_source(emit, op):
    text = emit(words(0x6043, 0x305C, 11, op))
    assert "(uint32_t)(int32_t)" not in text and "local1 <<" in text


def test_tail_jmp_restores_pr_in_delay_slot(emit):
    # sts.l pr,@-r15; bsr 0x1020; nop; mov.l pool,r1; jmp @r1; lds.l @r15+,pr
    code = words(0x4F22, 0xB00D, 9, 0xD101, 0x412B, 0x4F26, 0x1234, 0x8C00)
    text = emit(lift_sh4(0x1000, code))
    assert "sub_1020();" in text and "sub_8C001234();" in text


def test_non_tail_call_propagates_float_and_void_callee_returns(emit):
    # sts.l pr,@-r15; bsr 0x100C; nop; lds.l @r15+,pr; rts; nop
    code = words(0x4F22, 0xB003, 9, 0x4F26, 11, 9)
    fn_f = lift_sh4(0x1000, code, callee_returns={0x100C: "float"})
    assert fn_f.return_kind == "float"
    text_f = emit(fn_f, callee_names={0x100C: "ret_float"})
    assert "extern float ret_float(void);" in text_f and re.search(r"float sample\d+\(void\)", text_f)
    fn_v = lift_sh4(0x1000, code, callee_returns={0x100C: "void"})
    assert fn_v.return_kind == "void"
    text_v = emit(fn_v, callee_names={0x100C: "ret_void"})
    assert "extern void ret_void(void);" in text_v and re.search(r"void sample\d+\(void\)", text_v)
    assert "ret_void();" in text_v and "= ret_void" not in text_v
    # Reading r0 after a known-float or known-void call fails closed, even if r0 was set before.
    bad_read = words(0x4F22, 0xE005, 0xB004, 9, 0x7001, 0x4F26, 11, 9)
    for kind in ("float", "void"):
        with pytest.raises(ValueError, match="caller-saved register read after call: r0"):
            lift_sh4(0x1000, bad_read, callee_returns={0x1010: kind})
