"""Mode C store coverage, structural faults, strict compilation and quarantine."""
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from core.broker_zword import ZWORD_DEFAULT
from modes.mode_c.cli import Backend32, Decoder, linked_object
from modes.mode_c.oracle import OracleReport, judge, judge_mode_c
from modes.mode_c.plants_mode_c import find_visual_cpp
from modes.mode_c.semantic_gate import (
    SemanticPolicy,
    check_semantic_cleanliness as lint,
    msvc_strict_compiler,
    verify_semantic_candidate as verify,
)
from modes.mode_c.semantic_plants import CLEAN_C, CLEAN_CPP, STORES, StoreBackend, run_semantic_plants
from modes.mode_c.vectors import Parameter, Trace, Vector, difference
from modes.mode_c.x86 import Contract
from modes.mode_c.x86_box64 import INTERP_DEFAULT
from modes.mode_c.zword import visual_cpp


@pytest.mark.plant
def test_semantic_plants():
    report = run_semantic_plants()
    assert report.passed and report.planted >= 16 and report.controls >= 3, report


@pytest.mark.plant
def test_uncovered_store_cannot_be_offset_by_foreign_addresses_or_candidate():
    class Missing(StoreBackend):
        def reference(self, vectors, fill):
            return [replace(t, stores_hit=t.stores_hit | {0xDEAD}) for t in super().reference(vectors, fill)]

        def candidate(self, source, vectors, fill):
            pytest.fail("Coverage must be established before the candidate runs")

    backend = Missing(STORES - {0x1020})
    report = judge(backend, CLEAN_C)
    assert not report.accepted and report.reasons == ("store coverage 2/3 < 100%",)
    assert report.agent_view()["stores"] == [2, 3]
    assert report.blocks_hit == report.blocks_total == 3 and not report.mutants
    verdict = verify(CLEAN_C, backend)
    assert not verdict.accepted and verdict.oracle == report


def test_union_includes_both_fills_and_hidden_vectors():
    class Split(StoreBackend):
        def reference(self, vectors, fill):
            return [
                replace(t, stores_hit=frozenset({0x1004 if fill == "zero" else
                                                0x1010 if v.group == "dev" else 0x1020}))
                for t, v in zip(super().reference(vectors, fill), vectors)
            ]

    report = judge(Split(), CLEAN_C)
    assert report.accepted and report.agent_view()["stores"] == [3, 3]
    assert report.mutants and all(how == "killed" for _, how in report.mutants)
    assert difference(Trace(stores_hit=STORES), Trace()) is None


def test_legacy_positional_constructors_and_absent_or_empty_store_contract():
    assert Trace(None, {}, (), (), frozenset(), "fault").stores_hit == frozenset()
    assert OracleReport(True, (), (), 1, 1, ()).stores_total == 0
    for stores in (None, frozenset):
        backend = StoreBackend(frozenset())
        backend.stores = stores
        report = judge_mode_c(backend, CLEAN_C)
        assert report.accepted and (report.stores_hit, report.stores_total) == (0, 0)
        assert report.agent_view() == {"accepted": True, "blocks": [3, 3], "dev_failing": []}
        verdict = verify(CLEAN_C, backend)
        assert verdict.accepted == callable(stores)
        if stores is None:
            assert "store-site coverage" in verdict.reasons[0] and verdict.oracle is None


@pytest.mark.plant
def test_missing_store_method_cannot_admit_candidate():
    class NoSites:
        fills = ("zero", "junk")

    verdict = verify(CLEAN_C, NoSites())
    assert not verdict.accepted and "stores()" in verdict.reasons[0] and verdict.oracle is None


@pytest.mark.plant
@pytest.mark.parametrize("names", [
    "r0 r4 r29 r30 r31 fr0 fr15 dr0 dr14 f0 f31",
    "eax ebx ecx edx esi edi ebp esp rax rbx rcx rdx rsi rdi rbp rsp r8 r15 xmm0 xmm15",
    "a0 a3 v0 v1 t0 t9 s0 s7 d0 d7 a4 a7 EAX XMM12",
    "r8d r9w r10b r11d R12W R13B r14d R15B xmm16 xmm31 ymm0 YMM31 zmm20 ZMM31 mach macl fpul FPSCR",
    "r.sr r.d[3] r.a[x] ctx->r4 ctx->r[0] r->eax regs->s0 regs->a[7]",
])
def test_raw_registers(names):
    for name in names.split():
        report = lint(f"return {name};")
        assert not report.passed and "register" in report.violations[0], name


@pytest.mark.plant
@pytest.mark.parametrize(("category", "names"), [
    ("bus helper", "rd8 rd16 rd32 rd64 wr8 wr16 wr32 wr64 read8 read16 read32 read64"),
    ("bus helper", "write8 write16 write32 write64 host.readWord host.write_u32 host.tick"),
    ("bus helper", "tc_call prefetch service_interrupt mem_r32 mem_w32"),
    ("opaque", "__opaque __unknown_continuation CONCAT22 SUB84 ZEXT4 SEXT8 in_EAX"),
    ("opaque", "undefined undefined1 undefined2 undefined4 undefined8 unaff_EDI extraout_foo in_stack_08"),
    ("opaque", "in_RAX in_AX in_ESI in_BP in_R15D in_XMM31 in_YMM8 in_ZMM0 in_FOO_4"),
    ("placeholder", "sub_401000 FUN_A0ff DAT_AB iVar1 uVar11 local_1cc param_8"),
    ("placeholder", "bVar2 fVar3 cVar4 zVar0 LAB_10AF PTR_ABCD loc_1000 unk_4000 dword_A000"),
    ("placeholder", "qword_401000 word_FFFF byte_1234 off_F00D g_abcd"),
])
def test_exact_forbidden_tokens(category, names):
    for name in names.split():
        report = lint(f"{name}(x);")
        assert not report.passed and category in report.violations[0], name


def test_normal_names_and_ordinary_members():
    source = """
        int read(int size, int state, int data, int s32, int r_pos, int x0) {
            int count = entity->r4 + p->r + obj . eax + data + state + size;
            return count + x0 + s32 + r_pos + ctx->read + entity->d0;
        }
    """
    assert lint(source).passed
    assert lint("r32 + fr16 + dr15 + f32 + xmm32 + a8 + v2 + t10 + s8 + d8;").passed
    assert lint("in_range + g_bad + loc_abc + r16d + ymm32 + zmm32;").passed
    assert lint("read32bits(); write(); get_param_2(); sub_dead_end(); int iVar1x;").passed
    assert not lint("ctx /* member */ -> r2; host . tick(4); regs -> eax;").passed


def test_quoted_text_comments_and_splices():
    source = r'''
        /* r4; " */ const char *s = "wr32(\"eax\"); // __opaque";
        auto x = u8R"tag(" // iVar3 goto target; (int)x; )tag";
        char c = '\''; // tc_call \
        r.sr = 0;
        return count;
    '''
    report = lint(source)
    assert report.passed and (report.cast_count, report.goto_count, report.statement_count) == (0, 0, 4)
    assert lint("int read/**/ = 1; // eax\\\r\n host.tick(9);\nreturn read;").passed
    for fragment in ("int e\\\nax;", "w\\\r\nr32(p, x);", "__opa\\\nque();", "go\\\nto x;", "iVa\\\nr1;"):
        assert not lint('const char *s = "//"; /* closed */ ' + fragment).passed


def test_cast_count_and_grouping():
    report = lint("""
        typedef int value;
        x = (int)(unsigned long)y;
        y = (const struct Entity * const *)p;
        z = (value)(x + y);
        a = (uint32_t)-n;
        b = (type*)x;
        c = static_cast<unsigned>(x) + dynamic_cast<Foo *>(p)->size;
        d = reinterpret_cast<void*>(const_cast<char *>(p));
    """)
    assert (report.cast_count, report.statement_count, report.cast_ratio) == (10, 8, 1.25)
    clean = lint("""
        if (x) count = (x) + (y);
        while (state) count += read(data) * sizeof(int);
        switch (x) { case 1: return (x * y) + (z & mask); }
        return (p->r);
    """)
    assert clean.passed and clean.cast_count == 0 and clean.statement_count == 7


@pytest.mark.plant
@pytest.mark.parametrize("source", [
    "#define P(a,b) a##b\nint P(e,ax);", "#define C(x) ((int)(short)(x))\nreturn C(x);",
    "a##b", "# /**/ de\\\nfine N 1", "%:define P(a,b) a%:%:b",
])
def test_macro_bypasses_rejected_before_compilation(source):
    verdict = verify(source, StoreBackend(), compile_strict=lambda _: pytest.fail("compiled macro"))
    assert not verdict.accepted and "macro" in verdict.reasons[0]
    assert lint('const char *s = "#define ##"; /* #define */').passed
    assert lint("#define N 1", SemanticPolicy(forbid_macros=False)).passed


@pytest.mark.plant
def test_empty_statement_padding_and_cast_spellings():
    report = lint("; ; ; ; ; ; return (int)(short)x;")
    assert not report.passed and (report.statement_count, report.cast_count) == (1, 2)
    assert lint("{ ; ; } ; label: ; if ((x)); else ; while (x); for (;;);").statement_count == 3
    for typ in ("int", "unsigned", "short", "float", "double", "uint32_t"):
        report = lint(f"return {typ}(x);")
        assert not report.passed and report.cast_count == 1, typ
    assert lint("return int(short(x));").cast_count == 2
    assert lint("typedef int number; return number(x);").cast_count == 1
    for cast in ("(int(*)(void))p", "(int (*)(float, int *))p", "((int(*)(void))p)()"):
        report = lint(f"return {cast};")
        assert not report.passed and report.cast_count == 1
    assert lint("int (*cb)(void); int (work)(int); int next(int n) { return cb() + n; }").cast_count == 0
    assert lint("void run_t(int x); typedef int (*cb)(void); return ((cb)p)(x);").cast_count == 1


def test_inclusive_policy_boundaries_and_independent_switches():
    assert lint("").statement_count == 0
    source = "x = (int)y; if (x) consume(x); return x;"
    report = lint(source)
    assert report.passed and report.cast_ratio == 0.25 and report.statement_count == 4
    assert not lint(source, SemanticPolicy(max_cast_ratio=0.249)).passed
    gotos = "goto done;" * 3 + "done: return x;"
    at_limit = lint(gotos + "x++;" * 96)
    assert at_limit.passed and at_limit.goto_count == 3 and at_limit.goto_ratio == 0.03
    assert not lint(gotos + "x++;" * 95).passed
    policy = SemanticPolicy()
    for option, snippet in (("forbid_registers", "eax++;"), ("forbid_bus_helpers", "rd8(p);"),
                            ("forbid_opaque", "__opaque();"), ("forbid_placeholders", "iVar1++;")):
        assert lint(snippet, replace(policy, **{option: False})).passed
        assert not lint(snippet, policy).passed
    with pytest.raises(FrozenInstanceError):
        policy.max_cast_ratio = 1


@pytest.mark.plant
def test_fail_fast_and_quarantine(work, monkeypatch):
    monkeypatch.chdir(work)
    sentinel = Path("state/best/original.c")
    sentinel.parent.mkdir(parents=True)
    sentinel.write_bytes(b"unchanged")
    dirty = verify("int r4;", object(), compile_strict=lambda _: pytest.fail("lint must run first"))
    failed = verify(CLEAN_C, object(), compile_strict=lambda _: "warning treated as error")
    assert not dirty.accepted and dirty.oracle is None and dirty.reasons == dirty.lint.violations
    assert not failed.accepted and failed.oracle is None and failed.compile_error == "warning treated as error"
    good = verify(CLEAN_C, StoreBackend())
    assert good.accepted and good.oracle.accepted and not good.reasons
    for verdict in (dirty, failed, good):
        assert verdict.mode == "C" and verdict.exact_match is False
    assert list(sentinel.parent.rglob("*")) == [sentinel] and sentinel.read_bytes() == b"unchanged"


@pytest.mark.plant
def test_semantic_thresholds_do_not_weaken_or_change_legacy_mode_c():
    backend = StoreBackend()
    backend.fills = ("painted",)
    assert judge(backend, CLEAN_C).accepted
    assert not verify(CLEAN_C, backend).accepted
    backend = StoreBackend()
    backend.blocks = lambda: frozenset({0x1000, 0x1010, 0x1020, 0x1030})
    assert judge(backend, CLEAN_C).accepted
    assert verify(CLEAN_C, backend).reasons == ("block coverage 3/4 < 90%",)
    backend = StoreBackend()
    backend.mutants = lambda _: ()
    assert not verify(CLEAN_C, backend).accepted


@pytest.mark.parametrize(("source", "flag"), [(CLEAN_C, "/TC"), (CLEAN_CPP, "/TP")])
def test_real_strict_compiler_and_cleanup(source, flag, monkeypatch):
    compiler = find_visual_cpp()
    if not compiler:
        pytest.skip("MSVC unavailable")
    from modes.mode_c import semantic_gate

    run = semantic_gate.run_tool
    folders = []

    def observe(*args, **kwargs):
        folders.append(kwargs["cwd"])
        return run(*args, **kwargs)

    monkeypatch.setattr(semantic_gate, "run_tool", observe)
    strict = msvc_strict_compiler(compiler, ("/W4", "/WX", flag, "/c"))
    assert verify(source, StoreBackend(), compile_strict=strict).accepted
    assert "C4100" in strict("int work(int unused) { return 1; }")
    assert strict("int work( {") is not None
    assert len(folders) == 3 and all(not folder.exists() for folder in folders)


@pytest.mark.parametrize(("source", "flag"), [(CLEAN_C, "/TC"), (CLEAN_CPP, "/TP")])
def test_real_msvc_x86_object_through_semantic_gate(work, source, flag):
    compiler = find_visual_cpp()
    if not compiler or not ZWORD_DEFAULT.is_file():
        pytest.skip("MSVC and Zword required")
    x86 = compiler.parent.parent / "x86/cl.exe"
    if not x86.is_file():
        pytest.skip("x86 compiler unavailable")
    compile_one = visual_cpp(x86, ("/O2", "/GS-", flag))
    va = 0x401000

    def code(source):
        return linked_object(compile_one(source, work), "_work", "x86_32", va, {}, 0)

    params = (Parameter("buffer", size=8), Parameter("int"), Parameter("int"))
    backend = Backend32(Decoder(work), "x86_32", va, code(source), Contract("cdecl"), params, "work", code)
    strict = msvc_strict_compiler(x86) if flag == "/TC" else msvc_strict_compiler(x86, ("/W4", "/WX", flag))
    verdict = verify(source, backend, compile_strict=strict)
    assert verdict.accepted and verdict.oracle.mutants, verdict
    assert verdict.oracle.stores_hit == verdict.oracle.stores_total == len(backend.stores()) > 0
    assert all(backend.counts[who, fill] == 96 for who in ("original", "candidate") for fill in backend.fills)


@pytest.mark.plant
@pytest.mark.parametrize("arch,native", [("x86_32", False), ("x86_32", True), ("mips32", False)])
def test_backend_store_sites_distinguish_same_address_and_delay_slot(work, arch, native):
    if not ZWORD_DEFAULT.is_file() or native and not INTERP_DEFAULT.is_file():
        pytest.skip("decoder or interpreter unavailable")
    decoder, va = Decoder(work, x86_native=native), 0x401000
    if arch == "x86_32":
        # test edx,edx; je second; mov [ecx],edx; second: mov [ecx],edx; ret
        code = bytes.fromhex("85 d2 74 02 89 11 89 11 c3")
        abi, first, second = "fastcall", va + 4, va + 6
    else:
        # beq a1,zero,ret; nop; sw a1,0(a0); jr ra; sw a1,0(a0)
        code = bytes.fromhex("02 00 a0 10 00 00 00 00 00 00 85 ac 08 00 e0 03 00 00 85 ac")
        abi, first, second = "o32", va + 8, va + 16
    params = (Parameter("buffer", size=4), Parameter("int", high=0))
    backend = Backend32(decoder, arch, va, code, Contract(abi, 0), params, "work",
                        lambda _: pytest.fail("missed site must stop verification before compilation"))
    assert backend.stores() == frozenset({first, second})
    vectors = [Vector("dev", n, (bytes(4), n)) for n in (0, 1)]
    for fill in backend.fills:
        skipped, both = backend.reference(vectors, fill)
        assert skipped.stores_hit == {second} and both.stores_hit == {first, second}
        assert len(skipped.blocks) == 2 and len(both.blocks) == 3
    verdict = verify(CLEAN_C, backend)
    assert not verdict.accepted and "store coverage 1/2 < 100%" in verdict.reasons


@pytest.mark.parametrize("native", [False, True])
def test_read_only_backend_has_no_store_sites(work, native):
    if not ZWORD_DEFAULT.is_file() or native and not INTERP_DEFAULT.is_file():
        pytest.skip("decoder or interpreter unavailable")
    code = bytes.fromhex("8b 01 40 c3")  # mov eax,[ecx]; inc eax; ret
    backend = Backend32(Decoder(work, x86_native=native), "x86_32", 0x401000, code, Contract("fastcall"),
                        [Parameter("buffer", size=4)], "work",
                        lambda source: code if "+ 1" in source else bytes.fromhex("8b 01 48 c3"))
    assert backend.stores() == frozenset()
    verdict = verify("unsigned work(unsigned *p) { return *p + 1; }", backend)
    assert verdict.accepted and verdict.oracle.stores_total == 0, verdict


@pytest.mark.plant
def test_multi_declarator_typedef_and_array_pointer_casts():
    multi = (
        "typedef unsigned long u, v;\n"
        "unsigned long f(void *a, void *b, void *c) {\n"
        "    return u(a) + u(b) + u(c) + (u)-1;\n"
        "}\n"
    )
    rep = lint(multi)
    assert not rep.passed and rep.cast_count == 4
    arr = "int f(void *p) { return ((int (*)[4])p)[0][0]; }\n"
    assert not lint(arr).passed and lint(arr).cast_count == 1


@pytest.mark.plant
def test_only_exact_cold_declarations_exempt_placeholders():
    source = "int sub_401000(void) { return sub_40ABCD(); }"
    symbols = ["sub_401000", "sub_40ABCD"]
    strict = lint(source)
    assert strict == lint(source, allowed_symbols=())
    assert strict.violations == ("placeholder sub_401000", "placeholder sub_40ABCD")
    assert lint(source, allowed_symbols=symbols).passed
    for other in ("sub_4010000", "sub_40abcd", "DAT_402000", "g_8c010000", "iVar1", "param_1"):
        assert lint(source + other + ";", allowed_symbols=symbols).violations == (f"placeholder {other}",)
    assert not verify(source, StoreBackend(), allowed_symbols=symbols[:1]).lint.passed
    verdict = verify(source, StoreBackend(), allowed_symbols=symbols, compile_strict=lambda _: "stop")
    assert verdict.lint.passed and verdict.compile_error == "stop" and not verdict.accepted


@pytest.mark.plant
@pytest.mark.parametrize("bad", [
    "", "sub_*", "123456", "sub_401000()", "foo bar", None, 123, "R4", "rcx", "XMM31",
    "__opaque", "in_RCX", "CONCAT22", "undefined4",
    "iVar1", "param_1", "local_1cc", "LAB_1000", "loc_1000",
])
def test_bad_declarations_rejected_even_if_unused(bad):
    with pytest.raises(ValueError, match="allowed_symbols"):
        lint(CLEAN_C, allowed_symbols=["sub_401000", bad])


@pytest.mark.plant
def test_declarations_do_not_disable_other_checks():
    symbols = {"sub_401000", "rd32", "define", "tick", "sr"}
    for category, snippet in (
        ("raw register", "ctx->sr;"), ("raw register", "eax++;"), ("opaque intrinsic", "__opaque();"),
        ("bus helper", "rd32(x);"), ("bus helper", "host.tick();"), ("macro", "#define sub_401000 0"),
        ("cast ratio", "return (int)sub_401000();"), ("goto ratio", "goto sub_401000;"),
    ):
        verdict = lint(snippet, allowed_symbols=symbols)
        assert not verdict.passed and verdict.violations[0].startswith(category)
