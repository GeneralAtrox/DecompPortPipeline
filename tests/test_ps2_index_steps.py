from matching.ps2_index_steps import address_variants


def sample(layout="int m0[6];"):
    return f"""struct S_row {{ {layout} }};
struct S_data {{ char pad0[120]; struct S_row m78[3]; }};
int me_X(struct S_data *a0, int a1, int a2) {{
  int t1 = *(int *)((int)&a0->m78[a1] + (a2 * 4));
  return t1;
}}
"""


def test_scale_and_address():
    variants = dict(address_variants(sample()))
    assert len(set(variants.values())) == len(variants)
    src = variants["row-scale"]
    assert "int eeScale3 = (a1 * 24);" in src
    assert "int eeAddr3 = ((eeScale3 + (int)a0) + 120);" in src
    assert "int eeScale5 = (a2 * 4);" in src
    assert "*(int *)(eeAddr3 + eeScale5)" in src
    assert not list(address_variants(src))


def test_padding_and_unknown_layouts():
    assert "(a1 * 2)" in dict(address_variants(sample("char pad0[2];")))["row"]
    for layout in ("int m0[2]; int m8;", "char pad0[0];", "int m0[99999];"):
        assert "row" not in dict(address_variants(sample(layout)))


def test_global_and_multiple_indices():
    src = sample().replace("a0->m78[a1]", "D1_1210[a1]")
    assert "int eeAddr3 = (int)&D1_1210[a1];" in dict(address_variants(src))["array"]
    src = src.replace("(a2 * 4)", "(a2 * 4) + (a1 * 8)")
    text = dict(address_variants(src))["original-scale"]
    assert "eeScale4 + eeScale3" in text


def test_no_hoist_across_branch():
    for prefix in ("goto label; ", "if (a1) ", "a1 && ", "a1 ? "):
        text = sample().replace("  int t1", "  " + prefix + "int t1")
        assert not any("eeScale" in t or "eeAddr" in t for _, t in address_variants(text))
