import pytest

from matching.ps2_leaf_unit import (
    attach_leaf, lookup_exits, lookup_failure, shared_lookup,
    short_prototypes, signed_half_inputs, static_leaf,
)


def test_join_named_leaf():
    body = "extern int D_ab;\nint me_0_ab(int a0) {\n  return a0;\n}\n"
    unit = "namespace N0_ab {\n" + body + "}\nnamespace N0_cd {\n" + body + "}"
    leaf = static_leaf(unit, "0_ab")
    caller = "extern int D_ab;\nint fn_ab(int);\nint me_X() { return fn_ab(2); }"
    joined = attach_leaf(caller, leaf)
    assert joined.count("extern int D_ab;") == 1
    assert joined.count("fn_ab(") == 2
    assert "static int fn_ab(int a0)" in joined
    with pytest.raises(ValueError):
        attach_leaf(joined, leaf)
    with pytest.raises(ValueError):
        static_leaf(unit + unit, "0_ab")
    with pytest.raises(ValueError):
        static_leaf(unit.split("}")[0], "0_ab")
    with pytest.raises(ValueError):
        static_leaf(body.replace("a0;", "fn_ac(a0);"), "0_ab")


def test_argument_evidence():
    left = ("dsll32", 2, 5, 16)
    right = ("dsra32", 3, 2, 16)
    save = ("sq", 2, 29, 0)
    assert list(signed_half_inputs([left, save, right])) == [1]
    for overwrite in [("lw", 2, 29, 4), ("beq", 2, 0, 20)]:
        assert not list(signed_half_inputs([left, overwrite, right]))
    assert not list(signed_half_inputs([("ori", 5, 0, 1), left, right]))
    code = "int fn_ab(void *, int);\nint fn_cd(int, ...);"
    assert list(short_prototypes(code, lambda _: [left, right])) == [
        code.replace("void *, int", "void *, short")]
    assert not list(short_prototypes(code, lambda _: []))


def test_lookup_shapes():
    access = "*(int *)((int)&D_ab + t0)"
    code = f"  if ({access} == 0) {{\n  {access} = 2;"
    assert "if (*slot == 0) {\n  *slot = 2;" in shared_lookup(code)
    different = code.replace("t0", "t1", 1)
    assert shared_lookup(different) == different
    store = "  if (t1 != 0) {\n  t1->m4 = 2;\n"
    exits = store + "  }\n  }\n  return (int)t1;\n}\n"
    assert next(lookup_exits(exits)).count("return (int)t1;") == 2
    failure = store + "  }\n  } else {\n  fn_ab(&D_ac);\n  }\n  }\n}\n"
    assert lookup_failure(failure) == store + "  return;\n  }\n  }\n  fn_ab(&D_ac);\n  }\n}\n"
