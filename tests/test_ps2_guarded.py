from matching.ps2_guarded import guarded_length, trim_argument_homes


SOURCE = """struct V0_0 { virtual void v26(void *); };
struct V1_0 { virtual void v26(void *); };
  if (a0->m18 < 257) {
  ((V0_0 *)a1)->v26(a0->m1a);
  }
"""
TRACE = [
    ("lh", 6, 17, 24), ("slti", 1, 6, 257), ("beq", 1, 0, 128),
    ("nop",), ("lw", 25, 16, 0), ("daddu", 4, 16, 0),
    ("lw", 25, 25, 112), ("jalr", 31, 25), ("addiu", 5, 17, 26),
]


def test_length_witness():
    result, = guarded_length(SOURCE, TRACE)
    assert "v26(a0->m1a, a0->m18);" in result
    assert "V0_0 { virtual void v26(void *, int);" in result
    assert "V1_0 { virtual void v26(void *);" in result
    inverted = SOURCE.replace("< 257) {", "> 256) { } else {")
    assert len(list(guarded_length(inverted, TRACE))) == 1


def test_reject_ambiguous_or_clobbered():
    for old, new in [("257", "256"), ("m18", "m19"), ("m1a", "m1b"), ("v26", "v27")]:
        assert not list(guarded_length(SOURCE.replace(old, new), TRACE))
    assert not list(guarded_length(SOURCE, TRACE * 2))
    assert not list(guarded_length(SOURCE, TRACE[:3] + [("lw", 6, 17, 0)] + TRACE[4:]))
    assert not list(guarded_length(SOURCE + "  ((V0_0 *)a1)->v26(p);", TRACE))


def test_argument_slots():
    source = "struct S_L1c { short m0; char pad2[34]; };"
    frame = [("addiu", 29, 29, -64), ("sw", 4, 29, 32), ("sb", 5, 29, 48)]
    assert trim_argument_homes(source, frame) == source.replace("[34]", "[2]")
    assert trim_argument_homes(source, frame[:2]) == source
    assert trim_argument_homes(source, frame[:2] + [("jal", 100)] + frame[2:]) == source
    other = source.replace("[34]", "[18]")
    assert trim_argument_homes(other, frame) == other
