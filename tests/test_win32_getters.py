"""Caller-side virtual slot inference. Recompilation is required for admission."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_getters import identify


def parse(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return identify(list(decoder.disasm(bytes.fromhex(code), 0x1000)))


def test_field_guard_uses_one_getter():
    m, targets = parse("83792000 740c 8b01 ff5034 8b10 8bc8 ff6214 33c0 c3")
    assert not targets and (m.guard, m.slot, m.consumer) == (32, 13, 5)
    assert "char pad[28]; int enabled;" in m.source()
    assert "if (enabled) return get()->apply();" in m.source()


def test_guarded_forward_preserves_stack_overrides():
    code = ("568bf18b06 ff501c 85c0 741b 8b168bce ff521c 8b105e "
            "c744241800000000 c744241400000000 8bc8 ff6270 33c05e c21800")
    m, _ = parse(code)
    assert "if (get()) return get()->apply(a0, a1, a2, a3, 0, 0);" in m.source()
    assert parse(code.replace("ff521c", "ff5220")) is None
    assert parse(code.replace("c21800", "c20400")) is None
    assert parse(code.replace("ff6270", "ff6271")) is None


def test_field_loads_and_global_bindings():
    prefix = "568bf18b06 ff5014 85c0 "
    again = "8b168bce ff5214 "
    m, tg = parse(prefix + "740b " + again + "8b4010 5ec3 33c05ec3")
    assert not tg and "if (get()) return get()->value;" in m.source()
    m, tg = parse(prefix + "7508 d90500404000 5ec3 " + again + "d900 5ec3")
    assert tg == {"_fallback": 0x404000}
    assert "if (!get()) return fallback; return get()->value;" in m.source()
    m, tg = parse(prefix + "7415 " + again + "83782002 7409 a000504000 5ec20800 32c05ec20800")
    assert tg == {"_flag": 0x405000}
    assert "if (get() && get()->value != 2) return flag;" in m.source()
