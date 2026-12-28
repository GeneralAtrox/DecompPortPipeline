"""VC71 outgoing object construction and nested argument recovery."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_named_call import NamedCall, identify


def decode(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(bytes.fromhex(code), 0x1000))


def test_construct_in_argument_slot():
    code = "51 8bcc 6800204000 e800000000 8b442408 6a09 50 e800000000 83c40c c3"
    model, targets = identify(decode(code))
    assert model == NamedCall("fixed", value=9)
    assert "Name(const Name &);" in model.source()
    assert "action(x,9,Name(key))" in model.source()
    assert targets["_key"] == 0x402000
    assert identify(decode(code.replace("6a09", "51"))) is None


def test_dynamic_name():
    model, targets = identify(decode("8b442404 51 8bcc 50 e800000000 e800000000 83c404 c3"))
    assert model.kind == "dynamic" and "_key" not in targets
    assert "action(Name(s))" in model.source()


def test_guarded_reload_requires_same_field():
    code = "56 8bf1 32c0 837e6c00 741a 8b442408 50 51 8bcc 6800204000 e800000000 8b4e6c e800000000 5e c20400"
    model, targets = identify(decode(code))
    assert model == NamedCall("guard", 108)
    assert "_action" not in targets
    assert identify(decode(code.replace("8b4e6c", "8b4e68"))) is None


def test_store_then_lookup():
    code = "c7411405000000 83c110 51 6800204000 e800000000 83c404 50 8b44240c 50 b900204100 e800000000 c20800"
    model, targets = identify(decode(code))
    assert model == NamedCall("lookup", 16, 5)
    assert targets["_svc"] == 0x412000
    assert "data[1]=5;" in model.source()
    assert identify(decode(code.replace("c74114", "c74118"))) is None
    with pytest.raises(ValueError):
        NamedCall("lookup", 3).source()


def test_snapshot_before_lookup():
    src = NamedCall("lookup", 28, argument=80).source()
    assert src.index("int id=x->id;") < src.index("svc.apply(id,lookup(key)")
