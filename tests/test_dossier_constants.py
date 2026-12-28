"""Constant evidence travels from program names to the bounded dossier."""
from dataclasses import replace

import pytest

from core.broker import BrokerAnalysis
from core.onboard.prepare_inputs import ProgramNames
from formats.base import BinaryImage, SectionView
from matching.dossier import DossierInput, build_dossier, prepare_function


@pytest.mark.plant
def test_only_backed_readonly_float_loads_supply_hints():
    section = SectionView(1, ".rdata", 0x402000, 8, 0, bytes.fromhex("00008040"), readonly=True)
    for candidate in (section, replace(section, readonly=False), replace(section, executable=True),
                      replace(section, data=section.data[:3])):
        image = BinaryImage("pe", "x86_32", "little", (candidate,))
        _, packet = prepare_function(
            BrokerAnalysis(0x401000, "_f", None, None, None, 0), "_f", build_id="A", arch="x86_32",
            code=bytes.fromhex("d90500204000 c3"), symbols=ProgramNames(image, {}),
            header=("static const float Radius = 2.0f;", "// #define Wrong 4.0"),
        )
        assert ("0x40800000 float32 4.0" in packet.markdown) == (candidate == section)
        assert ("Radius * Radius" in packet.markdown) == (candidate == section)
        assert "Wrong" not in packet.markdown


def test_bits_and_width_and_ulp_survive_rendering():
    data = DossierInput("speed", {}, disassembly=["00401000  and eax, 0xff00"],
                        target_consts={"speed": (1 + 2**-23, 32), "zero": (-0.0, 64)},
                        header_consts={"ONE": 1.0})
    packet = build_dossier(data)
    assert "0x3f800001" in packet.markdown and "1 ULP" in packet.markdown
    assert "0x8000000000000000 float64 -0.0" in packet.markdown and "mask 0xff00" in packet.markdown
    assert build_dossier(replace(data, target_consts={str(i): float(i) for i in range(200)}),
                         limit=2048).byte_size <= 2048
