"""What a wave takes over from a function that an earlier one left open."""
from __future__ import annotations

import pytest

from core.wave.attempt_plants import ATTEMPT_GROUPS
from matching.doctor.doctor_fixtures import has_msvc
from symbols.plant_report import judge_plants


@pytest.mark.parametrize("group", ATTEMPT_GROUPS)
def test_no_planted_fault_survives_and_no_control_is_refused(work, group):
    if group.endswith("msvc") and not has_msvc():
        pytest.skip("MSVC 6 of bw1-decomp is not here")
    report = judge_plants(*ATTEMPT_GROUPS[group](work))
    assert report.passed, (report.survived, report.refused_controls)
