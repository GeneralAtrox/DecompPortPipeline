import pytest

from matching.translation_backlog import profile


def test_fragment_frequency_counts_functions_once():
    rows = [(i, 12, "open", "abcabc") for i in range(10)]
    result = profile(rows+[(10, 4, "failed", ""), (11, 8, "open", "abcd")], width=3)
    assert result["empty"] == result["unique_bodies"] == 1
    assert result["in_groups_of_ten_or_more"] == 10
    assert result["fragments"][0]["functions"] == 11
    assert result["status_bytes"] == {"open": 128, "failed": 4}
    with pytest.raises(ValueError):
        profile(rows+rows)
