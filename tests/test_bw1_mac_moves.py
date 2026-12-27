"""How a translation unit split affects the Mac check of a method's header."""
from types import SimpleNamespace

import pytest

from projects.bw1_mac_change_plants import M119, OTHER, ROOM_CPP, ROOM_H, _commit, _git
from projects.bw1_mac_check import Checker
from projects.bw1_mac_tree import Tree, changed_lines, changed_units

SYMBOL = ".Enter__4RoomFRi = .code0:0x01000000; // type:function size:0x4 scope:local\n"
HEADER = """class Room {
    // BW1W120 00500000 BW1M119 01000000
    void Enter(int* key);
};
"""
BODY = "void Room::Enter(int* key) { *key = 1; }\n"
KEEP = "void Stay() {}\n"


def split(repo, *, original=BODY, remaining="", moved=BODY, header=HEADER, edited=None):
    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: SYMBOL, ROOM_H: header, ROOM_CPP: KEEP + original})
    files = {ROOM_CPP: KEEP + remaining, OTHER: moved}
    if edited is not None:
        files[ROOM_H] = edited
    _commit(repo, "split", files)
    before, tree = Tree(repo, "start"), Tree(repo, "split")
    touched = changed_lines(repo, "start", "split")
    args = SimpleNamespace(all=False, strict=False, no_callees=True, verbose=False)
    checker = Checker(repo, tree, touched, args, repo, before, *changed_units(touched, before, tree))
    checker.run()
    return checker


def test_verbatim_move_keeps_header_mismatch_untouched(tmp_path):
    check = split(tmp_path)
    assert not check.errors
    (mismatch,) = check.untouched
    assert mismatch[:3] == (ROOM_H, 2, "signature")
    assert "pointer vs reference" in mismatch[3]


@pytest.mark.parametrize("changes", [
    pytest.param({"original": ""}, id="new-definition"),
    pytest.param({"original": BODY + "void Drop() {}\n", "remaining": BODY}, id="copy-with-unrelated-deletion"),
    pytest.param({"original": "void Room::Enter(int& key) { key = 1; }\n"}, id="changed-parameter"),
    pytest.param({"original": BODY.replace("key)", "key) const")}, id="changed-const"),
    pytest.param({"original": BODY.replace("1;", "2;")}, id="changed-body"),
    pytest.param({"edited": HEADER.replace("key", "other")}, id="edited-declaration"),
    pytest.param({"edited": HEADER.replace("00500000", "00500004")}, id="edited-comment"),
])
def test_header_mismatch_still_fails(tmp_path, changes):
    check = split(tmp_path, **changes)
    assert [e[:3] for e in check.errors] == [(ROOM_H, 2, "signature")]


def test_move_preserves_own_header_address_checks(tmp_path):
    header = HEADER.replace(" BW1M119 01000000", "\n    // BW1W120 00500004 BW1M119 0100ffff")
    check = split(tmp_path, header=header)
    assert [e[:3] for e in check.errors] == [(ROOM_H, 3, "bad-address")]
    assert [e[:3] for e in check.reviews] == [(ROOM_H, 2, "missing-slot")]


def test_added_missing_slot_in_new_unit_still_fails(tmp_path):
    check = split(tmp_path, moved=BODY + "// BW1W120 00d00000\nint Count;\n")
    assert [e[:3] for e in check.errors] == [(OTHER, 2, "missing-slot")]


def test_crosscheck_ram_brake_timeout_returns_retryable_exit(monkeypatch, capsys):
    from core.ram_brake import RamBrakeTimeoutError
    from projects import bw1_mac_crosscheck

    def _boom(_argv=None):
        raise RamBrakeTimeoutError("host RAM at 87% after 60s")

    monkeypatch.setattr(bw1_mac_crosscheck, "_run", _boom)
    assert bw1_mac_crosscheck.main(["--all"]) == 75
    captured = capsys.readouterr()
    assert "RETRYABLE resource limit" in captured.err
    assert "87%" in captured.err
