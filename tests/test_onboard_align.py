"""Which programs of two builds are compared, and that several processes give what one gives."""
from __future__ import annotations

from pathlib import Path

import pytest

import core.process_share as process_share
from core.onboard.onboard import Binary
from core.onboard.align import counterparts
from core.process_share import share
from core.schema import BinarySpec


def programs(build: str, *names: str) -> list[Binary]:
    """The programs of one build, the first its main one."""
    return [
        Binary(f"{build}/{name}", None, BinarySpec(name, name), Path(name), b"", index == 0)
        for index, name in enumerate(names)
    ]  # fmt: skip


@pytest.mark.parametrize(
    "targets, rivals, expected",
    [
        # Two builds of several programs: by name, in any case.
        (("Game.exe", "Audio.dll"), ("game.EXE", "AUDIO.DLL"), [["game.EXE"], ["AUDIO.DLL"]]),
        # The main program was renamed; a DLL that the other build has not is compared with none.
        (("game-plain.exe", "Audio.dll", "Log.dll"), ("game.exe", "Audio.dll"),
         [["game.exe"], ["Audio.dll"], []]),
        # A library under another name.
        (("game.exe", "Audio.dll"), ("game.exe", "Sound.dll"), [["game.exe"], ["Sound.dll"]]),
        # One program of the other console: only the main one is compared with it.
        (("game.exe", "Audio.dll", "Log.dll"), ("Game Mac",), [["Game Mac"], [], []]),
        # One program each, whatever they are called.
        (("main.dol",), ("1ST_READ.BIN",), [["1ST_READ.BIN"]]),
        # A build of one program may have all the code that the other keeps in several.
        (("game.elf",), ("main.exe", "engine.dll"), [["main.exe", "engine.dll"]]),
    ],
)  # fmt: skip
def test_counterparts(targets, rivals, expected):
    ours, theirs = programs("A", *targets), programs("B", *rivals)
    found = [[b.spec.name for b in counterparts(one, ours, theirs)] for one in ours]
    assert found == expected


def test_several_processes_give_what_one_gives(monkeypatch):
    rows = [(number, 7) for number in range(40)]
    expected = [divmod(*row) for row in rows]
    assert list(share(divmod, rows, is_long=False)) == expected
    for workers in (0, 1, 3):  # no free RAM leaves none, and the work is still done
        monkeypatch.setattr(process_share, "_workers", lambda count, workers=workers: workers)
        assert list(share(divmod, rows, is_long=True)) == expected
    assert list(share(divmod, [], is_long=True)) == []


def test_onboard_waits_for_one_whole_worker(monkeypatch):
    from types import SimpleNamespace

    unit = process_share._WORKER_BYTES
    samples = iter([unit, 3 * unit, 6 * unit])
    monkeypatch.setattr(process_share.psutil, "virtual_memory",
                        lambda: SimpleNamespace(total=20 * unit, available=next(samples)))
    assert process_share._workers(4) == 3
