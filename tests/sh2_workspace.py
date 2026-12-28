"""A small SH-2 workspace that `dp.py sh2-verify --manifest` judges, with a file that a compiler made.

A compiler is started from a new folder for the first time only once: Windows looks at each of its
programs then, which takes far longer than all that a test compiles.
"""
from __future__ import annotations

import atexit
import functools
import json
from contextlib import ExitStack, contextmanager
from typing import Sequence

import pytest

import dp
from compilers.sh2.drivers import Compiled, Stage, find_compiler, staged
from matching.sh.fixtures import BSS, BSS_VA, DATA, DATA_VA, TEXT_VA
from matching.sh.link import link
from projects.sh2 import manifest as sh2_manifest

LIMIT_S = 180.0
_folders = ExitStack()
atexit.register(_folders.close)


def compiler(name: str):
    found, reason = find_compiler(name)
    if found is None:
        pytest.skip(reason)
    return found


@functools.cache
def stage_of(name: str) -> Stage:
    """The folder of a compiler for all tests, which is deleted at the end."""
    return _folders.enter_context(staged(compiler(name), LIMIT_S))


@contextmanager
def same_folder(found):
    """In place of `staged`."""
    yield stage_of(found.compiler_id)


def compiled(name: str, source: str, flags: Sequence[str] = ()) -> Compiled:
    return stage_of(name).compile(source, flags)


@pytest.fixture
def judge(tmp_path, capsys, monkeypatch):
    """Compile `game` as the game has it, and give the exit code and the output for `source`."""
    monkeypatch.setattr(sh2_manifest, "staged", same_folder)

    def run(name: str, header: str, game: str, source: str, symbols: dict, flags=(), **unit: object):
        game, source = (f'#include "game.h"\n{text}' for text in (game, source))
        made = stage_of(name).compile(game, flags, {"game.h": header}).unit()
        code = next(section.name for section in made.sections if section.executable)
        addresses = {key: va["va"] if isinstance(va, dict) else va for key, va in symbols.items()}
        linked = link(made, {code: TEXT_VA, DATA: DATA_VA, BSS: BSS_VA}, addresses)
        assert not linked.errors
        for folder, file, text in (("src", "a.c", source), ("include", "game.h", header)):
            (tmp_path / folder).mkdir()
            (tmp_path / folder / file).write_text(text)
        image = linked.sections[code].data
        if DATA in linked.sections and (data := linked.sections[DATA].data):
            image = image.ljust(DATA_VA - TEXT_VA, b"\0") + data
            unit = {"data_va": DATA_VA, "data_size": len(data), **unit}
        (tmp_path / "image.bin").write_bytes(image)
        row = {
            "source": "src/a.c", "va_start": TEXT_VA, "va_end": linked.sections[code].end,
            "functions": [{"name": "f", "va": TEXT_VA}], **unit,
        }  # fmt: skip
        manifest = {
            "image": "image.bin", "base_va": f"{TEXT_VA:08x}", "compiler": {"id": name, "flags": [*flags]},
            "symbols": symbols, "units": [row],
        }  # fmt: skip
        (tmp_path / "manifest.json").write_text(json.dumps(manifest))
        exit_code = dp.main(["sh2-verify", "--manifest", str(tmp_path / "manifest.json")])
        return exit_code, capsys.readouterr().out

    return run
