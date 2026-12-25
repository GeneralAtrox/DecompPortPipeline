"""Strict decoding of JSON records."""
from __future__ import annotations

import json

import pytest

from core.codec import loads_json
from core.config import PipelineConfig, load_config
from core.filelock import read_json
from core.schema import (
    FastVerifyResult,
    ProjectConfig,
    SchemaError,
    SliceRecord,
)
from dp import REPO

TARGET = SliceRecord.from_json(
    {
        "build_id": "B1",
        "binary_id": "game.exe",
        "arch": "x86_32",
        "symbol_id": "_f",
        "va": 0x401000,
        "size": 3,
        "section": ".text",
        "raw_bytes_b64": "M8DD",
        "relocs": [
            {"offset": 1, "kind": "DIR32", "target_kind": "data", "target_name": "_g"}
        ],
    }
)
CONFIG = load_config(REPO / "config.json")
PASSED = FastVerifyResult(
    build_id="B1",
    symbol_id="_f",
    exact_bytes=True,
    exact_relocs=True,
    verified=True,
    match_ratio=1.0,
    compiled_size=3,
    target_size=3,
)


def project_json(sdk: str) -> dict:
    return {
        "schema": "decompile-pipeline-project/1",
        "name": "sample",
        "adapter": "generic",
        "primary_build": "B1",
        "builds": [
            {
                "id": "B1",
                "role": "target",
                "format": "pe_coff",
                "arch": "x86_32",
                "binaries": [{"name": "game.exe", "path": "orig/game.exe"}],
            }
        ],
        "sdk_libraries": [sdk],
        "symbol_priors": ["laptop2:some/build"],
    }


def test_records_round_trip_through_json():
    for record in (TARGET, PASSED, CONFIG, ProjectConfig.from_json(project_json("libs"))):
        assert type(record).from_json(json.loads(json.dumps(record.to_json()))) == record


@pytest.mark.plant
@pytest.mark.parametrize(
    "record, change",
    [
        (TARGET, {"size": TARGET.size + 1}),
        (TARGET, {"size": 0, "raw_bytes_b64": "", "relocs": []}),
        (TARGET, {"arch": ""}),
        (TARGET, {"va": "0x401000"}),
        (TARGET, {"surprise": 1}),
        (PASSED, {"exact_relocs": False}),
        (PASSED, {"frame_delta": 4}),
        (PASSED, {"verified": 1}),
        (ProjectConfig.from_json(project_json("libs")), {"primary_build": "B2"}),
        (ProjectConfig.from_json(project_json("libs")), {"schema": "other/1"}),
        (CONFIG, {"worker_model": ""}),
        (CONFIG, {"planner_model": ""}),
        (CONFIG, {"short_tmp_root": "relative"}),
    ],
)
def test_plant_invalid_record_is_rejected(record, change):
    with pytest.raises(SchemaError):
        type(record).from_json({**record.to_json(), **change})


@pytest.mark.plant
def test_plant_slice_without_an_arch_is_rejected():
    data = TARGET.to_json()
    del data["arch"]
    with pytest.raises(SchemaError, match="arch"):
        SliceRecord.from_json(data)


@pytest.mark.plant
@pytest.mark.parametrize(
    "text", [b'{"a": 1, "a": 2}', b'{"a": {"b": 1, "b": 1}}', b'{"a": NaN}', b'{"a": 1', b"\xff"]
)
def test_plant_ambiguous_json_is_rejected(work, text):
    with pytest.raises(ValueError):
        loads_json(text)
    path = work / "state.json"
    path.write_bytes(text)
    with pytest.raises(ValueError, match="state.json"):
        read_json(path)


def test_byte_order_mark_is_accepted(work):
    path = work / "config.json"
    path.write_bytes(b"\xef\xbb\xbf" + (REPO / "config.json").read_bytes())
    assert load_config(path) == CONFIG
    assert PipelineConfig.from_json(read_json(path)) == CONFIG


def test_units_of_ignored_prefixes():
    plain = ProjectConfig.from_json(project_json("libs"))
    assert plain.ignored_unit_prefixes == () and plain.ignored_prefix("zlib/inflate.c") is None
    config = ProjectConfig.from_json(
        {**project_json("libs"), "ignored_unit_prefixes": ["zlib/", "d3d", "LHAudio/zlib/"]}
    )
    for unit, prefix in {
        "zlib/inflate.c": "zlib/", "ZLIB\\inflate.c": "zlib/", "zlib": "zlib/", "D3DX.lib": "d3d",
        "lhaudio\\zlib/adler32.c": "LHAudio/zlib/",
    }.items():  # fmt: skip
        assert config.ignored_prefix(unit) == prefix, unit
    for unit in ("Black/zlib/inflate.c", "zlibrary/a.c", "Black/d3d.cpp", ""):
        assert config.ignored_prefix(unit) is None, unit


@pytest.mark.plant
@pytest.mark.parametrize("prefix", ["", " ", "/", "./"])
def test_plant_prefix_that_would_ignore_everything_is_rejected(prefix):
    with pytest.raises(SchemaError, match="ignored_unit_prefixes"):
        ProjectConfig.from_json({**project_json("libs"), "ignored_unit_prefixes": [prefix]})
