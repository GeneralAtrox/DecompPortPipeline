"""Strict decoding of JSON records and clean-room checks on project inputs."""
from __future__ import annotations

import json

import pytest

from core.filelock import write_json
from core.schema import (
    CleanRoomViolation,
    FastVerifyResult,
    ProjectConfig,
    SchemaError,
    SliceRecord,
    load_project,
)
from core.stamp import short_temp_dir

TARGET = SliceRecord.from_json(
    {
        "build_id": "B1",
        "binary_id": "game.exe",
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
        "symbol_priors": ["remotehost:some/build"],
    }


def test_records_round_trip_through_json():
    for record in (TARGET, PASSED, ProjectConfig.from_json(project_json("libs"))):
        assert type(record).from_json(json.loads(json.dumps(record.to_json()))) == record


@pytest.mark.plant
@pytest.mark.parametrize(
    "record, change",
    [
        (TARGET, {"size": TARGET.size + 1}),
        (TARGET, {"va": "0x401000"}),
        (TARGET, {"surprise": 1}),
        (PASSED, {"exact_relocs": False}),
        (PASSED, {"frame_delta": 4}),
        (PASSED, {"verified": 1}),
        (ProjectConfig.from_json(project_json("libs")), {"primary_build": "B2"}),
        (ProjectConfig.from_json(project_json("libs")), {"schema": "other/1"}),
    ],
)
def test_plant_invalid_record_is_rejected(record, change):
    with pytest.raises(SchemaError):
        type(record).from_json({**record.to_json(), **change})


@pytest.mark.plant
def test_plant_project_naming_a_clean_room_input_is_rejected():
    with short_temp_dir("project-plant") as work:
        truth = work / "truth"
        truth.mkdir()
        (truth / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
        path = work / "game" / "project.json"
        write_json(path, project_json("libs"))
        assert load_project(path).name == "sample"
        write_json(path, project_json("../truth/libs"))
        with pytest.raises(CleanRoomViolation):
            load_project(path)
