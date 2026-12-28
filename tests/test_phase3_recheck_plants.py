"""The ways around frozen headers and the canary that the second review of Phase 3 found. Each fault
gets through on the code of that review."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core.cxx.c_phases import risky_readings
from core.headers.mock import mock_compiler
from core.headers.snapshot import SnapshotError, compile_against_snapshot, create_snapshot
from core.headers.recheck_plants import CONTROLS, FAULTS, RecheckProject
from core.stamp import short_temp_dir
from matching.bench_5ver import BW1, SOURCE
from matching.bench_headers import (
    BW1_HEADER_ROOTS,
    BW1_SYSTEM_ROOTS,
    bw1_frozen_job,
    bw1_pch_source,
)
from tests.test_formats_and_arch import needs
from tests.test_phase3_review_plants import MSVC, _msvc

pytestmark = pytest.mark.plant
BUILD = "BW1W120"
DINPUT = BW1 / "orig/directx7.0/include/dinput.h"


def _mock(folder, build, roots, pch):
    compiler = mock_compiler(folder, build, roots[0], pch)
    others = (flag for root in roots[1:] for flag in ("/I", str(root)))
    return replace(compiler, flags=(*others, *compiler.flags))


@pytest.fixture(scope="module", params=[
    "mock", pytest.param("msvc", marks=needs(MSVC / "cl.exe")),
])  # fmt: skip
def project(request):
    with short_temp_dir(f"recheck plants {request.param}") as folder:
        yield RecheckProject(folder, {"mock": _mock, "msvc": _msvc}[request.param])


@pytest.mark.parametrize("fault", FAULTS)
def test_fault_is_rejected(project, fault):
    assert not FAULTS[fault](project)


@pytest.mark.parametrize("control", CONTROLS)
def test_control_is_accepted(project, control):
    assert CONTROLS[control](project)


@pytest.mark.parametrize("text", [
    '%:include "C:/x.h"', '\ufeff#include "C:/x.h"', '#inc\\ \nlude "C:/x.h"', "#include",
    "#import <x.tlb>", '#embed "C:/x"', '// it\r#include "C:/x.h"', '#include "\\x.h"',
    '#define Q \' /*\n#include "C:/x.h"\n// */', 'char* a = R"(\n/*)";\n#include "C:/x.h"\n// */',
    "__pragma(include_alias(<a>, <C:/x.h>))", '// ??/\n#include "C:/x.h"',
])  # fmt: skip
def test_every_spelling_that_some_compiler_follows_is_seen(text):
    assert risky_readings(text.encode("utf-8"))
    assert risky_readings(text.encode("utf-16"))


# --- real bw1-decomp --------------------------------------------------------------------------


@needs(BW1 / "build" / BUILD / "src/Black/BlackPCH.pch")
def test_real_directx_is_read_from_the_snapshot_or_not_at_all():
    source, job = b"#include <dinput.h>\n" + (BW1 / SOURCE).read_bytes(), bw1_frozen_job(BUILD)
    every = (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS)
    with short_temp_dir("bw1 directx") as folder:
        pch = [bw1_pch_source(BUILD)]
        without = create_snapshot(folder, "without-1", BW1_HEADER_ROOTS, pch)
        with pytest.raises(SnapshotError, match="directx7.0"):
            compile_against_snapshot(without, source, [job])
        whole = create_snapshot(folder, "whole-1", every, pch, system_roots=BW1_SYSTEM_ROOTS)
        assert compile_against_snapshot(whole, source, [job]).verified
        marked = {DINPUT: "#error the frozen copy\n"}
        other = create_snapshot(folder, "marked-1", every, pch, changed=marked)
        outcome = compile_against_snapshot(other, source, [job]).outcomes[BUILD]
        assert "the frozen copy" in outcome.error
