"""The includes and the overriding classes that the third review of Phase 3 found hidden. Each fault
gets through on the code of that review."""
from __future__ import annotations

from functools import partial

import pytest

import core.headers.snapshot as header_snapshot
from core.cxx.c_phases import risky_readings
from core.headers.escape import Reach
from core.headers.opened import can_tell
from core.headers.snapshot import SnapshotError, compile_against_snapshot, create_snapshot
from core.headers.hidden_plants import CONTROLS, FAULTS, HiddenProject
from core.headers.layout_plants import SOURCE
from core.stamp import short_temp_dir
from matching.bench_5ver import BW1
from matching.bench_5ver import SOURCE as BW1_SOURCE
from matching.bench_headers import (
    BW1_HEADER_ROOTS,
    BW1_SYSTEM_ROOTS,
    bw1_frozen_job,
    bw1_pch_source,
)
from tests.test_formats_and_arch import needs
from tests.test_phase3_recheck_plants import BUILD, _mock
from tests.test_phase3_review_plants import MSVC, _msvc, real

pytestmark = pytest.mark.plant
MSVC7 = MSVC.with_name("7.0")  # the first that has `__pragma`
_msvc7 = partial(_msvc, msvc=MSVC7)


@pytest.fixture(scope="module", params=[
    "mock", pytest.param("msvc", marks=needs(MSVC / "cl.exe")),
    pytest.param("msvc7", marks=needs(MSVC7 / "cl.exe")),
])  # fmt: skip
def project(request):
    with short_temp_dir(f"hidden plants {request.param}") as folder:
        yield HiddenProject(folder, {"mock": _mock, "msvc": _msvc, "msvc7": _msvc7}[request.param])


@pytest.mark.parametrize("fault", FAULTS)
def test_fault_is_rejected(project, fault):
    assert not FAULTS[fault](project)


@pytest.mark.parametrize("control", CONTROLS)
def test_control_is_accepted(project, control):
    assert CONTROLS[control](project)


@pytest.mark.parametrize("data", [
    b"int a;\0", b"int a;\r", b"int a;\r\r\n", b"a\rb\r\n", b"#pragma A(1)", b"#pragma", b"#pragma (1)",
    b"#define warning x", b"#define include_alias x", b"#/**/define/**/pack x", b"??=define pack x",
    b"#def\\\nine pack x", b"#pragma/**/A", b"__pragma(A(1))", b"#define P __pragma\nP(A)",
    b'_Pragma("A(1)")', b'#pragma hdrstop("C:/x.pch")', b"#include <\t D:/x.h>", b"#include < ../x.h>",
    b'#pragma setlocale("japanese")', b'#pragma setlocale(".932")', b'__pragma(setlocale("japanese"))',
    b'_Pragma("setlocale(\\".932\\")")', b'__pragma(warning(push)) __pragma(setlocale(".932"))',
    b"__pragma(warning(push)) __pragma(A(1))",
])  # fmt: skip
def test_what_may_hide_an_include_is_seen(data):
    assert risky_readings(data)


@pytest.mark.parametrize("data", [
    b"int a;\r\nint b;\n", b"#pragma once\r\n#pragma pack(1)\n", b"#pragma warning(disable:4100) // A",
    b"#define PACK pack\n#define packed x", b"__pragma(warning(push))", b"#pragma hdrstop\n",
    b"#include < stdio.h >\n#include \"a/b.h\"", b"#pragma comment(lib, \"C:/x.lib\")",
])  # fmt: skip
def test_ordinary_text_is_not_refused(data):
    assert risky_readings(data) == ()


# --- the compiler's own word ------------------------------------------------------------------


@pytest.fixture(scope="module")
def msvc():
    with short_temp_dir("opened files") as folder:
        yield HiddenProject(folder, _msvc)


@pytest.fixture
def unread(monkeypatch):
    """Nobody looks at the text of a source or a header any more."""
    monkeypatch.setattr(Reach, "refuse_source", lambda *_: None)
    monkeypatch.setattr(header_snapshot, "risky_readings", lambda _: ())


@real
@pytest.mark.parametrize("line", [
    '#include "{0}"', "#include < {0}>", '#inc\0lude "{0}"', '#inc\\\r\r\nlude "{0}"',
    '#define A include_ ## alias\n#pragma A("z.h", "{0}")\n#include "z.h"',
])  # fmt: skip
def test_msvc_itself_tells_of_a_file_outside(msvc, unread, line):
    source = line.replace("{0}", (msvc.extra / "Loose.h").as_posix()).encode() + b"\n" + SOURCE
    job = msvc.job(SOURCE)
    assert can_tell(job)
    with pytest.raises(SnapshotError, match="the compiler opened .*Loose.h"):
        compile_against_snapshot(msvc.snapshot, source, [job])


# With no `\` before a line end or `"`, the bytes say nothing: MSVC 7.0 takes any byte behind a lead
# byte, so only `/E` can tell, by the pragma that it writes.
_UNSEEN = {
    "a quoted byte": "static int dp_c = '\x83\\'; static char* dp_s = \"'/*\";\n@\n// */",
    "two backslashes": 'static char* dp_s = "\x83\\\\"/*";\n@\n// */',
    "a trigraph": 'static char* dp_s = "\x83\\??/"/*";\n@\n// */',
    "a taken quote": 'static char* dp_s = "\x83"x" "/*";\n@\n// */',
    "a taken line end": "// \x83\n/*\n@\n//*/",
}


@needs(MSVC7 / "cl.exe")
@pytest.mark.parametrize("form", _UNSEEN)
def test_msvc_tells_of_a_pasted_locale(form):
    with short_temp_dir("pasted locale") as folder:
        project = HiddenProject(folder, _msvc7)
        include = f'#include "{(project.extra / "Loose.h").as_posix()}"'
        text = '#define C(a,b) a##b\nC(__prag,ma)(setlocale(".932"))\n'
        text += _UNSEEN[form].replace("@", include)
        source, job = text.encode() + b"\n" + SOURCE, project.job(SOURCE)
        assert risky_readings(source) == ()
        with pytest.raises(SnapshotError, match="another locale"):
            compile_against_snapshot(project.snapshot, source, [job])
        assert not project.freezes(text)


@real
def test_a_name_that_only_a_line_directive_gives_is_no_file(msvc):
    job = msvc.job(SOURCE)
    assert msvc.accepts(msvc.snapshot, b'#line 7 "C:\\\\dev\\\\Old.cpp"\n' + SOURCE, job)
    live = str(msvc.extra / "Loose.h").replace("\\", "\\\\").encode()
    assert not msvc.accepts(msvc.snapshot, b'#line 7 "' + live + b'"\n' + SOURCE, job)


def test_the_mock_is_not_asked(work):
    assert not can_tell(HiddenProject(work, _mock).compiler)


@needs(BW1 / "build" / BUILD / "src/Black/BlackPCH.pch")
def test_real_directx_behind_a_blank_is_not_read(monkeypatch):
    lines = b"#include < D:/bw1-decomp/orig/directx7.0/include/dinput.h>\n"
    source, job = lines + (BW1 / BW1_SOURCE).read_bytes(), bw1_frozen_job(BUILD)
    roots = (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS)
    with short_temp_dir("bw1 directx blank") as folder:
        whole = create_snapshot(
            folder, "whole-1", roots, [bw1_pch_source(BUILD)], system_roots=BW1_SYSTEM_ROOTS
        )
        with pytest.raises(SnapshotError, match="the source has .*dinput.h"):
            compile_against_snapshot(whole, source, [job])
        monkeypatch.setattr(Reach, "refuse_source", lambda *_: None)
        with pytest.raises(SnapshotError, match="the compiler opened .*dinput.h"):
            compile_against_snapshot(whole, source, [job])
