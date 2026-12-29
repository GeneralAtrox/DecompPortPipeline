"""Clean-room checks shared by TU compilation and independent verification."""
from pathlib import Path

from core.cleanroom import assert_clean_room_path, flag_paths, refuse_forbidden_names
from core.cxx.c_phases import included_names
from core.headers.escape import include_folders, shown_folders
from matching.variant_compile import check_source


def check_inputs(job, source, headers):
    check_source(source.decode("utf-8", "surrogateescape"))
    base = assert_clean_room_path(job.working_dir or Path.cwd())
    roots = {base}
    for path in (*headers, *job.support_files):
        roots.add(assert_clean_room_path(path))
    for path in (*flag_paths(job.flags), *include_folders(job.flags)):
        roots.add(assert_clean_room_path(base / path))
    for key, value in job.env.items():
        if key.upper() == "CL6_MAP":
            continue
        for part in value.split(";"):
            if part.strip(' "'):
                roots.add(assert_clean_room_path(base / part.strip(' "')))
    for shown, real in shown_folders(job.env):
        assert_clean_room_path(base / shown)
        roots.add(assert_clean_room_path(base / real))
    names = included_names(source)
    for text in job.sealed_files:
        names.update(included_names(text.data))
    for name in names:
        refuse_forbidden_names(name)
        for root in roots:
            assert_clean_room_path(root / name)
