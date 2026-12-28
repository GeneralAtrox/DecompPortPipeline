"""Where the stages meet: matches that become examples in later dossiers, and Mode B verdicts that
the audit and the monitor read."""
from __future__ import annotations

import json

import pytest

from core.audit_fixture import FIRST, SECOND, add_match, small_workspace
from core.onboard.prepare_neighbors import Neighbors
from core.workspace_facts import read_facts
from modes.mode_b.object import BlockerProvenance, ModeBVerdict
from modes.mode_b.records import read_mode_b, record_mode_b
from tests.test_prepare_cli import NAMES, done, run, workspace

SOURCE = "void Abode::F3()\n{\n    Wood = 3; // as it was matched\n}\n"
EVIDENCE = ("the linker's map lists Hut.obj after Pen.obj, which no order of the sources gives",)


def test_prepare_shows_matched_neighbors(work):
    project = workspace(work)
    home = project.parent
    done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    args = ("prepare", "--project", str(project), "--no-ghidra", "--json")

    def dossiers() -> dict[str, str]:
        done(run(*args))
        output = home / ".work" / "prepare"
        rows = json.loads((output / "index.json").read_bytes())["functions"]
        return {row["name"]: (output / row["dossier"]).read_text(encoding="utf-8") for row in rows}

    assert not any("Wood = 3;" in text for text in dossiers().values())
    entry = add_match(home, NAMES[3], SOURCE)
    after = dossiers()
    assert "Wood = 3;" in after[NAMES[2]] and "Wood = 3;" not in after[NAMES[3]]
    assert "Wood = 3;" not in after[NAMES[8]], "a function of another unit"
    (home / entry.matched_source_path).write_text(SOURCE.replace("3;", "4;"), encoding="utf-8")
    assert not any("Wood = " in text for text in dossiers().values()), "it was changed since"


def test_neighbors_of_one_unit(work):
    root = small_workspace(work / "ws").parent
    add_match(root, FIRST, "int Hut::Tick(int k)\n{\n    return k;\n}\n")
    units = {FIRST: "Hut.cpp", SECOND: "Hut.cpp"}
    for unit in ("Pen.cpp", ""):
        assert Neighbors(root, units | {SECOND: unit}).of(SECOND) == ()
    shown = "".join(Neighbors(root, units).of(FIRST))
    assert "Hut::Draw" in shown and "Tick" not in shown, "its own source is no example"


def test_mode_b_verdict_is_what_the_audit_reads(work):
    root = small_workspace(work / "ws").parent
    before = read_facts(root).placement(SECOND)
    assert before.mode == "mode_a" and not before.blockers
    blocker = BlockerProvenance("link_order", "Hut.cpp", "Hut.obj stands after Pen.obj", EVIDENCE)
    record_mode_b(root, before.unit, ModeBVerdict(True, (), {("V1", SECOND): None}, blocker))
    facts = read_facts(root)
    assert facts.mode_b[before.unit] == read_mode_b(root)[before.unit]
    after = facts.placement(SECOND)
    assert (after.mode, after.unit) == ("mode_b", before.unit)
    assert "link order: Hut.obj stands after Pen.obj" in after.blockers[0]
    assert EVIDENCE[0] in after.blockers[0]


@pytest.mark.plant
def test_plant_refused_mode_b_verdict_is_not_recorded(work):
    root = small_workspace(work / "ws").parent
    with pytest.raises(ValueError, match="not accepted"):
        record_mode_b(root, "Hut.cpp", ModeBVerdict(False, ("no blocker",), {}, None))
    assert read_mode_b(root) == {}
