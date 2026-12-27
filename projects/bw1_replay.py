"""Replay BW1 Mode A lint on commit pairs. Never check out or run project code."""
from __future__ import annotations

import os
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.sandbox_exec import SandboxExec
from core.stamp import hash_tree, short_temp_dir
from projects.base import AdapterError
from projects.bw1_change import Change, commit_id
from projects.bw1_lint import ChangeLint, lint
from projects.bw1_project_copy import git_bytes


def replay(root: Path, refs: list[str], limit: int = 3) -> list[ChangeLint]:
    """Use explicit commits, or recent first-parent PRs. Pin both sides before linting."""
    root = assert_clean_room_path(root).resolve()
    if not (root / ".git").exists() or limit < 1:
        raise AdapterError("expected a Git checkout and a positive replay limit")
    commits = [commit_id(root, ref) for ref in refs]
    if not commits:
        commits = git_bytes(
            root, "rev-list", "--first-parent", "--min-parents=1", f"--max-count={limit}",
            "--extended-regexp", "--grep=#[0-9]+", "HEAD",
        ).decode().splitlines()
    if not commits:
        raise AdapterError("no historical PRs found")
    results = []
    for head in commits:
        change = Change(root, commit_id(root, head + "^1"), head)
        if not all(change.configures):
            raise AdapterError(f"{head}: missing BW1 configure.py")
        result = lint(change)
        if not result.reports:
            raise AdapterError(f"{head}: no BW1 sources or headers checked")
        results.append(result)
    return results


def _history(root: Path) -> None:
    """Build a private history with fixed author, dates and blobs. No checkout is needed."""
    if any(root.iterdir()):
        raise ValueError("replay fixtures require an empty private directory")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    SandboxExec.run(
        ["git", "init", "--quiet", "--template=", "-b", "main"], cwd=root, env=env,
        capture_output=True, check=True, timeout=30,
    )
    stream = bytearray()
    for number, source in enumerate((
        "int Value() { return 0; }",
        "int Value() { return 1; }",
        "static int Depths[] = { 1, 2 };\nint Value() { return Depths[0]; }",
        "int Value() { return 2; }",
    )):
        title = f"Change (#{number})" if number else "Base"
        stream.extend(f"commit refs/heads/main\ncommitter Gate <gate@invalid> 100000000{number} +0000\n"
                      f"data {len(title)}\n{title}\n".encode())
        for name, text in (("configure.py", 'Object(NonMatching, "Black/Value.cpp")'),
                           ("src/Black/Value.cpp", source)):
            stream.extend(f"M 100644 inline {name}\ndata {len(text)}\n{text}\n".encode())
        stream.extend(b"\n")
    SandboxExec.run(
        ["git", "fast-import", "--quiet"], cwd=root, env=env, input=bytes(stream),
        capture_output=True, check=True, timeout=30,
    )
    (root / "configure.py").write_text("raise AssertionError('working tree used')")


def replay_plants() -> dict:
    with short_temp_dir("bw1-historical-prs") as root:
        _history(root)
        before = hash_tree(root)
        results = replay(root, [])
        unchanged = before == hash_tree(root)
        outcomes = [result.passed for result in results]
        rules = [finding.rule for _, finding in results[1].bans] if len(results) == 3 else []
        return {"passed": unchanged and outcomes == [True, False, True] and "unannotated-data" in rules,
                "unchanged": unchanged, "commits": outcomes, "rejected_by": rules}


def live_replay(root: Path, refs: list[str], limit: int) -> dict:
    results = replay(root, refs, limit)
    return {"passed": all(r.passed for r in results), "commits": [
        {"base": r.change.old, "ref": r.change.ref, "files": len(r.reports),
         "bans": [f"{path}:{one.line} {one.rule}" for path, one in r.bans]}
        for r in results
    ]}
