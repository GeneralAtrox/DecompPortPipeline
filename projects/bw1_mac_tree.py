"""The files of a bw1-decomp checkout, on disk or at a revision, and the lines that a change edits.

Git is only asked to read: nothing here writes into the checkout, its index included.
"""
from __future__ import annotations

import os
import re
import sys

from core.sandbox_exec import SandboxExec

CPP = (".h", ".hpp", ".inl", ".cpp", ".c")
HEADER_KINDS = CPP[:3]
VENDORED = ("src/GameSpy/", "src/zlib/", "src/jpeg/", "src/mpg123/", "src/bink/", "src/IFC/")
_TIMEOUT_S = 300.0


def _run(repo, args, data=None):
    return SandboxExec.run(["git", "-c", "core.quotepath=off", *args], cwd=repo, input=data, capture_output=True,
                          env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"}, timeout=_TIMEOUT_S)


def git(repo, *args, ok=(0,)):
    result = _run(repo, args)
    if result.returncode not in ok:
        sys.exit(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode("utf-8", errors="replace")


def ref_problem(ref):
    """Why git may not get this text as a revision, or ''. It would take `--output=<file>` for an option and write the file."""
    if not ref:
        return "an empty revision"
    return f"not a revision: {ref}" if ref.startswith(("-", "^")) else ""


def check_ref(ref):
    if problem := ref_problem(ref):
        sys.exit(problem)
    return ref


def commit_of(repo, ref):
    return git(repo, "rev-parse", "--verify", "--end-of-options", check_ref(ref) + "^{commit}").strip()


def merge_base(repo, old, new):
    return git(repo, "merge-base", "--end-of-options", check_ref(old), check_ref(new)).strip()


def ours(path):
    return path.startswith(("src/", "include/")) and path.lower().endswith(CPP) and not path.startswith(VENDORED)


class Tree:
    """File contents at a revision, or in the working tree (rev None)."""

    def __init__(self, repo, rev):
        self.repo, self.rev, self.cache = repo, rev if rev is None else check_ref(rev), {}

    def load(self, paths):
        paths = [p for p in dict.fromkeys(paths) if p not in self.cache]
        if not paths:
            return
        if self.rev is None:
            for path in paths:
                file = self.repo / path
                self.cache[path] = file.read_text(encoding="utf-8", errors="replace") if file.is_file() else ""
            return
        done = _run(self.repo, ["cat-file", "--batch"], "".join(f"{self.rev}:{p}\n" for p in paths).encode())
        if done.returncode:
            sys.exit(f"git cat-file --batch: {done.stderr.decode(errors='replace').strip()}")
        data = done.stdout
        at = 0
        for path in paths:
            end = data.index(b"\n", at)
            head = data[at:end].split()
            at = end + 1
            if head[-1] == b"missing":
                self.cache[path] = ""
                continue
            size = int(head[-1])
            self.cache[path] = data[at:at + size].decode("utf-8", errors="replace").replace("\r\n", "\n")
            at += size + 1

    def text(self, path):
        self.load([path])
        return self.cache[path]

    def symbol_files(self, version):
        """The symbols.txt files of a version that are there: the program's own first, then those of its modules."""
        base = f"config/{version}"
        if self.rev is None:
            found = [p.relative_to(self.repo).as_posix() for p in (self.repo / base).rglob("symbols.txt")]
        else:
            found = [p for p in git(self.repo, "ls-tree", "-r", "-z", "--name-only", "--full-tree", self.rev, "--", base).split("\0")
                     if p.endswith("/symbols.txt")]
        return sorted((p for p in found if p.count("/") in (2, 3)), key=lambda p: (p.count("/"), p))

    def grep(self, *args, paths=("src", "include")):
        rev = [self.rev] if self.rev else ["--untracked"]
        cut = len(self.rev) + 1 if self.rev else 0
        if self.rev is None:
            args = (*rev, *args)
            rev = []
        out = git(self.repo, "grep", *args, *rev, "--", *paths, ok=(0, 1))
        return [line[cut:] if "-h" not in args else line for line in out.splitlines()]


def strip_line_comment(line):
    return re.sub(r"//.*", "", line).strip()


def changed_lines(repo, old, new):
    """{path: (added line numbers, {line after which code was deleted})}, {path: [added text]}"""
    # The prefixes are spelled out: diff.noprefix or diff.mnemonicPrefix in a user's config would hide every file.
    args = ["diff", "-U0", "-M", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", "--end-of-options",
            check_ref(old), *([] if new is None else [check_ref(new)])]
    touched, path, name, line, prev = {}, None, "", 0, 0
    for text in git(repo, *args, "--", "src", "include").split("\n"):
        if text.startswith("+++ "):
            name = text[4:].strip()
            path = name[2:] if name.startswith("b/") and ours(name[2:]) else None
            if path:
                touched[path] = (set(), set())
        elif text.startswith("diff --git "):
            path, name = None, text.rpartition(" b/")[2]
        elif text.startswith(("rename to ", "new mode ")):  # perhaps nothing else: seen, with no edited line
            if ours(name):
                touched[name] = (set(), set())
        elif path is None or text.startswith("--- "):
            continue
        elif text.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", text)
            line = int(m.group(1))
            prev = line if m.group(2) == "0" else line - 1
        elif text.startswith("+"):
            touched[path][0].add(line)
            line += 1
        elif text.startswith("-") and strip_line_comment(text[1:]):
            touched[path][1].add(prev)
    if new is None:
        for path in git(repo, "ls-files", "--others", "--exclude-standard", "--", "src", "include").splitlines():
            if ours(path):
                count = (repo / path).read_text(encoding="utf-8", errors="replace").count("\n") + 1
                touched[path] = (set(range(1, count + 1)), set())
    return touched
