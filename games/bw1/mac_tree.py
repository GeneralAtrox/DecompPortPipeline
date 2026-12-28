"""The files of a bw1-decomp checkout, on disk or at a revision, and the lines that a change edits.

Git is only asked to read: nothing here writes into the checkout, its index included.
"""
from __future__ import annotations

import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property

from core.worker.sandbox_exec import SandboxExec
from games.bw1.modules import Lists, parse_lists

CPP = (".h", ".hpp", ".inl", ".cpp", ".c")
HEADER_KINDS = CPP[:3]
_UNIT = re.compile(r"^[^#\n]*Object\(\s*(Matching|NonMatching|Equivalent),\s*\"([^\"]+)\"", re.M)  # of configure.py
VENDORED = ("src/GameSpy/", "src/zlib/", "src/jpeg/", "src/mpg123/", "src/bink/", "src/IFC/")
_TIMEOUT_S = 300.0
_COMMAND_MAX = 24_000  # characters: Windows takes no command line of 32 768 or more
_FEW = 32  # files that are read before threads for it would have started


def _run(repo, args, data=None):
    return SandboxExec.run(["git", "-c", "core.quotepath=off", *args], cwd=repo, input=data, capture_output=True,
                          env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"}, timeout=_TIMEOUT_S)


def git(repo, *args, ok=(0,), data=None):
    result = _run(repo, args, data)
    if result.returncode not in ok:
        shown = " ".join(args)
        sys.exit(f"git {shown[:200]}{'...' * (len(shown) > 200)}: {result.stderr.decode(errors='replace').strip()}")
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
        self._lists, self._symbols = {}, {}
        self.repo, self.rev, self.cache = repo, rev if rev is None else check_ref(rev), {}

    def load(self, paths):
        paths = [p for p in dict.fromkeys(paths) if p not in self.cache]
        if not paths:
            return
        if self.rev is None:
            if len(paths) < _FEW:
                self.cache.update(zip(paths, map(self._read, paths)))
                return
            with ThreadPoolExecutor() as pool:  # Windows takes its time to open a file
                self.cache.update(zip(paths, pool.map(self._read, paths)))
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

    def _read(self, path):
        try:
            with open(os.path.join(self.repo, path), encoding="utf-8", errors="replace") as file:
                return file.read()
        except (FileNotFoundError, NotADirectoryError):
            return ""
        except PermissionError:  # what Windows says of a folder
            if os.path.isdir(os.path.join(self.repo, path)):
                return ""
            raise

    def text(self, path):
        self.load([path])
        return self.cache[path]

    @cached_property
    def source_paths(self):
        """The spelling Git uses for each source, including untracked files in a working-tree check."""
        roots = ("--", "src", "include")
        if self.rev is None:
            paths = git(self.repo, "ls-files", "-z", *roots).split("\0")
            paths += git(self.repo, "ls-files", "-z", "--others", "--exclude-standard", *roots).split("\0")
        else:
            paths = git(self.repo, "ls-tree", "-r", "-z", "--name-only", "--full-tree", self.rev, *roots).split("\0")
        return {path.casefold(): path for path in paths if ours(path)}

    def companions(self, path, kinds):
        stem = path.rsplit(".", 1)[0].casefold()
        return [found for kind in kinds if (found := self.source_paths.get(stem + kind))]

    def lists(self, version):
        """Resolve the checked revision's own lists, including standalone split evidence."""
        if version in self._lists:
            return self._lists[version]
        base = f"config/{version}"
        if self.rev is None:
            found = {p.relative_to(self.repo).as_posix() for p in (self.repo / base).rglob("*") if p.is_file()}
        else:
            found = set(git(self.repo, "ls-tree", "-r", "-z", "--name-only", "--full-tree",
                            self.rev, "--", base).split("\0"))
        lists = parse_lists(version, self.text(f"{base}/config.yml"))
        for path in sorted(found):
            if path.count("/") == 3 and path.endswith(("/symbols.txt", "/splits.txt")):
                folder, _ = path.rsplit("/", 1)
                if not any(path in (row.symbols, row.splits) for row in lists.values()):
                    lists.setdefault(folder.split("/")[-1], Lists(folder + "/symbols.txt", folder + "/splits.txt"))
        # Preserve the primary/lexical tie-break when several fragments export a name.
        order = sorted(lists, key=lambda mod: (mod is not None, lists[mod].symbols))
        result = {mod: lists[mod] for mod in order if {lists[mod].symbols, lists[mod].splits} & found}
        self._symbols[version] = [row.symbols for row in result.values() if row.symbols in found]
        self._lists[version] = result
        return result

    def symbol_files(self, version):
        self.lists(version)
        return self._symbols[version]

    def has_main_symbols(self, version):
        rows = self.lists(version)
        return None in rows and rows[None].symbols in self.symbol_files(version)

    def grep(self, *args, paths=("src", "include")):
        """The lines that `git grep` prints. The last argument is the pattern; there may be any number of paths. None is
        the whole repository, and no path at all is nothing to search."""
        if paths is not None and not (paths := tuple(paths)):
            return []
        data = None
        if len(args[-1]) > _COMMAND_MAX // 2:
            options = args[:-2] if args[-2:-1] == ("-e",) else args[:-1]  # else git would look for `-f`
            args, data = (*options, "-f", "-"), args[-1].encode()
        rev = [self.rev] if self.rev else ["--untracked"]
        cut = len(self.rev) + 1 if self.rev else 0
        if self.rev is None:
            args = (*rev, *args)
            rev = []
        cut = 0 if "-h" in args else cut
        lines = []
        for batch in [()] if paths is None else _batches(paths, _COMMAND_MAX - sum(len(arg) + 3 for arg in args)):
            lines += [line[cut:] for line in git(self.repo, "grep", *args, *rev, "--", *batch, ok=(0, 1), data=data).splitlines()]
        return lines


def _batches(paths, room):
    """The paths in as many parts as command lines with that much room need."""
    batch, used = [], 0
    for path in paths:
        size = len(path) + 3  # a space, and quotes
        if batch and used + size > room:
            yield batch
            batch, used = [], 0
        batch.append(path)
        used += size
    yield batch


def matching_units(tree):
    """The .cpp files of which configure.py says, for every build, that all is decompiled."""
    units = {"Matching": set(), "NonMatching": set(), "Equivalent": set()}
    for state, name in _UNIT.findall(tree.text("configure.py")):
        units[state].add("src/" + name)
    return units["Matching"] - units["NonMatching"] - units["Equivalent"]


def changed_units(touched, before, tree):
    """(the .cpp files that a change edits or marks as Matching, those of them that it marks)"""
    finished = matching_units(tree) - matching_units(before)
    return {path for path in touched if not path.endswith(HEADER_KINDS)} | finished, finished


def own_headers(units, tree):
    """The headers with the names of these .cpp files: `Room.h` of `Room.cpp`, edited or not."""
    paths = [p for path in sorted(units) for p in tree.companions(path, HEADER_KINDS)]
    tree.load(paths)
    return {path for path in paths if tree.text(path)}


def is_edited(added, d):
    """Whether one of these lines, a set or a range of them, is in the head of a declaration."""
    if isinstance(added, range):
        return d.start < added.stop and d.head_end >= added.start
    return not added.isdisjoint(range(d.start, d.head_end + 1))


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
