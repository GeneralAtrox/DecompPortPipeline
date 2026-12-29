"""Try requested header changes on a copy, with the compilers of all builds.

A change passes only if every class comes out as before, apart from what was asked for: the changed
one, every class that derives from it, and every class that holds one of those.
"""
from __future__ import annotations

import re
import time
from collections.abc import Iterable, Mapping, Sequence, Set
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock

from core.filelock import FileLock
from core.headers.promotion import PromotionProof
from core.headers.compile import ONE_READER, HeaderCompiler
from core.headers.dependents import blamed_headers, find_dependents, missing_headers
from core.headers.declaration import ChangeRefused, declaration_text, refuse_unless_inert
from core.headers.edit import Edit, edit_header
from core.headers.index import HeaderTree
from core.headers.overriders import unproven_overriders
from core.headers.snapshot import (
    PchSource,
    create_snapshot,
    discard_snapshot,
    frozen,
    load_snapshot,
    snapshot_root,
    SnapshotError,
)
from core.headers.sources import HeaderSources
from core.headers.lean_proof import (
    Layout,
    Questions,
    check_lean,
    include_lines,
    measure,
    questions_about,
)
from core.headers.lean_select import LeanContext, project_classes
from core.schema import HeaderChangeRequest
from core.stamp import DEFAULT_SHORT_ROOT, short_temp_dir
from core.headers.type_facts import TypeFacts
from core.headers.virtual_tables import has_overloads
from matching.multi_ver import CompileError

_Asked = tuple[HeaderChangeRequest, Edit]
_NOTHING = {"described": (), "tables": ()}


class Refused(Exception):
    """The batch may not become a snapshot."""


@dataclass(frozen=True)
class _Scope:
    """What one build is asked about the changed classes and all that depend on them."""

    asked: Questions
    homes: Mapping[str, Path]  # the headers of those that depend on them
    lines: str = ""  # includes those headers
    unread: frozenset[str] = frozenset()  # dependents whose headers this build can't compile
    bodies: frozenset[tuple[str, int]] = frozenset()  # file and start of the body of each

    def without(self, headers: Set[Path]) -> _Scope:
        gone = {name for name, home in self.homes.items() if home in headers}
        kept = {
            key: tuple(name for name in getattr(self.asked, key) if name not in gone)
            for key in _NOTHING
        }
        homes = {name: home for name, home in self.homes.items() if name not in gone}
        return replace(self, asked=replace(self.asked, **kept), homes=homes, unread=frozenset(gone))


class Canary:
    """Tries requests on the headers of a snapshot. One tree per build is kept for all trials, and
    all of them have to be done by `deadline`, a time of `time.perf_counter`."""

    def __init__(
        self, workspace: Path, folder: Path, pch_sources: Sequence[PchSource], deadline: float
    ) -> None:
        self.workspace, self.folder = workspace, folder
        self.snapshot = load_snapshot(folder)
        self.pch_sources = tuple(
            src if src.compiler.codeview else replace(src, compiler=src.compiler.with_type_records())
            for src in pch_sources
        )
        self.proof: PromotionProof | None = None
        self.staged: set[str] = set()
        self.deadline, self.checks = deadline, 0
        self.unread: dict[str, tuple[str, ...]] = {}  # dependents that a build can't compile
        self.roots = [folder / "headers" / root.name for root in self.snapshot.header_roots]
        self.system = tuple(p for p, r in zip(self.roots, self.snapshot.header_roots) if r.is_system)
        self.sources = HeaderSources(self.snapshot.project_folders(folder))
        self.compilers = {
            source.compiler.build_id: frozen(folder, self.snapshot, source.compiler)
            for source in self.pch_sources
        }
        self.trees: dict[str, HeaderTree] = {}
        self.one_at_a_time = Lock()
        # What `_learn` found out, and about which classes.
        self.names: list[str] = []
        self.slotted: set[tuple[str, str]] = set()  # classes with new functions, and their words
        self.scopes: dict[str, _Scope] = {}
        self.layouts: dict[str, Layout] = {}
        # What was learned about headers that don't compile on their own: those that have to be
        # read before them, and by build those that never do.
        self.first: tuple[Path, ...] = ()
        self.broken: dict[str, set[Path]] = {build: set() for build in self.compilers}

    @property
    def is_late(self) -> bool:
        return time.perf_counter() >= self.deadline

    def in_time(self, compiler: HeaderCompiler) -> HeaderCompiler:
        left = self.deadline - time.perf_counter()
        if left <= 0:
            raise Refused("the canary took too long")
        return replace(compiler, timeout_s=min(compiler.timeout_s, left))

    def attempt(self, requests: Sequence[HeaderChangeRequest], wave_id: str) -> Path:
        """The new snapshot, or `Refused`. Each build is checked by its own compiler."""
        trees, texts, layouts, edits = self._change(requests)
        names, scopes = self.names, self.scopes
        pending = self.staged.intersection(r.request_id for r in requests)
        if pending and not self.proof:
            raise Refused("no binary proof")
        values = {}
        # Keep unproved snapshots out of the wave directory. Publish the exact files
        # checked by the callers, including the PCHs, in a single same-volume rename.
        root = DEFAULT_SHORT_ROOT
        if drive := self.workspace.absolute().drive:
            root = Path(drive + "/tmp")
        scratch = short_temp_dir(f"proof {wave_id}", root) if self.proof else nullcontext(self.workspace)
        with scratch as home, ThreadPoolExecutor(len(self.compilers) + 1) as pool:
            self._refuse_lean(trees, layouts)
            folder = self._create(Path(home), wave_id, texts)
            try:
                unproven = pool.submit(self._refuse_unproven, edits)  # the compilers are slower
                snapshot = load_snapshot(folder)
                compilers = {
                    s.compiler.build_id: frozen(folder, snapshot, s.compiler)
                    for s in self.pch_sources
                }
                self._refuse_any(
                    pool.map(
                        lambda b: self._check_all(
                            trees[b], layouts[b], names, scopes[b], compilers[b], values
                        ),
                        trees,
                    )
                )
                unproven.result()
                if self.proof:
                    wanted = []
                    for request, edit in edits:
                        if request.kind == "decl_count_window" and request.request_id not in pending:
                            continue
                        ref = self.proof.evidence(request, edit, values)
                        if request.request_id in pending:
                            wanted.append((request.function, ref))
                    if wanted or any(c.matched for c in self.proof.callers):
                        self.proof.corroborate(folder, wanted, self.deadline)
                    dest = snapshot_root(self.workspace) / wave_id
                    with FileLock(dest.with_name(f"{wave_id}.lock")):
                        if dest.exists():
                            raise SnapshotError(f"wave {wave_id} already exists")
                        folder.rename(dest)
                        folder = dest
            except BaseException:
                discard_snapshot(folder)
                raise
        return folder

    def check_alone(self, requests: Sequence[HeaderChangeRequest]) -> None:
        """Compile the changed classes on their own, without a PCH and without the classes that
        depend on them: a quick way to `Refused`."""
        trees, _, layouts, edits = self._change(requests)
        self._refuse_unproven(edits)
        self._refuse_lean(trees, layouts)

    def _refuse_lean(self, trees: Mapping[str, HeaderTree], layouts: Mapping[str, Layout]) -> None:
        with ThreadPoolExecutor(len(self.compilers)) as pool:
            self._refuse_any(pool.map(lambda b: self._check_lean(trees[b], layouts[b], b), trees))

    def _change(
        self, requests: Sequence[HeaderChangeRequest]
    ) -> tuple[dict[str, HeaderTree], dict[Path, str], dict[str, Layout], list[_Asked]]:
        """Every build's changed headers, the layouts that have to come out, and the edits."""
        self._learn(requests)
        layouts = dict(self.layouts)
        trees, edits = self._edit(requests, layouts)
        return trees, {edit.path: edit.text for _, edit in edits}, layouts, edits

    def _learn(self, requests: Sequence[HeaderChangeRequest]) -> None:
        """Ask the compilers about the classes as they are. What they said for a whole batch does
        for each of its requests."""
        names = list(dict.fromkeys(request.target_type for request in requests))
        slotted = {
            (request.target_type, word)
            for request in requests
            if request.kind == "fix_vtable_slot"
            for word in re.findall(r"\w+", request.proposed_c_decl)
        }
        if self.layouts and set(names) <= set(self.names) and slotted <= self.slotted:
            return
        # One build goes ahead. While its compiler runs, the trees of the others are made, and
        # what it learns about the headers spares them failures.
        ahead, *others = self.compilers
        scope = self._scope(ahead, names, slotted)
        with ThreadPoolExecutor(len(self.compilers)) as pool:
            first = pool.submit(self._truth, names, scope, ahead)
            rest = pool.map(lambda b: self._truth(names, self._scope(b, names, slotted), b), others)
            found = [first.result(), *rest]
        scopes = {build: scope for build, (scope, _) in zip(self.compilers, found)}
        self._refuse_unread(scopes)
        self.names, self.slotted, self.scopes = names, slotted, scopes
        self.layouts = {build: layout for build, (_, layout) in zip(self.compilers, found)}
        self.checks += sum(layout.count for layout in self.layouts.values())

    def _refuse_any(self, found: Iterable[tuple[str, ...]]) -> None:
        for build, wrong in zip(self.compilers, found):
            if wrong:
                raise Refused(f"{build}: {'; '.join(wrong[:4])}")

    def _refuse_unread(self, scopes: Mapping[str, _Scope]) -> None:
        """A header that a build can't compile, changed or not, is in none of its units. A class
        that no build can show is one that nothing is known about."""
        shown = {name for scope in scopes.values() for name in scope.homes}
        for build, scope in scopes.items():
            if lost := sorted(scope.unread - shown):
                raise Refused(f"no build can compile the headers of {', '.join(lost[:4])}")
            self.unread[build] = tuple(sorted({*self.unread.get(build, ()), *scope.unread}))

    # --- the headers as they are --------------------------------------------------------------

    def _tree(self, build: str) -> HeaderTree:
        if build not in self.trees:
            defines, known = self.compilers[build].defines, next(iter(self.trees.values()), None)
            tree = known.with_defines(defines) if known else HeaderTree(self.sources, defines)
            self.trees[build] = tree
        return self.trees[build]

    def _scope(self, build: str, names: Sequence[str], slotted: Set[tuple[str, str]]) -> _Scope:
        with self.one_at_a_time:  # it is all Python; more at once would only slow the first down
            return self._find_scope(self._tree(build), names, slotted)

    def _find_scope(self, tree: HeaderTree, names: Sequence[str], slotted: Set[tuple[str, str]]) -> _Scope:
        context, asked = _project(tree, names)
        others = find_dependents(tree, names)
        described = dict.fromkeys([*asked.described, *(decl.qualified for decl in others)])
        said = {word for _, word in slotted}
        tables = [*asked.tables, *(d.qualified for d in others if has_overloads(tree, d, said))]
        for name in {name for name, _ in slotted}:
            decl = tree.find_type(name)
            if decl is not None and tree.has_virtuals(decl):
                tables.append(decl.qualified)
        asked = replace(asked, described=tuple(described), tables=tuple(dict.fromkeys(tables)))
        homes = {decl.qualified: Path(decl.file) for decl in others}
        return _Scope(asked, homes, bodies=frozenset((d.file, d.body[0]) for d in others))

    def _truth(self, names: Sequence[str], whole: _Scope, build: str) -> tuple[_Scope, Layout]:
        """What the snapshot's own PCH and headers say about the classes."""
        compiler, tree = self.compilers[build], self.trees[build]
        context, asked = _project(tree, names)
        if not compiler.codeview:
            return whole, self._portable(tree, whole, compiler)
        lines = include_lines(context, self.sources)
        with ThreadPoolExecutor(1) as side:
            layout = side.submit(measure, self.in_time(compiler), lines, replace(asked, **_NOTHING))
            scope, types = self._describe_whole(whole, lines, build)
            return scope, replace(layout.result(), types=types)

    def _describe_whole(self, whole: _Scope, lines: str, build: str) -> tuple[_Scope, TypeFacts]:
        """The type records of all that can be read, with the scope that this is."""
        compiler, broken, tree = self.compilers[build], self.broken[build], self.trees[build]
        while True:
            scope, first = whole.without(broken), [p for p in self.first if p not in broken]
            read = dict.fromkeys([*first, *scope.homes.values()])
            scope = replace(scope, lines=lines + _includes(read, self.sources))
            try:
                return scope, self._describe(compiler, scope)
            except CompileError as error:
                if more := missing_headers(tree, error, {*first, *broken}):
                    self.first = tuple(dict.fromkeys([*more, *self.first]))
                elif blamed := blamed_headers(tree, error, read):
                    broken |= blamed
                else:
                    raise CompileError(f"{build}: what depends on them can't be read: {error}") from error

    def _describe(self, compiler: HeaderCompiler, scope: _Scope) -> TypeFacts:
        source = scope.lines + scope.asked.probes
        unit = self.in_time(compiler).with_type_records().compile(source)
        with ONE_READER:
            self.in_time(compiler)  # others may have been at it for long
            return scope.asked.read_facts(unit)

    # --- the changed ones ---------------------------------------------------------------------

    def _edit(
        self, requests: Sequence[HeaderChangeRequest], layouts: dict[str, Layout]
    ) -> tuple[dict[str, HeaderTree], list[_Asked]]:
        """Every build's tree with the new texts. `layouts` is changed to what has to come out."""
        trees, edits = dict(self.trees), []
        for request in requests:
            home = next((e.build_id for e in request.evidence if e.build_id in trees), None)
            if home is None:
                raise ChangeRefused("the evidence is from none of the snapshot's builds")
            seen = layouts[home].types.of(request.target_type)
            edit = edit_header(request, trees[home], layouts[home])
            for build, compiler in self.compilers.items():
                if not compiler.codeview:
                    from core.headers.portable import require_public_edit

                    require_public_edit(trees[build], edit)
            edits.append((request, edit))
            for build, layout in layouts.items():
                is_same = layout.types.of(request.target_type) == seen
                trees[build] = trees[build].with_changes({edit.path: edit.text})
                layouts[build] = (edit if is_same else edit.on_other_layout()).after(layout)
        return trees, edits

    def _refuse_unproven(self, edits: Sequence[_Asked]) -> None:
        """What the compilers are not asked about, but a change may reach."""
        for request, edit in edits:
            for build in self.trees:
                self._refuse_unproven_on(request, edit, build)

    def _refuse_unproven_on(self, request: HeaderChangeRequest, edit: Edit, build: str) -> None:
        tree, target = self.trees[build], request.target_type
        if edit.function:
            names = {edit.function, edit.removed.partition("(")[0]}
            shown = self.scopes[build].bodies
            if found := unproven_overriders(tree, target, names, shown, self.system):
                raise ChangeRefused(
                    f"{build}: nothing shows the virtual tables of {', '.join(found[:4])}, which "
                    f"may derive from {target} and override {' or '.join(sorted(names))}"
                )
        elif request.kind == "decl_count_window" and (decl := tree.find_type(target)):
            refuse_unless_inert(declaration_text(request.proposed_c_decl), tree, decl)

    def _check_lean(self, tree: HeaderTree, layout: Layout, build: str) -> tuple[str, ...]:
        if not self.compilers[build].codeview:
            return ()  # Full console headers are probed together with their dependents.
        context, asked = _project(tree, self.names)
        known, asked = replace(layout, types=TypeFacts()), replace(asked, **_NOTHING)
        return check_lean(context.text, known, self.in_time(self.compilers[build]), asked)

    def _check_all(
        self, tree: HeaderTree, layout: Layout, names: Sequence[str], scope: _Scope,
        compiler: HeaderCompiler, values: dict,
    ) -> tuple[str, ...]:  # fmt: skip
        """The changed classes through the new PCH, and all that depend on them."""
        context, asked = _project(tree, names)
        if not compiler.codeview:
            found = self._portable(tree, scope, compiler)
            values[compiler.build_id] = found.values
            return layout.differences(found)
        lines = include_lines(context, tree.sources)
        with ThreadPoolExecutor(1) as side:
            found = side.submit(measure, self.in_time(compiler), lines, replace(asked, **_NOTHING))
            types = self._describe(compiler, scope)
            values[compiler.build_id] = found.result().values
            return layout.differences(replace(found.result(), types=types))

    def _portable(self, tree: HeaderTree, scope: _Scope, compiler: HeaderCompiler) -> Layout:
        from core.headers.portable import probe_layout

        context, asked = _project(tree, scope.asked.described)
        return probe_layout(self.in_time(compiler), context, asked, tree.sources)

    def _create(self, workspace: Path, wave_id: str, texts: Mapping[Path, str]) -> Path:
        origins = {root: r.origin for root, r in zip(self.roots, self.snapshot.header_roots)}
        system = [root for root, r in zip(self.roots, self.snapshot.header_roots) if r.is_system]
        fresh = [
            replace(s, prebuilt=None, companions=(), compiler=self.in_time(s.compiler))
            for s in self.pch_sources if s.compiler.pch_header
        ]
        return create_snapshot(
            workspace, wave_id, self.roots, fresh, changed=texts, origins=origins,
            system_roots=system,
        )  # fmt: skip


def _includes(paths: Iterable[Path], sources: HeaderSources) -> str:
    return "".join(f'#include "{sources.relative(path)}"\n' for path in paths)


def _project(tree: HeaderTree, names: Sequence[str]) -> tuple[LeanContext, Questions]:
    context = project_classes(tree, list(dict.fromkeys(names)))
    return context, questions_about(context.classes, tree)
