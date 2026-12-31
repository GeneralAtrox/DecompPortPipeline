"""Dominator-based SH-4 control flow. Copies belong to edges, never to labels."""
from __future__ import annotations

from collections import Counter


def dominators(blocks, entry):
    """Exact entry dominators and predecessors on the reachable subgraph."""
    preds, todo = {entry: set()}, [entry]
    while todo:
        pc = todo.pop()
        for d in blocks[pc].edges:
            if d not in preds:
                preds[d] = set()
                todo.append(d)
            preds[d].add(pc)
    dom = {p: {p} if p == entry else set(preds) for p in preds}
    changed = True
    while changed:
        changed = False
        for p in preds:
            if p == entry:
                continue
            common = {p} | set.intersection(*(dom[q] for q in preds[p]))
            if dom[p] != common:
                dom[p] = common
                changed = True
    return dom, preds


def natural_loops(dom, preds):
    """Union the predecessor closures of all latches of each header."""
    loops = {}
    for head, incoming in preds.items():
        for latch in incoming:
            if head not in dom[latch]:
                continue
            body = loops.setdefault(head, {head})
            todo = [latch]
            while todo:
                pc = todo.pop()
                if pc not in body:
                    body.add(pc)
                    todo.extend(preds[pc])
    return loops


class _Scope:
    """A function or one iteration of a natural loop, with inner loops contracted."""

    def __init__(self, entry, head, nodes, edges):
        self.head, self.nodes = head, nodes
        self.cut = set()
        self.reach, self.post, self.order = {}, {}, {}
        # Mark the remaining DFS cycles (multiple-entry regions). Cutting those
        # edges only affects join selection. Emission still follows every edge.
        active = set()
        for root in [entry, *sorted(nodes)]:
            todo = [(root, False)]
            while todo:
                pc, finish = todo.pop()
                if pc in self.order:
                    continue
                if not finish:
                    active.add(pc)
                    todo.append((pc, True))
                    for d in edges[pc]:
                        if d in active:
                            self.cut.add((pc, d))
                        elif d in nodes and d != head:
                            todo.append((d, False))
                    continue
                active.remove(pc)
                self.order[pc] = len(self.order)
                children = [d if d != head and (pc, d) not in self.cut else None for d in edges[pc]]
                self.reach[pc] = {pc}.union(*(self.reach.get(d, ()) for d in children))
                post = [self.post.get(d, set()) for d in children]
                self.post[pc] = {pc} | (set.intersection(*post) if post else set())

    def join(self, pc, arms, stop):
        if any((pc, d) in self.cut or d not in self.nodes or d == self.head for d in arms):
            return None
        left, right = arms
        common = self.post[left] & self.post[right]
        if stop is not None:
            common = {p for p in common if self.order[p] >= self.order[stop]}
        if not common:
            # One arm can also return early. Allow a partial merge up to, but
            # never beyond, the join reserved by an enclosing conditional.
            common = self.reach[left] & self.reach[right]
            if stop is not None:
                common = {p for p in common if self.order[p] >= self.order[stop]}
        return max(common, key=self.order.get, default=None)


class Regions:
    def __init__(self, emitter):
        self.out = emitter
        self.lines, self.blocks = emitter.lines, emitter.blocks
        entry = emitter.fn.va
        self.dom, self.preds = dominators(self.blocks, entry)
        self.loops = natural_loops(self.dom, self.preds)
        self.primary = {}
        self.owner = dict.fromkeys(self.dom)
        for head, body in sorted(self.loops.items(), key=lambda item: -len(item[1])):
            exits = Counter(d for p in sorted(body) for d in self.blocks[p].edges if d not in body)
            self.primary[head] = max(exits, default=None, key=lambda d: (
                bool(self.blocks[d].edges), d in self.blocks[head].edges, exits[d], len(self.preds[d])))
            for p in body - {head}:
                self.owner[p] = head
        self.scopes = {}
        for head in [None, *self.loops]:
            nodes = {p for p, owner in self.owner.items() if owner == head}
            if head is not None:
                nodes.add(head)
            edges = {p: (self.primary[p],) if p != head and p in self.loops
                     else self.blocks[p].edges for p in nodes}
            self.scopes[head] = _Scope(entry if head is None else head, head, nodes, edges)
        self.positions, self.labels, self.reserved = {}, set(), set()

    def jump(self, pc, pad):
        self.labels.add(pc)
        self.lines.append(f"{pad}goto L_{pc:X};")

    def block(self, pc, pad):
        self.positions.setdefault(pc, len(self.lines))
        self.out.statements(self.blocks[pc], pad)

    def path(self, pc, scope, pad, stop=None, *, start=False):
        """Only reaching stop can fall through. Other paths end in explicit transfers."""
        head = scope.head
        while pc is not None:
            if not start:
                if pc == stop:
                    return
                if pc == head:
                    self.lines.append(pad + "continue;")
                    return
                if head is not None and pc == self.primary[head]:
                    self.lines.append(pad + "break;")
                    return
                if pc in self.positions or pc in self.reserved:
                    # A bounded inner arm may already have emitted the outer
                    # tail. Repeat a bare return without jumping into that arm.
                    tail = self.blocks[pc]
                    if pc in self.positions and not tail.edges and not tail.values:
                        return self.out.statements(tail, pad)
                    return self.jump(pc, pad)
                if pc not in scope.nodes:
                    if not self.blocks[pc].edges and len(self.preds[pc]) == 1:
                        return self.block(pc, pad)
                    return self.jump(pc, pad)
            start = False
            if pc in self.loops and pc != head:
                self.positions[pc] = len(self.lines)
                self.lines.append(pad + "while (1) {")
                self.render_scope(pc, self.scopes[pc], pad + "    ")
                self.lines.append(pad + "}")
                pc = self.primary[pc]
                continue
            self.block(pc, pad)
            b = self.blocks[pc]
            if not b.edges:
                return
            if len(set(b.edges)) == 1:
                self.out.copies(pc, b.edges[0], pad)
                pc = b.edges[0]
                continue
            join = scope.join(pc, b.edges, stop)
            cond = self.out.expr(b.condition)
            left, right = b.edges
            if join is None:
                # A terminating arm needs no else. Prefer short guards.
                def priority(d):
                    reach = scope.reach.get(d, ()) if d != head else ()
                    return stop in reach, len(reach)
                if priority(right) < priority(left):
                    left, right, cond = right, left, f"!({cond})"
                self.lines.append(f"{pad}if ({cond}) {{")
                self.out.copies(pc, left, pad + "    ")
                self.path(left, scope, pad + "    ")
                self.lines.append(pad + "}")
                self.out.copies(pc, right, pad)
                pc = right
                continue
            outer = join in self.reserved
            self.reserved.add(join)
            self.lines.append(f"{pad}if ({cond}) {{")
            for d in (left, right):
                if d == right:
                    self.lines.append(pad + "} else {")
                self.out.copies(pc, d, pad + "    ")
                self.path(d, scope, pad + "    ", join)
            if self.lines[-1] == pad + "} else {":
                self.lines.pop()
            self.lines.append(pad + "}")
            if not outer:
                self.reserved.remove(join)
            pc = join

    def render_scope(self, entry, scope, pad):
        self.path(entry, scope, pad, start=True)
        # Secondary exits may be the sole route to a tail. Emit it in its
        # owning scope, after a terminating path, without a second copy.
        while pending := (self.labels & scope.nodes) - self.positions.keys():
            self.path(min(pending), scope, pad)

    def render(self):
        entry = self.out.fn.va
        self.out.copies(None, entry, "    ")
        self.render_scope(entry, self.scopes[None], "    ")
        if self.dom.keys() != self.positions.keys():
            raise ValueError("incomplete control-flow emission")
        for at, pc in sorted(((self.positions[p], p) for p in self.labels), reverse=True):
            self.lines.insert(at, f"L_{pc:X}: ;")
