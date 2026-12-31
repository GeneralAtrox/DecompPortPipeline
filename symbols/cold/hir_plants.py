"""Synthetic HIR controls and faults. No corpus names, types or code."""
from __future__ import annotations

from symbols.cold.hir_unify import (
    AllocSize, CallFlow, FieldAccess, FuncSummary, VtableCall, extract_from_pseudocode,
    unify_subgraph,
)


def call_chain(arch: str):
    return (
        extract_from_pseudocode(0x140010, "start", """
            float start(void *p) { middle(17, p); return *(float*)(p + 0); }
        """, arch, {"middle": 0x140020}),
        extract_from_pseudocode(0x140020, "middle", """
            void middle(int tag, void *q) { void *x = *(void**)(q + 4); end(q); }
        """, arch, {"end": 0x140030}),
        extract_from_pseudocode(0x140030, "end", """
            void end(void *r) { *(int32_t*)(r + 0x10) = 42; }
        """, arch),
    )


def subobject(delta=0x20):
    """Removing the shift would replace the parent's integer at zero with a float."""
    return unify_subgraph((
        extract_from_pseudocode(1, "outer", f"""
            int outer(void *p) {{ inner(p + {delta}); return *(int*)p; }}
        """, "sh4", {"inner": 2}),
        extract_from_pseudocode(2, "inner", "void inner(void *q) { *(float*)q = 1; }", "sh4"),
    ))


def abi_cases(width: int):
    """Observations deliberately out of order, with a narrow alias inside a word."""
    arch = "x86_32" if width == 4 else "x86_64"
    return unify_subgraph((
        FuncSummary(1, "inspect", arch, width, ("this",), (
            FieldAccess(1, "this", 12, 2, "uint", False),
            FieldAccess(1, "this", 10, 2, "int", True),
            FieldAccess(1, "this", 8, 4, "int", False),
            FieldAccess(1, "this", 0, 1, "uint", False),
        ), allocs=(AllocSize(1, "this", 16),)),
        FuncSummary(2, "aligned", arch, width, ("p",), (
            FieldAccess(2, "p", 0, 1, "uint", False),
            FieldAccess(2, "p", 8, width, "ptr", True),
            FieldAccess(2, "p", 16, 8, "double", True),
        )),
        FuncSummary(3, "dispatch", arch, width, ("p",), vcalls=(
            VtableCall(3, "p", 0, 2 * width, 2),
            VtableCall(3, "p", 16, width, 1),
        )),
        FuncSummary(4, "NS::packed", arch, width, ("class",), (
            FieldAccess(4, "class", 1, width, "ptr", False),
            FieldAccess(4, "class", 11, 8, "double", False),
        )),
    ))


def shifted_header(header: str) -> str:
    """Plant the extra two bytes a naive linear emitter would insert for the alias."""
    original = "unsigned char field_0x08[0x04];"
    if header.count(original) != 1:
        raise ValueError("expected one overlap region")
    return header.replace(original, "unsigned char field_0x08[0x06];")


def score_case():
    return unify_subgraph((
        FuncSummary(1, "allocate", "ppc32", 4, calls=(CallFlow(1, 2, "buf", 0),),
                    allocs=(AllocSize(1, "buf", 32),)),
        FuncSummary(2, "update", "ppc32", 4, ("p",), (
            FieldAccess(2, "p", 0, 4, "float", False),
            FieldAccess(2, "p", 4, 4, "ptr", True),
            FieldAccess(2, "p", 16, 4, "int", False),
        )),
    ))


# Held out from the extractor, merger and emitter.
EXACT = {0: (4, "float"), 4: (4, "ptr"), 16: (4, "int")}
WRONG_OFFSET = {0: (4, "float"), 8: (4, "ptr"), 16: (4, "int")}
WRONG_TYPE = {0: (4, "int"), 4: (4, "ptr"), 16: (4, "int")}
