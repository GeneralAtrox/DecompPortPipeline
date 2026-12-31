"""Direct semantic C emission for SH-4 HIR and Zword pseudocode."""

from .emitter import emit_semantic_c
from .idioms import recover_magic_div, simplify_semantic_c
from .sh4_hir import Sh4HirFunction, lift_sh4

__all__ = ["Sh4HirFunction", "emit_semantic_c", "lift_sh4", "recover_magic_div", "simplify_semantic_c"]
