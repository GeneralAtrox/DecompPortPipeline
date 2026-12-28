"""Which variants to try, and in which order: every rewrite of a compiler's rules, the ones that a
diagnosis named first, then the same again on the variants that came closest."""
from __future__ import annotations

from collections.abc import Iterator

from core.schema import FastVerifyResult
from matching.doctor.doctor import classify_diff, rules_for, variants
from matching.doctor.rules_x86 import FP_RULES
from matching.symbol_names import find_function

# What is tried where no diagnosis helps, the cheapest and most often useful first.
_ORDER = (
    "reg-swap", "r_self_this", "r_store_via_ref", "store-run", "hoisted-load", "exit-order",
    "ftol", "bool-result", "minmax", "const-fold",
)  # fmt: skip
# Tried only where a diagnosis names them: without x87 code in the difference they cannot help.
_ONLY_DIAGNOSED = frozenset(rule.shape for rule in FP_RULES)


class Steerer:
    """Hands out variants. It never hands out the same one twice, whatever way leads to it."""

    def __init__(self, function: str, arch: str, compiler: str) -> None:
        self.function, self.arch, self.compiler = function, arch, compiler
        self._rules = {rule.shape: rule for rule in rules_for(arch, compiler)}
        self._seen: set[tuple[str, ...]] = set()
        self.shapes: dict[str, str] = {}

    def candidates(self, source: str, report: FastVerifyResult | None) -> Iterator[str]:
        """Variants of one source. The rules take turns, so that no single one uses up the time;
        a diagnosed shape gets as many turns as its confidence is worth."""
        fn = find_function(source, self.function)
        self._seen.add(tuple(token.text for token in fn.toks))
        weights = {shape: 1 for shape in _ORDER if shape in self._rules}
        weights |= {
            shape: 1 for shape in self._rules
            if shape not in weights and shape not in _ONLY_DIAGNOSED
        }  # fmt: skip
        if report is not None:
            found = classify_diff(
                report, source, arch=self.arch, compiler=self.compiler, function=self.function
            )
            sure = {one.shape: 1 + round(4 * one.confidence) for one in found}
            weights = sure | {shape: 1 for shape in weights if shape not in sure}
        streams = {shape: variants(fn, self._rules[shape], self._seen) for shape in weights}
        while streams:
            for shape in list(streams):
                for _ in range(weights[shape]):
                    text = next(streams[shape], None)
                    if text is None:
                        del streams[shape]
                        break
                    self.shapes.setdefault(text, shape)
                    yield text
