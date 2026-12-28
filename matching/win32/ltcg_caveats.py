"""Report disagreement in unchanged callees without awarding any match credit."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from compilers.msvc.ltcg_reduced import ReducedImage
from matching.win32.ltcg_signatures import signatures_match


@dataclass(frozen=True)
class Caveat:
    symbol: str
    reason: str
    reference_size: int | None
    reduced_size: int | None
    first_difference: int | None
    severity: str = "CAVEAT"


def compare_callees(
    reference: Mapping[str, bytes], reduced: Mapping[str, bytes], unchanged: Iterable[str],
) -> tuple[Caveat, ...]:
    """Compare exact function slices by symbol, including callees eliminated by /OPT:REF.

    The caller identifies unchanged source independently of the link outputs.
    A byte difference may be layout or optimization drift. Neither is a match.
    """
    problems = []
    for name in sorted(set(unchanged)):
        full, fast = reference.get(name), reduced.get(name)
        before = len(full) if full is not None else None
        after = len(fast) if fast is not None else None
        if not full or not fast:
            missing = "reference" if not full else "reduced"
            if not full and not fast:
                missing = "both"
            problems.append(Caveat(name, f"missing {missing} body", before, after, None))
        elif full != fast:
            first = next((i for i, (a, b) in enumerate(zip(full, fast)) if a != b),
                         min(len(full), len(fast)))
            problems.append(Caveat(name, "codegen drift", before, after, first))
    return tuple(problems)


@dataclass(frozen=True)
class ReducedCheck:
    signature_agrees: bool
    caveats: tuple[Caveat, ...]


def check_reduced(
    link: ReducedImage, reference: Mapping[str, bytes], sizes: Mapping[str, int],
    entry: str, unchanged: Iterable[str],
) -> ReducedCheck:
    """Gate a proposed entry match on ABI agreement and report neighborhood drift.

    Sizes describe the reduced build. Even a clean check still needs the ordinary
    byte, relocation and unwind proofs before it can earn match credit.
    """
    bodies = link.bodies(sizes)
    agrees = signatures_match(reference.get(entry, b""), bodies.get(entry, b""), link.binary.arch)
    return ReducedCheck(agrees, compare_callees(reference, bodies, unchanged))
