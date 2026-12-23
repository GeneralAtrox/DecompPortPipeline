"""The result of giving a matcher faults that it has to refuse."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlantReport:
    """`controls` counts correct inputs, which must be accepted: a matcher that refuses everything
    would pass otherwise."""

    planted: int
    survived: tuple[str, ...]  # faults that were accepted
    controls: int
    refused_controls: tuple[str, ...]

    @property
    def rejected(self) -> int:
        return self.planted - len(self.survived)

    @property
    def passed(self) -> bool:
        return bool(self.planted and self.controls) and not (
            self.survived or self.refused_controls
        )


def judge_plants(faults: dict[str, bool], controls: dict[str, bool]) -> PlantReport:
    """Both map a name to whether the matcher accepted that input."""
    return PlantReport(
        len(faults),
        tuple(name for name, accepted in faults.items() if accepted),
        len(controls),
        tuple(name for name, accepted in controls.items() if not accepted),
    )
