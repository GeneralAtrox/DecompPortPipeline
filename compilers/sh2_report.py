"""What a probe of an SH-2 game's compiler found, as `compiler_probe.json` for programs and
`COMPILER_PROBE.md` for people. Both are written into the game's own workspace, never into this
repository. What was not tried is said, and flags that no function tells apart are listed as open."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

from compilers.sh2_matrix import MatrixResult
from compilers.sh2_probe import StageA
from core.filelock import atomic_write_bytes, write_json

SCHEMA_VERSION = 1
JSON_NAME, TEXT_NAME = "compiler_probe.json", "COMPILER_PROBE.md"
_NOT_TRIED = {
    "status": "narrowed",
    "status_reason": "nothing was compiled: only the code of the game was looked at",
    "anchors": [], "winning_profile": None, "undistinguished_flags": [], "runner_up_diffs": [],
    "refused_flags": {}, "missing_compilers": {},
}  # fmt: skip


def probe_document(target_sha256: str, look: StageA, matrix: MatrixResult | None = None) -> dict:
    """`matrix` is None when no known functions were given to compile."""
    return {
        "schema_version": SCHEMA_VERSION,
        "target_sha256": target_sha256,
        **(matrix.as_json() if matrix else _NOT_TRIED),
        **look.as_json(),
    }


def write_reports(folder: str | Path, document: dict) -> tuple[Path, Path]:
    root = Path(folder)
    root.mkdir(parents=True, exist_ok=True)
    write_json(root / JSON_NAME, document)
    atomic_write_bytes(root / TEXT_NAME, report_text(document).encode("utf-8"))
    return root / TEXT_NAME, root / JSON_NAME


def _table(heads: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    def line(cells: Iterable[object]) -> str:
        return "| " + " | ".join(str(cell).replace("|", "\\|") for cell in cells) + " |"

    return [line(heads), line("---" for _ in heads), *(line(row) for row in rows), ""]


def report_text(document: dict) -> str:
    source = "found in the image here" if document["functions_discovered_here"] else "given"
    lines = [
        "# Compiler probe", "",
        f"- Status: **{document['status']}** ({document['status_reason']})",
        f"- Target: SHA-256 `{document['target_sha256']}`, {document['arch']}",
        f"- Functions: {document['functions']} ({source})",
        f"- Latest date in a library's version text: {document['latest_banner_date'] or 'none'}", "",
        "## What the code looks like", "",
    ]  # fmt: skip
    lines += _table(
        ("Addresses", "Family", "Role", "Functions", "Pushes down / up", "Frame pointer", "Saves MAC",
         "Padding nop / zero"),
        [
            (band["va_range"], band["family"], band["role"], band["functions"],
             f"{band['descending']} / {band['ascending']}", band["frame_pointer"], band["saves_mac"],
             f"{band['padding_nop']} / {band['padding_zero']}")
            for band in document["band_attribution"]
        ],
    )  # fmt: skip
    lines += _table(("Sign", "Count"), document["totals"].items())
    if document["banners"]:
        lines += ["## Versions of libraries", ""]
        lines += [f"- `{row['va']}` {row['text']}" for row in document["banners"]] + [""]
    lines += ["## What was compiled", "", *_compiled(document)]
    return "\n".join(lines).rstrip() + "\n"


def _compiled(document: dict) -> list[str]:
    if not document["anchors"]:
        return ["Nothing: the status can only change when known functions are given.", ""]
    lines = _table(
        ("Function", "Address", "Kind"),
        [(f"`{a['name']}`", a["va"], a["category"]) for a in document["anchors"]],
    )
    if best := document["winning_profile"]:
        lines += ["Best: " + _profile(best), ""]
    winner = (best or {}).get("compiler_id")
    rest = [row for row in document["runner_up_diffs"] if row["compiler_id"] != winner]
    if rest:
        lines += ["Best result of each other compiler:", ""]
        lines += [*(f"- {_profile(row)}" for row in rest), ""]
    for row in document["runner_up_diffs"]:
        if row["differences"]:
            lines += [f"### Where `{row['compiler_id']}` differs (compiled | game)", ""]
            for name, differences in row["differences"].items():
                lines += [f"`{name}`:", "", *(f"    {text}" for text in differences), ""]
    if document["undistinguished_flags"]:
        lines += ["### Flags that are still open", ""]
        lines += [
            f"- {row['axis']}: {', '.join(f'`{flag}`' for flag in row['flags'])} ({row['reason']})"
            for row in document["undistinguished_flags"]
        ] + [""]
    for title, rows in (
        ("### Flags that a compiler refused", document["refused_flags"]),
        ("### Compilers that are not on this machine", document["missing_compilers"]),
    ):
        if rows:
            lines += [title, ""]
            lines += [f"- `{name}`: {_words(what)}" for name, what in rows.items()] + [""]
    return lines


def _profile(row: dict) -> str:
    flags = " ".join(row["base_flags"])
    return (
        f"`{row['compiler_id']}` with `{flags}`: {row['exact_anchors']} of {row['total_anchors']} "
        f"exact, mean score {row['mean_masked_byte_score']:.4f}"
    )


def _words(what: str | Sequence[str]) -> str:
    return what if isinstance(what, str) else ", ".join(f"`{flag}`" for flag in what)
