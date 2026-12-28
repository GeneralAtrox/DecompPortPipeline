"""A status snapshot as text for a terminal, as JSON, and as one HTML page that needs nothing else.

All that comes from a workspace is escaped: names come from programs, and could hold markup or
terminal codes.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from html import escape
from typing import Any

from ui.status import SUBTIERS, RequestRow, WorkspaceStatus, share

REFRESH_S = 15
MAX_REQUESTS = 50
_BAR = 24
_MODES = {
    "mode_a": ("Mode A", "all builds match, no compiler gap"),
    "mode_b": ("Mode B", "object-exact, the link is blocked"),
    "mode_c": ("Mode C", "proven by behaviour"),
}
_TIERS = {"6A": "starter", "6B": "probes, doctor", "6C": "worker", "6D": "doctor, permuter, solver"}
_STYLE = """
:root{color-scheme:light;--plane:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--line:#e7e7e7;
--series:#257de0;--track:#cce3fd;--warning:#fbb315;--critical:#dc3c3d}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--plane:#0b0b0b;--surface:#191919;
--ink:#efefef;--ink2:#9c9c9c;--line:#303030;--series:#338ced;--track:#0e3d7e}}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px;background:var(--plane);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;display:grid;gap:16px}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:0 0 12px}
p{margin:0}.muted,.tile .label{color:var(--ink2)}
section{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:16px;
min-width:0;overflow-x:auto}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:16px}
.tile .value{font-size:26px;font-weight:600}
.pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.meter{display:grid;grid-template-columns:minmax(0,9em) 1fr minmax(0,9em);gap:4px 12px;
align-items:center;margin-bottom:10px}
.meter .figure{text-align:right;font-variant-numeric:tabular-nums}
.meter .muted{grid-column:1/-1;font-size:12px}
.track{height:8px;border-radius:4px;background:var(--track);overflow:hidden}
.fill{height:100%;border-radius:4px;background:var(--series)}
.fill.warning{background:var(--warning)}.fill.critical{background:var(--critical)}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid var(--line);vertical-align:top;
max-width:26em;overflow-wrap:break-word}
th{color:var(--ink2);font-weight:500;white-space:nowrap}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code{font:12px/1.4 ui-monospace,Consolas,monospace}
""".strip()


def render_json(status: WorkspaceStatus) -> str:
    return json.dumps(status.to_json(), indent=2)


def _ram_state(status: WorkspaceStatus) -> tuple[str, str]:
    """How the RAM meter looks, and the words that say the same."""
    ram = status.ram
    if ram.is_braked:
        return "critical", "\u26d4 braked: no new work is admitted"
    if ram.used_pct >= ram.brake_pct - 5:
        return "warning", "\u26a0 close to the brake"
    return "", "\u2713 below the brake"


# --- the terminal ------------------------------------------------------------------------------


def _plain(text: object, width: int = 0) -> str:
    shown = "".join(c if c.isprintable() else "?" for c in str(text))
    return shown if not width or len(shown) <= width else f"{shown[: width - 3]}..."


def _bar(part: float) -> str:
    filled = round(min(max(part, 0.0), 1.0) * _BAR)
    return f"[{'#' * filled}{'.' * (_BAR - filled)}]"


def render_terminal(status: WorkspaceStatus) -> str:
    """Plain ASCII but for the names themselves."""
    ram = status.ram
    lines = [
        f"{_plain(status.project)}  {_plain(status.primary_build)}  {status.generated_utc}",
        "",
        f"{'mode':<8}{'matched':>9}{'tried':>8}{'known':>8}{'done':>8}",
    ]
    for mode, counts in status.modes.items():
        done = share(counts["matched"], counts["known"])
        lines.append(
            f"{_MODES[mode][0]:<8}{counts['matched']:>9}{counts['tried']:>8}{counts['known']:>8}"
            f"{done:>8.1%} {_bar(done)}"
        )
    lines += ["", f"{'subtier':<8}{'closed':>9}{'of tried':>10}"]
    for tier in SUBTIERS:
        closed = status.subtiers.get(tier, 0)
        lines.append(f"{tier:<8}{closed:>9}{share(closed, status.tried):>10.1%}  {_TIERS[tier]}")
    others = {k: n for k, n in status.outcomes.items() if not k.startswith("MATCHED")}
    others = {"TAMPER": 0, "RETRY": 0} | others
    lines += [
        "",
        "  ".join(f"{name} {count}" for name, count in others.items()),
        f"output tokens {status.output_tokens}",
        f"RAM {ram.used_pct:.0f}% of {ram.total_gib:g} GiB, brake at {ram.brake_pct:.0f}%: "
        + ("BRAKED" if ram.is_braked else "clear"),
        "stages: " + ", ".join(f"{name} {state}" for name, state in status.artifacts.items()),
        f"header requests queued: {len(status.queued)}",
    ]
    for row in status.queued[:10]:
        note = "  (dummy padding: find the real declarations)" if row.is_padding else ""
        lines.append(f"  {_plain(row.request_id, 24)}  {row.kind}  {_plain(row.target_type, 40)}{note}")
    if len(status.queued) > 10:
        lines.append(f"  and {len(status.queued) - 10} more")
    lines += [f"warning: {_plain(text)}" for text in status.warnings]
    return "\n".join(lines)


# --- the page ----------------------------------------------------------------------------------


def _tile(label: str, value: object, note: str = "") -> str:
    return (
        f'<section class="tile"><p class="label">{escape(label)}</p>'
        f'<p class="value">{escape(str(value))}</p><p class="muted">{escape(note)}</p></section>'
    )


def _meter(name: str, note: str, part: float, figure: str, kind: str = "") -> str:
    percent = 100 * min(max(part, 0.0), 1.0)
    return (
        f'<div class="meter" title="{escape(f"{name}: {figure}, {percent:.1f}%")}">'
        f"<span>{escape(name)}</span>"
        f'<div class="track"><div class="fill {escape(kind)}" style="width:{percent:.1f}%"></div></div>'
        f'<span class="figure">{escape(figure)}</span>'
        f'<span class="muted">{escape(note)}</span></div>'
    )


def _table(heads: Sequence[str], lines: Iterable[Sequence[object]], numbers: set[int] = frozenset()) -> str:
    def cells(tag: str, values: Sequence[object]) -> str:
        return "".join(
            f"<{tag}{' class="n"' if i in numbers else ''}>{escape(str(value))}</{tag}>"
            for i, value in enumerate(values)
        )

    body = "".join(f"<tr>{cells('td', line)}</tr>" for line in lines)
    if not body:
        return '<p class="muted">None.</p>'
    return f"<table><thead><tr>{cells('th', heads)}</tr></thead><tbody>{body}</tbody></table>"


def _request_line(row: RequestRow) -> tuple[Any, ...]:
    change = "dummy padding: find the real declarations" if row.is_padding else row.change
    return row.request_id, row.status, row.kind, row.target_type, row.function, change, row.reason


def _counted(counts: dict[str, int]) -> str:
    return ", ".join(f"{name.replace('_', ' ')} {count:,}" for name, count in counts.items())


def render_html(status: WorkspaceStatus) -> str:
    """No script, font, image or link: the page works offline and under a strict policy."""
    ram, (kind, state) = status.ram, _ram_state(status)
    modes = "".join(
        _meter(
            _MODES[mode][0], f"{_MODES[mode][1]}; {n['tried']:,} tried",
            share(n["matched"], n["known"]), f"{n['matched']:,} of {n['known']:,}",
        )
        for mode, n in status.modes.items()
    )  # fmt: skip
    tiers = "".join(
        _meter(
            f"Subtier {tier}", _TIERS[tier], share(status.subtiers.get(tier, 0), status.tried),
            f"{status.subtiers.get(tier, 0):,} of {status.tried:,}",
        )
        for tier in SUBTIERS
    )  # fmt: skip
    order = {"queued": 0, "staged": 1, "conflict": 2, "rejected": 3, "applied": 4}
    requests = sorted(status.requests, key=lambda row: order.get(row.status, 5))
    more = len(requests) - MAX_REQUESTS
    stages = [
        ("Ingest", status.artifacts.get("ingest", ""), _counted(status.ingest)),
        ("Symbols", status.artifacts.get("symbols", ""), _counted(status.symbols)),
        ("Name streams", status.artifacts.get("provenance", ""), _counted(status.claims_by_stream)),
        ("Headers", status.artifacts.get("headers", ""),
         f"{status.header_wave} {_counted(status.headers)}".strip()),
        ("Packets", status.artifacts.get("packets", ""), ""),
        ("Ledger", status.artifacts.get("ledger", ""), f"{status.tried:,} functions tried"),
    ]  # fmt: skip
    warnings = "".join(f"<li>{escape(text)}</li>" for text in status.warnings)
    title = escape(status.project)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="{REFRESH_S}">
<title>{title} - wave monitor</title><style>{_STYLE}</style></head><body><main>
<header><h1>{title}</h1><p class="muted">Primary build {escape(status.primary_build or "unknown")}.
Read at {escape(status.generated_utc)}; the page renews itself every {REFRESH_S} s.</p></header>
{f'<section><h2>Warnings</h2><ul>{warnings}</ul></section>' if warnings else ''}
<div class="tiles">
{_tile("Matched", f"{status.matched:,}", f"of {status.known:,} known functions")}
{_tile("Tamper", f"{status.tampered:,}", "refused worker attempts")}
{_tile("Retry", f"{status.retries:,}", "matches the host could not check")}
{_tile("Header requests queued", f"{len(status.queued):,}", _counted(status.request_counts))}
{_tile("Output tokens", f"{status.output_tokens:,}", "spent on the functions in the ledger")}
</div>
<div class="pair"><section><h2>Matched by mode</h2>{modes}</section>
<section><h2>Closed by subtier, of all tried</h2>{tiers}</section></div>
<section><h2>Host RAM</h2>{_meter(
    f"{ram.used_pct:.0f}% used", f"{state} ({ram.brake_pct:.0f}%)", ram.used_pct / 100,
    f"{ram.used_gib:g} of {ram.total_gib:g} GiB", kind)}</section>
<section><h2>Header change requests</h2>{_table(
    ("Request", "Status", "Kind", "Type", "Function", "Change", "Reason"),
    map(_request_line, requests[:MAX_REQUESTS]))}
{f'<p class="muted">{more:,} more at /api/requests.</p>' if more > 0 else ''}</section>
<div class="pair"><section><h2>Outcomes</h2>{_table(
    ("Outcome", "Functions"), status.outcomes.items(), {1})}</section>
<section><h2>Stages</h2>{_table(("Stage", "State", "Holds"), stages)}</section></div>
</main></body></html>
"""
