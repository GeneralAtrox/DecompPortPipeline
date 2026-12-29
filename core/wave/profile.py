"""Resolve wave budgets from config, the primary target and games/<adapter>/wave_profile.json.

Each override file is a flat subset of SessionLimits. Evidence and mode rules are invariant.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.codec import load_json_file, require
from core.config import PipelineConfig
from core.schema import BuildSpec, ProjectConfig
from core.wave.orch_types import FunctionTask, LEDGER_SCHEMA, OrchSettings
from core.worker.sandbox import SessionLimits

GAMES = Path(__file__).resolve().parents[2] / "games"
REASONING_THRESHOLD_BYTES = 800
REASONING_OUTPUT_TOKEN_CAP = 24000
# Start with the configured budget on every ISA until a measured override is available.
CONSOLE_LIMITS: dict[str, dict] = {
    "win32_x86": {}, "ps2_ee": {}, "gc_ppc": {}, "dreamcast_sh4": {}, "x360_xenon": {}, "md_m68k": {},
}


def console_of(build: BuildSpec) -> str:
    arch, fmt, compiler = build.arch, build.format, build.default_compiler or ""
    if arch == "x86_32" and fmt in ("pe", "pe_coff", "pe32"):
        return "win32_x86"
    if arch == "mips_32_le" and (fmt.startswith("ps2") or compiler.startswith(("mwps2", "mwcc_ps2"))):
        return "ps2_ee"
    if arch == "ppc_xenon_be" or arch.startswith("ppc") and fmt in ("xex", "xex2", "xenon_pe"):
        return "x360_xenon"
    if arch == "ppc_32_be" and (fmt in ("dol", "rel") or compiler.startswith("mwcc")):
        return "gc_ppc"
    if arch in ("sh4", "sh4_le"):
        return "dreamcast_sh4"
    if arch in ("m68k", "m68k_be"):
        return "md_m68k"
    return arch


def _apply(base: SessionLimits, changes: dict) -> SessionLimits:
    require(isinstance(changes, dict), "wave profile must be an object")
    defaults = asdict(base)
    limit_keys = {}
    for key, value in changes.items():
        if key in ("strict_pragmas", "review_lint"):
            require(type(value) is bool, f"bad wave limit {key!r}")
            continue
        if key in ("shared_include_dirs", "symbols_txt"):
            require(isinstance(value, list) and all(isinstance(v, str) for v in value), f"bad wave limit {key!r}")
            continue
        require(key in defaults, f"unknown wave limit {key!r}")
        kind = type(defaults[key])
        require(type(value) is kind or kind is float and type(value) is int, f"bad wave limit {key!r}")
        limit_keys[key] = value
    return replace(base, **limit_keys)


def escalated_technique(base_stamp: str, tier: str, model: str = "") -> str:
    """Bump technique_stamp when escalating across worker tiers/models so exhausted_6c resets."""
    parts = [base_stamp, f"tier:{tier}"]
    if model:
        parts.append(f"model:{model}")
    return "/".join(parts)


def escalate_task(
    task: FunctionTask, *, tier: str, model: str = "", output_token_cap: int | None = None,
    base_limits: SessionLimits | None = None,
) -> FunctionTask:  # fmt: skip
    """Prepare a task for an escalated model tier without hitting fast-model exhausted_6c skips."""
    stamp = escalated_technique(task.technique_stamp, tier, model)
    limits = task.limits_override or base_limits
    if tier == "reasoning" or output_token_cap is not None:
        base = limits or SessionLimits()
        cap = max(base.output_token_cap, output_token_cap or REASONING_OUTPUT_TOKEN_CAP)
        limits = replace(base, output_token_cap=cap)
    return replace(task, technique_stamp=stamp, limits_override=limits)


def effective_limits(task: FunctionTask, settings: OrchSettings) -> SessionLimits:
    """Raise output_token_cap for functions above the reasoning byte threshold (>800 B)."""
    limits = task.limits_override or settings.limits
    if task.code_bytes > settings.reasoning_threshold_bytes:
        cap = max(limits.output_token_cap, settings.reasoning_output_token_cap)
        if cap != limits.output_token_cap:
            limits = replace(limits, output_token_cap=cap)
    return limits


@dataclass(frozen=True)
class WaveProfile:
    agnostic: SessionLimits
    console: str
    console_limits: dict
    adapter: str
    game_limits: dict
    settings: OrchSettings
    mode: str
    strict_pragmas: bool = False
    review_lint: bool = False
    shared_include_dirs: tuple[str, ...] = ()
    symbols_txt: tuple[str, ...] = ()

    def metadata(self) -> dict:
        return {
            "agnostic": {"limits": asdict(self.agnostic), "ledger": LEDGER_SCHEMA,
                         "cache": "verified-only", "worker_modes": ["mode_a"]},
            "console": {"id": self.console, "overrides": self.console_limits},
            "game": {"adapter": self.adapter, "overrides": self.game_limits, "mode": self.mode,
                     "strict_pragmas": self.strict_pragmas, "review_lint": self.review_lint},
            "resolved": asdict(self.settings.limits),
        }

    @property
    def technique(self) -> str:
        budgets = json.dumps(asdict(self.settings.limits), sort_keys=True)
        return "6c/1/" + hashlib.sha256(budgets.encode()).hexdigest()


def resolve_profile(config: PipelineConfig, project: ProjectConfig) -> WaveProfile:
    settings = OrchSettings.from_config(config)
    primary = next(b for b in project.builds if b.id == project.primary_build)
    console = console_of(primary)
    overrides = CONSOLE_LIMITS.get(console, {}).copy()
    limits = _apply(settings.limits, overrides)
    path = GAMES / project.adapter / "wave_profile.json"
    try:
        game = load_json_file(assert_clean_room_path(path))
    except FileNotFoundError:
        game = {}
    resolved = replace(settings, limits=_apply(limits, game))
    strict = bool(game.get("strict_pragmas", False))
    lint = bool(game.get("review_lint", False))
    inc_dirs = tuple(game.get("shared_include_dirs", ()))
    sym_txts = tuple(game.get("symbols_txt", ()))
    return WaveProfile(settings.limits, console, overrides, project.adapter, game, resolved,
                       project.default_mode, strict, lint, inc_dirs, sym_txts)
