"""Shared CLI flags and factory for Subtier 6C workers and trajectory capture."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

LOCAL_PROVIDERS = ("ollama", "lmstudio", "llama-server")


def add_worker_args(parser: argparse.ArgumentParser) -> None:
    """Attach local-server, trusted-command-worker and trajectory-log flags to a CLI parser."""
    local = parser.add_argument_group("Subtier 6C worker and trajectory capture")
    local.add_argument("--local-provider", choices=LOCAL_PROVIDERS, help="the server that runs it")
    local.add_argument("--local-model", metavar="MODEL", help="its name there")
    local.add_argument("--local-url", metavar="URL", help="another loopback address of the server")
    local.add_argument(
        "--n-candidates", type=int, default=1, metavar="N",
        help="parallel completion choices per turn (1 to 16)",
    )  # fmt: skip
    local.add_argument(
        "--worker-command", type=Path, metavar="EXE",
        help="absolute executable path for trusted command-worker transport",
    )  # fmt: skip
    local.add_argument(
        "--worker-arg", action="append", default=[], metavar="ARG",
        help="argument passed to --worker-command; may be repeated",
    )  # fmt: skip
    local.add_argument(
        "--worker-timeout", type=float, default=90.0, metavar="SECONDS",
        help="per-turn timeout for --worker-command",
    )  # fmt: skip
    local.add_argument(
        "--trajectory-log", type=Path, metavar="JSONL",
        help="append clean improving worker/6D transitions as dp-trajectory/1 JSONL",
    )  # fmt: skip


def validate_worker_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    has_local = bool(args.local_provider or args.local_model or args.local_url)
    if bool(args.local_provider) != bool(args.local_model) or (args.local_url and not args.local_model):
        parser.error("a local model needs --local-provider and --local-model")
    if has_local and args.worker_command:
        parser.error("choose either --local-provider/--local-model or --worker-command")
    if args.worker_arg and not args.worker_command:
        parser.error("--worker-arg requires --worker-command")
    if not 1 <= args.n_candidates <= 16:
        parser.error("--n-candidates must be between 1 and 16")


def build_worker(args: argparse.Namespace):
    """Build the configured 6C worker, or None if no worker flags were given."""
    if args.worker_command:
        from core.worker.cli import make_command_worker

        return make_command_worker(
            (str(args.worker_command), *args.worker_arg),
            timeout_s=args.worker_timeout,
        )
    if not args.local_provider:
        return None
    from core.worker.local import LocalModelConfig, make_local_worker, probe_local_server

    extra: dict[str, object] = {"n_candidates": args.n_candidates}
    if args.local_url:
        extra["base_url"] = args.local_url
    config = LocalModelConfig.preset(args.local_provider, args.local_model, **extra)
    status = probe_local_server(config)
    if not status.reachable:
        raise ValueError(f"{args.local_provider} does not answer: {status.error}")
    if status.models and args.local_model not in status.models:
        raise ValueError(f"{args.local_provider} does not list model {args.local_model!r}")
    for warning in status.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return make_local_worker(config)


def worker_stamp_suffix(args: argparse.Namespace) -> str:
    if args.worker_command:
        return f"cmd/{args.worker_command.name}"
    if args.local_provider:
        return f"{args.local_provider}/{args.local_model}"
    return ""
