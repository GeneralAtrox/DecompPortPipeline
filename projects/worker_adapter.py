"""Subtier 6C's worker: a model, or a script in its place, that has four tools and nothing else.

A model never gets a shell or a path outside its sandbox. What it asks for goes through
`WorkerTools.call` by name, and a name that is not one of the four is refused. The host decides the
verdict as before: what `check` answers in here is only advice.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field

from core.orch_types import FunctionTask
from core.sandbox import CheckResult, WorkerRequest, WorkerSandbox, WorkerTurn, run_check
from core.schema import HeaderChangeRequest
from matching.multi_ver import CompileError

MAX_CHECKS = 6  # compiles that one turn may ask for
_DETAIL = 6000  # characters of what a check said
_CUT = "\n... [the middle is left out]\n"
TARGET_LISTING = "target.asm"  # the whole disassembly, where the dossier may show a part

TOOL_SPECS: dict[str, str] = {
    "read_text": "read_text(rel_path): one file of the sandbox, by its name in it",
    "write_work": "write_work(source): replace the whole of work.cpp",
    "check": "check(): compile work.cpp in every build and compare it",
    "request_header_change": "request_header_change(change): ask for a change of a shared header",
}


def tool_prompt(sealed_files: Collection[str]) -> str:
    """What a runner tells a model that calls the tools itself."""
    lines = ["Tools:", *(f"- {text}" for text in TOOL_SPECS.values())]
    if TARGET_LISTING in sealed_files:
        lines.append(
            f'read_text("{TARGET_LISTING}") gives the whole disassembly of the target. '
            "Read it where dossier.md says that lines are omitted."
        )
    return "\n".join(lines)


def clip_detail(text: str, limit: int = _DETAIL) -> str:
    """The start and the end of what a check said, in whole lines where they are not too long."""
    if len(text) <= limit:
        return text
    room = limit - len(_CUT)
    front = room * 7 // 10
    head, tail = text[:front], text[len(text) - (room - front) :]
    if (end := head.rfind("\n")) > front - 400:
        head = head[:end]
    if 0 <= (start := tail.find("\n")) < 400:
        tail = tail[start + 1 :]
    return f"{head}{_CUT}{tail}"


class ToolRefused(RuntimeError):
    """A tool call that is not allowed. The model is told so; nothing was done."""


class TokenBudgetError(RuntimeError):
    """A runner that gave out more tokens than it was allowed. Its work is not used."""


@dataclass(frozen=True)
class TurnContext:
    """What the runner is told of the turn. Its model call must ask for no more than
    `max_output_tokens`."""

    fn_id: str
    attempt: int
    max_output_tokens: int
    best_ratio: float
    last_detail: str = ""
    sealed_files: tuple[str, ...] = ()

    @property
    def tool_prompt(self) -> str:
        return tool_prompt(self.sealed_files)


@dataclass(frozen=True)
class CheckView:
    match_ratio: float
    verified: bool
    detail: str = ""


class WorkerTools:
    """The four tools, for the length of one turn."""

    __slots__ = ("read_text", "write_work", "check", "request_header_change")

    def __init__(self, turn: _Turn) -> None:
        self.read_text = turn.read_text
        self.write_work = turn.write_work
        self.check = turn.check
        self.request_header_change = turn.request_header_change

    def call(self, name: str, arguments: Mapping[str, object] | None = None) -> object:
        """A tool call as a model makes it."""
        if name not in TOOL_SPECS:
            raise ToolRefused(f"no tool {name!r}; there are {', '.join(TOOL_SPECS)}")
        try:
            return getattr(self, name)(**dict(arguments or {}))
        except TypeError as error:
            raise ToolRefused(f"{name}: {error}") from None


type ModelRunner = Callable[[WorkerTools, TurnContext], int]  # returns its output tokens
type Verifier = Callable[[FunctionTask, bytes], CheckResult]


class _Turn:
    """What stands behind the tools. It ends with the runner's return."""

    def __init__(self, sandbox: WorkerSandbox, check: Callable[[bytes], CheckResult] | None) -> None:
        self._sandbox, self._check = sandbox, check
        self.checks_left, self.is_open = MAX_CHECKS, True
        self.header_request: HeaderChangeRequest | None = None

    def _require_open(self) -> None:
        if not self.is_open:
            raise ToolRefused("the turn is over")

    def read_text(self, rel_path: str) -> str:
        self._require_open()
        if rel_path == TARGET_LISTING and rel_path not in self._sandbox.manifest.sealed:
            raise ToolRefused(f"there is no {TARGET_LISTING} for this function")  # no tampering
        return self._sandbox.read_text(rel_path)

    def write_work(self, source: str) -> None:
        self._require_open()
        self._sandbox.write_work(source)

    def check(self) -> CheckView:
        self._require_open()
        if self._check is None:
            raise ToolRefused("this wave has no check for workers")
        if self.checks_left < 1:
            raise ToolRefused(f"more than {MAX_CHECKS} checks in one turn")
        self.checks_left -= 1
        try:
            source = self._sandbox.read_submission()
        except CompileError as error:  # refused by the policy
            return CheckView(0.0, False, clip_detail(str(error)))
        result = run_check(self._check, source)
        return CheckView(result.match_ratio, result.verified, clip_detail(result.detail))

    def request_header_change(self, change: Mapping[str, object] | HeaderChangeRequest) -> str:
        self._require_open()
        if self.header_request is not None:
            raise ToolRefused("one header request per turn")
        if not isinstance(change, HeaderChangeRequest):
            change = HeaderChangeRequest.from_json(dict(change))
        self.header_request = change
        return change.request_id


class SandboxedWorker:
    """`Hooks.worker` around a runner. The runner may be any model's client, or a script.

    `check` is the host's verifier, as in `Hooks.check`. `max_output_tokens` bounds one turn, below
    whatever the session still allows.
    """

    def __init__(
        self, runner: ModelRunner, *, check: Verifier | None = None, max_output_tokens: int | None = None
    ) -> None:
        if max_output_tokens is not None and max_output_tokens < 1:
            raise ValueError("max_output_tokens must be at least 1")
        self._runner, self._check, self._cap = runner, check, max_output_tokens

    def __call__(self, task: FunctionTask, request: WorkerRequest) -> WorkerTurn:
        if task.is_capped:
            raise TokenBudgetError(f"{task.fn_id} is capped: no tokens are spent on it")
        allowed = min(request.max_output_tokens, self._cap or request.max_output_tokens)
        if allowed < 1:  # before the call: the model is not even asked
            return WorkerTurn(0)
        verify = self._check
        check = (lambda source: verify(task, source)) if verify else None
        turn = _Turn(request.sandbox, check)
        context = TurnContext(
            task.fn_id, request.attempt, allowed, request.best_ratio, request.last_detail,
            tuple(request.sandbox.manifest.sealed),
        )  # fmt: skip
        try:
            tokens = self._runner(WorkerTools(turn), context)
        finally:
            turn.is_open = False  # a tool that the runner kept does nothing any more
        if type(tokens) is not int or tokens < 0:
            raise ValueError(f"bad output token count {tokens!r}")
        if tokens > allowed:  # after the call: the session ends without a match
            raise TokenBudgetError(f"{tokens} output tokens where {allowed} were allowed")
        return WorkerTurn(tokens, turn.header_request)


# --- a script in the place of a model ----------------------------------------------------------


@dataclass(frozen=True)
class ScriptedTurn:
    """`source` None leaves work.cpp as it is. `calls` are tool calls made before it is written."""

    source: str | None = None
    output_tokens: int = 0
    calls: tuple[tuple[str, Mapping[str, object]], ...] = ()


@dataclass
class ScriptedRunner:
    """The same turns every time. `asked` holds what the runner was told, for whoever wants to see
    which functions reached it."""

    turns: Mapping[str, Sequence[ScriptedTurn]]
    asked: list[TurnContext] = field(default_factory=list)

    def __call__(self, tools: WorkerTools, context: TurnContext) -> int:
        self.asked.append(context)
        script = self.turns.get(context.fn_id, ())
        if context.attempt > len(script):
            return 0
        turn = script[context.attempt - 1]
        if turn.output_tokens > context.max_output_tokens:
            return 0  # as a model whose reply was cut before it was complete
        for name, arguments in turn.calls:
            tools.call(name, arguments)
        if turn.source is not None:
            tools.write_work(turn.source)
        return turn.output_tokens


def load_script(text: str) -> ScriptedRunner:
    """A recorded session: `{fn_id: [{"source": ..., "output_tokens": ...}, ...]}`."""
    rows = json.loads(text)
    return ScriptedRunner({
        fn_id: tuple(ScriptedTurn(turn.get("source"), int(turn.get("output_tokens", 0))) for turn in turns)
        for fn_id, turns in rows.items()
    })
