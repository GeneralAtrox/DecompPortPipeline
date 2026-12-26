"""AST policy shared by the repository tests and the audit plant gate."""
from __future__ import annotations

import ast
import re

RUNNER = re.compile(r"(?:^|\.)subprocess\.(run|Popen|call|check_call|check_output)$")
EXEC_RUNNER = re.compile(r"(?:^|\.)create_subprocess_exec$")
SHELL_FUNCTION = re.compile(
    r"(?:^|\.)(?:os\.(?:system|popen|startfile|spawn\w+|posix_spawnp?|exec[lv]\w*)"
    r"|subprocess\.(?:getoutput|getstatusoutput)|create_subprocess_shell|subprocess_shell)$"
)
DYNAMIC_IMPORT = re.compile(r"(?:^|\.)(?:import_module|__import__)$")
PROCESS_MODULES = {"os", "nt", "posix", "subprocess", "asyncio"}
SHELL_PROGRAMS = set("cmd command powershell pwsh sh bash dash zsh ksh csh wsl".split())
SHELL_SWITCHES = set("/c /k /r -c -lc -command -encodedcommand -file".split())


def dotted(node: ast.AST) -> str:
    """`a.b.c` for such an expression; anything that is not a plain name becomes `?`."""
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else "?"


def names_in(tree: ast.AST) -> dict[int, str]:
    """The dotted name behind every Name and Attribute, with import aliases undone, by node id."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases |= {a.asname: a.name for a in node.names if a.asname}
        elif isinstance(node, ast.ImportFrom):
            aliases |= {a.asname or a.name: f"{node.module}.{a.name}" for a in node.names}
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)):
            head, _, rest = dotted(node).partition(".")
            name = aliases.get(head, head) + (f".{rest}" if rest else "")
            names[id(node)] = re.sub(r"^(nt|posix)\.", "os.", name)
    return names


def dynamic_imports(tree: ast.AST, names=None) -> dict[ast.Call, str]:
    """Module named by each `import_module` or `__import__` call; `<dynamic>` if not a literal."""
    names = names if names is not None else names_in(tree)
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and DYNAMIC_IMPORT.search(names.get(id(node.func), "")):
            values = [*node.args[:1], *(k.value for k in node.keywords if k.arg == "name")]
            literal = values and isinstance(values[0], ast.Constant)
            found[node] = str(values[0].value) if literal else "<dynamic>"
    return found


def command_words(node: ast.AST) -> list[str]:
    """The literal words of a command given as a string, list or tuple."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.split()
    items = node.elts if isinstance(node, (ast.List, ast.Tuple)) else []
    values = [getattr(item, "value", None) for item in items]
    return [value if isinstance(value, str) else "" for value in values]


def starts_shell(words: list[str], *, needs_switch: bool) -> bool:
    program = re.split(r"[\\/]", words[0].strip("\"'"))[-1] if words else ""
    if program.casefold().removesuffix(".exe") not in SHELL_PROGRAMS:
        return False
    return not needs_switch or any(word.casefold() in SHELL_SWITCHES for word in words[1:])


def runs_unsafely(call: ast.Call, name: str) -> bool:
    """A process call that omits a literal `shell=False` or names a shell as its program."""
    shell = [k.value for k in call.keywords if k.arg == "shell"]
    is_false = [isinstance(value, ast.Constant) and value.value is False for value in shell]
    if not all(is_false):
        return True
    if RUNNER.search(name):
        if not is_false or any(k.arg is None for k in call.keywords):
            return True
    elif not EXEC_RUNNER.search(name):
        return False
    commands = call.args[:1] + [k.value for k in call.keywords if k.arg in {"args", "executable"}]
    return any(starts_shell(command_words(command), needs_switch=False) for command in commands)


def indirect_imports(tree: ast.AST, names: dict[int, str], modules: set[str]) -> set[int]:
    """Wildcard and dynamic imports hide the module behind a subsequent call."""
    lines = {
        call.lineno
        for call, module in dynamic_imports(tree, names).items()
        if module.partition(".")[0] in modules
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in modules:
            if any(alias.name == "*" for alias in node.names):
                lines.add(node.lineno)
    return lines


def shell_calls(tree: ast.AST, names=None) -> list[int]:
    """Lines that run a shell, may run one, or start a process without a literal `shell=False`."""
    names = names if names is not None else names_in(tree)
    lines = indirect_imports(tree, names, PROCESS_MODULES)
    allowed = set()  # where a runner may be named without being an escaping reference
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            allowed.add(id(node.func))
        for field in ("annotation", "returns"):
            if note := getattr(node, field, None):
                allowed |= {id(inner) for inner in ast.walk(note)}
    for node in ast.walk(tree):
        name = names.get(id(node), "")
        if isinstance(node, ast.Call):
            called = names.get(id(node.func), "")
            hidden = called == "getattr" and node.args and names.get(id(node.args[0])) in PROCESS_MODULES
            bad = hidden or runs_unsafely(node, called)
        elif isinstance(node, (ast.List, ast.Tuple)):
            bad = starts_shell(command_words(node), needs_switch=True)
        else:
            escapes = id(node) not in allowed and RUNNER.search(name)
            bad = bool(escapes or SHELL_FUNCTION.search(name))
        if bad:
            lines.add(node.lineno)
    return sorted(lines)


# A parallel change owns exactly these two Mode C calls. No other call in that file is exempt.
_MODE_C = {
    "subprocess.run(command, cwd=folder, capture_output=True, timeout=60, shell=False)",
    "subprocess.run(command, capture_output=True, timeout=self.timeout_s, env=env, shell=False)",
}


def execution_faults(path: str, tree: ast.AST) -> list[str]:
    """All files require shell=False. Production launches and temp creation have one owner."""
    names = names_in(tree)
    errors = [f"{path}:{line}: unsafe shell" for line in shell_calls(tree, names)]
    if path.startswith("tests/"):
        return errors
    for line in sorted(indirect_imports(tree, names, {"tempfile"})):
        errors.append(f"{path}:{line}: use short_temp_dir")
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = names.get(id(call.func), "")
        where = f"{path}:{call.lineno}"
        if RUNNER.search(name) or EXEC_RUNNER.search(name):
            if path == "core/sandbox_exec.py" and name == "subprocess.Popen":
                continue
            if path == "modes/mode_c_zword.py" and ast.unparse(call) in _MODE_C:
                continue
            errors.append(f"{where}: use SandboxExec for {name}")
        if name.startswith("tempfile."):
            errors.append(f"{where}: use short_temp_dir")
        # Forbid obtaining a bare path in the first place. This also catches assigning the
        # path to a variable and passing that to rmtree on a subsequent line.
        if name.split(".")[-1] == "short_temp_path" and path != "core/stamp.py":
            errors.append(f"{where}: use short_temp_dir to own this path")
    return errors
