"""Ask another machine about its symbol library, or read a mounted copy of that library here.

Both only read. `SshRemoteProbe` starts the system's `ssh` with a fixed script on its standard
input; nothing is stored on the other machine and nothing there is run but that script.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path, PureWindowsPath
from typing import Callable

from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from symbols.symbol_library import HostUnreachable, RemoteHostProbe

MAX_FILE = 256 << 20  # bytes of one file that may cross the network
_CONNECT_S, _ANSWER_S = 10, 300
_ALIAS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*")
_PYTHON = re.compile(r"[A-Za-z0-9_./:\\][A-Za-z0-9_ ./:\\-]*")

# `look` tells where a path leads and which folders on the way hold the marker. `read` sends one
# line that describes the file and then its content.
_SCRIPT = """
import hashlib, json, os, sys
asked = json.loads(%s)
def marked(folder):
    try:
        os.lstat(os.path.join(folder, asked["marker"]))
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True
def upwards(path):
    while True:
        yield path
        above = os.path.dirname(path)
        if above == path:
            return
        path = above
try:
    path, content = asked["path"], b""
    if asked["do"] == "look":
        real = os.path.realpath(path)
        folders = {f: marked(f) for start in (path, real) for f in upwards(start)}
        answer = {"real": real, "folders": folders}
    else:
        size = os.path.getsize(path)
        if size > asked["most"]:
            raise OSError("%%d bytes are too many to send" %% size)
        with open(path, "rb") as file:
            content = file.read()
        answer = {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
except OSError as error:
    answer, content = {"error": type(error).__name__, "text": str(error)}, b""
sys.stdout.buffer.write(json.dumps(answer).encode("ascii") + b"\\n" + content)
"""

Send = Callable[[str], bytes]  # runs a script on the machine and returns what it wrote


class SshRemoteProbe:
    def __init__(self, alias: str, python: str = "py -3.12", send: Send | None = None) -> None:
        # Neither may look like an option of ssh, or hold anything that a shell there acts on.
        require(bool(_ALIAS.fullmatch(alias)), f"bad ssh host {alias!r}")
        require(bool(_PYTHON.fullmatch(python)), f"bad python command {python!r}")
        self._alias, self._python = alias, python
        self._send = send or self._ssh
        self._real: dict[str, str] = {}
        self._marked: dict[str, bool] = {}

    def _ssh(self, script: str) -> bytes:
        command = [
            "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={_CONNECT_S}",
            self._alias, f"{self._python} -I -",
        ]  # fmt: skip
        try:
            done = subprocess.run(
                command, input=script.encode("ascii"), capture_output=True, timeout=_ANSWER_S,
                shell=False,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as error:
            raise HostUnreachable(f"{self._alias} cannot be asked: {error}") from error
        if done.returncode:
            reason = done.stderr.decode("utf-8", "replace").strip()[-200:]
            raise HostUnreachable(f"{self._alias} cannot be asked: {reason}")
        return done.stdout

    def _ask(self, do: str, path: str) -> tuple[dict, bytes]:
        asked = {"do": do, "path": path, "marker": "CLEANROOM.md", "most": MAX_FILE}
        line, _, content = self._send(_SCRIPT % repr(json.dumps(asked))).partition(b"\n")
        try:
            answer = json.loads(line)
        except ValueError as error:
            raise OSError(f"{self._alias} gave an answer that cannot be read") from error
        if "error" in answer:
            kind = FileNotFoundError if answer["error"] == "FileNotFoundError" else OSError
            raise kind(f"{self._alias}: {answer['text']}")
        return answer, content

    def _look(self, path: str) -> None:
        answer, _ = self._ask("look", path)
        self._real[_key(path)] = answer["real"]
        for folder, is_marked in answer["folders"].items():
            self._marked[_key(folder)] = is_marked or self._marked.get(_key(folder), False)

    def real_path(self, host: str, path: str) -> str:
        if _key(path) not in self._real:
            self._look(path)
        return self._real[_key(path)]

    def exists(self, host: str, path: str) -> bool:
        """Only the marker is asked for, so the answer is about the folder that would hold it."""
        folder = str(PureWindowsPath(path).parent)
        if _key(folder) not in self._marked:
            self._look(folder)
        return self._marked[_key(folder)]

    def read_bytes(self, host: str, path: str) -> bytes:
        answer, content = self._ask("read", path)
        if hashlib.sha256(content).hexdigest() != answer["sha256"]:
            raise OSError(f"{self._alias}: {path} did not arrive whole")
        return content


def _key(path: str) -> str:
    text = path.replace("\\", "/").casefold()
    return text.rstrip("/") or "/"


class LocalLibraryProbe:
    """A library of another machine that is mounted or copied here. `root` is its place there,
    `mount` its place here. What lies above `root` there can't be seen from here, so the person who
    set `root` answers for that; everything here is checked, also where links lead."""

    def __init__(self, root: str, mount: str | os.PathLike[str]) -> None:
        self._root, self._mount = PureWindowsPath(root), assert_clean_room_path(mount)

    def _here(self, path: str) -> Path:
        try:
            return self._mount.joinpath(*PureWindowsPath(path).relative_to(self._root).parts)
        except ValueError:
            raise SchemaError(f"{path} is outside the mounted library {self._root}") from None

    def real_path(self, host: str, path: str) -> str:
        if not self._mount.is_dir():
            raise HostUnreachable(f"{self._mount} is not mounted")
        assert_clean_room_path(self._here(path))
        return path

    def exists(self, host: str, path: str) -> bool:
        if PureWindowsPath(path).parent in self._root.parents:
            return False
        return os.path.lexists(self._here(path))

    def read_bytes(self, host: str, path: str) -> bytes:
        return assert_clean_room_path(self._here(path)).read_bytes()


def probe_for(alias: str, python: str, root: str | None, mount: str | None) -> RemoteHostProbe:
    return LocalLibraryProbe(root, mount) if root and mount else SshRemoteProbe(alias, python)
