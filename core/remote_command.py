"""What a settings file may make another machine run: a Python interpreter, and nothing else.

ssh hands its command to a shell on the other machine, so the text is held to a short list of forms
instead of being searched for bad characters.
"""
from __future__ import annotations

import re

from core.codec import require

DEFAULT_PYTHON = "py -3.12"
_VERSION = r"(?: -3(?:\.\d{1,2})?(?:-(?:32|64))?)?"
_FOLDER = r"(?!\.+[\\/])[A-Za-z0-9_.-]+[\\/]"  # nothing that a shell reads, blanks and `(` too
_PYTHON = re.compile(
    rf"(?:(?:py|python|python3)(?:\.exe)?|[A-Za-z]:[\\/](?:{_FOLDER})*python\.exe){_VERSION}",
    re.IGNORECASE | re.ASCII,
)
_ALIAS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*")  # does not look like an option of ssh


def check_python_command(text: str) -> str:
    """`py`, `python` or `python3`, or the full path of a python.exe, perhaps with a version."""
    require(bool(_PYTHON.fullmatch(text)), f"bad python command {text!r}")
    return text


def check_ssh_alias(text: str) -> str:
    require(bool(_ALIAS.fullmatch(text)), f"bad ssh host {text!r}")
    return text
