"""Cross-process file locks and atomic JSON updates.

Locks are OS locks on a side file (`<path>.lock`), so a crashed holder releases automatically.
They are not re-entrant: taking the same lock twice in one process times out.

Writes are atomic against other processes and process crashes. They are not fsynced, so a power
loss may drop the most recent update.
"""
from __future__ import annotations

import errno
import json
import os
import random
import stat
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TypeVar

from core.codec import loads_json

if os.name == "nt":
    import msvcrt
else:
    import fcntl

T = TypeVar("T")

DEFAULT_LOCK_TIMEOUT_S = 30.0
PERMISSION_RETRY_S = 5.0
ACCESS_DENIED_GRACE_S = 1.0
MISSING_ATTEMPTS = 8  # about 50 ms before a file counts as missing
_BUSY_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EDEADLK}


class LockTimeout(TimeoutError):
    """The lock stayed held by someone else for the whole bounded wait."""


def _backoff_delays():
    """Jittered delays growing from about 1 ms to 25 ms, so waiters do not poll in step."""
    delay = 0.001
    while True:
        yield delay * random.uniform(0.5, 1.5)
        delay = min(delay * 1.5, 0.025)


def retry_permission_error(action: Callable[[], T], max_wait_s: float = PERMISSION_RETRY_S) -> T:
    """Run `action`, retrying Windows sharing violations (`[Errno 13]`) for up to `max_wait_s`.

    Windows refuses to replace, open or delete a file while a reader or virus scanner holds it.
    On POSIX a PermissionError is a real access problem and is raised at once.
    """
    deadline = time.monotonic() + max_wait_s
    for delay in _backoff_delays():
        try:
            return action()
        except PermissionError:
            if os.name != "nt" or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
    raise AssertionError("unreachable")


class FileLock:
    """Exclusive lock on `path`, held for the length of a `with` block."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        *,
        remove_on_release: bool = False,
    ) -> None:
        self.path = Path(path)
        self.timeout_s = timeout_s
        self.remove_on_release = remove_on_release
        self._fd: int | None = None

    def __enter__(self) -> FileLock:
        self.acquire()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()

    def acquire(self) -> None:
        if self._fd is not None:
            raise RuntimeError(f"lock already held by this object: {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_s
        denied_since = None
        for delay in _backoff_delays():
            try:
                if self._try_acquire():
                    return
                denied_since = None
            except PermissionError as error:
                now = time.monotonic()
                denied_since = denied_since or now
                grace = min(ACCESS_DENIED_GRACE_S, self.timeout_s)
                if self._denial_is_permanent() or now - denied_since >= grace:
                    raise PermissionError(
                        errno.EACCES, "access denied to lock file (not contention)", str(self.path)
                    ) from error
            if time.monotonic() >= deadline:
                raise LockTimeout(f"could not lock {self.path} within {self.timeout_s:g} s")
            time.sleep(delay)

    def _denial_is_permanent(self) -> bool:
        """False when Windows may only be finishing a delete or a virus scan of the lock file."""
        if os.name != "nt" or os.path.isdir(self.path):
            return True
        try:
            attributes = os.stat(self.path).st_file_attributes
        except OSError:
            return False
        return bool(attributes & stat.FILE_ATTRIBUTE_READONLY)

    def _try_acquire(self) -> bool:
        """False when someone else holds the lock; PermissionError when it cannot be opened."""
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            _lock_fd(fd)
            if self._is_current_file(fd):
                self._fd = fd
                return True
        except OSError as error:
            if error.errno not in _BUSY_ERRNOS:
                os.close(fd)
                raise
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        return False

    def _is_current_file(self, fd: int) -> bool:
        """False when the previous holder removed the lock file after we opened it."""
        try:
            return os.path.samestat(os.fstat(fd), os.stat(self.path))
        except FileNotFoundError:
            return False

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        # POSIX must unlink while still locked; Windows cannot unlink an open file.
        if self.remove_on_release and os.name != "nt":
            self.path.unlink(missing_ok=True)
        os.close(fd)  # closing the descriptor drops the OS lock
        if self.remove_on_release and os.name == "nt":
            try:
                # Windows denies delete while any waiter has the file open. Give transient
                # readers time to close, but leave a new holder to clean up on its release.
                retry_permission_error(lambda: self.path.unlink(missing_ok=True), 0.25)
            except PermissionError:
                pass


def _lock_fd(fd: int) -> None:
    """Take a non-blocking exclusive lock; raises OSError when it is held elsewhere."""
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def lock_path_for(path: str | os.PathLike[str]) -> Path:
    path = Path(path)
    return path.with_name(path.name + ".lock")


def atomic_write_bytes(path: str | os.PathLike[str], data: bytes) -> None:
    """Replace `path` with `data`; readers see the old content or the new, never a mixture."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    replaced = False
    try:
        temp.write_bytes(data)
        retry_permission_error(lambda: os.replace(temp, path))
        replaced = True
    finally:
        if not replaced:
            try:
                retry_permission_error(lambda: temp.unlink(missing_ok=True))
            except OSError:
                pass  # the write error matters more than a stray temp file


def _read_settled(path: Path) -> bytes:
    """The content of a file that others may be replacing. Windows can say for a moment that such a
    file is missing, so FileNotFoundError is only raised when it stays missing."""
    for attempt, delay in enumerate(_backoff_delays(), 1):
        try:
            return retry_permission_error(path.read_bytes)
        except FileNotFoundError:
            if os.name != "nt" or attempt >= MISSING_ATTEMPTS or not path.parent.is_dir():
                raise
        time.sleep(delay)
    raise AssertionError("unreachable")


def read_json(path: str | os.PathLike[str], default: Any = None) -> Any:
    """Read JSON without taking the lock; `default` is returned when the file does not exist. One
    that exists and stays locked raises PermissionError."""
    path = Path(path)
    try:
        data = _read_settled(path)
    except FileNotFoundError:
        return default
    try:
        return loads_json(data)
    except ValueError as error:
        raise ValueError(f"{path} is not valid JSON: {error}") from error


def write_json(path: str | os.PathLike[str], value: Any) -> None:
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    atomic_write_bytes(path, text.encode("utf-8"))


def atomic_update_json(
    path: str | os.PathLike[str],
    fn: Callable[[Any], Any],
    *,
    default: Any = None,
    timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
) -> Any:
    """Under the lock, write `fn(current)` back to `path` and return it.

    `current` is `default` when the file does not exist. `fn` must return the new value; if it
    raises, the file is left unchanged.
    """
    with FileLock(lock_path_for(path), timeout_s):
        updated = fn(read_json(path, default))
        if updated is None:
            raise TypeError(f"update function for {path} returned None; return the new value")
        write_json(path, updated)
        return updated
