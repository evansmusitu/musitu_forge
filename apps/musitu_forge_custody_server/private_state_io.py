"""POSIX private-state serialization and complete-file publication.

Lock files are permanent for the lifetime of the store. All participating
writers use the same filesystem and lock name. No distributed-lock claim.
"""
from contextlib import contextmanager
import os
import stat
import tempfile
import time
from pathlib import Path

@contextmanager
def private_state_lock(root: Path, name: str):
    import fcntl
    if not name or "/" in name or name in (".", ".."):
        raise ValueError("private_lock_name_invalid")
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and os.open in os.supports_dir_fd):
        raise ValueError("private_state_secure_lock_unavailable")
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        info = os.fstat(root_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("private_lock_root_invalid")
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=root_fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("private_lock_file_invalid")
        deadline = time.monotonic() + 15
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("private_state_lock_timeout")
                time.sleep(0.025)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(root_fd)

def publish_private_bytes(path: Path, data: bytes, *, replace: bool = False) -> None:
    """Do not expose a partial destination; no-clobber is atomic for new files."""
    if path.is_symlink():
        raise ValueError("state_file_symlink_rejected")
    fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            n = os.write(fd, view[offset:])
            if n <= 0:
                raise OSError("private_state_short_write")
            offset += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
            os.unlink(temporary)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(temporary):
            os.unlink(temporary)
