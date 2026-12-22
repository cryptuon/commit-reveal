"""Private JSON file helpers for commitment storage."""

import json
import os
import stat
from pathlib import Path
from typing import Any, Dict


def ensure_private_directory(path: Path) -> Path:
    """Create ``path`` if needed and restrict it to the owner (0o700)."""
    if path.is_symlink():
        raise OSError(f"Refusing to use symlinked storage directory: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise OSError(f"Storage path is not a directory: {path}")
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        print(f"Tightened permissions on {path} to owner-only (0700).")
    path.chmod(0o700)
    return path


def write_private_json(
    path: Path, data: Dict[str, Any], *, overwrite: bool = False
) -> None:
    """Write JSON to ``path`` with owner-only permissions from creation.

    The file is opened with mode 0o600 so its contents are never briefly
    readable under the process umask. When overwriting an existing file
    whose permissions are looser, they are tightened via ``fchmod`` before
    any bytes are written. Unless ``overwrite`` is set, an existing file is
    left untouched and ``FileExistsError`` is raised. Symlinks are not
    followed where the platform supports ``O_NOFOLLOW``.
    """
    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_TRUNC if overwrite else os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            json.dump(data, handle, indent=2)
            handle.write("\n")
    finally:
        if fd >= 0:
            os.close(fd)
