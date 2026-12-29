"""Safe file-descriptor opening and bounded input reading helpers.

Enforces:
- Null-byte and ASCII control-character rejection on paths before any stripping.
- Symlink, NTFS junction, and reparse-point rejection across all ancestor
  prefixes (plain relative, Windows drive-relative, root-relative, and absolute).
- Single-descriptor ``os.open`` with ``O_RDONLY``, ``O_BINARY``, ``O_NOFOLLOW``,
  and ``O_NONBLOCK`` (where available on the platform).
- Post-open ``fstat`` regular-file verification and ``(st_dev, st_ino)``
  swap-race detection against the pre-open ``lstat`` result.
- Hard byte-size caps on both file and stdin reads.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

MAX_DIFF_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_ENVELOPE_BYTES = 16 * 1024 * 1024  # 16 MiB

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class SafeIOError(ValueError):
    """Raised when a file path or input stream violates safety constraints."""


def is_reparse_point_or_symlink(path: Path, st: os.stat_result) -> bool:
    """Return True if ``st``/``path`` indicates a symlink, NTFS junction, or reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):
        return True
    return False


def expand_path_prefixes(
    base: Path,
    tail: tuple[str, ...],
    *,
    error_cls: type[Exception] = SafeIOError,
) -> list[Path]:
    """Return every progressive path prefix from the root of ``base`` through ``tail``."""
    base_parts = base.parts
    if not base_parts:
        raise error_cls(f"Invalid base path: {base!r}")

    current = Path(base_parts[0])
    prefixes: list[Path] = [current]
    for part in base_parts[1:]:
        if part == ".":
            continue
        current = current / part
        prefixes.append(current)
    for part in tail:
        if part == ".":
            continue
        current = current / part
        prefixes.append(current)
    return prefixes


def assert_safe_regular_file(
    path_arg: str,
    *,
    max_bytes: int,
    label: str = "Input",
    error_cls: type[Exception] = SafeIOError,
    preserve_not_found: bool = False,
) -> tuple[Path, os.stat_result]:
    """Verify ``path_arg`` is a regular file with no symlink/junction components."""
    lower = label.lower()
    if not isinstance(path_arg, str) or not path_arg:
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")
    if "\x00" in path_arg or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path_arg):
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")

    raw_path = Path(path_arg)
    parts = raw_path.parts
    if not parts:
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")

    if raw_path.is_absolute():
        prefixes = expand_path_prefixes(Path(parts[0]), parts[1:], error_cls=error_cls)
    elif raw_path.drive:
        # Windows drive-relative path (e.g. "C:file.txt" or "C:sub\\..\\f.txt"):
        # anchor at that drive's cwd via abspath(drive) without collapsing user ".." segments.
        drive_cwd = Path(os.path.abspath(raw_path.drive))
        prefixes = expand_path_prefixes(drive_cwd, parts[1:], error_cls=error_cls)
    elif raw_path.root:
        # Windows root-relative path without drive letter (e.g. "\\dir\\file.txt").
        root_anchor = Path(os.path.abspath(raw_path.root)).anchor
        prefixes = expand_path_prefixes(
            Path(root_anchor), parts[1:], error_cls=error_cls
        )
    else:
        # Plain relative path: check every ancestor of cwd as well as user components.
        prefixes = expand_path_prefixes(Path.cwd(), parts, error_cls=error_cls)

    last_stat: os.stat_result | None = None
    for candidate in prefixes:
        try:
            st = os.lstat(candidate)
        except FileNotFoundError as exc:
            if preserve_not_found:
                raise FileNotFoundError(f"{label} file not found: {path_arg}") from exc
            raise error_cls(f"{label} file not found: {path_arg}") from exc
        except OSError as exc:
            raise error_cls(f"Cannot inspect {lower} path {path_arg!r}: {exc}") from exc
        if is_reparse_point_or_symlink(candidate, st):
            raise error_cls(
                f"{label} path must not traverse symlink or NTFS junction: {candidate}"
            )
        last_stat = st

    assert last_stat is not None
    if not stat.S_ISREG(last_stat.st_mode):
        raise error_cls(f"{label} path must be a regular file: {path_arg}")
    if last_stat.st_size > max_bytes:
        raise error_cls(
            f"{label} file exceeds maximum size of {max_bytes} bytes: {path_arg}"
        )
    return raw_path, last_stat


def safe_read_file_bytes(
    path_arg: str,
    *,
    max_bytes: int,
    label: str = "Input",
    error_cls: type[Exception] = SafeIOError,
    preserve_not_found: bool = False,
) -> bytes:
    """Safely open and read up to ``max_bytes`` from a regular file on disk."""
    lower = label.lower()
    path, lstat_result = assert_safe_regular_file(
        path_arg,
        max_bytes=max_bytes,
        label=label,
        error_cls=error_cls,
        preserve_not_found=preserve_not_found,
    )
    # O_NONBLOCK prevents blocking on FIFOs on POSIX prior to fstat S_ISREG validation.
    # O_NOFOLLOW is unavailable on Windows, where assert_safe_regular_file plus the
    # post-open (st_dev, st_ino) check below guard against symlink/junction swaps.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise error_cls(f"Failed to open {lower} file {path_arg!r}: {exc}") from exc

    try:
        with os.fdopen(fd, "rb") as fh:
            fstat_result = os.fstat(fh.fileno())
            if not stat.S_ISREG(fstat_result.st_mode):
                raise error_cls(f"{label} path must be a regular file: {path_arg}")
            if (
                lstat_result.st_dev != fstat_result.st_dev
                or lstat_result.st_ino != fstat_result.st_ino
            ):
                raise error_cls(
                    f"{label} file changed during open (possible symlink race): {path_arg}"
                )
            raw_bytes = fh.read(max_bytes + 1)
    except error_cls:
        raise
    except OSError as exc:
        raise error_cls(f"Failed to read {lower} file {path_arg!r}: {exc}") from exc

    if len(raw_bytes) > max_bytes:
        raise error_cls(f"{label} input exceeds maximum size of {max_bytes} bytes")
    return raw_bytes


def safe_read_stdin_bytes(
    stream: Any,
    *,
    max_bytes: int,
    label: str = "Input",
    error_cls: type[Exception] = SafeIOError,
) -> bytes:
    """Read raw UTF-8 bytes from stdin (preferring ``.buffer``) with a hard byte cap."""
    if hasattr(stream, "buffer"):
        raw_bytes = stream.buffer.read(max_bytes + 1)
    else:
        raw_bytes = stream.read(max_bytes + 1).encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise error_cls(f"{label} input exceeds maximum size of {max_bytes} bytes")
    return raw_bytes
