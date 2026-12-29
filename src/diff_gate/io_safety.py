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
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any

MAX_DIFF_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_ENVELOPE_BYTES = 16 * 1024 * 1024  # 16 MiB

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_WINDOWS_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:", re.ASCII)
_FORBIDDEN_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_WIN32_DEVICE_PREFIXES = ("\\\\.\\", "\\\\?\\", "//./", "//?/")


class SafeIOError(ValueError):
    """Raised when a file path or input stream violates safety constraints."""


def _has_forbidden_path_chars(path_arg: str) -> bool:
    """Return True if ``path_arg`` contains control, format, surrogate, or line-sep chars."""
    return "\x00" in path_arg or any(
        unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in path_arg
    )


def _validate_raw_path(
    path_arg: str,
    *,
    label: str,
    error_cls: type[Exception],
) -> Path:
    """Validate path string syntax before filesystem inspection."""
    lower = label.lower()
    if not isinstance(path_arg, str) or not path_arg:
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")
    if _has_forbidden_path_chars(path_arg):
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")
    if not path_arg.strip():
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")
    if path_arg.startswith(_WIN32_DEVICE_PREFIXES):
        raise error_cls(f"Device path rejected for {lower} path: {path_arg!r}")
    if path_arg.endswith(("/", "\\")):
        raise error_cls(f"Trailing slash rejected for {lower} path: {path_arg!r}")

    raw_path = Path(path_arg)
    parts = raw_path.parts
    if not parts:
        raise error_cls(f"Invalid {lower} path: {path_arg!r}")

    if os.name == "nt":
        # Reject NTFS Alternate Data Streams (':' outside a leading drive prefix).
        after_drive = (
            path_arg[2:] if _WINDOWS_DRIVE_PREFIX_RE.match(path_arg) else path_arg
        )
        if ":" in after_drive:
            raise error_cls(
                f"Alternate data stream rejected for {lower} path: {path_arg!r}"
            )
        # Reject trailing space or dot on path components (Windows silently strips them).
        for part in parts:
            if part in (".", "..") or part == raw_path.anchor:
                continue
            if part.endswith((" ", ".")):
                raise error_cls(
                    f"Trailing space or dot rejected in {lower} path component: {part!r}"
                )
    return raw_path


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


def _build_prefix_lists(
    raw_path: Path,
    *,
    error_cls: type[Exception],
) -> tuple[list[Path], list[Path]]:
    """Return ``(collapsed_prefixes, raw_prefixes)`` for symlink/junction checks.

    Walking the ``os.path.normpath``-collapsed prefixes first catches Win32
    paths like ``no_such_dir\\..\\junc_dir\\file`` where an earlier component
    does not exist; walking the non-collapsed prefixes second catches paths
    like ``junc_dir\\..\\real_dir\\file`` that traverse a junction before ``..``.
    """
    parts = raw_path.parts
    if raw_path.is_absolute():
        anchor = Path(parts[0])
        tail = parts[1:]
        norm_base = Path(os.path.normpath(str(raw_path)))
    elif raw_path.drive:
        # Windows drive-relative path (e.g. "C:file.txt" or "C:sub\\..\\f.txt"):
        # anchor at that drive's cwd via abspath(drive) without collapsing user ".." segments.
        anchor = Path(os.path.abspath(raw_path.drive))
        tail = parts[1:]
        norm_base = Path(os.path.normpath(str(anchor / Path(*tail))))
    elif raw_path.root:
        # Windows root-relative path without drive letter (e.g. "\\dir\\file.txt").
        root_anchor = Path(os.path.abspath(raw_path.root)).anchor
        anchor = Path(root_anchor)
        tail = parts[1:]
        norm_base = Path(os.path.normpath(str(anchor / Path(*tail))))
    else:
        # Plain relative path: check every ancestor of cwd as well as user components.
        anchor = Path.cwd()
        tail = parts
        norm_base = Path(os.path.normpath(str(anchor / raw_path)))

    raw_prefixes = expand_path_prefixes(anchor, tail, error_cls=error_cls)
    norm_parts = norm_base.parts
    collapsed_prefixes = expand_path_prefixes(
        Path(norm_parts[0]), norm_parts[1:], error_cls=error_cls
    )
    return collapsed_prefixes, raw_prefixes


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
    raw_path = _validate_raw_path(path_arg, label=label, error_cls=error_cls)
    collapsed_prefixes, raw_prefixes = _build_prefix_lists(
        raw_path, error_cls=error_cls
    )

    last_stat: os.stat_result | None = None
    seen: set[Path] = set()
    for candidate in (*collapsed_prefixes, *raw_prefixes):
        if candidate in seen:
            continue
        seen.add(candidate)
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
        if candidate == collapsed_prefixes[-1]:
            last_stat = st

    if last_stat is None:
        try:
            last_stat = os.lstat(collapsed_prefixes[-1])
        except FileNotFoundError as exc:
            if preserve_not_found:
                raise FileNotFoundError(f"{label} file not found: {path_arg}") from exc
            raise error_cls(f"{label} file not found: {path_arg}") from exc
        except OSError as exc:
            raise error_cls(f"Cannot inspect {lower} path {path_arg!r}: {exc}") from exc

    if not stat.S_ISREG(last_stat.st_mode):
        raise error_cls(f"{label} path must be a regular file: {path_arg}")
    if last_stat.st_size > max_bytes:
        raise error_cls(
            f"{label} file exceeds maximum size of {max_bytes} bytes: {path_arg}"
        )
    return collapsed_prefixes[-1], last_stat


def safe_write_file_bytes(
    path_arg: str,
    content: bytes,
    *,
    label: str = "Output",
    error_cls: type[Exception] = SafeIOError,
) -> None:
    """Safely write ``content`` to a non-symlink, non-junction file path."""
    lower = label.lower()
    raw_path = _validate_raw_path(path_arg, label=label, error_cls=error_cls)
    collapsed_prefixes, raw_prefixes = _build_prefix_lists(
        raw_path, error_cls=error_cls
    )
    target = collapsed_prefixes[-1]

    # Inspect all existing ancestors (collapsed and raw) before creating parents or opening.
    seen: set[Path] = set()
    for candidate in (*collapsed_prefixes, *raw_prefixes):
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise error_cls(f"Cannot inspect {lower} path {path_arg!r}: {exc}") from exc
        if is_reparse_point_or_symlink(candidate, st):
            raise error_cls(
                f"{label} path must not traverse symlink or NTFS junction: {candidate}"
            )
        if candidate == target and not stat.S_ISREG(st.st_mode):
            raise error_cls(f"{label} path must be a regular file: {path_arg}")

    target.parent.mkdir(parents=True, exist_ok=True)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        raise error_cls(f"Failed to open {lower} file {path_arg!r}: {exc}") from exc

    try:
        with os.fdopen(fd, "wb") as fh:
            fstat_result = os.fstat(fh.fileno())
            if not stat.S_ISREG(fstat_result.st_mode):
                raise error_cls(f"{label} path must be a regular file: {path_arg}")
            fh.write(content)
    except error_cls:
        raise
    except OSError as exc:
        raise error_cls(f"Failed to write {lower} file {path_arg!r}: {exc}") from exc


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
