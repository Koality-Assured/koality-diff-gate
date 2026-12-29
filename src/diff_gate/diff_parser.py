"""Unified-diff parser with strict path validation and canonical output.

Supports git-formatted unified diffs (``diff --git``) as well as standalone
``---`` / ``+++`` unified diffs, including:
- file add / delete via ``/dev/null``
- rename and copy detection (``rename from`` / ``rename to``,
  ``copy from`` / ``copy to``, ``similarity index``)
- binary file markers (``Binary files ... differ``, ``GIT binary patch``)
- hunk headers (``@@ -a,b +c,d @@``) with exact line-count verification
- coalesced inclusive ``added_ranges`` and ``removed_ranges`` per hunk
- strict path traversal rejection (null bytes, ``..``, UNC, absolute paths,
  Windows drive letters, URI schemes, and control characters)
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

_HUNK_HEADER_RE = re.compile(
    r"\A@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: (.*))?\Z",
    re.ASCII,
)
_SIMILARITY_RE = re.compile(r"\Asimilarity index ([0-9]+)%\Z", re.ASCII)
_WINDOWS_DRIVE_RE = re.compile(r"\A[A-Za-z]:", re.ASCII)
_SCHEME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*://", re.ASCII)
_NETWORK_DOUBLE_SLASH_RE = re.compile(r"\A//", re.ASCII)
_NO_NEWLINE_MARKER = r"\ No newline at end of file"
_MAX_HUNK_NUMBER_DIGITS = 9
_MAX_SIMILARITY_DIGITS = 3
MAX_DIFF_PATH_LENGTH = 4096
_FORBIDDEN_PATH_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))

_C_ESCAPE_MAP = {
    "a": 0x07,
    "b": 0x08,
    "t": 0x09,
    "n": 0x0A,
    "v": 0x0B,
    "f": 0x0C,
    "r": 0x0D,
    "\\": 0x5C,
    '"': 0x22,
}


class DiffParseError(ValueError):
    """Raised when a unified diff is malformed or contains unsafe file paths."""


@dataclass
class _MutableFileDiff:
    old_path: str | None = None
    new_path: str | None = None
    header_old_path: str | None = None
    header_new_path: str | None = None
    rename_from: str | None = None
    rename_to: str | None = None
    copy_from: str | None = None
    copy_to: str | None = None
    similarity_index: int | None = None
    is_binary: bool = False
    saw_unified_old: bool = False
    saw_unified_new: bool = False
    saw_binary_files: bool = False
    binary_old_path: str | None = None
    binary_new_path: str | None = None
    saw_old_dev_null: bool = False
    saw_new_dev_null: bool = False
    saw_new_file_mode: bool = False
    saw_deleted_file_mode: bool = False
    has_git_header: bool = False
    hunks: list[dict[str, Any]] = field(default_factory=list)


def _decode_c_quoted(raw: str) -> tuple[str, int]:
    """Decode a git C-quoted path starting at index 0.

    Returns ``(decoded_str, end_index)`` where ``end_index`` is the index
    immediately following the closing double quote.
    """
    if not raw.startswith('"'):
        raise DiffParseError(f"Expected quoted path: {raw!r}")

    out = bytearray()
    i = 1
    length = len(raw)
    while i < length:
        ch = raw[i]
        if ch == '"':
            try:
                return out.decode("utf-8"), i + 1
            except UnicodeDecodeError as exc:
                raise DiffParseError(
                    f"Invalid UTF-8 sequence in quoted diff path: {raw!r}"
                ) from exc
        if ch == "\\":
            i += 1
            if i >= length:
                raise DiffParseError(f"Unterminated escape in diff path: {raw!r}")
            esc = raw[i]
            if esc in _C_ESCAPE_MAP:
                out.append(_C_ESCAPE_MAP[esc])
                i += 1
            elif esc in "01234567":
                oct_digits = raw[i : i + 3]
                if len(oct_digits) != 3 or not all(c in "01234567" for c in oct_digits):
                    raise DiffParseError(f"Invalid octal escape in diff path: {raw!r}")
                value = int(oct_digits, 8)
                if value > 255:
                    raise DiffParseError(
                        f"Out-of-range octal escape in diff path: {raw!r}"
                    )
                out.append(value)
                i += 3
            else:
                raise DiffParseError(
                    f"Unsupported escape \\{esc} in diff path: {raw!r}"
                )
        else:
            out.extend(ch.encode("utf-8"))
            i += 1

    raise DiffParseError(f"Unterminated quoted diff path: {raw!r}")


def _unquote_path(raw: str) -> str:
    """Decode a single path token, unquoting if wrapped in git C-quotes."""
    if raw.startswith('"'):
        decoded, end_idx = _decode_c_quoted(raw)
        if end_idx != len(raw):
            raise DiffParseError(f"Unexpected trailing text after quoted path: {raw!r}")
        return decoded
    return raw


def _strip_diff_header_timestamp(raw: str) -> str:
    """Strip optional tab-separated timestamp from ``---`` / ``+++`` headers."""
    if raw.startswith('"'):
        decoded, end_idx = _decode_c_quoted(raw)
        rest = raw[end_idx:]
        if rest and not rest.startswith("\t"):
            raise DiffParseError(f"Unexpected trailing text in diff header: {raw!r}")
        return decoded
    if "\t" in raw:
        return raw.split("\t", 1)[0]
    return raw


def validate_diff_path(raw_path: str) -> str:
    """Validate and normalize a relative POSIX file path from a diff header.

    Rejects null bytes, control characters, empty paths, UNC/network paths,
    absolute paths, Windows drive letters, URI schemes, and any ``..`` segment.
    """
    if not isinstance(raw_path, str):
        raise DiffParseError(f"Diff path must be a string: {raw_path!r}")
    if "\x00" in raw_path:
        raise DiffParseError(f"Diff path contains null byte: {raw_path!r}")
    if any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in _FORBIDDEN_PATH_CATEGORIES
        for ch in raw_path
    ):
        raise DiffParseError(
            f"Diff path contains control or forbidden character: {raw_path!r}"
        )
    if len(raw_path) > MAX_DIFF_PATH_LENGTH:
        raise DiffParseError(
            f"Diff path exceeds maximum length of {MAX_DIFF_PATH_LENGTH} characters"
        )

    stripped = raw_path.strip()
    if not stripped:
        raise DiffParseError("Diff path must not be empty")

    if stripped.startswith("\\\\") or raw_path.startswith("\\\\"):
        raise DiffParseError(f"UNC path rejected in diff: {raw_path!r}")

    if _NETWORK_DOUBLE_SLASH_RE.match(raw_path):
        raise DiffParseError(
            f"Network/double-slash path rejected in diff: {raw_path!r}"
        )

    if _WINDOWS_DRIVE_RE.match(raw_path) or _WINDOWS_DRIVE_RE.match(stripped):
        raise DiffParseError(f"Windows drive path rejected in diff: {raw_path!r}")

    if _SCHEME_RE.match(stripped):
        raise DiffParseError(f"URI scheme rejected in diff path: {raw_path!r}")

    posix_candidate = raw_path.replace("\\", "/")

    if posix_candidate.startswith("/"):
        raise DiffParseError(f"Absolute path rejected in diff: {raw_path!r}")

    if posix_candidate.endswith("/"):
        raise DiffParseError(f"Directory path rejected in diff: {raw_path!r}")

    raw_segments = posix_candidate.split("/")
    for segment in raw_segments:
        if segment == "..":
            raise DiffParseError(
                f"Path traversal ('..') rejected in diff: {raw_path!r}"
            )
        if segment == "":
            raise DiffParseError(f"Empty path segment rejected in diff: {raw_path!r}")

    normalized = posixpath.normpath(posix_candidate)
    if normalized in ("", ".", "..") or normalized.startswith(("/", "../")):
        raise DiffParseError(f"Invalid normalized diff path: {raw_path!r}")

    return normalized


def _parse_prefixed_header_path(raw: str, prefix: str) -> str | None:
    """Parse a path from ``diff --git``, ``---``, ``+++``, or binary marker.

    Returns ``None`` for ``/dev/null``. Strips a single leading ``prefix``
    (``"a/"`` or ``"b/"``) when present, then strictly validates the path.
    """
    if raw == "/dev/null":
        return None
    if raw.startswith(prefix):
        return validate_diff_path(raw[len(prefix) :])
    return validate_diff_path(raw)


def _parse_git_diff_header_paths(rest: str) -> tuple[str, str]:
    """Parse the ``<old> <new>`` pair from a ``diff --git`` line."""
    if not rest:
        raise DiffParseError("Empty 'diff --git' header")

    if rest.startswith('"'):
        old_raw, end_old = _decode_c_quoted(rest)
        if end_old >= len(rest) or rest[end_old] != " ":
            raise DiffParseError(f"Malformed 'diff --git' header: diff --git {rest}")
        new_part = rest[end_old + 1 :]
        if new_part.startswith('"'):
            new_raw, end_new = _decode_c_quoted(new_part)
            if end_new != len(new_part):
                raise DiffParseError(
                    f"Malformed 'diff --git' header: diff --git {rest}"
                )
        else:
            new_raw = new_part
    elif rest.endswith('"'):
        # Mixed unquoted old path + C-quoted new path (e.g. a/old.py "b/caf\303\251.py").
        candidates: list[tuple[str, str]] = []
        idx = rest.find(' "')
        while idx != -1:
            new_part = rest[idx + 1 :]
            try:
                decoded_new, end_new = _decode_c_quoted(new_part)
            except DiffParseError:
                idx = rest.find(' "', idx + 1)
                continue
            if end_new == len(new_part):
                candidates.append((rest[:idx], decoded_new))
            idx = rest.find(' "', idx + 1)
        if len(candidates) != 1:
            raise DiffParseError(
                f"Malformed or ambiguous 'diff --git' header: diff --git {rest}"
            )
        old_raw, new_raw = candidates[0]
    else:
        split_marker = " b/"
        if split_marker not in rest:
            parts = rest.split(" ", 1)
            if len(parts) != 2:
                raise DiffParseError(
                    f"Malformed 'diff --git' header: diff --git {rest}"
                )
            old_raw, new_raw = parts[0], parts[1]
        elif rest.count(split_marker) == 1:
            left, right = rest.split(split_marker, 1)
            old_raw = left
            new_raw = "b/" + right
        else:
            # Disambiguate paths containing literal " b/" only when a unique midpoint matches.
            matches: list[tuple[str, str]] = []
            idx = rest.find(split_marker)
            while idx != -1:
                left = rest[:idx]
                right = rest[idx + 1 :]
                if left.startswith("a/") and right.startswith("b/"):
                    if left[2:] == right[2:]:
                        matches.append((left, right))
                idx = rest.find(split_marker, idx + 1)
            if len(matches) != 1:
                raise DiffParseError(
                    f"Ambiguous 'diff --git' header with multiple ' b/' markers: diff --git {rest}"
                )
            old_raw, new_raw = matches[0]

    if not old_raw.startswith("a/") and old_raw != "/dev/null":
        old_validated = validate_diff_path(old_raw)
    else:
        old_validated = _parse_prefixed_header_path(old_raw, "a/") or ""

    if not new_raw.startswith("b/") and new_raw != "/dev/null":
        new_validated = validate_diff_path(new_raw)
    else:
        new_validated = _parse_prefixed_header_path(new_raw, "b/") or ""

    if not old_validated and old_raw != "/dev/null":
        raise DiffParseError(f"Invalid old path in 'diff --git': {rest!r}")
    if not new_validated and new_raw != "/dev/null":
        raise DiffParseError(f"Invalid new path in 'diff --git': {rest!r}")

    return old_validated, new_validated


def _parse_binary_line(line: str) -> tuple[str | None, str | None] | None:
    """Parse ``Binary files <old> and <new> differ`` if matched.

    Disambiguates paths containing literal ``" and "`` without greedy regex
    backtracking, handling ``/dev/null``, C-quoted paths, mixed unquoted/quoted
    pairs, and standard ``a/<path> and b/<path>`` markers.
    """
    prefix = "Binary files "
    suffix = " differ"
    if not (line.startswith(prefix) and line.endswith(suffix)):
        return None
    rest = line[len(prefix) : -len(suffix)]
    if not rest:
        raise DiffParseError(f"Empty 'Binary files' marker: {line!r}")

    if rest.startswith('"'):
        old_token, end_old = _decode_c_quoted(rest)
        sep = " and "
        if not rest[end_old:].startswith(sep):
            raise DiffParseError(f"Malformed 'Binary files' marker: {line!r}")
        new_part = rest[end_old + len(sep) :]
        new_token = _unquote_path(new_part)
    elif rest.startswith("/dev/null and "):
        old_token = "/dev/null"
        new_token = _unquote_path(rest[len("/dev/null and ") :])
    elif rest.endswith(" and /dev/null"):
        old_token = _unquote_path(rest[: -len(" and /dev/null")])
        new_token = "/dev/null"
    elif rest.endswith('"'):
        candidates: list[tuple[str, str]] = []
        sep = ' and "'
        idx = rest.find(sep)
        while idx != -1:
            new_part = rest[idx + len(" and ") :]
            try:
                decoded_new, end_new = _decode_c_quoted(new_part)
            except DiffParseError:
                idx = rest.find(sep, idx + 1)
                continue
            if end_new == len(new_part):
                candidates.append((rest[:idx], decoded_new))
            idx = rest.find(sep, idx + 1)
        if len(candidates) != 1:
            raise DiffParseError(
                f"Malformed or ambiguous 'Binary files' marker: {line!r}"
            )
        old_token, new_token = candidates[0]
    else:
        split_marker = " and b/"
        if split_marker in rest:
            if rest.count(split_marker) == 1:
                left, right = rest.split(split_marker, 1)
                old_token = left
                new_token = "b/" + right
            else:
                matches: list[tuple[str, str]] = []
                idx = rest.find(split_marker)
                while idx != -1:
                    left = rest[:idx]
                    right = rest[idx + len(" and ") :]
                    if left.startswith("a/") and right.startswith("b/"):
                        if left[2:] == right[2:]:
                            matches.append((left, right))
                    idx = rest.find(split_marker, idx + 1)
                if len(matches) != 1:
                    raise DiffParseError(
                        f"Ambiguous 'Binary files' marker with multiple ' and b/' separators: {line!r}"
                    )
                old_token, new_token = matches[0]
        elif rest.count(" and ") == 1:
            old_token, new_token = rest.split(" and ", 1)
        else:
            raise DiffParseError(f"Ambiguous 'Binary files' marker: {line!r}")

    old_path = _parse_prefixed_header_path(old_token, "a/")
    new_path = _parse_prefixed_header_path(new_token, "b/")
    return old_path, new_path


def _coalesce_line_ranges(lines: list[int]) -> list[dict[str, int]]:
    """Coalesce sorted positive line numbers into inclusive ``{start, end}`` ranges."""
    if not lines:
        return []
    ordered = sorted(lines)
    ranges: list[dict[str, int]] = []
    start = prev = ordered[0]
    for line_no in ordered[1:]:
        if line_no == prev + 1:
            prev = line_no
        else:
            ranges.append({"end": prev, "start": start})
            start = prev = line_no
    ranges.append({"end": prev, "start": start})
    return ranges


def _finalize_file(entry: _MutableFileDiff) -> dict[str, Any]:
    """Validate header consistency and emit a canonical file-diff dictionary."""
    if (entry.rename_from is None) != (entry.rename_to is None):
        raise DiffParseError("Incomplete rename header (missing rename from/to pair)")
    if (entry.copy_from is None) != (entry.copy_to is None):
        raise DiffParseError("Incomplete copy header (missing copy from/to pair)")
    if entry.rename_from is not None and entry.copy_from is not None:
        raise DiffParseError("File entry cannot be both a rename and a copy")

    if entry.saw_unified_old != entry.saw_unified_new:
        raise DiffParseError("Incomplete unified diff header (missing --- or +++ line)")

    if entry.saw_new_file_mode and entry.saw_deleted_file_mode:
        raise DiffParseError(
            "File entry cannot declare both 'new file mode' and 'deleted file mode'"
        )
    if entry.saw_new_file_mode and entry.saw_unified_old and not entry.saw_old_dev_null:
        raise DiffParseError("'new file mode' requires '--- /dev/null'")
    if (
        entry.saw_deleted_file_mode
        and entry.saw_unified_new
        and not entry.saw_new_dev_null
    ):
        raise DiffParseError("'deleted file mode' requires '+++ /dev/null'")
    if (
        entry.saw_new_file_mode
        and entry.saw_binary_files
        and entry.binary_old_path is not None
    ):
        raise DiffParseError(
            "'new file mode' requires '/dev/null' as old path in 'Binary files' marker"
        )
    if (
        entry.saw_deleted_file_mode
        and entry.saw_binary_files
        and entry.binary_new_path is not None
    ):
        raise DiffParseError(
            "'deleted file mode' requires '/dev/null' as new path in 'Binary files' marker"
        )

    if (entry.saw_new_file_mode or entry.saw_deleted_file_mode) and (
        entry.rename_from is not None or entry.copy_from is not None
    ):
        raise DiffParseError(
            "File entry cannot combine 'new file mode'/'deleted file mode' with rename/copy headers"
        )

    if entry.copy_from is not None:
        status = "copied"
        old_path: str | None = entry.copy_from
        new_path: str | None = entry.copy_to
    elif entry.rename_from is not None:
        status = "renamed"
        old_path = entry.rename_from
        new_path = entry.rename_to
    else:
        old_path = (
            None
            if entry.saw_old_dev_null or entry.saw_new_file_mode
            else (
                entry.old_path if entry.old_path is not None else entry.header_old_path
            )
        )
        new_path = (
            None
            if entry.saw_new_dev_null or entry.saw_deleted_file_mode
            else (
                entry.new_path if entry.new_path is not None else entry.header_new_path
            )
        )
        if old_path is None and new_path is None:
            raise DiffParseError("Diff entry has /dev/null for both old and new paths")
        if old_path is None:
            status = "added"
        elif new_path is None:
            status = "deleted"
        else:
            status = "modified"

    if (
        entry.has_git_header
        and entry.rename_from is None
        and entry.copy_from is None
        and entry.saw_unified_old
    ):
        if (
            not entry.saw_old_dev_null
            and entry.header_old_path is not None
            and entry.old_path != entry.header_old_path
        ):
            raise DiffParseError(
                "'diff --git' old path disagrees with '---' unified diff header"
            )
        if (
            not entry.saw_new_dev_null
            and entry.header_new_path is not None
            and entry.new_path != entry.header_new_path
        ):
            raise DiffParseError(
                "'diff --git' new path disagrees with '+++' unified diff header"
            )

    if entry.has_git_header and entry.rename_from is not None:
        if (
            entry.header_old_path != entry.rename_from
            or entry.header_new_path != entry.rename_to
        ):
            raise DiffParseError(
                "'diff --git' header paths disagree with rename headers"
            )
    if entry.has_git_header and entry.copy_from is not None:
        if (
            entry.header_old_path != entry.copy_from
            or entry.header_new_path != entry.copy_to
        ):
            raise DiffParseError("'diff --git' header paths disagree with copy headers")

    if entry.rename_from is not None and entry.saw_unified_old:
        if entry.old_path != entry.rename_from or entry.new_path != entry.rename_to:
            raise DiffParseError(
                "Rename header paths disagree with ---/+++ unified diff headers"
            )
    if entry.copy_from is not None and entry.saw_unified_old:
        if entry.old_path != entry.copy_from or entry.new_path != entry.copy_to:
            raise DiffParseError(
                "Copy header paths disagree with ---/+++ unified diff headers"
            )

    if entry.saw_binary_files:
        if entry.binary_old_path is None and entry.binary_new_path is None:
            raise DiffParseError(
                "'Binary files' marker has /dev/null for both old and new paths"
            )
        if entry.rename_from is not None:
            if (
                entry.binary_old_path != entry.rename_from
                or entry.binary_new_path != entry.rename_to
            ):
                raise DiffParseError(
                    "Binary files marker paths disagree with rename headers"
                )
        elif entry.copy_from is not None:
            if (
                entry.binary_old_path != entry.copy_from
                or entry.binary_new_path != entry.copy_to
            ):
                raise DiffParseError(
                    "Binary files marker paths disagree with copy headers"
                )
        elif entry.has_git_header:
            allow_new_dev_null = (
                entry.binary_old_path is None and entry.saw_new_file_mode
            )
            allow_deleted_dev_null = (
                entry.binary_new_path is None and entry.saw_deleted_file_mode
            )
            if (
                not allow_new_dev_null
                and entry.binary_old_path != entry.header_old_path
            ):
                raise DiffParseError(
                    "'diff --git' old path disagrees with 'Binary files' marker"
                )
            if (
                not allow_deleted_dev_null
                and entry.binary_new_path != entry.header_new_path
            ):
                raise DiffParseError(
                    "'diff --git' new path disagrees with 'Binary files' marker"
                )
        if entry.saw_unified_old and (
            entry.binary_old_path != entry.old_path
            or entry.binary_new_path != entry.new_path
        ):
            raise DiffParseError(
                "Binary files marker paths disagree with ---/+++ unified diff headers"
            )

    for hunk in entry.hunks:
        if old_path is None and hunk["old_count"] != 0:
            raise DiffParseError(
                f"Added file {new_path!r} has non-zero old hunk count: {hunk['header']!r}"
            )
        if new_path is None and hunk["new_count"] != 0:
            raise DiffParseError(
                f"Deleted file {old_path!r} has non-zero new hunk count: {hunk['header']!r}"
            )

    return {
        "hunks": entry.hunks,
        "is_binary": entry.is_binary,
        "new_path": new_path,
        "old_path": old_path,
        "similarity_index": entry.similarity_index,
        "status": status,
    }


def _parse_hunk(
    lines: list[str],
    start_idx: int,
    *,
    include_lines: bool = False,
) -> tuple[dict[str, Any], int]:
    """Parse one unified-diff hunk starting at ``start_idx``.

    Returns ``(hunk_dict, next_line_index)``. When ``include_lines`` is True,
    the returned hunk also includes ``added_lines`` and ``removed_lines``
    records (``{"line": int, "text": str}``) for downstream line mapping.
    """
    header_line = lines[start_idx]
    match = _HUNK_HEADER_RE.match(header_line)
    if not match:
        raise DiffParseError(
            f"Malformed hunk header at line {start_idx + 1}: {header_line!r}"
        )

    for raw_num in match.group(1, 2, 3, 4):
        if raw_num is not None and len(raw_num) > _MAX_HUNK_NUMBER_DIGITS:
            raise DiffParseError(
                f"Hunk header integer exceeds {_MAX_HUNK_NUMBER_DIGITS} digits: {header_line!r}"
            )

    old_start = int(match.group(1))
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_start = int(match.group(3))
    new_count = int(match.group(4)) if match.group(4) is not None else 1

    if old_count > 0 and old_start < 1:
        raise DiffParseError(f"Invalid old hunk start line: {header_line!r}")
    if new_count > 0 and new_start < 1:
        raise DiffParseError(f"Invalid new hunk start line: {header_line!r}")

    old_cursor = old_start
    new_cursor = new_start
    old_seen = 0
    new_seen = 0
    added_lines: list[int] = []
    removed_lines: list[int] = []
    added_entries: list[dict[str, Any]] = []
    removed_entries: list[dict[str, Any]] = []

    idx = start_idx + 1
    total = len(lines)
    while idx < total and (old_seen < old_count or new_seen < new_count):
        line = lines[idx]
        if line == _NO_NEWLINE_MARKER:
            idx += 1
            continue
        if not line:
            raise DiffParseError(
                f"Unexpected empty line inside hunk starting at line {start_idx + 1}"
            )
        prefix = line[0]
        if prefix == " ":
            old_cursor += 1
            new_cursor += 1
            old_seen += 1
            new_seen += 1
        elif prefix == "-":
            removed_lines.append(old_cursor)
            if include_lines:
                removed_entries.append({"line": old_cursor, "text": line[1:]})
            old_cursor += 1
            old_seen += 1
        elif prefix == "+":
            added_lines.append(new_cursor)
            if include_lines:
                added_entries.append({"line": new_cursor, "text": line[1:]})
            new_cursor += 1
            new_seen += 1
        else:
            raise DiffParseError(
                f"Invalid hunk line prefix at line {idx + 1}: {line!r}"
            )
        idx += 1

    # Consume trailing "\ No newline at end of file" marker immediately after the hunk body.
    while idx < total and lines[idx] == _NO_NEWLINE_MARKER:
        idx += 1

    if old_seen != old_count or new_seen != new_count:
        raise DiffParseError(
            f"Hunk line-count mismatch for {header_line!r}: "
            f"expected (-{old_count}, +{new_count}), got (-{old_seen}, +{new_seen})"
        )

    hunk: dict[str, Any] = {
        "added_ranges": _coalesce_line_ranges(added_lines),
        "header": header_line,
        "new_count": new_count,
        "new_start": new_start,
        "old_count": old_count,
        "old_start": old_start,
        "removed_ranges": _coalesce_line_ranges(removed_lines),
    }
    if include_lines:
        hunk["added_lines"] = added_entries
        hunk["removed_lines"] = removed_entries
    return hunk, idx


def parse_unified_diff(
    text: str,
    *,
    include_lines: bool = False,
) -> dict[str, Any]:
    """Parse a unified diff string into a canonical, deterministic dictionary.

    Handles CRLF/LF/CR line endings and strips a single leading UTF-8 BOM
    (``\\ufeff``) when present. When ``include_lines`` is True, each hunk also
    includes exact ``added_lines`` and ``removed_lines`` entries for
    line-mapping and moved-code analysis.

    Raises ``DiffParseError`` on malformed diff syntax, mismatched hunk line
    counts, or unsafe/traversal paths.
    """
    if not isinstance(text, str):
        raise DiffParseError("Diff input must be a string")

    if text.startswith("\ufeff"):
        text = text[1:]

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        return {"files": []}

    lines = normalized.split("\n")
    # Remove single trailing newline split artifact for deterministic line iteration.
    if lines and lines[-1] == "":
        lines.pop()

    files: list[dict[str, Any]] = []
    current: _MutableFileDiff | None = None
    in_binary_patch = False
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]

        if line.startswith("diff --git "):
            if current is not None:
                files.append(_finalize_file(current))
            in_binary_patch = False
            old_hdr, new_hdr = _parse_git_diff_header_paths(line[len("diff --git ") :])
            current = _MutableFileDiff(
                header_old_path=old_hdr or None,
                header_new_path=new_hdr or None,
                has_git_header=True,
            )
            idx += 1
            continue

        if in_binary_patch:
            if line.startswith("Binary files "):
                raise DiffParseError(
                    f"Unexpected 'Binary files' marker inside GIT binary patch at line {idx + 1}"
                )
            idx += 1
            continue

        if line.startswith("@@ "):
            if current is None:
                raise DiffParseError(
                    f"Hunk header found before any file header at line {idx + 1}: {line!r}"
                )
            hunk, idx = _parse_hunk(lines, idx, include_lines=include_lines)
            current.hunks.append(hunk)
            continue

        if line.startswith("--- "):
            if current is None or (
                current.saw_unified_old and not current.has_git_header
            ):
                if current is not None:
                    files.append(_finalize_file(current))
                current = _MutableFileDiff(has_git_header=False)
            elif current.saw_unified_old:
                raise DiffParseError(
                    f"Duplicate '---' header in diff entry at line {idx + 1}"
                )
            raw_token = _strip_diff_header_timestamp(line[4:])
            parsed_old = _parse_prefixed_header_path(raw_token, "a/")
            current.old_path = parsed_old
            current.saw_old_dev_null = parsed_old is None
            current.saw_unified_old = True
            idx += 1
            continue

        if line.startswith("+++ "):
            if current is None or not current.saw_unified_old:
                raise DiffParseError(
                    f"'+++' header without preceding '---' at line {idx + 1}: {line!r}"
                )
            if current.saw_unified_new:
                raise DiffParseError(
                    f"Duplicate '+++' header in diff entry at line {idx + 1}"
                )
            raw_token = _strip_diff_header_timestamp(line[4:])
            parsed_new = _parse_prefixed_header_path(raw_token, "b/")
            current.new_path = parsed_new
            current.saw_new_dev_null = parsed_new is None
            current.saw_unified_new = True
            idx += 1
            continue

        if current is None:
            if not line.strip():
                idx += 1
                continue
            raise DiffParseError(
                f"Unexpected line outside diff header at line {idx + 1}: {line!r}"
            )

        if line.startswith("rename from "):
            if current.rename_from is not None:
                raise DiffParseError(
                    f"Duplicate 'rename from' header in diff entry at line {idx + 1}"
                )
            current.rename_from = validate_diff_path(
                _unquote_path(line[len("rename from ") :])
            )
            idx += 1
            continue

        if line.startswith("rename to "):
            if current.rename_to is not None:
                raise DiffParseError(
                    f"Duplicate 'rename to' header in diff entry at line {idx + 1}"
                )
            current.rename_to = validate_diff_path(
                _unquote_path(line[len("rename to ") :])
            )
            idx += 1
            continue

        if line.startswith("copy from "):
            if current.copy_from is not None:
                raise DiffParseError(
                    f"Duplicate 'copy from' header in diff entry at line {idx + 1}"
                )
            current.copy_from = validate_diff_path(
                _unquote_path(line[len("copy from ") :])
            )
            idx += 1
            continue

        if line.startswith("copy to "):
            if current.copy_to is not None:
                raise DiffParseError(
                    f"Duplicate 'copy to' header in diff entry at line {idx + 1}"
                )
            current.copy_to = validate_diff_path(_unquote_path(line[len("copy to ") :]))
            idx += 1
            continue

        sim_match = _SIMILARITY_RE.match(line)
        if sim_match:
            digits = sim_match.group(1)
            if len(digits) > _MAX_SIMILARITY_DIGITS:
                raise DiffParseError(f"Invalid similarity index: {line!r}")
            score = int(digits)
            if score < 0 or score > 100:
                raise DiffParseError(f"Invalid similarity index: {line!r}")
            current.similarity_index = score
            idx += 1
            continue

        binary_paths = _parse_binary_line(line)
        if binary_paths is not None:
            if current.saw_binary_files:
                raise DiffParseError(
                    f"Duplicate 'Binary files' marker in diff entry at line {idx + 1}"
                )
            old_bin, new_bin = binary_paths
            current.is_binary = True
            current.saw_binary_files = True
            current.binary_old_path = old_bin
            current.binary_new_path = new_bin
            if not current.saw_unified_old:
                current.old_path = old_bin
                current.saw_old_dev_null = old_bin is None
            if not current.saw_unified_new:
                current.new_path = new_bin
                current.saw_new_dev_null = new_bin is None
            idx += 1
            continue

        if line == "GIT binary patch":
            current.is_binary = True
            in_binary_patch = True
            idx += 1
            continue

        if line.startswith("new file mode "):
            current.saw_new_file_mode = True
            idx += 1
            continue

        if line.startswith("deleted file mode "):
            current.saw_deleted_file_mode = True
            idx += 1
            continue

        # Known git extended header metadata lines.
        if line.startswith(
            (
                "index ",
                "old mode ",
                "new mode ",
                "dissimilarity index ",
            )
        ):
            idx += 1
            continue

        if not line.strip():
            idx += 1
            continue

        raise DiffParseError(
            f"Unexpected line in diff header at line {idx + 1}: {line!r}"
        )

    if current is not None:
        files.append(_finalize_file(current))

    files.sort(
        key=lambda f: (
            f["new_path"] or "",
            f["old_path"] or "",
            f["status"],
        )
    )
    return {"files": files}
