"""Deterministic hunk attribution engine for ``koality-diff-gate``.

Maps each finding from a validated findings envelope v0 onto post-side line
ranges of a parsed unified diff, classifying every finding as:
- ``introduced`` (blocks under the active attribution mode, including
  fail-closed ambiguous cases whose ``reason`` starts with ``ambiguous_``)
- ``pre-existing`` (file is present in the post-side diff, but the finding's
  line region does not overlap changed lines under the active mode)
- ``outside-diff`` (file is untouched, deleted, or referenced only by its
  pre-rename path)

See ``docs/attribution.md`` for the authoritative decision table.
"""

from __future__ import annotations

from typing import Any

from diff_gate import ENGINE_NAME, ENVELOPE_VERSION, __version__
from diff_gate.diff_parser import DiffParseError, validate_diff_path

ATTRIBUTION_VERSION = "0"
VALID_MODES: tuple[str, ...] = ("added", "diff_context", "file")
DEFAULT_MODE = "added"

CLASSIFICATION_INTRODUCED = "introduced"
CLASSIFICATION_PRE_EXISTING = "pre-existing"
CLASSIFICATION_OUTSIDE_DIFF = "outside-diff"

# Deterministic machine-checkable reason codes (documented in docs/attribution.md).
REASON_AMBIGUOUS_PATH = "ambiguous_path"
REASON_AMBIGUOUS_NO_LINE = "ambiguous_no_line"
REASON_AMBIGUOUS_INVALID_REGION = "ambiguous_invalid_region"
REASON_AMBIGUOUS_DUPLICATE_FILE_ENTRY = "ambiguous_duplicate_file_entry"
REASON_AMBIGUOUS_BINARY_FILE = "ambiguous_binary_file"
REASON_AMBIGUOUS_ADDED_FILE_UNMATCHED_LINE = "ambiguous_added_file_unmatched_line"

REASON_ADDED_LINE_OVERLAP = "added_line_overlap"
REASON_DIFF_CONTEXT_OVERLAP = "diff_context_overlap"
REASON_FILE_IN_DIFF = "file_in_diff"

REASON_MODIFIED_FILE_UNCHANGED_LINE = "modified_file_unchanged_line"
REASON_RENAMED_UNCHANGED_LINE = "renamed_unchanged_line"
REASON_COPIED_UNCHANGED_LINE = "copied_unchanged_line"

REASON_FILE_NOT_IN_DIFF = "file_not_in_diff"
REASON_DELETED_FILE = "deleted_file"
REASON_RENAMED_OLD_PATH = "renamed_old_path"


class AttributionError(ValueError):
    """Raised when attribution is invoked with invalid configuration."""


def canonicalize_finding_path(raw_path: object) -> str:
    """Validate and canonicalize ``finding.location.path`` as a relative POSIX path.

    Rejects non-strings, backslashes, null bytes, control characters, empty
    paths, UNC/network paths, absolute paths, directory paths, empty segments,
    Windows drive letters, URI schemes (``scheme://``), and any ``..`` segment.
    """
    if not isinstance(raw_path, str):
        raise ValueError("Finding path must be a string")
    if "\\" in raw_path:
        raise ValueError(f"Backslash rejected in finding path: {raw_path!r}")
    try:
        return validate_diff_path(raw_path)
    except DiffParseError as exc:
        raise ValueError(str(exc)) from exc


def _is_positive_int(value: object) -> bool:
    """Return True iff ``value`` is a strict integer >= 1 (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Return True iff inclusive integer intervals ``[a_start, a_end]`` and ``[b_start, b_end]`` overlap."""
    return a_start <= b_end and b_start <= a_end


def _finding_target_ranges(
    file_entry: dict[str, Any],
    mode: str,
) -> list[dict[str, int]]:
    """Collect the sorted inclusive post-side line ranges active for ``mode``."""
    ranges: list[dict[str, int]] = []
    for hunk in file_entry.get("hunks", ()):
        if mode == "added":
            for rng in hunk.get("added_ranges", ()):
                ranges.append({"end": int(rng["end"]), "start": int(rng["start"])})
        elif mode == "diff_context":
            new_count = int(hunk.get("new_count", 0))
            if new_count > 0:
                new_start = int(hunk["new_start"])
                ranges.append({"end": new_start + new_count - 1, "start": new_start})
    ranges.sort(key=lambda r: (r["start"], r["end"]))
    return ranges


def _overlapping_ranges(
    region_start: int,
    region_end: int,
    candidate_ranges: list[dict[str, int]],
) -> list[dict[str, int]]:
    """Return sorted candidate ranges overlapping ``[region_start, region_end]``."""
    return [
        rng
        for rng in candidate_ranges
        if _ranges_overlap(region_start, region_end, rng["start"], rng["end"])
    ]


def _build_result(
    finding: dict[str, Any],
    *,
    raw_path: str | None,
    canonical_path: str | None,
    start_line: int | None,
    end_line: int | None,
    classification: str,
    reason: str,
    diff_status: str | None,
    matched_ranges: list[dict[str, int]] | None = None,
) -> dict[str, Any]:
    """Assemble a canonical attribution record for one finding."""
    return {
        "canonical_path": canonical_path,
        "classification": classification,
        "diff_status": diff_status,
        "end_line": end_line,
        "finding_id": finding.get("finding_id", ""),
        "is_ambiguous": reason.startswith("ambiguous_"),
        "matched_ranges": matched_ranges if matched_ranges is not None else [],
        "raw_path": raw_path,
        "reason": reason,
        "rule_id": finding.get("rule_id", ""),
        "severity": finding.get("severity", ""),
        "start_line": start_line,
    }


def _index_diff_entries(
    parsed_diff: dict[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """Index parsed diff file entries by canonical post-side and pre-side paths."""
    by_new_path: dict[str, list[dict[str, Any]]] = {}
    by_old_path: dict[str, list[dict[str, Any]]] = {}
    for entry in parsed_diff.get("files", ()):
        new_path = entry.get("new_path")
        if new_path is not None:
            by_new_path.setdefault(new_path, []).append(entry)
        old_path = entry.get("old_path")
        if old_path is not None:
            by_old_path.setdefault(old_path, []).append(entry)
    return by_new_path, by_old_path


def _attribute_single_finding(
    finding: dict[str, Any],
    by_new_path: dict[str, list[dict[str, Any]]],
    by_old_path: dict[str, list[dict[str, Any]]],
    mode: str,
) -> dict[str, Any]:
    """Classify one finding according to the authoritative decision table."""
    location = finding.get("location")
    if not isinstance(location, dict):
        return _build_result(
            finding,
            raw_path=None,
            canonical_path=None,
            start_line=None,
            end_line=None,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_PATH,
            diff_status=None,
        )

    raw_path_obj = location.get("path")
    raw_path = raw_path_obj if isinstance(raw_path_obj, str) else None
    raw_start = location.get("start_line")
    raw_end = location.get("end_line")

    # Rule 1: validate and canonicalize finding path (fail-closed).
    try:
        canonical_path = canonicalize_finding_path(raw_path_obj)
    except ValueError:
        clean_start = raw_start if _is_positive_int(raw_start) else None
        clean_end = (
            raw_end
            if _is_positive_int(raw_end)
            else (clean_start if clean_start is not None else None)
        )
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=None,
            start_line=clean_start,
            end_line=clean_end,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_PATH,
            diff_status=None,
        )

    # Rule 2: missing or invalid start_line (fail-closed).
    if not _is_positive_int(raw_start):
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=None,
            end_line=raw_end if _is_positive_int(raw_end) else None,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_NO_LINE,
            diff_status=None,
        )

    start_line: int = raw_start
    # Rule 3: invalid end_line (< start_line or wrong type when present).
    if raw_end is None:
        end_line = start_line
    elif not _is_positive_int(raw_end) or raw_end < start_line:
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=raw_end
            if isinstance(raw_end, int) and not isinstance(raw_end, bool)
            else None,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_INVALID_REGION,
            diff_status=None,
        )
    else:
        end_line = raw_end

    # Look up post-side entries first.
    post_matches = by_new_path.get(canonical_path, [])
    if not post_matches:
        # Rules 4, 6, 7: not present on post-side; check pre-side for deleted/renamed.
        old_matches = by_old_path.get(canonical_path, [])
        for old_entry in old_matches:
            if old_entry.get("status") == "deleted":
                return _build_result(
                    finding,
                    raw_path=raw_path,
                    canonical_path=canonical_path,
                    start_line=start_line,
                    end_line=end_line,
                    classification=CLASSIFICATION_OUTSIDE_DIFF,
                    reason=REASON_DELETED_FILE,
                    diff_status="deleted",
                )
        for old_entry in old_matches:
            if old_entry.get("status") == "renamed":
                return _build_result(
                    finding,
                    raw_path=raw_path,
                    canonical_path=canonical_path,
                    start_line=start_line,
                    end_line=end_line,
                    classification=CLASSIFICATION_OUTSIDE_DIFF,
                    reason=REASON_RENAMED_OLD_PATH,
                    diff_status="renamed",
                )
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_OUTSIDE_DIFF,
            reason=REASON_FILE_NOT_IN_DIFF,
            diff_status=None,
        )

    # Rule 5: multiple distinct post-side entries for the same canonical path.
    if len(post_matches) > 1:
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_DUPLICATE_FILE_ENTRY,
            diff_status=None,
        )

    entry = post_matches[0]
    status = entry.get("status")

    # Rule 8: binary files lack line hunks (fail-closed).
    if entry.get("is_binary"):
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_BINARY_FILE,
            diff_status=status,
        )

    # Rule 9: opt-in file filter mode flags any non-binary file present in the diff.
    if mode == "file":
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_FILE_IN_DIFF,
            diff_status=status,
        )

    # Rules 10-11: overlap check against active hunk ranges.
    target_ranges = _finding_target_ranges(entry, mode)
    matched = _overlapping_ranges(start_line, end_line, target_ranges)
    if matched:
        overlap_reason = (
            REASON_ADDED_LINE_OVERLAP
            if mode == "added"
            else REASON_DIFF_CONTEXT_OVERLAP
        )
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_INTRODUCED,
            reason=overlap_reason,
            diff_status=status,
            matched_ranges=matched,
        )

    # Rule 12: an added file cannot have pre-existing findings;
    # a line outside its parsed added ranges fails closed as ambiguous.
    if status == "added":
        return _build_result(
            finding,
            raw_path=raw_path,
            canonical_path=canonical_path,
            start_line=start_line,
            end_line=end_line,
            classification=CLASSIFICATION_INTRODUCED,
            reason=REASON_AMBIGUOUS_ADDED_FILE_UNMATCHED_LINE,
            diff_status=status,
        )

    # Rules 13-15: post-side file exists in diff, line does not overlap active ranges.
    if status == "renamed":
        unchanged_reason = REASON_RENAMED_UNCHANGED_LINE
    elif status == "copied":
        unchanged_reason = REASON_COPIED_UNCHANGED_LINE
    else:
        unchanged_reason = REASON_MODIFIED_FILE_UNCHANGED_LINE

    return _build_result(
        finding,
        raw_path=raw_path,
        canonical_path=canonical_path,
        start_line=start_line,
        end_line=end_line,
        classification=CLASSIFICATION_PRE_EXISTING,
        reason=unchanged_reason,
        diff_status=status,
    )


def attribute_findings(
    parsed_diff: dict[str, Any],
    envelope: dict[str, Any],
    *,
    mode: str = DEFAULT_MODE,
) -> dict[str, Any]:
    """Attribute every finding in ``envelope`` against ``parsed_diff``.

    Returns a canonical, deterministic dictionary ready for
    ``canonical_json_dumps``. Fails closed: any ambiguous finding is classified
    as ``introduced`` with a ``reason`` starting with ``ambiguous_``.
    """
    if mode not in VALID_MODES:
        supported = ", ".join(VALID_MODES)
        raise AttributionError(
            f"Unsupported attribution mode {mode!r}; expected one of: {supported}"
        )

    by_new_path, by_old_path = _index_diff_entries(parsed_diff)
    raw_findings = envelope.get("findings", [])

    results = [
        _attribute_single_finding(finding, by_new_path, by_old_path, mode)
        for finding in raw_findings
    ]
    results.sort(
        key=lambda r: (
            r["canonical_path"] or "",
            r["raw_path"] or "",
            r["start_line"] or 0,
            r["end_line"] or 0,
            r["rule_id"],
            r["finding_id"],
            r["severity"],
            r["classification"],
            r["reason"],
            r["diff_status"] or "",
            tuple((rng["start"], rng["end"]) for rng in r["matched_ranges"]),
        )
    )

    counts = {
        "ambiguous": 0,
        CLASSIFICATION_INTRODUCED: 0,
        CLASSIFICATION_OUTSIDE_DIFF: 0,
        CLASSIFICATION_PRE_EXISTING: 0,
        "total": len(results),
    }
    for rec in results:
        counts[rec["classification"]] += 1
        if rec["is_ambiguous"]:
            counts["ambiguous"] += 1

    return {
        "attribution_version": ATTRIBUTION_VERSION,
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": str(envelope.get("envelope_version", ENVELOPE_VERSION)),
        "fail_closed": True,
        "mode": mode,
        "results": results,
        "summary": counts,
    }
