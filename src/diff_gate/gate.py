"""Deterministic security gate evaluation engine for ``koality-diff-gate``.

Evaluates Slice 1 hunk attribution results against an effective blocking
severity threshold (``critical | high | medium | low | info``) and emits a
canonical, byte-identical JSON gate report with verdict and exit code:

- Pre-existing and outside-diff findings NEVER block, regardless of severity.
- Introduced findings (including fail-closed ``ambiguous_*`` findings) at or
  above ``fail_on`` ALWAYS block (``verdict: "fail"``, ``exit_code: 1``).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from diff_gate import ENGINE_NAME, ENVELOPE_VERSION, __version__
from diff_gate.attribution import (
    CLASSIFICATION_INTRODUCED,
    CLASSIFICATION_OUTSIDE_DIFF,
    CLASSIFICATION_PRE_EXISTING,
    DEFAULT_MODE,
    VALID_MODES,
    AttributionError,
    attribute_findings,
)

GATE_REPORT_VERSION = "0"
VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
DEFAULT_FAIL_ON = "high"

VERDICT_PASS = "pass"
VERDICT_FAIL = "fail"
EXIT_PASS = 0
EXIT_FAIL = 1

GATE_REASON_INTRODUCED_BLOCKING = "introduced_at_or_above_threshold"
GATE_REASON_INTRODUCED_BELOW_THRESHOLD = "introduced_below_threshold"
GATE_REASON_AMBIGUOUS_BLOCKING = "ambiguous_at_or_above_threshold"
GATE_REASON_AMBIGUOUS_BELOW_THRESHOLD = "ambiguous_below_threshold"
GATE_REASON_PRE_EXISTING = "pre_existing_not_blocking"
GATE_REASON_OUTSIDE_DIFF = "outside_diff_not_blocking"


class GateError(ValueError):
    """Raised when gate evaluation is invoked with invalid configuration or state."""


def compute_policy_digest(
    *,
    fail_on: str,
    mode: str,
    fail_closed: bool = True,
) -> str:
    """Return lowercase SHA-256 hex digest of the compact canonical effective policy."""
    if fail_on not in SEVERITY_RANK:
        supported = ", ".join(VALID_SEVERITIES)
        raise GateError(
            f"Unsupported fail_on severity {fail_on!r}; expected one of: {supported}"
        )
    if mode not in VALID_MODES:
        supported = ", ".join(VALID_MODES)
        raise GateError(
            f"Unsupported attribution mode {mode!r}; expected one of: {supported}"
        )
    effective_policy = {
        "fail_closed": bool(fail_closed),
        "fail_on": fail_on,
        "mode": mode,
    }
    compact = json.dumps(
        effective_policy,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def summarize_diff(parsed_diff: dict[str, Any]) -> dict[str, Any]:
    """Compute deterministic file, hunk, and line counts from a parsed diff."""
    counts = {
        "added": 0,
        "binary": 0,
        "copied": 0,
        "deleted": 0,
        "modified": 0,
        "renamed": 0,
    }
    hunks = 0
    added_lines = 0
    removed_lines = 0

    files = parsed_diff.get("files", ())
    for entry in files:
        status = entry.get("status")
        if status in ("added", "copied", "deleted", "modified", "renamed"):
            counts[status] += 1
        if entry.get("is_binary"):
            counts["binary"] += 1
        for hunk in entry.get("hunks", ()):
            hunks += 1
            for rng in hunk.get("added_ranges", ()):
                added_lines += int(rng["end"]) - int(rng["start"]) + 1
            for rng in hunk.get("removed_ranges", ()):
                removed_lines += int(rng["end"]) - int(rng["start"]) + 1

    return {
        "added_lines": added_lines,
        "files": {
            "added": counts["added"],
            "binary": counts["binary"],
            "copied": counts["copied"],
            "deleted": counts["deleted"],
            "modified": counts["modified"],
            "renamed": counts["renamed"],
            "total": len(files),
        },
        "hunks": hunks,
        "removed_lines": removed_lines,
    }


def _evaluate_finding(
    rec: dict[str, Any],
    *,
    threshold_rank: int,
) -> tuple[bool, str]:
    """Determine ``(blocking, gate_reason)`` for a single attributed finding."""
    classification = rec["classification"]
    if classification == CLASSIFICATION_PRE_EXISTING:
        return False, GATE_REASON_PRE_EXISTING
    if classification == CLASSIFICATION_OUTSIDE_DIFF:
        return False, GATE_REASON_OUTSIDE_DIFF
    if classification != CLASSIFICATION_INTRODUCED:
        raise GateError(f"Unsupported attribution classification {classification!r}")

    severity = rec["severity"]
    if severity not in SEVERITY_RANK:
        supported = ", ".join(VALID_SEVERITIES)
        raise GateError(
            f"Unsupported finding severity {severity!r}; expected one of: {supported}"
        )

    meets_threshold = SEVERITY_RANK[severity] >= threshold_rank
    is_ambiguous = bool(rec["is_ambiguous"])
    if meets_threshold:
        reason = (
            GATE_REASON_AMBIGUOUS_BLOCKING
            if is_ambiguous
            else GATE_REASON_INTRODUCED_BLOCKING
        )
        return True, reason

    reason = (
        GATE_REASON_AMBIGUOUS_BELOW_THRESHOLD
        if is_ambiguous
        else GATE_REASON_INTRODUCED_BELOW_THRESHOLD
    )
    return False, reason


def evaluate_gate(
    parsed_diff: dict[str, Any],
    envelope: dict[str, Any],
    *,
    fail_on: str = DEFAULT_FAIL_ON,
    mode: str = DEFAULT_MODE,
) -> dict[str, Any]:
    """Evaluate a pull request diff and envelope v0 into a deterministic gate report.

    Raises ``GateError`` on unsupported ``fail_on`` threshold, attribution mode,
    classification, or finding severity.
    """
    if fail_on not in SEVERITY_RANK:
        supported = ", ".join(VALID_SEVERITIES)
        raise GateError(
            f"Unsupported fail_on severity {fail_on!r}; expected one of: {supported}"
        )
    if mode not in VALID_MODES:
        supported = ", ".join(VALID_MODES)
        raise GateError(
            f"Unsupported attribution mode {mode!r}; expected one of: {supported}"
        )

    try:
        attributed = attribute_findings(parsed_diff, envelope, mode=mode)
    except AttributionError as exc:
        raise GateError(str(exc)) from exc

    threshold_rank = SEVERITY_RANK[fail_on]
    annotated_findings: list[dict[str, Any]] = []
    blocking_count = 0
    non_blocking_count = 0

    for rec in attributed["results"]:
        blocking, gate_reason = _evaluate_finding(rec, threshold_rank=threshold_rank)
        if blocking:
            blocking_count += 1
        else:
            non_blocking_count += 1
        annotated = dict(rec)
        annotated["blocking"] = blocking
        annotated["gate_reason"] = gate_reason
        annotated_findings.append(annotated)

    annotated_findings.sort(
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
            not r["blocking"],
            r["gate_reason"],
        )
    )

    attr_summary = attributed["summary"]
    verdict = VERDICT_FAIL if blocking_count > 0 else VERDICT_PASS
    exit_code = EXIT_FAIL if blocking_count > 0 else EXIT_PASS
    policy_digest = compute_policy_digest(
        fail_on=fail_on,
        mode=mode,
        fail_closed=True,
    )

    return {
        "diff_summary": summarize_diff(parsed_diff),
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": str(envelope.get("envelope_version", ENVELOPE_VERSION)),
        "exit_code": exit_code,
        "fail_on": fail_on,
        "findings": annotated_findings,
        "gate_report_version": GATE_REPORT_VERSION,
        "mode": mode,
        "policy_digest": policy_digest,
        "summary": {
            "ambiguous": attr_summary["ambiguous"],
            "blocking": blocking_count,
            "introduced": attr_summary[CLASSIFICATION_INTRODUCED],
            "non_blocking": non_blocking_count,
            "outside-diff": attr_summary[CLASSIFICATION_OUTSIDE_DIFF],
            "pre-existing": attr_summary[CLASSIFICATION_PRE_EXISTING],
            "total": attr_summary["total"],
        },
        "verdict": verdict,
    }
