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
from typing import Any, Sequence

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
from diff_gate.line_mapping import (
    DEFAULT_BINARY_FILES,
    DEFAULT_GENERATED_FILES,
    DEFAULT_GENERATED_PATTERNS,
    DEFAULT_MOVED_LINES,
    DEFAULT_MOVED_SIMILARITY_THRESHOLD,
    LineMappingError,
    build_line_map,
    validate_binary_files_policy,
    validate_generated_files_policy,
    validate_generated_patterns,
    validate_moved_lines_policy,
    validate_similarity_threshold,
)
from diff_gate.policy import (
    PolicyError,
    compute_policy_file_digest,
    normalize_policy,
    validate_policy,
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
GATE_REASON_RULE_OVERRIDE_BLOCK = "rule_override_block"
GATE_REASON_RULE_OVERRIDE_WARN = "rule_override_warn"
GATE_REASON_RULE_OVERRIDE_IGNORE = "rule_override_ignore"


class GateError(ValueError):
    """Raised when gate evaluation is invoked with invalid configuration or state."""


def _build_line_mapping_digest_block(
    *,
    moved_lines: str = DEFAULT_MOVED_LINES,
    moved_similarity_threshold: float = DEFAULT_MOVED_SIMILARITY_THRESHOLD,
    generated_files: str = DEFAULT_GENERATED_FILES,
    generated_patterns: Sequence[str] | None = None,
    binary_files: str = DEFAULT_BINARY_FILES,
) -> dict[str, Any] | None:
    """Return canonical line-mapping digest fields when any option is non-default."""
    try:
        moved_policy = validate_moved_lines_policy(moved_lines)
        threshold = validate_similarity_threshold(moved_similarity_threshold)
        gen_policy = validate_generated_files_policy(generated_files)
        bin_policy = validate_binary_files_policy(binary_files)
        validated_patterns = (
            None
            if generated_patterns is None
            else validate_generated_patterns(generated_patterns)
        )
    except LineMappingError as exc:
        raise GateError(str(exc)) from exc

    is_default = (
        moved_policy == DEFAULT_MOVED_LINES
        and threshold == DEFAULT_MOVED_SIMILARITY_THRESHOLD
        and gen_policy == DEFAULT_GENERATED_FILES
        and validated_patterns is None
        and bin_policy == DEFAULT_BINARY_FILES
    )
    if is_default:
        return None

    effective_patterns = (
        list(DEFAULT_GENERATED_PATTERNS)
        if validated_patterns is None
        else list(validated_patterns)
    )
    block: dict[str, Any] = {
        "binary_files": bin_policy,
        "generated_files": gen_policy,
        "moved_lines": moved_policy,
        "moved_similarity_threshold": threshold,
    }
    if gen_policy == "exclude" or validated_patterns is not None:
        block["generated_patterns"] = sorted(effective_patterns)
    return block


def compute_policy_digest(
    *,
    fail_on: str,
    mode: str,
    fail_closed: bool = True,
    moved_lines: str = DEFAULT_MOVED_LINES,
    moved_similarity_threshold: float = DEFAULT_MOVED_SIMILARITY_THRESHOLD,
    generated_files: str = DEFAULT_GENERATED_FILES,
    generated_patterns: Sequence[str] | None = None,
    binary_files: str = DEFAULT_BINARY_FILES,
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
    effective_policy: dict[str, Any] = {
        "fail_closed": bool(fail_closed),
        "fail_on": fail_on,
        "mode": mode,
    }
    line_mapping_block = _build_line_mapping_digest_block(
        moved_lines=moved_lines,
        moved_similarity_threshold=moved_similarity_threshold,
        generated_files=generated_files,
        generated_patterns=generated_patterns,
        binary_files=binary_files,
    )
    if line_mapping_block is not None:
        effective_policy["line_mapping"] = line_mapping_block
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
    override: dict[str, Any] | None = None,
) -> tuple[bool, str, str]:
    """Determine ``(blocking, gate_reason, effective_severity)`` for one finding."""
    severity = rec["severity"]
    if severity not in SEVERITY_RANK:
        supported = ", ".join(VALID_SEVERITIES)
        raise GateError(
            f"Unsupported finding severity {severity!r}; expected one of: {supported}"
        )

    effective_severity = severity
    if override is not None and "severity" in override:
        overridden_severity = override["severity"]
        if overridden_severity not in SEVERITY_RANK:
            supported = ", ".join(VALID_SEVERITIES)
            raise GateError(
                f"Unsupported override severity {overridden_severity!r}; "
                f"expected one of: {supported}"
            )
        effective_severity = overridden_severity

    classification = rec["classification"]
    if classification == CLASSIFICATION_PRE_EXISTING:
        return False, GATE_REASON_PRE_EXISTING, effective_severity
    if classification == CLASSIFICATION_OUTSIDE_DIFF:
        return False, GATE_REASON_OUTSIDE_DIFF, effective_severity
    if classification != CLASSIFICATION_INTRODUCED:
        raise GateError(f"Unsupported attribution classification {classification!r}")

    if override is not None and "action" in override:
        action = override["action"]
        if action == "block":
            return True, GATE_REASON_RULE_OVERRIDE_BLOCK, effective_severity
        if action == "warn":
            return False, GATE_REASON_RULE_OVERRIDE_WARN, effective_severity
        if action == "ignore":
            return False, GATE_REASON_RULE_OVERRIDE_IGNORE, effective_severity
        raise GateError(f"Unsupported rule override action {action!r}")

    meets_threshold = SEVERITY_RANK[effective_severity] >= threshold_rank
    is_ambiguous = bool(rec["is_ambiguous"])
    if meets_threshold:
        reason = (
            GATE_REASON_AMBIGUOUS_BLOCKING
            if is_ambiguous
            else GATE_REASON_INTRODUCED_BLOCKING
        )
        return True, reason, effective_severity

    reason = (
        GATE_REASON_AMBIGUOUS_BELOW_THRESHOLD
        if is_ambiguous
        else GATE_REASON_INTRODUCED_BELOW_THRESHOLD
    )
    return False, reason, effective_severity


def evaluate_gate(
    parsed_diff: dict[str, Any],
    envelope: dict[str, Any],
    *,
    fail_on: str = DEFAULT_FAIL_ON,
    mode: str = DEFAULT_MODE,
    policy: dict[str, Any] | None = None,
    moved_lines: str = DEFAULT_MOVED_LINES,
    moved_similarity_threshold: float = DEFAULT_MOVED_SIMILARITY_THRESHOLD,
    generated_files: str = DEFAULT_GENERATED_FILES,
    generated_patterns: Sequence[str] | None = None,
    binary_files: str = DEFAULT_BINARY_FILES,
) -> dict[str, Any]:
    """Evaluate a pull request diff and envelope v0 into a deterministic gate report.

    When ``policy`` is supplied, it is validated against the policy v1 schema
    and becomes authoritative for ``fail_on``, ``mode``, ``rule_overrides``,
    ``policy_version``, and ``policy_digest``. Raises ``GateError`` on invalid
    configuration, policy, classification, or finding severity.
    """
    normalized_policy: dict[str, Any] | None = None
    rule_overrides: dict[str, dict[str, str]] = {}

    if policy is not None:
        if not isinstance(policy, dict):
            raise GateError("Policy must be a JSON object")
        errors = validate_policy(policy)
        if errors:
            raise GateError(f"Policy validation failed: {'; '.join(errors)}")
        try:
            normalized_policy = normalize_policy(policy)
        except PolicyError as exc:
            raise GateError(str(exc)) from exc
        effective_fail_on = normalized_policy["fail_on"]
        effective_mode = normalized_policy["mode"]
        rule_overrides = normalized_policy["rule_overrides"]
    else:
        effective_fail_on = fail_on
        effective_mode = mode

    if effective_fail_on not in SEVERITY_RANK:
        supported = ", ".join(VALID_SEVERITIES)
        raise GateError(
            f"Unsupported fail_on severity {effective_fail_on!r}; expected one of: {supported}"
        )
    if effective_mode not in VALID_MODES:
        supported = ", ".join(VALID_MODES)
        raise GateError(
            f"Unsupported attribution mode {effective_mode!r}; expected one of: {supported}"
        )

    line_mapping_block = _build_line_mapping_digest_block(
        moved_lines=moved_lines,
        moved_similarity_threshold=moved_similarity_threshold,
        generated_files=generated_files,
        generated_patterns=generated_patterns,
        binary_files=binary_files,
    )
    resolved_line_map: dict[str, Any] | None = None
    if line_mapping_block is not None:
        try:
            resolved_line_map = build_line_map(
                parsed_diff,
                moved_lines=moved_lines,
                moved_similarity_threshold=moved_similarity_threshold,
                generated_files=generated_files,
                generated_patterns=generated_patterns,
                binary_files=binary_files,
            )
        except LineMappingError as exc:
            raise GateError(str(exc)) from exc

    try:
        attributed = attribute_findings(
            parsed_diff,
            envelope,
            mode=effective_mode,
            line_map=resolved_line_map,
        )
    except AttributionError as exc:
        raise GateError(str(exc)) from exc

    threshold_rank = SEVERITY_RANK[effective_fail_on]
    annotated_findings: list[dict[str, Any]] = []
    blocking_count = 0
    non_blocking_count = 0

    for rec in attributed["results"]:
        override = (
            rule_overrides.get(rec["rule_id"])
            if normalized_policy is not None
            else None
        )
        blocking, gate_reason, effective_severity = _evaluate_finding(
            rec,
            threshold_rank=threshold_rank,
            override=override,
        )
        if blocking:
            blocking_count += 1
        else:
            non_blocking_count += 1
        annotated = dict(rec)
        annotated["blocking"] = blocking
        annotated["gate_reason"] = gate_reason
        if normalized_policy is not None:
            annotated["effective_severity"] = effective_severity
            annotated["policy_override"] = (
                dict(override) if override is not None else None
            )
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
            tuple(
                (
                    m["to_line"],
                    m["from_path"],
                    m["from_line"],
                    m["match_kind"],
                    m["similarity"],
                )
                for m in r.get("moved_from", ())
            ),
            not r["blocking"],
            r["gate_reason"],
            r.get("effective_severity", r["severity"]),
        )
    )

    attr_summary = attributed["summary"]
    verdict = VERDICT_FAIL if blocking_count > 0 else VERDICT_PASS
    exit_code = EXIT_FAIL if blocking_count > 0 else EXIT_PASS
    if normalized_policy is not None:
        base_policy_digest = compute_policy_file_digest(normalized_policy)
        if line_mapping_block is not None:
            combined = json.dumps(
                {
                    "line_mapping": line_mapping_block,
                    "policy_digest": base_policy_digest,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            policy_digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()
        else:
            policy_digest = base_policy_digest
    else:
        policy_digest = compute_policy_digest(
            fail_on=effective_fail_on,
            mode=effective_mode,
            fail_closed=True,
            moved_lines=moved_lines,
            moved_similarity_threshold=moved_similarity_threshold,
            generated_files=generated_files,
            generated_patterns=generated_patterns,
            binary_files=binary_files,
        )

    report: dict[str, Any] = {
        "diff_summary": summarize_diff(parsed_diff),
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": str(envelope.get("envelope_version", ENVELOPE_VERSION)),
        "exit_code": exit_code,
        "fail_on": effective_fail_on,
        "findings": annotated_findings,
        "gate_report_version": GATE_REPORT_VERSION,
        "mode": effective_mode,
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
    if normalized_policy is not None:
        report["policy_version"] = normalized_policy["policy_version"]
    if "line_mapping" in attributed:
        report["line_mapping"] = attributed["line_mapping"]
    return report
