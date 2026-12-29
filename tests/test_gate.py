"""Tests for the Slice 3 deterministic gate report engine and CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from diff_gate import ENGINE_NAME, ENVELOPE_VERSION, __version__
from diff_gate.attribution import REASON_ADDED_LINE_OVERLAP
from diff_gate.cli import (
    EXIT_BLOCKING,
    EXIT_INPUT_ERROR,
    EXIT_INTERNAL_ERROR,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    main,
)
from diff_gate.diff_parser import parse_unified_diff
from diff_gate.gate import (
    GATE_REASON_AMBIGUOUS_BELOW_THRESHOLD,
    GATE_REASON_AMBIGUOUS_BLOCKING,
    GATE_REASON_INTRODUCED_BELOW_THRESHOLD,
    GATE_REASON_INTRODUCED_BLOCKING,
    GATE_REASON_OUTSIDE_DIFF,
    GATE_REASON_PRE_EXISTING,
    GATE_REPORT_VERSION,
    VERDICT_FAIL,
    VERDICT_PASS,
    GateError,
    compute_policy_digest,
    evaluate_gate,
    summarize_diff,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _make_finding(
    path: object,
    start_line: object = 1,
    end_line: object = None,
    *,
    idx: int = 1,
    rule_id: str = "SYNTH-001",
    severity: str = "high",
    include_start: bool = True,
) -> dict[str, Any]:
    location: dict[str, Any] = {"path": path}
    if include_start:
        location["start_line"] = start_line
    if end_line is not None:
        location["end_line"] = end_line
    hex_char = format(idx % 16, "x")
    fid = (f"{idx:04x}" + hex_char * 60)[:64]
    return {
        "confidence": "high",
        "envelope_version": "0",
        "evidence_hash": "1" * 64,
        "finding_id": fid,
        "location": location,
        "message": "Synthetic test finding.",
        "rule_id": rule_id,
        "rule_version": "1.0.0",
        "scanner": {
            "dialect_version": "2.1.0",
            "name": "synth-scanner",
            "output_dialect": "sarif-2.1.0",
            "version": "1.2.3",
        },
        "severity": severity,
        "timestamps": {"ingested_at": "2026-12-28T12:00:00Z"},
    }


def _make_envelope(findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "engine": {"name": "koality-findings-normalizer", "version": "0.1.0"},
        "envelope_version": "0",
        "findings": findings,
        "pack": {"name": "sarif-2.1.0", "version": "0.1.0"},
    }


def test_demo_fixture_blocks_on_introduced_high_never_pre_existing_critical(
    tmp_path: Path,
) -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"
    out_fail = tmp_path / "gate_fail.json"
    out_pass = tmp_path / "gate_pass.json"

    # Default threshold (--fail-on high): introduced high blocks -> exit 1.
    rc_fail = main(
        [
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--out",
            str(out_fail),
        ]
    )
    assert rc_fail == EXIT_BLOCKING

    report_fail = json.loads(out_fail.read_text(encoding="utf-8"))
    assert report_fail["gate_report_version"] == GATE_REPORT_VERSION
    assert report_fail["verdict"] == VERDICT_FAIL
    assert report_fail["exit_code"] == EXIT_BLOCKING
    assert report_fail["engine"] == {"name": ENGINE_NAME, "version": __version__}
    assert report_fail["envelope_version"] == ENVELOPE_VERSION
    assert report_fail["mode"] == "added"
    assert report_fail["fail_on"] == "high"
    assert report_fail["summary"] == {
        "ambiguous": 0,
        "blocking": 1,
        "introduced": 1,
        "non_blocking": 2,
        "outside-diff": 1,
        "pre-existing": 1,
        "total": 3,
    }
    assert report_fail["diff_summary"] == {
        "added_lines": 4,
        "files": {
            "added": 0,
            "binary": 0,
            "copied": 0,
            "deleted": 0,
            "modified": 1,
            "renamed": 0,
            "total": 1,
        },
        "hunks": 1,
        "removed_lines": 1,
    }

    by_rule = {f["rule_id"]: f for f in report_fail["findings"]}
    assert by_rule["SYNTH-CRIT-001"]["classification"] == "pre-existing"
    assert by_rule["SYNTH-CRIT-001"]["blocking"] is False
    assert by_rule["SYNTH-CRIT-001"]["gate_reason"] == GATE_REASON_PRE_EXISTING

    assert by_rule["SYNTH-HIGH-001"]["classification"] == "introduced"
    assert by_rule["SYNTH-HIGH-001"]["reason"] == REASON_ADDED_LINE_OVERLAP
    assert by_rule["SYNTH-HIGH-001"]["blocking"] is True
    assert by_rule["SYNTH-HIGH-001"]["gate_reason"] == GATE_REASON_INTRODUCED_BLOCKING

    assert by_rule["SYNTH-LOW-001"]["classification"] == "outside-diff"
    assert by_rule["SYNTH-LOW-001"]["blocking"] is False
    assert by_rule["SYNTH-LOW-001"]["gate_reason"] == GATE_REASON_OUTSIDE_DIFF

    # Raising threshold to critical: introduced high no longer blocks, and
    # pre-existing critical STILL does not block -> pass (exit 0).
    rc_pass = main(
        [
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--fail-on",
            "critical",
            "--out",
            str(out_pass),
        ]
    )
    assert rc_pass == EXIT_OK

    report_pass = json.loads(out_pass.read_text(encoding="utf-8"))
    assert report_pass["verdict"] == VERDICT_PASS
    assert report_pass["exit_code"] == EXIT_OK
    assert report_pass["fail_on"] == "critical"
    assert report_pass["summary"]["blocking"] == 0
    assert report_pass["summary"]["non_blocking"] == 3
    assert report_pass["policy_digest"] != report_fail["policy_digest"]

    by_rule_pass = {f["rule_id"]: f for f in report_pass["findings"]}
    assert by_rule_pass["SYNTH-CRIT-001"]["blocking"] is False
    assert by_rule_pass["SYNTH-HIGH-001"]["blocking"] is False
    assert (
        by_rule_pass["SYNTH-HIGH-001"]["gate_reason"]
        == GATE_REASON_INTRODUCED_BELOW_THRESHOLD
    )


def test_gate_byte_identical_repeated_runs_and_order_invariance(
    tmp_path: Path,
) -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"
    env_data = json.loads(env_path.read_text(encoding="utf-8"))
    env_data["findings"] = list(reversed(env_data["findings"]))
    rev_env = tmp_path / "demo_env_rev.json"
    rev_env.write_text(json.dumps(env_data), encoding="utf-8")

    out_a = tmp_path / "run_a.json"
    out_b = tmp_path / "run_b.json"
    out_rev = tmp_path / "run_rev.json"

    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--out",
                str(out_a),
            ]
        )
        == EXIT_BLOCKING
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--out",
                str(out_b),
            ]
        )
        == EXIT_BLOCKING
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(rev_env),
                "--out",
                str(out_rev),
            ]
        )
        == EXIT_BLOCKING
    )

    bytes_a = out_a.read_bytes()
    assert bytes_a == out_b.read_bytes()
    assert bytes_a == out_rev.read_bytes()
    assert b"\r\n" not in bytes_a
    assert bytes_a.endswith(b"\n")


def test_policy_digest_is_deterministic_sha256_of_compact_canonical_json() -> None:
    expected_compact = '{"fail_closed":true,"fail_on":"high","mode":"added"}'
    expected_digest = hashlib.sha256(expected_compact.encode("utf-8")).hexdigest()

    digest_a = compute_policy_digest(fail_on="high", mode="added", fail_closed=True)
    digest_b = compute_policy_digest(fail_on="high", mode="added", fail_closed=True)
    assert digest_a == expected_digest
    assert digest_a == digest_b
    assert len(digest_a) == 64

    assert digest_a != compute_policy_digest(fail_on="medium", mode="added")
    assert digest_a != compute_policy_digest(fail_on="high", mode="diff_context")
    assert digest_a != compute_policy_digest(
        fail_on="high", mode="added", fail_closed=False
    )


def test_diff_summary_counts_all_statuses_binary_hunks_and_lines() -> None:
    diff_text = (FIXTURES / "sample_changes.diff").read_text(encoding="utf-8")
    parsed = parse_unified_diff(diff_text)
    summary = summarize_diff(parsed)

    assert summary == {
        "added_lines": 7,
        "files": {
            "added": 2,
            "binary": 1,
            "copied": 1,
            "deleted": 1,
            "modified": 1,
            "renamed": 1,
            "total": 6,
        },
        "hunks": 5,
        "removed_lines": 4,
    }


def test_ambiguous_findings_block_fail_closed_when_at_or_above_threshold() -> None:
    parsed = parse_unified_diff((FIXTURES / "demo_pr.diff").read_text(encoding="utf-8"))
    ambig_high = _make_finding(
        "src/service.py",
        include_start=False,
        idx=1,
        rule_id="SYNTH-AMBIG-HIGH",
        severity="high",
    )
    ambig_low = _make_finding(
        "src/service.py",
        include_start=False,
        idx=2,
        rule_id="SYNTH-AMBIG-LOW",
        severity="low",
    )
    report = evaluate_gate(
        parsed,
        _make_envelope([ambig_high, ambig_low]),
        fail_on="high",
        mode="added",
    )
    assert report["verdict"] == VERDICT_FAIL
    assert report["exit_code"] == EXIT_BLOCKING
    assert report["summary"]["ambiguous"] == 2
    assert report["summary"]["introduced"] == 2
    assert report["summary"]["blocking"] == 1
    assert report["summary"]["non_blocking"] == 1

    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["SYNTH-AMBIG-HIGH"]["blocking"] is True
    assert by_rule["SYNTH-AMBIG-HIGH"]["gate_reason"] == GATE_REASON_AMBIGUOUS_BLOCKING
    assert by_rule["SYNTH-AMBIG-LOW"]["blocking"] is False
    assert (
        by_rule["SYNTH-AMBIG-LOW"]["gate_reason"]
        == GATE_REASON_AMBIGUOUS_BELOW_THRESHOLD
    )


def test_gate_error_on_invalid_threshold_or_mode_or_severity() -> None:
    parsed = parse_unified_diff((FIXTURES / "demo_pr.diff").read_text(encoding="utf-8"))
    env = _make_envelope([])

    with pytest.raises(GateError):
        evaluate_gate(parsed, env, fail_on="blocker")
    with pytest.raises(GateError):
        evaluate_gate(parsed, env, mode="nofilter")
    with pytest.raises(GateError):
        compute_policy_digest(fail_on="unknown", mode="added")

    bad_sev_env = _make_envelope(
        [_make_finding("src/service.py", 6, severity="unknown")]
    )
    with pytest.raises(GateError):
        evaluate_gate(parsed, bad_sev_env, fail_on="high")


def test_gate_full_exit_code_matrix(tmp_path: Path, monkeypatch) -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"

    # 0 — pass
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--fail-on",
                "critical",
            ]
        )
        == EXIT_OK
    )

    # 1 — blocking finding
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--fail-on",
                "high",
            ]
        )
        == EXIT_BLOCKING
    )

    # 2 — config / CLI usage error (invalid --fail-on, conflicting stdin flags)
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--fail-on",
                "invalid",
            ]
        )
    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert main(["gate", "--diff", "-", "--envelope", "-"]) == EXIT_USAGE_ERROR

    # 3 — input error (missing file, malformed diff, invalid envelope, non-UTF-8)
    missing = tmp_path / "missing.diff"
    assert (
        main(["gate", "--diff", str(missing), "--envelope", str(env_path)])
        == EXIT_INPUT_ERROR
    )

    bad_diff = tmp_path / "bad.diff"
    bad_diff.write_text("not a valid unified diff\n", encoding="utf-8")
    assert (
        main(["gate", "--diff", str(bad_diff), "--envelope", str(env_path)])
        == EXIT_INPUT_ERROR
    )

    bad_env = tmp_path / "bad.json"
    bad_env.write_text('{"envelope_version": "0"}', encoding="utf-8")
    assert (
        main(["gate", "--diff", str(diff_path), "--envelope", str(bad_env)])
        == EXIT_INPUT_ERROR
    )

    non_utf8 = tmp_path / "bad_utf8.diff"
    non_utf8.write_bytes(b"\xff\xfe\x00invalid")
    assert (
        main(["gate", "--diff", str(non_utf8), "--envelope", str(env_path)])
        == EXIT_INPUT_ERROR
    )

    # 4 — internal unexpected error (must NEVER collapse to exit 1)
    def _boom(*_args, **_kwargs):
        raise RuntimeError("synthetic unexpected failure")

    monkeypatch.setattr("diff_gate.cli.evaluate_gate", _boom)
    assert (
        main(["gate", "--diff", str(diff_path), "--envelope", str(env_path)])
        == EXIT_INTERNAL_ERROR
    )


def test_gate_cli_raw_utf8_lf_stdout_under_cp1252(tmp_path: Path) -> None:
    diff_text = (
        "diff --git a/src/café.py b/src/café.py\n"
        "index 1111111..2222222 100644\n"
        '--- "a/src/caf\\303\\251.py"\n'
        '+++ "b/src/caf\\303\\251.py"\n'
        "@@ -1,2 +1,3 @@\n"
        " x = 1\n"
        "+y = 2\n"
        " z = 3\n"
    )
    envelope = _make_envelope([_make_finding("src/café.py", 2, severity="high")])
    diff_bytes = diff_text.encode("utf-8")
    env_bytes = json.dumps(envelope, ensure_ascii=False).encode("utf-8")

    env_file = tmp_path / "cafe_env.json"
    env_file.write_bytes(env_bytes)

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "gate",
            "--diff",
            "-",
            "--envelope",
            str(env_file),
        ],
        input=diff_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_BLOCKING, proc.stderr.decode("utf-8", "replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")

    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert parsed["verdict"] == VERDICT_FAIL
    assert parsed["exit_code"] == EXIT_BLOCKING
    assert parsed["findings"][0]["canonical_path"] == "src/café.py"
    assert parsed["findings"][0]["blocking"] is True
