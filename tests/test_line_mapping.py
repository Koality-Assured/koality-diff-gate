"""Comprehensive tests for Slice 5 multi-language line mapping and hardening."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from diff_gate.attribution import (
    CLASSIFICATION_INTRODUCED,
    CLASSIFICATION_OUTSIDE_DIFF,
    CLASSIFICATION_PRE_EXISTING,
    REASON_ADDED_LINE_OVERLAP,
    REASON_AMBIGUOUS_BINARY_FILE,
    REASON_BINARY_FILE_EXCLUDED,
    REASON_GENERATED_FILE,
    REASON_MOVED_LINE_DETECTED,
    REASON_MOVED_UNCHANGED_LINE,
    REASON_RENAMED_OLD_PATH,
    REASON_RENAMED_UNCHANGED_LINE,
    attribute_findings,
)
from diff_gate.cli import (
    EXIT_BLOCKING,
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    main,
)
from diff_gate.diff_parser import (
    MAX_DIFF_PATH_LENGTH,
    DiffParseError,
    parse_unified_diff,
    validate_diff_path,
)
from diff_gate.gate import (
    VERDICT_FAIL,
    VERDICT_PASS,
    GateError,
    compute_policy_digest,
    evaluate_gate,
)
from diff_gate.io_safety import (
    MAX_DIFF_BYTES,
    SafeIOError,
    safe_read_file_bytes,
    safe_write_file_bytes,
)
from diff_gate.line_mapping import (
    DEFAULT_GENERATED_PATTERNS,
    MAX_FUZZY_COMPARISONS,
    MAX_FUZZY_LINE_LENGTH,
    MAX_GENERATED_PATTERNS,
    MAX_MOVED_CANDIDATE_LINES,
    MAX_PATTERN_LENGTH,
    MIN_SIMILARITY_THRESHOLD,
    LineMappingError,
    build_line_map,
    extract_security_tokens,
    is_eligible_moved_line,
    is_generated_path,
    match_glob_path,
    normalize_code_line,
    parse_similarity_threshold_arg,
    resolve_moved_region,
    trigram_dice_similarity,
    validate_generated_patterns,
    validate_similarity_threshold,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_S5 = Path(__file__).parent / "fixtures" / "s5"
DEFAULT_POLICY = REPO_ROOT / "policies" / "default-policy.json"


def _make_finding(
    path: str,
    start_line: int,
    *,
    end_line: int | None = None,
    idx: int = 1,
    rule_id: str = "SYNTH-001",
    severity: str = "high",
) -> dict[str, Any]:
    loc: dict[str, Any] = {"path": path, "start_line": start_line}
    if end_line is not None:
        loc["end_line"] = end_line
    hc = format(idx % 16, "x")
    return {
        "confidence": "high",
        "envelope_version": "0",
        "evidence_hash": hc * 64,
        "finding_id": (f"{idx:04x}" + hc * 60)[:64],
        "location": loc,
        "message": f"Synthetic finding {rule_id}.",
        "rule_id": rule_id,
        "rule_version": "1.0.0",
        "scanner": {
            "dialect_version": "2.1.0",
            "name": "synth-scanner",
            "output_dialect": "sarif-2.1.0",
            "version": "1.0.0",
        },
        "severity": severity,
        "timestamps": {"ingested_at": "2026-12-29T00:00:00Z"},
    }


def _make_envelope(findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "engine": {"name": "koality-findings-normalizer", "version": "0.1.0"},
        "envelope_version": "0",
        "findings": findings,
        "pack": {"name": "sarif-2.1.0", "version": "0.1.0"},
    }


def test_normalize_code_line_handles_bom_crlf_and_tabs() -> None:
    assert normalize_code_line("\ufeff\t  return x  \r\n") == "return x"
    assert normalize_code_line("\ufeffreturn x\r", strip_bom=True) == "return x"
    assert normalize_code_line("\ufeffreturn x", strip_bom=False) == "\ufeffreturn x"
    # Only a single leading BOM is stripped.
    assert normalize_code_line("\ufeff\ufeffx") == "\ufeffx"
    # Control chars inside lines are preserved (never stripped blindly).
    assert "\x07" in normalize_code_line("  x\x07  ")
    # Tabs inside code are preserved; leading/trailing tabs are trimmed.
    assert normalize_code_line("\ta\tb\t") == "a\tb"


def test_eligible_moved_line_skips_blank_and_punctuation_only() -> None:
    assert not is_eligible_moved_line("")
    assert not is_eligible_moved_line("{")
    assert not is_eligible_moved_line("}")
    assert not is_eligible_moved_line(");")
    assert not is_eligible_moved_line("],")
    assert not is_eligible_moved_line("---")
    assert is_eligible_moved_line("return synthExec(x)")
    assert is_eligible_moved_line("x_1")


def test_parse_diff_strips_single_leading_bom_and_handles_crlf_and_cr() -> None:
    raw = (
        "\ufeffdiff --git a/src/a.py b/src/a.py\r\n"
        "--- a/src/a.py\r\n"
        "+++ b/src/a.py\r\n"
        "@@ -1,2 +1,2 @@\r\n"
        "-old = 1\r\n"
        "+new = 2\r\n"
        " keep = 3\r\n"
    )
    parsed_default = parse_unified_diff(raw)
    assert "added_lines" not in parsed_default["files"][0]["hunks"][0]

    parsed_lines = parse_unified_diff(raw, include_lines=True)
    hunk = parsed_lines["files"][0]["hunks"][0]
    assert hunk["removed_lines"] == [{"line": 1, "text": "old = 1"}]
    assert hunk["added_lines"] == [{"line": 1, "text": "new = 2"}]

    # Bare CR line endings also parse cleanly.
    cr_only = raw[1:].replace("\r\n", "\r")
    assert parse_unified_diff(cr_only) == parsed_default


def test_parse_diff_bom_on_line_1_matches_non_bom_moved_line() -> None:
    diff = (
        "diff --git a/src/old.py b/src/old.py\n"
        "--- a/src/old.py\n"
        "+++ b/src/old.py\n"
        "@@ -1,2 +1,1 @@\n"
        "-synth_call(arg)\n"
        " keep = 1\n"
        "diff --git a/src/new.py b/src/new.py\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+\ufeffsynth_call(arg)\n"
    )
    parsed = parse_unified_diff(diff, include_lines=True)
    attr = attribute_findings(
        parsed,
        _make_envelope([_make_finding("src/new.py", 1)]),
        moved_lines="ignore",
    )
    rec = attr["results"][0]
    assert rec["classification"] == CLASSIFICATION_PRE_EXISTING
    assert rec["reason"] == REASON_MOVED_UNCHANGED_LINE
    assert rec["moved_from"] == [
        {
            "from_line": 1,
            "from_path": "src/old.py",
            "match_kind": "exact",
            "similarity": 1.0,
            "to_line": 1,
        }
    ]


def test_python_bom_crlf_fixture_all_moved_policies(tmp_path: Path) -> None:
    diff_path = FIXTURES_S5 / "python_moved_bom_crlf.diff"
    env_path = FIXTURES_S5 / "python_moved_bom_crlf_envelope.json"

    raw_bytes = diff_path.read_bytes()
    assert raw_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in raw_bytes

    parsed = parse_unified_diff(raw_bytes.decode("utf-8"), include_lines=True)
    env = json.loads(env_path.read_text(encoding="utf-8"))

    # Default policy ("flag", generated "flag", binary "fail-closed"): all block except medium.
    rep_flag = evaluate_gate(parsed, env)
    assert rep_flag["verdict"] == VERDICT_FAIL
    assert "line_mapping" not in rep_flag
    by_flag = {f["rule_id"]: f for f in rep_flag["findings"]}
    assert by_flag["SYNTH-PY-MOVED"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_flag["SYNTH-PY-MOVED"]["reason"] == REASON_ADDED_LINE_OVERLAP
    assert by_flag["SYNTH-PY-DUP-NEW"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_flag["SYNTH-PY-GEN"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_flag["SYNTH-PY-BIN"]["reason"] == REASON_AMBIGUOUS_BINARY_FILE

    # moved_lines="detect": records moved_from provenance while still blocking.
    rep_detect = evaluate_gate(parsed, env, moved_lines="detect")
    by_det = {f["rule_id"]: f for f in rep_detect["findings"]}
    assert by_det["SYNTH-PY-MOVED"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_det["SYNTH-PY-MOVED"]["reason"] == REASON_MOVED_LINE_DETECTED
    assert by_det["SYNTH-PY-MOVED"]["blocking"] is True
    assert (
        by_det["SYNTH-PY-MOVED"]["moved_from"][0]["from_path"] == "src/legacy_runner.py"
    )
    assert by_det["SYNTH-PY-MOVED"]["moved_from"][0]["from_line"] == 2
    # Duplicate copy is NOT suppressed (1-to-1 consumption).
    assert by_det["SYNTH-PY-DUP-NEW"]["reason"] == REASON_ADDED_LINE_OVERLAP
    assert by_det["SYNTH-PY-DUP-NEW"]["blocking"] is True

    # moved_lines="ignore" + generated="exclude" + binary="exclude":
    # only the duplicate copy (SYNTH-PY-DUP-NEW) still blocks!
    out_a = tmp_path / "py_a.json"
    out_b = tmp_path / "py_b.json"
    cmd = [
        "gate",
        "--diff",
        str(diff_path),
        "--envelope",
        str(env_path),
        "--moved-lines",
        "ignore",
        "--generated-files",
        "exclude",
        "--binary-files",
        "exclude",
    ]
    assert main([*cmd, "--out", str(out_a)]) == EXIT_BLOCKING
    assert main([*cmd, "--out", str(out_b)]) == EXIT_BLOCKING
    assert out_a.read_bytes() == out_b.read_bytes()
    assert b"\r\n" not in out_a.read_bytes()

    rep_ign = json.loads(out_a.read_text(encoding="utf-8"))
    by_ign = {f["rule_id"]: f for f in rep_ign["findings"]}
    assert by_ign["SYNTH-PY-MOVED"]["classification"] == CLASSIFICATION_PRE_EXISTING
    assert by_ign["SYNTH-PY-MOVED"]["reason"] == REASON_MOVED_UNCHANGED_LINE
    assert by_ign["SYNTH-PY-MOVED"]["blocking"] is False
    assert by_ign["SYNTH-PY-DUP-NEW"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_ign["SYNTH-PY-DUP-NEW"]["reason"] == REASON_ADDED_LINE_OVERLAP
    assert by_ign["SYNTH-PY-DUP-NEW"]["blocking"] is True
    assert by_ign["SYNTH-PY-GEN"]["classification"] == CLASSIFICATION_OUTSIDE_DIFF
    assert by_ign["SYNTH-PY-GEN"]["reason"] == REASON_GENERATED_FILE
    assert by_ign["SYNTH-PY-BIN"]["classification"] == CLASSIFICATION_OUTSIDE_DIFF
    assert by_ign["SYNTH-PY-BIN"]["reason"] == REASON_BINARY_FILE_EXCLUDED
    assert rep_ign["summary"]["blocking"] == 1


def test_typescript_tabs_and_fuzzy_similarity_threshold_edges() -> None:
    diff_text = (FIXTURES_S5 / "typescript_moved_tabs.diff").read_text(encoding="utf-8")
    env = json.loads(
        (FIXTURES_S5 / "typescript_moved_tabs_envelope.json").read_text(
            encoding="utf-8"
        )
    )
    parsed = parse_unified_diff(diff_text, include_lines=True)

    # At threshold 1.0: exact tabs-vs-spaces move matches; fuzzy line stays introduced.
    rep_exact = evaluate_gate(
        parsed, env, moved_lines="ignore", generated_files="exclude"
    )
    by_exact = {f["rule_id"]: f for f in rep_exact["findings"]}
    assert (
        by_exact["SYNTH-TS-MOVED-EXACT"]["classification"]
        == CLASSIFICATION_PRE_EXISTING
    )
    assert (
        by_exact["SYNTH-TS-MOVED-FUZZY"]["classification"] == CLASSIFICATION_INTRODUCED
    )
    assert by_exact["SYNTH-TS-NEW"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_exact["SYNTH-TS-GEN"]["classification"] == CLASSIFICATION_OUTSIDE_DIFF

    # At threshold 0.90: fuzzy score (~0.8608) is BELOW threshold -> still introduced.
    rep_90 = evaluate_gate(
        parsed,
        env,
        moved_lines="ignore",
        moved_similarity_threshold=0.90,
        generated_files="exclude",
    )
    by_90 = {f["rule_id"]: f for f in rep_90["findings"]}
    assert by_90["SYNTH-TS-MOVED-FUZZY"]["classification"] == CLASSIFICATION_INTRODUCED

    # At threshold 0.85: fuzzy score (~0.8608) >= 0.85 -> pre-existing; genuinely new still blocks!
    rep_85 = evaluate_gate(
        parsed,
        env,
        moved_lines="ignore",
        moved_similarity_threshold=0.85,
        generated_files="exclude",
    )
    by_85 = {f["rule_id"]: f for f in rep_85["findings"]}
    assert (
        by_85["SYNTH-TS-MOVED-FUZZY"]["classification"] == CLASSIFICATION_PRE_EXISTING
    )
    assert by_85["SYNTH-TS-MOVED-FUZZY"]["reason"] == REASON_MOVED_UNCHANGED_LINE
    assert by_85["SYNTH-TS-MOVED-FUZZY"]["moved_from"][0]["match_kind"] == "fuzzy"
    assert by_85["SYNTH-TS-MOVED-FUZZY"]["moved_from"][0]["similarity"] == 0.8608
    assert by_85["SYNTH-TS-NEW"]["classification"] == CLASSIFICATION_INTRODUCED
    assert by_85["SYNTH-TS-NEW"]["blocking"] is True
    assert rep_85["policy_digest"] != rep_90["policy_digest"]
    assert rep_90["policy_digest"] != rep_exact["policy_digest"]


def test_go_native_tabs_same_file_relocation_generated_and_binary() -> None:
    diff_path = FIXTURES_S5 / "go_moved_and_generated.diff"
    env_path = FIXTURES_S5 / "go_moved_and_generated_envelope.json"
    rc = main(
        [
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--moved-lines",
            "ignore",
            "--generated-files",
            "exclude",
            "--binary-files",
            "exclude",
        ]
    )
    assert rc == EXIT_OK

    parsed = parse_unified_diff(
        diff_path.read_text(encoding="utf-8"), include_lines=True
    )
    env = json.loads(env_path.read_text(encoding="utf-8"))
    report = evaluate_gate(
        parsed,
        env,
        moved_lines="ignore",
        generated_files="exclude",
        binary_files="exclude",
    )
    assert report["verdict"] == VERDICT_PASS
    assert report["summary"]["blocking"] == 0
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["SYNTH-GO-MOVED"]["classification"] == CLASSIFICATION_PRE_EXISTING
    assert (
        by_rule["SYNTH-GO-MOVED"]["moved_from"][0]["from_path"]
        == "pkg/server/handler.go"
    )
    assert by_rule["SYNTH-GO-MOVED"]["moved_from"][0]["from_line"] == 5
    assert by_rule["SYNTH-GO-GEN"]["reason"] == REASON_GENERATED_FILE
    assert by_rule["SYNTH-GO-BIN"]["reason"] == REASON_BINARY_FILE_EXCLUDED


def test_rename_only_multi_language_diff_passes_with_zero_blocks(
    tmp_path: Path,
) -> None:
    diff_path = FIXTURES_S5 / "rename_only.diff"
    env_path = FIXTURES_S5 / "rename_only_envelope.json"
    out_path = tmp_path / "rename_report.json"

    rc = main(
        [
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--moved-lines",
            "ignore",
            "--out",
            str(out_path),
        ]
    )
    assert rc == EXIT_OK
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["verdict"] == VERDICT_PASS
    assert report["summary"]["blocking"] == 0
    assert report["summary"]["introduced"] == 0
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["SYNTH-REN-PY"]["reason"] == REASON_RENAMED_UNCHANGED_LINE
    assert by_rule["SYNTH-REN-PY-OLD"]["reason"] == REASON_RENAMED_OLD_PATH
    assert by_rule["SYNTH-REN-TS"]["reason"] == REASON_RENAMED_UNCHANGED_LINE
    assert by_rule["SYNTH-REN-GO"]["reason"] == REASON_RENAMED_UNCHANGED_LINE


def test_partial_overlap_region_with_moved_and_new_line_fails_closed() -> None:
    diff = (
        "diff --git a/src/old.py b/src/old.py\n"
        "--- a/src/old.py\n"
        "+++ b/src/old.py\n"
        "@@ -1,2 +1,1 @@\n"
        "-line_alpha = synth_a()\n"
        " keep = 0\n"
        "diff --git a/src/new.py b/src/new.py\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+line_alpha = synth_a()\n"
        "+line_beta = synth_new()\n"
    )
    parsed = parse_unified_diff(diff, include_lines=True)
    attr = attribute_findings(
        parsed,
        _make_envelope([_make_finding("src/new.py", 1, end_line=2)]),
        moved_lines="ignore",
    )
    rec = attr["results"][0]
    assert rec["classification"] == CLASSIFICATION_INTRODUCED
    assert rec["reason"] == REASON_ADDED_LINE_OVERLAP


def test_brace_only_lines_never_suppress_new_code() -> None:
    diff = (
        "diff --git a/src/a.go b/src/a.go\n"
        "--- a/src/a.go\n"
        "+++ b/src/a.go\n"
        "@@ -1,3 +1,2 @@\n"
        " func old() {\n"
        "-}\n"
        " \n"
        "diff --git a/src/b.go b/src/b.go\n"
        "--- /dev/null\n"
        "+++ b/src/b.go\n"
        "@@ -0,0 +1,1 @@\n"
        "+}\n"
    )
    parsed = parse_unified_diff(diff, include_lines=True)
    lm = build_line_map(
        parsed,
        moved_lines="ignore",
        moved_similarity_threshold=MIN_SIMILARITY_THRESHOLD,
    )
    assert lm["matches"] == {}


def test_security_inversions_never_suppressed_by_fuzzy_matching() -> None:
    cases = [
        (
            "resp = requests.get(url, verify=True, timeout=10)",
            "resp = requests.get(url, verify=False, timeout=10)",
        ),
        (
            "if user_role == expected_admin_role:",
            "if user_role != expected_admin_role:",
        ),
        (
            "if not is_request_authorized(ctx, token):",
            "if is_request_authorized(ctx, token):",
        ),
        (
            "subprocess.run(command_args, shell=False, check=True)",
            "subprocess.run(command_args, shell=True, check=True)",
        ),
        (
            "os.chmod(target_config_path, 0o600)",
            "os.chmod(target_config_path, 0o777)",
        ),
        (
            'default_access_policy = "deny"',
            'default_access_policy = "allow"',
        ),
        (
            "if (!isAllowed(session, resource)) { return; }",
            "if (isAllowed(session, resource)) { return; }",
        ),
    ]
    for old_line, new_line in cases:
        assert extract_security_tokens(old_line) != extract_security_tokens(new_line)
        diff = (
            "diff --git a/src/old.py b/src/old.py\n"
            "--- a/src/old.py\n"
            "+++ b/src/old.py\n"
            "@@ -1,1 +0,0 @@\n"
            f"-{old_line}\n"
            "diff --git a/src/new.py b/src/new.py\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -0,0 +1,1 @@\n"
            f"+{new_line}\n"
        )
        parsed = parse_unified_diff(diff, include_lines=True)
        report = evaluate_gate(
            parsed,
            _make_envelope([_make_finding("src/new.py", 1, severity="high")]),
            moved_lines="ignore",
            moved_similarity_threshold=0.80,
        )
        assert report["verdict"] == VERDICT_FAIL, (
            f"Bypassed on: {old_line} -> {new_line}"
        )
        assert report["findings"][0]["classification"] == CLASSIFICATION_INTRODUCED
        assert report["findings"][0]["reason"] == REASON_ADDED_LINE_OVERLAP


def test_truncation_fails_closed_deterministically() -> None:
    exact_map = {
        "exact_truncated": True,
        "fuzzy_truncated": False,
        "matches": {
            ("src/new.py", 1): {
                "line": 1,
                "match_kind": "exact",
                "path": "src/old.py",
                "similarity": 1.0,
            }
        },
    }
    assert resolve_moved_region(
        exact_map, "src/new.py", [{"start": 1, "end": 1}], 1, 1, suppress_mode=True
    ) == (False, [])

    fuzzy_trunc_map = {
        "exact_truncated": False,
        "fuzzy_truncated": True,
        "matches": {
            ("src/new.py", 1): {
                "line": 1,
                "match_kind": "fuzzy",
                "path": "src/old.py",
                "similarity": 0.90,
            },
            ("src/new.py", 2): {
                "line": 2,
                "match_kind": "exact",
                "path": "src/old.py",
                "similarity": 1.0,
            },
        },
    }
    # Fuzzy match fails closed when fuzzy_truncated=True; exact match still resolves.
    assert resolve_moved_region(
        fuzzy_trunc_map,
        "src/new.py",
        [{"start": 1, "end": 1}],
        1,
        1,
        suppress_mode=True,
    ) == (False, [])
    ok_exact, moved = resolve_moved_region(
        fuzzy_trunc_map,
        "src/new.py",
        [{"start": 2, "end": 2}],
        2,
        2,
        suppress_mode=True,
    )
    assert ok_exact is True
    assert moved[0]["match_kind"] == "exact"


def test_huge_hunk_fuzzy_matching_is_deterministically_bounded() -> None:
    count = MAX_MOVED_CANDIDATE_LINES + 50
    removed = [
        f"-var_old_{i:04d} = synth_compute_alpha_{i:04d}()" for i in range(count)
    ]
    added = [f"+var_new_{i:04d} = synth_compute_beta_{i:04d}()" for i in range(count)]
    # Add one > MAX_FUZZY_LINE_LENGTH line to confirm it is skipped from fuzzy matching.
    long_line = "x" * (MAX_FUZZY_LINE_LENGTH + 50)
    removed.append(f"-{long_line}a")
    added.append(f"+{long_line}b")

    diff = (
        "diff --git a/src/huge_old.py b/src/huge_old.py\n"
        "--- a/src/huge_old.py\n"
        "+++ b/src/huge_old.py\n"
        f"@@ -1,{len(removed)} +0,0 @@\n" + "\n".join(removed) + "\n"
        "diff --git a/src/huge_new.py b/src/huge_new.py\n"
        "--- /dev/null\n"
        "+++ b/src/huge_new.py\n"
        f"@@ -0,0 +1,{len(added)} @@\n" + "\n".join(added) + "\n"
    )
    parsed = parse_unified_diff(diff, include_lines=True)
    t0 = time.monotonic()
    lm = build_line_map(parsed, moved_lines="ignore", moved_similarity_threshold=0.80)
    elapsed = time.monotonic() - t0
    assert lm["fuzzy_truncated"] is True
    assert lm["fuzzy_comparisons"] <= MAX_FUZZY_COMPARISONS
    assert elapsed < 5.0


def test_huge_finding_region_fails_closed_without_hanging() -> None:
    diff = (
        "diff --git a/src/old.py b/src/old.py\n"
        "--- a/src/old.py\n"
        "+++ b/src/old.py\n"
        "@@ -1,1 +0,0 @@\n"
        "-synth_call(arg)\n"
        "diff --git a/src/new.py b/src/new.py\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+synth_call(arg)\n"
    )
    parsed = parse_unified_diff(diff, include_lines=True)
    # Huge single added range cannot be checked via unbounded loop; normal single line matches.
    fake_parsed = {
        "files": [
            {
                "hunks": [
                    {
                        "added_lines": [{"line": 1, "text": "synth_call(arg)"}],
                        "added_ranges": [{"end": 10_000_000, "start": 1}],
                        "header": "@@ -0,0 +1,10000000 @@",
                        "new_count": 10_000_000,
                        "new_start": 1,
                        "old_count": 0,
                        "old_start": 0,
                        "removed_lines": [],
                        "removed_ranges": [],
                    }
                ],
                "is_binary": False,
                "new_path": "src/new.py",
                "old_path": None,
                "similarity_index": None,
                "status": "added",
            },
            parsed["files"][1],
        ]
    }
    attr = attribute_findings(
        fake_parsed,
        _make_envelope([_make_finding("src/new.py", 1, end_line=10_000_000)]),
        moved_lines="ignore",
    )
    assert attr["results"][0]["classification"] == CLASSIFICATION_INTRODUCED


def test_glob_matcher_and_generated_pattern_validation() -> None:
    assert is_generated_path("proto/api.pb.go", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("gen/api_pb2.py", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("dist/app.min.js", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("src/__generated__/schema.ts", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("package-lock.json", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("build/app.js", DEFAULT_GENERATED_PATTERNS)
    assert is_generated_path("packages/web/dist/app.js", DEFAULT_GENERATED_PATTERNS)
    # Bare root files named 'build' or 'dist' must NOT match '**/build/**' or '**/dist/**'.
    assert not is_generated_path("build", DEFAULT_GENERATED_PATTERNS)
    assert not is_generated_path("dist", DEFAULT_GENERATED_PATTERNS)
    assert not is_generated_path("__generated__", DEFAULT_GENERATED_PATTERNS)
    # Case-sensitive POSIX glob semantics.
    assert not is_generated_path("DIST/app.min.JS", DEFAULT_GENERATED_PATTERNS)
    assert not is_generated_path("src/service.py", DEFAULT_GENERATED_PATTERNS)
    assert not is_generated_path("pkg/server/handler.go", DEFAULT_GENERATED_PATTERNS)

    # Adversarial backtracking pattern completes instantaneously.
    t0 = time.monotonic()
    assert not match_glob_path("a*a*a*a*a*a*a*a*a*b", "a" * 80 + "c")
    assert time.monotonic() - t0 < 0.2

    # 128 patterns x max-length single-segment path stays bounded.
    many_patterns = [f"a*{'b*' * 20}c{i}" for i in range(MAX_GENERATED_PATTERNS)]
    long_seg = "a" + "b" * (MAX_DIFF_PATH_LENGTH - 1)
    t1 = time.monotonic()
    assert not is_generated_path(long_seg, many_patterns)
    assert time.monotonic() - t1 < 2.0

    # Paths > MAX_DIFF_PATH_LENGTH fail closed in both validate_diff_path and match_glob_path.
    assert not match_glob_path("**/*.py", "a" * (MAX_DIFF_PATH_LENGTH + 1) + ".py")
    with pytest.raises(DiffParseError, match="maximum length"):
        validate_diff_path("a" * (MAX_DIFF_PATH_LENGTH + 1))
    for bad_diff_path in ["evil\u202e.py", "bad\ud800.py", "line\u2028sep.py"]:
        with pytest.raises(DiffParseError, match="forbidden"):
            validate_diff_path(bad_diff_path)

    for bad in [
        [""],
        ["   "],
        [" lead.py"],
        ["bad\x00.py"],
        ["bad\n.py"],
        ["bad\u202e.py"],
        ["bad\ud800.py"],
        ["bad\u2028.py"],
        ["a\\b.py"],
        ["/abs.py"],
        ["dir/"],
        ["a//b.py"],
        ["./a.py"],
        ["C:foo.py"],
        ["https://example.com/a.py"],
        ["../escape.py"],
        ["a" * (MAX_PATTERN_LENGTH + 1)],
        [f"p{i}.py" for i in range(MAX_GENERATED_PATTERNS + 1)],
    ]:
        with pytest.raises(LineMappingError):
            validate_generated_patterns(bad)


def test_similarity_threshold_and_diff_digit_guards() -> None:
    assert validate_similarity_threshold(1) == 1.0
    assert validate_similarity_threshold(0.85) == 0.85
    assert parse_similarity_threshold_arg("0.80") == 0.80
    assert trigram_dice_similarity("", "abc") == 0.0
    assert trigram_dice_similarity("abc", "abc") == 1.0

    for bad in [
        True,
        False,
        0,
        0.0,
        1e-323,
        0.08,
        0.5,
        0.7999,
        -0.1,
        1.01,
        float("nan"),
        float("inf"),
        "0.85",
    ]:
        with pytest.raises(LineMappingError):
            validate_similarity_threshold(bad)

    for bad_str in [
        "",
        "nan",
        "inf",
        "1e999",
        "1e-323",
        "0.5",
        "0.799",
        "0",
        "-0.5",
        "1.5",
        "0.85\n",
        "٠.٩",
    ]:
        with pytest.raises(LineMappingError):
            parse_similarity_threshold_arg(bad_str)

    # 4300-digit hunk header integer and huge similarity index raise DiffParseError.
    huge_num = "9" * 4400
    with pytest.raises(DiffParseError, match="digits"):
        parse_unified_diff(
            f"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -{huge_num},1 +1,1 @@\n-a\n+b\n"
        )
    with pytest.raises(DiffParseError, match="Invalid similarity index"):
        parse_unified_diff(
            f"diff --git a/a.py b/b.py\nsimilarity index {huge_num}%\nrename from a.py\nrename to b.py\n"
        )


def test_cli_custom_generated_patterns_and_policy_combination(tmp_path: Path) -> None:
    diff_path = FIXTURES_S5 / "go_moved_and_generated.diff"
    env_path = FIXTURES_S5 / "go_moved_and_generated_envelope.json"
    out_path = tmp_path / "out.json"

    # --no-default-generated-patterns with only custom pattern leaves proto/service.pb.go unexcluded.
    rc = main(
        [
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--policy",
            str(DEFAULT_POLICY),
            "--moved-lines",
            "ignore",
            "--generated-files",
            "exclude",
            "--no-default-generated-patterns",
            "--generated-pattern",
            "custom/**/*.gen",
            "--binary-files",
            "exclude",
            "--out",
            str(out_path),
        ]
    )
    assert rc == EXIT_BLOCKING
    report = json.loads(out_path.read_text(encoding="utf-8"))
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["SYNTH-GO-GEN"]["blocking"] is True
    assert by_rule["SYNTH-GO-MOVED"]["blocking"] is False
    assert by_rule["SYNTH-GO-BIN"]["blocking"] is False
    assert report["policy_version"] == "1.0.0"
    assert report["policy_digest"] != compute_policy_digest(
        fail_on="high", mode="added"
    )

    # Invalid CLI threshold/pattern (including lone surrogate and subnormal threshold) return exit 2.
    for bad_threshold in ["nan", "1e-323", "0.5"]:
        assert (
            main(
                [
                    "gate",
                    "--diff",
                    str(diff_path),
                    "--envelope",
                    str(env_path),
                    "--moved-similarity-threshold",
                    bad_threshold,
                ]
            )
            == EXIT_USAGE_ERROR
        )
    for bad_pat in ["../escape.py", "bad\ud800.py", "C:foo.py"]:
        assert (
            main(
                [
                    "gate",
                    "--diff",
                    str(diff_path),
                    "--envelope",
                    str(env_path),
                    "--generated-pattern",
                    bad_pat,
                ]
            )
            == EXIT_USAGE_ERROR
        )

    with pytest.raises(GateError):
        evaluate_gate(
            parse_unified_diff(""),
            _make_envelope([]),
            moved_similarity_threshold=2.0,
        )


def test_io_safety_rejects_control_chars_and_symlink_or_junction(
    tmp_path: Path,
) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_diff = real_dir / "change.diff"
    real_diff.write_bytes((FIXTURES_S5 / "rename_only.diff").read_bytes())
    env_path = FIXTURES_S5 / "rename_only_envelope.json"

    bad_paths = [
        "bad\npath.diff",
        "evil\u202e.diff",
        "bad\ud800.diff",
        "line\u2028sep.diff",
        "good.diff/",
        "good.diff\\",
        r"\\.\pipe\synth",
        r"\\?\C:\synth.diff",
        "//./synth.diff",
        "//?/synth.diff",
    ]
    if os.name == "nt":
        bad_paths.extend(
            [
                "good.diff:secret_ads",
                "good.diff ",
                "good.diff.",
            ]
        )
    for bad_path in bad_paths:
        with pytest.raises(SafeIOError):
            safe_read_file_bytes(bad_path, max_bytes=MAX_DIFF_BYTES, label="Diff")

    if os.name == "nt":
        junction = tmp_path / "junc"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                assert (
                    main(
                        [
                            "gate",
                            "--diff",
                            str(junction / "change.diff"),
                            "--envelope",
                            str(env_path),
                        ]
                    )
                    == EXIT_INPUT_ERROR
                )
                # Win32 lexical-collapse attack via nonexistent dir before '..' into junction.
                collapsed_attack = str(
                    tmp_path / "no_such_dir" / ".." / "junc" / "change.diff"
                )
                assert (
                    main(
                        [
                            "gate",
                            "--diff",
                            collapsed_attack,
                            "--envelope",
                            str(env_path),
                        ]
                    )
                    == EXIT_INPUT_ERROR
                )
                # Output path through junction must also be rejected (exit 2).
                assert (
                    main(
                        [
                            "gate",
                            "--diff",
                            str(real_diff),
                            "--envelope",
                            str(env_path),
                            "--out",
                            str(junction / "out.json"),
                        ]
                    )
                    == EXIT_USAGE_ERROR
                )
                with pytest.raises(SafeIOError):
                    safe_write_file_bytes(str(junction / "out.json"), b"{}")
            finally:
                os.rmdir(junction)
    else:
        sym = tmp_path / "sym.diff"
        sym.symlink_to(real_diff)
        assert (
            main(["gate", "--diff", str(sym), "--envelope", str(env_path)])
            == EXIT_INPUT_ERROR
        )
        sym_out = tmp_path / "sym_out.json"
        sym_out.symlink_to(real_diff)
        assert (
            main(
                [
                    "gate",
                    "--diff",
                    str(real_diff),
                    "--envelope",
                    str(env_path),
                    "--out",
                    str(sym_out),
                ]
            )
            == EXIT_USAGE_ERROR
        )


def test_cli_s5_cp1252_binary_utf8_lf_stdio() -> None:
    diff_bytes = (FIXTURES_S5 / "python_moved_bom_crlf.diff").read_bytes()
    env_path = FIXTURES_S5 / "python_moved_bom_crlf_envelope.json"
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
            str(env_path),
            "--moved-lines",
            "ignore",
            "--generated-files",
            "exclude",
            "--binary-files",
            "exclude",
        ],
        input=diff_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_BLOCKING, proc.stderr.decode("utf-8", "replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    report = json.loads(proc.stdout.decode("utf-8"))
    assert report["line_mapping"]["moved_lines_policy"] == "ignore"
    assert report["line_mapping"]["exact_matches"] == 1
