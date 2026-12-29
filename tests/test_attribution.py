"""Table-driven tests for the Slice 1 hunk attribution engine and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from diff_gate.attribution import (
    CLASSIFICATION_INTRODUCED,
    CLASSIFICATION_OUTSIDE_DIFF,
    CLASSIFICATION_PRE_EXISTING,
    REASON_ADDED_LINE_OVERLAP,
    REASON_AMBIGUOUS_ADDED_FILE_UNMATCHED_LINE,
    REASON_AMBIGUOUS_BINARY_FILE,
    REASON_AMBIGUOUS_DUPLICATE_FILE_ENTRY,
    REASON_AMBIGUOUS_INVALID_REGION,
    REASON_AMBIGUOUS_NO_LINE,
    REASON_AMBIGUOUS_PATH,
    REASON_COPIED_UNCHANGED_LINE,
    REASON_DELETED_FILE,
    REASON_DIFF_CONTEXT_OVERLAP,
    REASON_FILE_IN_DIFF,
    REASON_FILE_NOT_IN_DIFF,
    REASON_MODIFIED_FILE_UNCHANGED_LINE,
    REASON_RENAMED_OLD_PATH,
    REASON_RENAMED_UNCHANGED_LINE,
    AttributionError,
    attribute_findings,
    canonicalize_finding_path,
)
from diff_gate.cli import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE_ERROR, main
from diff_gate.diff_parser import parse_unified_diff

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
    include_end: bool = False,
) -> dict[str, Any]:
    location: dict[str, Any] = {"path": path}
    if include_start:
        location["start_line"] = start_line
    if include_end or end_line is not None:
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


_MULTI_CASE_DIFF = """\
diff --git a/assets/icon.bin b/assets/icon.bin
new file mode 100644
index 0000000..1111111
Binary files /dev/null and b/assets/icon.bin differ
diff --git a/empty_added.py b/empty_added.py
new file mode 100644
index 0000000..e69de29
diff --git a/foo:bar.py b/foo:bar.py
index 1111111..2222222 100644
--- a/foo:bar.py
+++ b/foo:bar.py
@@ -1,3 +1,4 @@
 a = 1
+b = 2
 c = 3
 d = 4
diff --git a/src/app.py b/src/app.py
index 2222222..3333333 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1,4 +1,6 @@
 def greet(name: str) -> str:
-    return f"hi {name}"
+    cleaned = name.strip()
+    trimmed = cleaned
+    return f"hello {trimmed}"
    # blank spacer
 def version() -> str:
@@ -10,3 +12,4 @@ def helper() -> int:
     x = 1
     y = 2
+    z = x + y
     return x + y
diff --git a/src/café.py b/src/café.py
index 1234567..89abcde 100644
--- "a/src/caf\\303\\251.py"
+++ "b/src/caf\\303\\251.py"
@@ -1,2 +1,3 @@
 x = 1
+y = 2
 z = 3
diff --git a/src/deleted.py b/src/deleted.py
deleted file mode 100644
index 4444444..0000000
--- a/src/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def legacy() -> None:
-    pass
diff --git a/src/new_file.py b/src/new_file.py
new file mode 100644
index 0000000..5555555
--- /dev/null
+++ b/src/new_file.py
@@ -0,0 +1,3 @@
+def add(a: int, b: int) -> int:
+    return a + b
+
diff --git a/src/pure_del.py b/src/pure_del.py
index 1111111..2222222 100644
--- a/src/pure_del.py
+++ b/src/pure_del.py
@@ -5,2 +4,0 @@
-old_a = 1
-old_b = 2
diff --git a/src/pure_old.py b/src/pure_new.py
similarity index 100%
rename from src/pure_old.py
rename to src/pure_new.py
diff --git a/src/old_mod.py b/src/renamed_mod.py
similarity index 90%
rename from src/old_mod.py
rename to src/renamed_mod.py
index 6666666..7777777 100644
--- a/src/old_mod.py
+++ b/src/renamed_mod.py
@@ -1,3 +1,3 @@
-LABEL = "old"
+LABEL = "new"
 VALUE = 42
 EXTRA = 7
diff --git a/src/template.py b/src/copied_template.py
similarity index 100%
copy from src/template.py
copy to src/copied_template.py
"""


@pytest.mark.parametrize(
    "case_name,path,start_line,end_line,include_start,expected_cls,expected_reason,expected_ambiguous,expected_ranges",
    [
        # Exact overlap on modified hunk 1 (added lines 2..4)
        (
            "exact_overlap",
            "src/app.py",
            2,
            4,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 4, "start": 2}],
        ),
        # Partial overlap at start boundary (finding 1..2 vs added 2..4)
        (
            "partial_overlap_start",
            "src/app.py",
            1,
            2,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 4, "start": 2}],
        ),
        # Partial overlap at end boundary (finding 4..6 vs added 2..4)
        (
            "partial_overlap_end",
            "src/app.py",
            4,
            6,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 4, "start": 2}],
        ),
        # Enclosing overlap spanning both hunks (finding 1..20)
        (
            "enclosing_multi_hunk",
            "src/app.py",
            1,
            20,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 4, "start": 2}, {"end": 14, "start": 14}],
        ),
        # Boundary immediately before hunk 1 added range (context line 1)
        (
            "boundary_before_hunk_1",
            "src/app.py",
            1,
            None,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
            False,
            [],
        ),
        # Boundary immediately after hunk 1 added range (context line 5)
        (
            "boundary_after_hunk_1",
            "src/app.py",
            5,
            None,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
            False,
            [],
        ),
        # Shifted unchanged line between hunk 1 and hunk 2 (line 9)
        (
            "shifted_unchanged_gap",
            "src/app.py",
            7,
            13,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
            False,
            [],
        ),
        # Exact single-line hit in hunk 2 (added line 14)
        (
            "multi_hunk_hit_hunk_2",
            "src/app.py",
            14,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 14, "start": 14}],
        ),
        # Immediately after hunk 2 (context line 15)
        (
            "boundary_after_hunk_2",
            "src/app.py",
            15,
            None,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
            False,
            [],
        ),
        # Added file inside hunk range
        (
            "added_file_in_range",
            "src/new_file.py",
            2,
            2,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 3, "start": 1}],
        ),
        # Added file beyond hunk range (fail-closed)
        (
            "added_file_out_of_range",
            "src/new_file.py",
            99,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_AMBIGUOUS_ADDED_FILE_UNMATCHED_LINE,
            True,
            [],
        ),
        # Empty added file with no hunks (fail-closed)
        (
            "empty_added_file",
            "empty_added.py",
            1,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_AMBIGUOUS_ADDED_FILE_UNMATCHED_LINE,
            True,
            [],
        ),
        # Deleted file referenced by old path
        (
            "deleted_file",
            "src/deleted.py",
            1,
            None,
            True,
            CLASSIFICATION_OUTSIDE_DIFF,
            REASON_DELETED_FILE,
            False,
            [],
        ),
        # Pure deletion hunk (new_count == 0) leaves post-side line unchanged
        (
            "pure_deletion_hunk",
            "src/pure_del.py",
            4,
            5,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
            False,
            [],
        ),
        # Pure rename (100% similarity) on new path
        (
            "pure_rename_new_path",
            "src/pure_new.py",
            10,
            None,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_RENAMED_UNCHANGED_LINE,
            False,
            [],
        ),
        # Pure rename referenced by old path
        (
            "pure_rename_old_path",
            "src/pure_old.py",
            10,
            None,
            True,
            CLASSIFICATION_OUTSIDE_DIFF,
            REASON_RENAMED_OLD_PATH,
            False,
            [],
        ),
        # Renamed+modified file: changed line
        (
            "renamed_modified_hit",
            "src/renamed_mod.py",
            1,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 1, "start": 1}],
        ),
        # Renamed+modified file: unchanged line
        (
            "renamed_modified_unchanged",
            "src/renamed_mod.py",
            2,
            3,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_RENAMED_UNCHANGED_LINE,
            False,
            [],
        ),
        # Copied file (100% similarity) on new path
        (
            "copied_new_path",
            "src/copied_template.py",
            5,
            None,
            True,
            CLASSIFICATION_PRE_EXISTING,
            REASON_COPIED_UNCHANGED_LINE,
            False,
            [],
        ),
        # Copied file source (unchanged original file)
        (
            "copied_old_path",
            "src/template.py",
            5,
            None,
            True,
            CLASSIFICATION_OUTSIDE_DIFF,
            REASON_FILE_NOT_IN_DIFF,
            False,
            [],
        ),
        # Binary file fails closed
        (
            "binary_file",
            "assets/icon.bin",
            1,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_AMBIGUOUS_BINARY_FILE,
            True,
            [],
        ),
        # File completely outside diff
        (
            "file_not_in_diff",
            "src/untouched.py",
            42,
            None,
            True,
            CLASSIFICATION_OUTSIDE_DIFF,
            REASON_FILE_NOT_IN_DIFF,
            False,
            [],
        ),
        # Missing start_line fails closed
        (
            "missing_start_line",
            "src/untouched.py",
            None,
            None,
            False,
            CLASSIFICATION_INTRODUCED,
            REASON_AMBIGUOUS_NO_LINE,
            True,
            [],
        ),
        # Normalized ./ prefix matches diff entry
        (
            "normalized_dot_slash",
            "./src/./app.py",
            2,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 4, "start": 2}],
        ),
        # Top-level POSIX filename with colon matches diff entry
        (
            "posix_colon_filename",
            "foo:bar.py",
            2,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 2, "start": 2}],
        ),
        # UTF-8 filename matches decoded C-quoted diff header
        (
            "utf8_filename",
            "src/café.py",
            2,
            None,
            True,
            CLASSIFICATION_INTRODUCED,
            REASON_ADDED_LINE_OVERLAP,
            False,
            [{"end": 2, "start": 2}],
        ),
    ],
)
def test_attribute_decision_table(
    case_name: str,
    path: str,
    start_line: int | None,
    end_line: int | None,
    include_start: bool,
    expected_cls: str,
    expected_reason: str,
    expected_ambiguous: bool,
    expected_ranges: list[dict[str, int]],
) -> None:
    parsed = parse_unified_diff(_MULTI_CASE_DIFF)
    envelope = _make_envelope(
        [_make_finding(path, start_line, end_line, include_start=include_start)]
    )
    out = attribute_findings(parsed, envelope, mode="added")
    assert out["fail_closed"] is True
    assert out["mode"] == "added"
    assert out["summary"]["total"] == 1
    rec = out["results"][0]
    assert rec["classification"] == expected_cls, case_name
    assert rec["reason"] == expected_reason, case_name
    assert rec["is_ambiguous"] is expected_ambiguous, case_name
    assert rec["matched_ranges"] == expected_ranges, case_name
    if expected_ambiguous:
        assert rec["reason"].startswith("ambiguous_")
        assert out["summary"]["ambiguous"] == 1
        assert out["summary"][CLASSIFICATION_INTRODUCED] == 1


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "../secret.py",
        "src/../../etc/passwd",
        r"src\app.py",
        r"src\..\secret.py",
        r"\\server\share\file.py",
        "//server/share/file.py",
        "/etc/passwd",
        "C:/Windows/System32/cmd.exe",
        "C:relative.py",
        "file:///etc/passwd",
        "https://evil.example/x.py",
        "src/evil\x00.py",
        "src/evil\n.py",
        ".",
        "..",
        "src/",
        "src//double.py",
        123,
        None,
    ],
)
def test_bad_finding_paths_fail_closed_as_ambiguous(bad_path: object) -> None:
    with pytest.raises(ValueError):
        canonicalize_finding_path(bad_path)

    parsed = parse_unified_diff(_MULTI_CASE_DIFF)
    envelope = _make_envelope([_make_finding(bad_path, 2)])
    out = attribute_findings(parsed, envelope)
    rec = out["results"][0]
    assert rec["classification"] == CLASSIFICATION_INTRODUCED
    assert rec["reason"] == REASON_AMBIGUOUS_PATH
    assert rec["is_ambiguous"] is True
    assert rec["canonical_path"] is None


def test_invalid_region_and_duplicate_diff_entry_fail_closed() -> None:
    parsed = parse_unified_diff(_MULTI_CASE_DIFF)
    # end_line < start_line (direct API guard)
    env_bad_region = _make_envelope([_make_finding("src/app.py", 10, 5)])
    rec_region = attribute_findings(parsed, env_bad_region)["results"][0]
    assert rec_region["classification"] == CLASSIFICATION_INTRODUCED
    assert rec_region["reason"] == REASON_AMBIGUOUS_INVALID_REGION
    assert rec_region["is_ambiguous"] is True

    # Duplicate post-side entries for same path
    dup_diff = {
        "files": [
            {
                "hunks": [],
                "is_binary": False,
                "new_path": "src/dup.py",
                "old_path": "src/dup.py",
                "similarity_index": None,
                "status": "modified",
            },
            {
                "hunks": [],
                "is_binary": False,
                "new_path": "src/dup.py",
                "old_path": "src/old_dup.py",
                "similarity_index": 90,
                "status": "renamed",
            },
        ]
    }
    rec_dup = attribute_findings(
        dup_diff, _make_envelope([_make_finding("src/dup.py", 1)])
    )["results"][0]
    assert rec_dup["classification"] == CLASSIFICATION_INTRODUCED
    assert rec_dup["reason"] == REASON_AMBIGUOUS_DUPLICATE_FILE_ENTRY
    assert rec_dup["is_ambiguous"] is True


def test_reviewdog_filter_modes_comparison_corpus() -> None:
    """Compare added vs diff_context vs file modes against reviewdog semantics.

    Hunk spans post-side lines 1..6; only lines 2..4 are '+' lines.
    Line 1 is diff context; line 9 is outside all hunks on a modified file;
    src/pure_new.py is a 100% pure rename; src/pure_del.py has a pure deletion hunk;
    src/untouched.py is outside the diff.
    """
    parsed = parse_unified_diff(_MULTI_CASE_DIFF)
    corpus = _make_envelope(
        [
            _make_finding("src/app.py", 2, idx=1, rule_id="R-ADDED"),
            _make_finding("src/app.py", 1, idx=2, rule_id="R-CONTEXT"),
            _make_finding("src/app.py", 9, idx=3, rule_id="R-UNCHANGED"),
            _make_finding("src/pure_new.py", 1, idx=4, rule_id="R-PURE-RENAME"),
            _make_finding("src/pure_del.py", 4, idx=5, rule_id="R-PURE-DEL"),
            _make_finding("src/untouched.py", 1, idx=6, rule_id="R-OUTSIDE"),
        ]
    )

    by_rule = {
        mode: {
            r["rule_id"]: (r["classification"], r["reason"])
            for r in attribute_findings(parsed, corpus, mode=mode)["results"]
        }
        for mode in ("added", "diff_context", "file")
    }

    assert by_rule["added"] == {
        "R-ADDED": (CLASSIFICATION_INTRODUCED, REASON_ADDED_LINE_OVERLAP),
        "R-CONTEXT": (CLASSIFICATION_PRE_EXISTING, REASON_MODIFIED_FILE_UNCHANGED_LINE),
        "R-UNCHANGED": (
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
        ),
        "R-PURE-RENAME": (CLASSIFICATION_PRE_EXISTING, REASON_RENAMED_UNCHANGED_LINE),
        "R-PURE-DEL": (
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
        ),
        "R-OUTSIDE": (CLASSIFICATION_OUTSIDE_DIFF, REASON_FILE_NOT_IN_DIFF),
    }
    assert by_rule["diff_context"] == {
        "R-ADDED": (CLASSIFICATION_INTRODUCED, REASON_DIFF_CONTEXT_OVERLAP),
        "R-CONTEXT": (CLASSIFICATION_INTRODUCED, REASON_DIFF_CONTEXT_OVERLAP),
        "R-UNCHANGED": (
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
        ),
        "R-PURE-RENAME": (CLASSIFICATION_PRE_EXISTING, REASON_RENAMED_UNCHANGED_LINE),
        "R-PURE-DEL": (
            CLASSIFICATION_PRE_EXISTING,
            REASON_MODIFIED_FILE_UNCHANGED_LINE,
        ),
        "R-OUTSIDE": (CLASSIFICATION_OUTSIDE_DIFF, REASON_FILE_NOT_IN_DIFF),
    }
    assert by_rule["file"] == {
        "R-ADDED": (CLASSIFICATION_INTRODUCED, REASON_FILE_IN_DIFF),
        "R-CONTEXT": (CLASSIFICATION_INTRODUCED, REASON_FILE_IN_DIFF),
        "R-UNCHANGED": (CLASSIFICATION_INTRODUCED, REASON_FILE_IN_DIFF),
        "R-PURE-RENAME": (CLASSIFICATION_INTRODUCED, REASON_FILE_IN_DIFF),
        "R-PURE-DEL": (CLASSIFICATION_INTRODUCED, REASON_FILE_IN_DIFF),
        "R-OUTSIDE": (CLASSIFICATION_OUTSIDE_DIFF, REASON_FILE_NOT_IN_DIFF),
    }


def test_invalid_mode_raises_attribution_error() -> None:
    parsed = parse_unified_diff("")
    with pytest.raises(AttributionError, match="Unsupported attribution mode"):
        attribute_findings(parsed, _make_envelope([]), mode="nofilter")


def test_order_invariance_and_cli_byte_identical_output(tmp_path: Path) -> None:
    diff_path = FIXTURES / "sample_changes.diff"
    env_path = FIXTURES / "sample_envelope.json"
    out_a = tmp_path / "attr_a.json"
    out_b = tmp_path / "attr_b.json"

    rc_a = main(
        [
            "attribute",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--out",
            str(out_a),
        ]
    )
    rc_b = main(
        [
            "attribute",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--out",
            str(out_b),
        ]
    )
    assert rc_a == EXIT_OK
    assert rc_b == EXIT_OK
    bytes_a = out_a.read_bytes()
    bytes_b = out_b.read_bytes()
    assert bytes_a == bytes_b
    assert b"\r\n" not in bytes_a
    assert bytes_a.endswith(b"\n")

    # Reverse findings order in envelope -> output bytes must stay identical.
    env_data = json.loads(env_path.read_text(encoding="utf-8"))
    env_data["findings"] = list(reversed(env_data["findings"]))
    rev_env = tmp_path / "rev_envelope.json"
    rev_env.write_text(json.dumps(env_data), encoding="utf-8")
    out_rev = tmp_path / "attr_rev.json"
    assert (
        main(
            [
                "attribute",
                "--diff",
                str(diff_path),
                "--envelope",
                str(rev_env),
                "--out",
                str(out_rev),
            ]
        )
        == EXIT_OK
    )
    assert out_rev.read_bytes() == bytes_a

    # Stdout / stdin subprocess check
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "attribute",
            "--diff",
            "-",
            "--envelope",
            str(env_path),
        ],
        input=diff_path.read_bytes(),
        capture_output=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK
    assert b"\r\n" not in proc.stdout
    assert proc.stdout == bytes_a

    parsed_out = json.loads(bytes_a.decode("utf-8"))
    assert parsed_out["summary"] == {
        "ambiguous": 0,
        "introduced": 1,
        "outside-diff": 1,
        "pre-existing": 0,
        "total": 2,
    }


def test_cli_attribute_error_exit_codes(tmp_path: Path) -> None:
    diff_path = FIXTURES / "sample_changes.diff"
    env_path = FIXTURES / "sample_envelope.json"
    missing = tmp_path / "missing.diff"

    assert (
        main(["attribute", "--diff", str(missing), "--envelope", str(env_path)])
        == EXIT_USAGE_ERROR
    )
    assert main(["attribute", "--diff", "-", "--envelope", "-"]) == EXIT_USAGE_ERROR

    bad_env = tmp_path / "bad.json"
    bad_env.write_text('{"envelope_version": "0"}', encoding="utf-8")
    assert (
        main(["attribute", "--diff", str(diff_path), "--envelope", str(bad_env)])
        == EXIT_INPUT_ERROR
    )


def test_cli_stdin_utf8_under_cp1252_locale(tmp_path: Path) -> None:
    """Regression: stdin must decode UTF-8 bytes even under PYTHONIOENCODING=cp1252."""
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
    envelope = _make_envelope([_make_finding("src/café.py", 2)])
    diff_bytes = diff_text.encode("utf-8")
    env_bytes = json.dumps(envelope, ensure_ascii=False).encode("utf-8")

    diff_file = tmp_path / "cafe.diff"
    env_file = tmp_path / "cafe_env.json"
    diff_file.write_bytes(diff_bytes)
    env_file.write_bytes(env_bytes)

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc_diff = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "attribute",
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
    assert proc_diff.returncode == EXIT_OK, proc_diff.stderr.decode("utf-8", "replace")
    out_diff = json.loads(proc_diff.stdout.decode("utf-8"))
    assert out_diff["results"][0]["classification"] == CLASSIFICATION_INTRODUCED
    assert out_diff["results"][0]["reason"] == REASON_ADDED_LINE_OVERLAP
    assert out_diff["results"][0]["canonical_path"] == "src/café.py"

    proc_env = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "attribute",
            "--diff",
            str(diff_file),
            "--envelope",
            "-",
        ],
        input=env_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_env.returncode == EXIT_OK, proc_env.stderr.decode("utf-8", "replace")
    assert proc_env.stdout == proc_diff.stdout


def test_total_sort_key_handles_identical_finding_id_and_location() -> None:
    """Regression: reversing two findings sharing finding_id/location stays byte-identical."""
    parsed = parse_unified_diff(_MULTI_CASE_DIFF)
    f_low = _make_finding("src/app.py", 2, idx=1, rule_id="DUP-001", severity="low")
    f_high = _make_finding("src/app.py", 2, idx=1, rule_id="DUP-001", severity="high")
    assert f_low["finding_id"] == f_high["finding_id"]

    out_a = attribute_findings(parsed, _make_envelope([f_low, f_high]))
    out_b = attribute_findings(parsed, _make_envelope([f_high, f_low]))
    assert json.dumps(out_a, sort_keys=True) == json.dumps(out_b, sort_keys=True)
    assert [r["severity"] for r in out_a["results"]] == ["high", "low"]
