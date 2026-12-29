"""Tests for the unified-diff parser and strict path validator."""

from __future__ import annotations

from pathlib import Path

import pytest

from diff_gate.diff_parser import (
    DiffParseError,
    parse_unified_diff,
    validate_diff_path,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_sample_changes_covers_all_file_statuses() -> None:
    diff_text = (FIXTURES / "sample_changes.diff").read_text(encoding="utf-8")
    parsed = parse_unified_diff(diff_text)

    by_status = {f["status"]: f for f in parsed["files"]}
    assert set(by_status.keys()) == {
        "added",
        "modified",
        "deleted",
        "renamed",
        "copied",
    }

    # Binary added file
    binary_files = [f for f in parsed["files"] if f["is_binary"]]
    assert len(binary_files) == 1
    assert binary_files[0]["status"] == "added"
    assert binary_files[0]["old_path"] is None
    assert binary_files[0]["new_path"] == "assets/icon.bin"
    assert binary_files[0]["hunks"] == []

    # Multi-hunk modified file
    mod = by_status["modified"]
    assert mod["old_path"] == "src/app.py"
    assert mod["new_path"] == "src/app.py"
    assert len(mod["hunks"]) == 2
    assert mod["hunks"][0]["added_ranges"] == [{"end": 3, "start": 2}]
    assert mod["hunks"][0]["removed_ranges"] == [{"end": 2, "start": 2}]
    assert mod["hunks"][1]["added_ranges"] == [{"end": 13, "start": 13}]
    assert mod["hunks"][1]["removed_ranges"] == []

    # Deleted file
    deleted = by_status["deleted"]
    assert deleted["old_path"] == "src/deprecated.py"
    assert deleted["new_path"] is None
    assert deleted["hunks"][0]["removed_ranges"] == [{"end": 2, "start": 1}]
    assert deleted["hunks"][0]["added_ranges"] == []

    # Added text file
    added_text = [
        f for f in parsed["files"] if f["status"] == "added" and not f["is_binary"]
    ][0]
    assert added_text["old_path"] is None
    assert added_text["new_path"] == "src/new_helper.py"
    assert added_text["hunks"][0]["added_ranges"] == [{"end": 3, "start": 1}]

    # Renamed file with similarity index and hunk
    renamed = by_status["renamed"]
    assert renamed["old_path"] == "src/old_name.py"
    assert renamed["new_path"] == "src/renamed_name.py"
    assert renamed["similarity_index"] == 95
    assert renamed["hunks"][0]["added_ranges"] == [{"end": 1, "start": 1}]
    assert renamed["hunks"][0]["removed_ranges"] == [{"end": 1, "start": 1}]

    # Pure copy with similarity index and no hunks
    copied = by_status["copied"]
    assert copied["old_path"] == "src/template.py"
    assert copied["new_path"] == "src/copied_template.py"
    assert copied["similarity_index"] == 100
    assert copied["hunks"] == []


def test_parse_empty_diff() -> None:
    assert parse_unified_diff("") == {"files": []}
    assert parse_unified_diff("   \n\n") == {"files": []}


def test_parse_pure_rename_and_crlf() -> None:
    diff_text = (
        "diff --git a/old.py b/new.py\r\n"
        "similarity index 100%\r\n"
        "rename from old.py\r\n"
        "rename to new.py\r\n"
    )
    parsed = parse_unified_diff(diff_text)
    assert parsed == {
        "files": [
            {
                "hunks": [],
                "is_binary": False,
                "new_path": "new.py",
                "old_path": "old.py",
                "similarity_index": 100,
                "status": "renamed",
            }
        ]
    }


def test_parse_standalone_unified_diff_with_timestamps_and_no_newline() -> None:
    diff_text = (
        "--- a/src/example.py\t2026-12-28 10:00:00Z\n"
        "+++ b/src/example.py\t2026-12-28 10:01:00Z\n"
        "@@ -1 +1,2 @@\n"
        "-old\n"
        "\\ No newline at end of file\n"
        "+new\n"
        "+extra\n"
        "\\ No newline at end of file\n"
    )
    parsed = parse_unified_diff(diff_text)
    assert len(parsed["files"]) == 1
    hunk = parsed["files"][0]["hunks"][0]
    assert hunk["old_start"] == 1
    assert hunk["old_count"] == 1
    assert hunk["new_start"] == 1
    assert hunk["new_count"] == 2
    assert hunk["removed_ranges"] == [{"end": 1, "start": 1}]
    assert hunk["added_ranges"] == [{"end": 2, "start": 1}]


def test_parse_c_quoted_paths() -> None:
    diff_text = (
        'diff --git "a/dir with spaces/file \\"one\\".py" '
        '"b/dir with spaces/file \\"one\\".py"\n'
        '--- "a/dir with spaces/file \\"one\\".py"\n'
        '+++ "b/dir with spaces/file \\"one\\".py"\n'
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    parsed = parse_unified_diff(diff_text)
    assert parsed["files"][0]["new_path"] == 'dir with spaces/file "one".py'


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "../secret.py",
        "src/../../etc/passwd",
        r"src\..\..\etc\passwd",
        "/etc/passwd",
        r"\\server\share\file.py",
        "//server/share/file.py",
        r"C:\Windows\System32\cmd.exe",
        "C:/Windows/System32/cmd.exe",
        "file:///etc/passwd",
        "src/evil\x00.py",
        "src/evil\n.py",
        ".",
        "..",
        "src/",
        "src//double.py",
    ],
)
def test_validate_diff_path_rejects_traversal_and_unsafe_paths(bad_path: str) -> None:
    with pytest.raises(DiffParseError):
        validate_diff_path(bad_path)


def test_parse_rejects_traversal_in_diff_headers() -> None:
    bad_diff = (
        "diff --git a/../escape.py b/../escape.py\n"
        "--- a/../escape.py\n"
        "+++ b/../escape.py\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    with pytest.raises(DiffParseError, match="traversal"):
        parse_unified_diff(bad_diff)


def test_parse_rejects_null_byte_in_quoted_rename() -> None:
    bad_diff = (
        "diff --git a/ok.py b/bad.py\n"
        "similarity index 100%\n"
        "rename from ok.py\n"
        'rename to "bad\\000.py"\n'
    )
    with pytest.raises(DiffParseError, match="null byte"):
        parse_unified_diff(bad_diff)


def test_parse_rejects_hunk_count_mismatch() -> None:
    bad_diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,3 +1,3 @@\n line1\n"
    )
    with pytest.raises(DiffParseError, match="mismatch"):
        parse_unified_diff(bad_diff)


def test_parse_rejects_both_dev_null() -> None:
    bad_diff = "diff --git a/a.py b/a.py\n--- /dev/null\n+++ /dev/null\n"
    with pytest.raises(DiffParseError, match="/dev/null"):
        parse_unified_diff(bad_diff)


def test_parse_rejects_orphan_hunk() -> None:
    with pytest.raises(DiffParseError, match="before any file header"):
        parse_unified_diff("@@ -1 +1 @@\n-a\n+b\n")


def test_parse_rejects_rename_header_mismatch() -> None:
    bad_diff = (
        "diff --git a/old.py b/new.py\n"
        "rename from old.py\n"
        "rename to new.py\n"
        "--- a/other.py\n"
        "+++ b/new.py\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    with pytest.raises(DiffParseError, match="disagree"):
        parse_unified_diff(bad_diff)


def test_parse_allows_removal_of_triple_dash_inside_hunk() -> None:
    diff_text = (
        "diff --git a/doc.md b/doc.md\n"
        "--- a/doc.md\n"
        "+++ b/doc.md\n"
        "@@ -1,2 +1,2 @@\n"
        "----\n"
        "++++\n"
        " title\n"
    )
    parsed = parse_unified_diff(diff_text)
    assert len(parsed["files"]) == 1
    hunk = parsed["files"][0]["hunks"][0]
    assert hunk["removed_ranges"] == [{"end": 1, "start": 1}]
    assert hunk["added_ranges"] == [{"end": 1, "start": 1}]


@pytest.mark.parametrize(
    "header,expected_old,expected_new",
    [
        (
            'diff --git a/old.py "b/caf\\303\\251.py"\n',
            "old.py",
            "café.py",
        ),
        (
            'diff --git a/old.py "b/dir b/new.py"\n',
            "old.py",
            "dir b/new.py",
        ),
    ],
)
def test_parse_mixed_unquoted_old_and_quoted_new_header(
    header: str, expected_old: str, expected_new: str
) -> None:
    diff_text = (
        f"{header}"
        "similarity index 100%\n"
        f"rename from {expected_old}\n"
        f"rename to {expected_new}\n"
    )
    parsed = parse_unified_diff(diff_text)
    assert parsed["files"][0]["old_path"] == expected_old
    assert parsed["files"][0]["new_path"] == expected_new
    assert parsed["files"][0]["status"] == "renamed"


def test_parse_rejects_ambiguous_multi_b_slash_header() -> None:
    bad_diff = (
        "diff --git a/foo b/bar b/baz\n--- a/foo\n+++ b/baz\n@@ -1 +1 @@\n-a\n+b\n"
    )
    with pytest.raises(DiffParseError, match="Ambiguous"):
        parse_unified_diff(bad_diff)


def test_parse_empty_new_and_deleted_file_modes() -> None:
    diff_text = (
        "diff --git a/empty_new.txt b/empty_new.txt\n"
        "new file mode 100644\n"
        "index 0000000..e69de29\n"
        "diff --git a/empty_old.txt b/empty_old.txt\n"
        "deleted file mode 100644\n"
        "index e69de29..0000000\n"
    )
    parsed = parse_unified_diff(diff_text)
    by_status = {f["status"]: f for f in parsed["files"]}
    assert by_status["added"]["old_path"] is None
    assert by_status["added"]["new_path"] == "empty_new.txt"
    assert by_status["deleted"]["old_path"] == "empty_old.txt"
    assert by_status["deleted"]["new_path"] is None


def test_parse_rejects_conflicting_new_and_deleted_file_modes() -> None:
    bad_diff = (
        "diff --git a/x.py b/x.py\nnew file mode 100644\ndeleted file mode 100644\n"
    )
    with pytest.raises(DiffParseError, match="both"):
        parse_unified_diff(bad_diff)


def test_parse_rejects_git_header_disagreeing_with_unified_headers() -> None:
    bad_diff = (
        "diff --git a/expected.py b/expected.py\n"
        "--- a/other.py\n"
        "+++ b/expected.py\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    with pytest.raises(DiffParseError, match="disagrees"):
        parse_unified_diff(bad_diff)


def test_parse_binary_files_with_and_in_filename() -> None:
    diff_text = (
        "diff --git a/assets/cats and dogs.bin b/assets/cats and dogs.bin\n"
        "index 1111111..2222222 100644\n"
        "Binary files a/assets/cats and dogs.bin and b/assets/cats and dogs.bin differ\n"
        "diff --git a/assets/added and new.bin b/assets/added and new.bin\n"
        "new file mode 100644\n"
        "index 0000000..3333333\n"
        "Binary files /dev/null and b/assets/added and new.bin differ\n"
        "diff --git a/assets/old and gone.bin b/assets/old and gone.bin\n"
        "deleted file mode 100644\n"
        "index 4444444..0000000\n"
        "Binary files a/assets/old and gone.bin and /dev/null differ\n"
    )
    parsed = parse_unified_diff(diff_text)
    by_status = {f["status"]: f for f in parsed["files"]}
    assert by_status["modified"]["old_path"] == "assets/cats and dogs.bin"
    assert by_status["modified"]["new_path"] == "assets/cats and dogs.bin"
    assert by_status["added"]["old_path"] is None
    assert by_status["added"]["new_path"] == "assets/added and new.bin"
    assert by_status["deleted"]["old_path"] == "assets/old and gone.bin"
    assert by_status["deleted"]["new_path"] is None


def test_parse_binary_files_quoted_and_mixed_with_and() -> None:
    diff_text = (
        'diff --git "a/a and b/file.bin" "b/a and b/file.bin"\n'
        "index 1111111..2222222 100644\n"
        'Binary files "a/a and b/file.bin" and "b/a and b/file.bin" differ\n'
        'diff --git a/old.bin "b/new and caf\\303\\251.bin"\n'
        "similarity index 100%\n"
        "rename from old.bin\n"
        "rename to new and café.bin\n"
        'Binary files a/old.bin and "b/new and caf\\303\\251.bin" differ\n'
    )
    parsed = parse_unified_diff(diff_text)
    assert len(parsed["files"]) == 2
    assert parsed["files"][0]["new_path"] == "a and b/file.bin"
    assert parsed["files"][1]["old_path"] == "old.bin"
    assert parsed["files"][1]["new_path"] == "new and café.bin"


def test_parse_binary_files_rejects_header_mismatches() -> None:
    # Mismatch vs diff --git
    with pytest.raises(DiffParseError, match="disagrees"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/other.bin and b/img.bin differ\n"
        )
    # Mismatch vs rename headers
    with pytest.raises(DiffParseError, match="disagree"):
        parse_unified_diff(
            "diff --git a/old.bin b/new.bin\n"
            "rename from old.bin\n"
            "rename to new.bin\n"
            "Binary files a/old.bin and b/spoofed.bin differ\n"
        )
    # Mismatch vs copy headers
    with pytest.raises(DiffParseError, match="disagree"):
        parse_unified_diff(
            "diff --git a/src.bin b/dst.bin\n"
            "copy from src.bin\n"
            "copy to dst.bin\n"
            "Binary files a/wrong.bin and b/dst.bin differ\n"
        )
    # new file mode with non-/dev/null old binary path
    with pytest.raises(DiffParseError, match="new file mode"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "new file mode 100644\n"
            "Binary files a/img.bin and b/img.bin differ\n"
        )
    # deleted file mode with non-/dev/null new binary path
    with pytest.raises(DiffParseError, match="deleted file mode"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "deleted file mode 100644\n"
            "Binary files a/img.bin and b/img.bin differ\n"
        )
    # Duplicate Binary files marker
    with pytest.raises(DiffParseError, match="Duplicate 'Binary files'"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "Binary files a/img.bin and b/img.bin differ\n"
            "Binary files a/img.bin and b/img.bin differ\n"
        )
    # One-sided /dev/null without new file mode
    with pytest.raises(DiffParseError, match="disagrees"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "Binary files /dev/null and b/img.bin differ\n"
        )
    # One-sided /dev/null without deleted file mode
    with pytest.raises(DiffParseError, match="disagrees"):
        parse_unified_diff(
            "diff --git a/img.bin b/img.bin\n"
            "Binary files a/img.bin and /dev/null differ\n"
        )
    # diff --git /dev/null vs non-null Binary files old path
    with pytest.raises(DiffParseError, match="disagrees"):
        parse_unified_diff(
            "diff --git /dev/null b/img.bin\n"
            "Binary files a/img.bin and b/img.bin differ\n"
        )


@pytest.mark.parametrize(
    "bad_diff,match",
    [
        (
            "diff --git a/a.py b/b.py\nrename from wrong.py\nrename to b.py\n",
            "disagree",
        ),
        (
            "diff --git a/a.py b/b.py\nrename from a.py\nrename to wrong.py\n",
            "disagree",
        ),
        (
            "diff --git a/a.py b/b.py\ncopy from wrong.py\ncopy to b.py\n",
            "disagree",
        ),
        (
            "diff --git a/a.py b/b.py\ncopy from a.py\ncopy to wrong.py\n",
            "disagree",
        ),
        (
            "diff --git a/a.py b/b.py\nnew file mode 100644\nrename from a.py\nrename to b.py\n",
            "cannot combine",
        ),
        (
            "diff --git a/a.py b/b.py\ndeleted file mode 100644\nrename from a.py\nrename to b.py\n",
            "cannot combine",
        ),
        (
            "diff --git a/a.py b/b.py\nnew file mode 100644\ncopy from a.py\ncopy to b.py\n",
            "cannot combine",
        ),
        (
            "diff --git a/a.py b/b.py\ndeleted file mode 100644\ncopy from a.py\ncopy to b.py\n",
            "cannot combine",
        ),
        (
            "diff --git a/a.bin b/a.bin\nGIT binary patch\nliteral 0\nBinary files a/a.bin and b/a.bin differ\n",
            "Unexpected 'Binary files' marker inside GIT binary patch",
        ),
    ],
)
def test_parse_rejects_remaining_header_cross_check_gaps(
    bad_diff: str, match: str
) -> None:
    with pytest.raises(DiffParseError, match=match):
        parse_unified_diff(bad_diff)


@pytest.mark.parametrize(
    "header_line",
    [
        "rename from old.py\nrename from old2.py\nrename to new.py\n",
        "rename from old.py\nrename to new.py\nrename to new2.py\n",
        "copy from src.py\ncopy from src2.py\ncopy to dst.py\n",
        "copy from src.py\ncopy to dst.py\ncopy to dst2.py\n",
    ],
)
def test_parse_rejects_duplicate_rename_and_copy_headers(header_line: str) -> None:
    bad_diff = f"diff --git a/old.py b/new.py\n{header_line}"
    with pytest.raises(DiffParseError, match="Duplicate"):
        parse_unified_diff(bad_diff)


@pytest.mark.parametrize(
    "valid_path",
    [
        "foo:bar.py",
        "pkg:module.py",
        "dir/sub:name.txt",
        "foo:bar:baz.py",
    ],
)
def test_validate_diff_path_allows_posix_colons(valid_path: str) -> None:
    assert validate_diff_path(valid_path) == valid_path


@pytest.mark.parametrize(
    "bad_path",
    [
        "C:relative.py",
        "a:b:c.py",
        "D:/abs.py",
        "file:///etc/passwd",
        "https://example.com/script.py",
        "custom+proto://host/path",
    ],
)
def test_validate_diff_path_still_rejects_drives_and_schemes(bad_path: str) -> None:
    with pytest.raises(DiffParseError):
        validate_diff_path(bad_path)
