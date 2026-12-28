"""CLI integration tests, determinism checks, and golden-file verification."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from diff_gate import __version__
from diff_gate.cli import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE_ERROR, main

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"


def test_cli_load_matches_golden_and_is_byte_identical(tmp_path: Path) -> None:
    diff_path = FIXTURES / "sample_changes.diff"
    env_path = FIXTURES / "sample_envelope.json"
    out_a = tmp_path / "run_a.json"
    out_b = tmp_path / "run_b.json"

    rc_a = main(
        [
            "load",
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
            "load",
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

    golden_bytes = (GOLDEN / "sample_load.json").read_bytes()
    assert bytes_a == golden_bytes


def test_cli_load_stdout_and_stdin() -> None:
    diff_bytes = (FIXTURES / "sample_changes.diff").read_bytes()
    env_path = FIXTURES / "sample_envelope.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "load",
            "--diff",
            "-",
            "--envelope",
            str(env_path),
        ],
        input=diff_bytes,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK
    assert b"\r\n" not in proc.stdout
    assert proc.stdout == (GOLDEN / "sample_load.json").read_bytes()


def test_cli_version_flag(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    assert __version__ in captured.out


def test_cli_exit_code_2_for_usage_errors(tmp_path: Path) -> None:
    env_path = FIXTURES / "sample_envelope.json"
    missing = tmp_path / "does_not_exist.diff"

    assert (
        main(["load", "--diff", str(missing), "--envelope", str(env_path)])
        == EXIT_USAGE_ERROR
    )
    assert main(["load", "--diff", "-", "--envelope", "-"]) == EXIT_USAGE_ERROR


def test_cli_exit_code_3_for_adversarial_inputs(tmp_path: Path) -> None:
    valid_diff = FIXTURES / "sample_changes.diff"
    valid_env = FIXTURES / "sample_envelope.json"

    # NaN in envelope
    nan_env = tmp_path / "nan.json"
    nan_env.write_text('{"envelope_version": "0", "x": NaN}', encoding="utf-8")
    assert (
        main(["load", "--diff", str(valid_diff), "--envelope", str(nan_env)])
        == EXIT_INPUT_ERROR
    )

    # Deeply nested JSON (RecursionError)
    deep_env = tmp_path / "deep.json"
    deep_env.write_text("{" + '"a":' * 1500 + "1" + "}" * 1500, encoding="utf-8")
    assert (
        main(["load", "--diff", str(valid_diff), "--envelope", str(deep_env)])
        == EXIT_INPUT_ERROR
    )

    # Schema violation
    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text('{"envelope_version": "0"}', encoding="utf-8")
    assert (
        main(["load", "--diff", str(valid_diff), "--envelope", str(bad_schema)])
        == EXIT_INPUT_ERROR
    )

    # Path traversal in diff
    traversal_diff = tmp_path / "traversal.diff"
    traversal_diff.write_text(
        "diff --git a/../secret.py b/../secret.py\n"
        "--- a/../secret.py\n"
        "+++ b/../secret.py\n"
        "@@ -1 +1 @@\n-a\n+b\n",
        encoding="utf-8",
    )
    assert (
        main(["load", "--diff", str(traversal_diff), "--envelope", str(valid_env)])
        == EXIT_INPUT_ERROR
    )

    # Unpaired UTF-16 surrogate in envelope
    surrogate_env = tmp_path / "surrogate.json"
    surrogate_env.write_text(
        '{"envelope_version": "0", "x": "\\uD800"}', encoding="utf-8"
    )
    assert (
        main(["load", "--diff", str(valid_diff), "--envelope", str(surrogate_env)])
        == EXIT_INPUT_ERROR
    )


def test_cli_exit_code_3_on_unicode_encode_error(tmp_path: Path, monkeypatch) -> None:
    valid_diff = FIXTURES / "sample_changes.diff"
    valid_env = FIXTURES / "sample_envelope.json"
    out_path = tmp_path / "out.json"

    def _boom(_path: str | None, _content: str) -> None:
        raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")

    monkeypatch.setattr("diff_gate.cli._write_output", _boom)
    assert (
        main(
            [
                "load",
                "--diff",
                str(valid_diff),
                "--envelope",
                str(valid_env),
                "--out",
                str(out_path),
            ]
        )
        == EXIT_INPUT_ERROR
    )
