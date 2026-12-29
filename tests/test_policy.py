"""Tests for Slice 2 versioned severity policy loader, schema, hardening, and CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from diff_gate.cli import EXIT_BLOCKING, EXIT_OK, EXIT_USAGE_ERROR, main
from diff_gate.diff_parser import parse_unified_diff
from diff_gate.gate import (
    GATE_REASON_AMBIGUOUS_BLOCKING,
    GATE_REASON_INTRODUCED_BELOW_THRESHOLD,
    GATE_REASON_INTRODUCED_BLOCKING,
    GATE_REASON_OUTSIDE_DIFF,
    GATE_REASON_PRE_EXISTING,
    GATE_REASON_RULE_OVERRIDE_BLOCK,
    GATE_REASON_RULE_OVERRIDE_IGNORE,
    GATE_REASON_RULE_OVERRIDE_WARN,
    VERDICT_FAIL,
    VERDICT_PASS,
    GateError,
    evaluate_gate,
)
from diff_gate.policy import (
    MAX_POLICY_BYTES,
    SUPPORTED_POLICY_VERSION,
    PolicyError,
    canonical_policy_bytes,
    check_policy_version_compatible,
    compute_policy_file_digest,
    load_policy_bytes,
    load_policy_file,
    load_policy_text,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = REPO_ROOT / "policies" / "default-policy.json"
FIXTURES = Path(__file__).parent / "fixtures"


def _make_finding(
    path: str,
    start_line: int = 1,
    end_line: int | None = None,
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


def test_shipped_default_policy_is_valid_and_canonical() -> None:
    raw_bytes = DEFAULT_POLICY.read_bytes()
    assert b"\r\n" not in raw_bytes
    assert raw_bytes.endswith(b"\n")
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")

    policy = load_policy_file(str(DEFAULT_POLICY))
    assert policy == {
        "fail_closed": True,
        "fail_on": "high",
        "mode": "added",
        "policy_version": SUPPORTED_POLICY_VERSION,
        "rule_overrides": {},
    }

    expected_compact = (
        '{"fail_closed":true,"fail_on":"high","mode":"added",'
        '"policy_version":"1.0.0","rule_overrides":{}}'
    ).encode("utf-8")
    assert canonical_policy_bytes(policy) == expected_compact
    assert (
        compute_policy_file_digest(policy)
        == hashlib.sha256(expected_compact).hexdigest()
    )


def test_policy_digest_invariant_to_formatting_key_order_and_defaults() -> None:
    minimal = load_policy_text(
        '{"mode": "added", "fail_on": "high", "policy_version": "1.0.0"}'
    )
    explicit = load_policy_text(
        "{\r\n"
        '  "policy_version": "1.0.0",\r\n'
        '  "fail_closed": true,\r\n'
        '  "fail_on": "high",\r\n'
        '  "mode": "added",\r\n'
        '  "rule_overrides": {}\r\n'
        "}\r\n"
    )
    assert minimal == explicit
    assert canonical_policy_bytes(minimal) == canonical_policy_bytes(explicit)
    assert compute_policy_file_digest(minimal) == compute_policy_file_digest(explicit)


def test_policy_digest_changes_when_overrides_or_version_change() -> None:
    base = load_policy_text(
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added"}'
    )
    patch_bumped = load_policy_text(
        '{"policy_version":"1.0.1","fail_on":"high","mode":"added"}'
    )
    with_override = load_policy_text(
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added",'
        '"rule_overrides":{"SYNTH-HIGH-001":{"action":"warn"}}}'
    )
    assert compute_policy_file_digest(base) != compute_policy_file_digest(patch_bumped)
    assert compute_policy_file_digest(base) != compute_policy_file_digest(with_override)


@pytest.mark.parametrize(
    "version",
    [
        "1.0.0",
        "1.0.1",
        "1.0.42",
    ],
)
def test_compatible_policy_versions_accepted(version: str) -> None:
    check_policy_version_compatible(version)
    policy = load_policy_text(
        json.dumps({"policy_version": version, "fail_on": "high", "mode": "added"})
    )
    assert policy["policy_version"] == version


@pytest.mark.parametrize(
    "bad_version",
    [
        "0.1.0",
        "2.0.0",
        "1.1.0",
        "99.0.0",
        "1.0",
        "v1.0.0",
        "01.0.0",
        "1.0.0-alpha",
        "1.0.0+build.1",
        "1.0.0\n",
        " 1.0.0",
        "1.0.0 ",
        "\u0661.\u0660.\u0660",  # Arabic-Indic digits (must fail ASCII [0-9])
        "1.0." + "9" * 5000,  # Exceeds Python int_max_str_digits (must not exit 4)
        "9" * 25 + ".0.0",
    ],
)
def test_incompatible_or_malformed_policy_versions_rejected(bad_version: str) -> None:
    with pytest.raises(PolicyError):
        check_policy_version_compatible(bad_version)
    with pytest.raises(PolicyError):
        load_policy_text(
            json.dumps(
                {"policy_version": bad_version, "fail_on": "high", "mode": "added"}
            )
        )


@pytest.mark.parametrize(
    "payload",
    [
        # Non-object root
        "[]",
        '"policy"',
        "null",
        # Missing required fields
        '{"policy_version":"1.0.0","fail_on":"high"}',
        '{"policy_version":"1.0.0","mode":"added"}',
        '{"fail_on":"high","mode":"added"}',
        # Unknown top-level property
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","extra":1}',
        # Invalid enums
        '{"policy_version":"1.0.0","fail_on":"blocker","mode":"added"}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"nofilter"}',
        # fail_closed: false disallowed
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","fail_closed":false}',
        # Empty override object
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{}}}',
        # Override with only reason (no severity or action)
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"reason":"note"}}}',
        # Unknown override field
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","extra":true}}}',
        # Invalid override action / severity
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"allow"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"severity":"severe"}}}',
        # Blank rule_id / leading-trailing whitespace / C0-C1-Cf chars in rule_id or reason
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"   ":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{" R1":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1 ":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1\\n":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1\\u0085":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1\\u202e":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1\\u200b":{"action":"warn"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"bad\\u001b[31m"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"bad\\u009b[31m"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"bad\\u202e"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"bad\\u200b"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"   "}}}',
        # Strict RFC 8259 JSON violations
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","mode":"file"}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","x":NaN}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","x":Infinity}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","x":1e999}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","x":-1e999}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added","rule_overrides":{"R1":{"action":"warn","reason":"\\uD800"}}}',
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added",}',
        # Deeply nested JSON
        "{" + '"a":' * 70 + "1" + "}" * 70,
    ],
)
def test_invalid_policy_documents_rejected(payload: str) -> None:
    with pytest.raises(PolicyError):
        load_policy_text(payload)


def test_policy_bytes_rejects_bom_non_utf8_and_oversized() -> None:
    valid = b'{"policy_version":"1.0.0","fail_on":"high","mode":"added"}'
    with pytest.raises(PolicyError, match="BOM"):
        load_policy_bytes(b"\xef\xbb\xbf" + valid)
    with pytest.raises(PolicyError, match="UTF-8"):
        load_policy_bytes(b"\xff\xfe\x00invalid")
    with pytest.raises(PolicyError, match="maximum size"):
        load_policy_bytes(b" " * (MAX_POLICY_BYTES + 1))


def test_policy_file_rejects_directory_null_byte_and_missing(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy_file(str(tmp_path))
    with pytest.raises(PolicyError):
        load_policy_file(str(tmp_path / "missing.json"))
    with pytest.raises(PolicyError):
        load_policy_file(str(tmp_path / "bad\x00name.json"))


def test_policy_file_rejects_ntfs_junction_or_symlink(
    tmp_path: Path, monkeypatch
) -> None:
    real_dir = tmp_path / "real_dir"
    sub_dir = real_dir / "sub"
    sub_dir.mkdir(parents=True)
    real_policy = real_dir / "policy.json"
    real_policy.write_text(
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added"}\n',
        encoding="utf-8",
    )
    sub_policy = sub_dir / "p.json"
    sub_policy.write_text(
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added"}\n',
        encoding="utf-8",
    )

    if os.name == "nt":
        junction = tmp_path / "junc_dir"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        try:
            with pytest.raises(PolicyError, match="junction|symlink"):
                load_policy_file(str(junction / "policy.json"))
            assert (
                main(
                    [
                        "gate",
                        "--diff",
                        str(FIXTURES / "demo_pr.diff"),
                        "--envelope",
                        str(FIXTURES / "demo_envelope.json"),
                        "--policy",
                        str(junction / "policy.json"),
                    ]
                )
                == EXIT_USAGE_ERROR
            )
            # Relative and drive-relative paths from inside a junction ancestor must also be rejected.
            monkeypatch.chdir(junction / "sub")
            with pytest.raises(PolicyError, match="junction|symlink"):
                load_policy_file("p.json")
            drive = Path(junction).drive
            if drive:
                with pytest.raises(PolicyError, match="junction|symlink"):
                    load_policy_file(f"{drive}p.json")
            monkeypatch.undo()
        finally:
            os.rmdir(junction)
    else:
        sym_file = tmp_path / "sym_policy.json"
        sym_file.symlink_to(real_policy)
        with pytest.raises(PolicyError, match="symlink|junction"):
            load_policy_file(str(sym_file))
        sym_dir = tmp_path / "sym_dir"
        sym_dir.symlink_to(real_dir)
        # On POSIX, chdir() resolves symlinks in the kernel; test relative paths
        # that traverse the symlinked directory directly and before a ".." segment.
        monkeypatch.chdir(tmp_path)
        with pytest.raises(PolicyError, match="symlink|junction"):
            load_policy_file("sym_dir/sub/p.json")
        with pytest.raises(PolicyError, match="symlink|junction"):
            load_policy_file("sym_dir/../real_dir/policy.json")
        monkeypatch.undo()


def test_policy_file_rejects_symlinked_file_when_supported(tmp_path: Path) -> None:
    real_policy = tmp_path / "real.json"
    real_policy.write_text(
        '{"policy_version":"1.0.0","fail_on":"high","mode":"added"}\n',
        encoding="utf-8",
    )
    sym_file = tmp_path / "sym.json"
    try:
        sym_file.symlink_to(real_policy)
    except OSError:
        pytest.skip("OS does not permit unprivileged file symlinks")
    with pytest.raises(PolicyError, match="symlink|junction"):
        load_policy_file(str(sym_file))


def test_rule_overrides_severity_and_action_semantics() -> None:
    parsed = parse_unified_diff((FIXTURES / "demo_pr.diff").read_text(encoding="utf-8"))
    env = _make_envelope(
        [
            # Pre-existing critical: must NEVER block even with action="block".
            _make_finding(
                "src/service.py",
                2,
                idx=1,
                rule_id="PRE-RULE",
                severity="critical",
            ),
            # Outside-diff low: must NEVER block even with severity="critical", action="block".
            _make_finding(
                "src/legacy.py",
                10,
                idx=2,
                rule_id="OUT-RULE",
                severity="low",
            ),
            # Introduced medium upgraded to high -> blocks at fail_on="high".
            _make_finding(
                "src/service.py",
                6,
                idx=3,
                rule_id="UPGRADE-RULE",
                severity="medium",
            ),
            # Introduced high downgraded to low -> passes at fail_on="high".
            _make_finding(
                "src/service.py",
                6,
                idx=4,
                rule_id="DOWNGRADE-RULE",
                severity="high",
            ),
            # Introduced low forced to block via action="block" (action > severity).
            _make_finding(
                "src/service.py",
                6,
                idx=5,
                rule_id="FORCE-BLOCK",
                severity="low",
            ),
            # Introduced critical set to warn via action="warn".
            _make_finding(
                "src/service.py",
                6,
                idx=6,
                rule_id="WARN-RULE",
                severity="critical",
            ),
            # Introduced critical ignored via action="ignore" (action > severity).
            _make_finding(
                "src/service.py",
                6,
                idx=7,
                rule_id="IGNORE-RULE",
                severity="critical",
            ),
            # Ambiguous introduced high with no override -> blocks fail-closed.
            _make_finding(
                "src/service.py",
                include_start=False,
                idx=8,
                rule_id="AMBIG-RULE",
                severity="high",
            ),
        ]
    )
    policy = load_policy_text(
        json.dumps(
            {
                "policy_version": "1.0.0",
                "fail_on": "high",
                "mode": "added",
                "rule_overrides": {
                    "PRE-RULE": {"action": "block", "reason": "Test pre-existing"},
                    "OUT-RULE": {"severity": "critical", "action": "block"},
                    "UPGRADE-RULE": {"severity": "high"},
                    "DOWNGRADE-RULE": {"severity": "low"},
                    "FORCE-BLOCK": {"severity": "low", "action": "block"},
                    "WARN-RULE": {"action": "warn", "reason": "Tracked issue"},
                    "IGNORE-RULE": {"severity": "critical", "action": "ignore"},
                },
            }
        )
    )

    report = evaluate_gate(parsed, env, policy=policy)
    assert report["verdict"] == VERDICT_FAIL
    assert report["exit_code"] == EXIT_BLOCKING
    assert report["policy_version"] == "1.0.0"
    assert report["policy_digest"] == compute_policy_file_digest(policy)

    by_rule = {f["rule_id"]: f for f in report["findings"]}

    assert by_rule["PRE-RULE"]["blocking"] is False
    assert by_rule["PRE-RULE"]["gate_reason"] == GATE_REASON_PRE_EXISTING

    assert by_rule["OUT-RULE"]["blocking"] is False
    assert by_rule["OUT-RULE"]["gate_reason"] == GATE_REASON_OUTSIDE_DIFF
    assert by_rule["OUT-RULE"]["effective_severity"] == "critical"
    assert by_rule["OUT-RULE"]["severity"] == "low"

    assert by_rule["UPGRADE-RULE"]["blocking"] is True
    assert by_rule["UPGRADE-RULE"]["gate_reason"] == GATE_REASON_INTRODUCED_BLOCKING
    assert by_rule["UPGRADE-RULE"]["effective_severity"] == "high"
    assert by_rule["UPGRADE-RULE"]["severity"] == "medium"

    assert by_rule["DOWNGRADE-RULE"]["blocking"] is False
    assert (
        by_rule["DOWNGRADE-RULE"]["gate_reason"]
        == GATE_REASON_INTRODUCED_BELOW_THRESHOLD
    )
    assert by_rule["DOWNGRADE-RULE"]["effective_severity"] == "low"
    assert by_rule["DOWNGRADE-RULE"]["severity"] == "high"

    assert by_rule["FORCE-BLOCK"]["blocking"] is True
    assert by_rule["FORCE-BLOCK"]["gate_reason"] == GATE_REASON_RULE_OVERRIDE_BLOCK
    assert by_rule["FORCE-BLOCK"]["effective_severity"] == "low"

    assert by_rule["WARN-RULE"]["blocking"] is False
    assert by_rule["WARN-RULE"]["gate_reason"] == GATE_REASON_RULE_OVERRIDE_WARN
    assert by_rule["WARN-RULE"]["policy_override"] == {
        "action": "warn",
        "reason": "Tracked issue",
    }

    assert by_rule["IGNORE-RULE"]["blocking"] is False
    assert by_rule["IGNORE-RULE"]["gate_reason"] == GATE_REASON_RULE_OVERRIDE_IGNORE
    assert by_rule["IGNORE-RULE"]["effective_severity"] == "critical"

    assert by_rule["AMBIG-RULE"]["blocking"] is True
    assert by_rule["AMBIG-RULE"]["gate_reason"] == GATE_REASON_AMBIGUOUS_BLOCKING
    assert by_rule["AMBIG-RULE"]["policy_override"] is None
    assert by_rule["AMBIG-RULE"]["effective_severity"] == "high"

    assert report["summary"]["blocking"] == 3
    assert report["summary"]["non_blocking"] == 5


def test_evaluate_gate_rejects_invalid_policy_dict() -> None:
    parsed = parse_unified_diff((FIXTURES / "demo_pr.diff").read_text(encoding="utf-8"))
    env = _make_envelope([])
    with pytest.raises(GateError):
        evaluate_gate(
            parsed,
            env,
            policy={"policy_version": "2.0.0", "fail_on": "high", "mode": "added"},
        )
    with pytest.raises(GateError):
        evaluate_gate(
            parsed,
            env,
            policy={
                "policy_version": "1.0." + "9" * 5000,
                "fail_on": "high",
                "mode": "added",
            },
        )


def test_cli_gate_with_policy_override_and_determinism(tmp_path: Path) -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"

    # Default policy blocks on introduced SYNTH-HIGH-001 (exit 1).
    out_default_a = tmp_path / "default_a.json"
    out_default_b = tmp_path / "default_b.json"
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(DEFAULT_POLICY),
                "--out",
                str(out_default_a),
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
                "--policy",
                str(DEFAULT_POLICY),
                "--out",
                str(out_default_b),
            ]
        )
        == EXIT_BLOCKING
    )
    bytes_a = out_default_a.read_bytes()
    assert bytes_a == out_default_b.read_bytes()
    assert b"\r\n" not in bytes_a
    assert bytes_a.endswith(b"\n")
    report_default = json.loads(bytes_a.decode("utf-8"))
    assert report_default["policy_version"] == "1.0.0"
    assert report_default["policy_digest"] == compute_policy_file_digest(
        load_policy_file(str(DEFAULT_POLICY))
    )

    # Policy overriding SYNTH-HIGH-001 to warn makes demo pass (exit 0).
    warn_policy_path = tmp_path / "warn_policy.json"
    warn_policy_path.write_text(
        json.dumps(
            {
                "policy_version": "1.0.0",
                "fail_on": "high",
                "mode": "added",
                "rule_overrides": {
                    "SYNTH-HIGH-001": {
                        "action": "warn",
                        "reason": "Synthetic demo waiver",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out_warn = tmp_path / "warn.json"
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(warn_policy_path),
                "--out",
                str(out_warn),
            ]
        )
        == EXIT_OK
    )
    report_warn = json.loads(out_warn.read_text(encoding="utf-8"))
    assert report_warn["verdict"] == VERDICT_PASS
    assert report_warn["exit_code"] == EXIT_OK
    assert report_warn["policy_digest"] != report_default["policy_digest"]


def test_cli_gate_policy_error_and_conflict_exit_code_2(tmp_path: Path) -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"

    # Combining --policy with --fail-on or --mode -> exit 2
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(DEFAULT_POLICY),
                "--fail-on",
                "high",
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(DEFAULT_POLICY),
                "--mode",
                "added",
            ]
        )
        == EXIT_USAGE_ERROR
    )

    # Multiple stdin sources -> exit 2
    assert (
        main(
            [
                "gate",
                "--diff",
                "-",
                "--envelope",
                str(env_path),
                "--policy",
                "-",
            ]
        )
        == EXIT_USAGE_ERROR
    )

    # Missing policy file -> exit 2
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(tmp_path / "missing.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )

    # Unknown policy_version -> exit 2
    bad_ver = tmp_path / "bad_ver.json"
    bad_ver.write_text(
        '{"policy_version":"9.0.0","fail_on":"high","mode":"added"}',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(bad_ver),
            ]
        )
        == EXIT_USAGE_ERROR
    )

    # Huge SemVer integer -> exit 2 (must never exit 4)
    huge_ver = tmp_path / "huge_ver.json"
    huge_ver.write_text(
        json.dumps(
            {
                "policy_version": "1.0." + "9" * 5000,
                "fail_on": "high",
                "mode": "added",
            }
        ),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(huge_ver),
            ]
        )
        == EXIT_USAGE_ERROR
    )

    # Invalid JSON / BOM -> exit 2
    bom_policy = tmp_path / "bom.json"
    bom_policy.write_bytes(
        b'\xef\xbb\xbf{"policy_version":"1.0.0","fail_on":"high","mode":"added"}'
    )
    assert (
        main(
            [
                "gate",
                "--diff",
                str(diff_path),
                "--envelope",
                str(env_path),
                "--policy",
                str(bom_policy),
            ]
        )
        == EXIT_USAGE_ERROR
    )


def test_cli_gate_policy_stdin_utf8_lf_under_cp1252() -> None:
    diff_path = FIXTURES / "demo_pr.diff"
    env_path = FIXTURES / "demo_envelope.json"
    policy_bytes = json.dumps(
        {
            "policy_version": "1.0.0",
            "fail_on": "high",
            "mode": "added",
            "rule_overrides": {
                "SYNTH-HIGH-001": {
                    "action": "warn",
                    "reason": "Waived for café review",
                }
            },
        },
        ensure_ascii=False,
    ).encode("utf-8")

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "diff_gate.cli",
            "gate",
            "--diff",
            str(diff_path),
            "--envelope",
            str(env_path),
            "--policy",
            "-",
        ],
        input=policy_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr.decode("utf-8", "replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    report = json.loads(proc.stdout.decode("utf-8"))
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["SYNTH-HIGH-001"]["policy_override"]["reason"] == (
        "Waived for café review"
    )
