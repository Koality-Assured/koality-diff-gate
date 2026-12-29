"""CLI entrypoint for ``koality-diff-gate``.

Exit codes:
  0 — pass / success (no blocking findings)
  1 — fail (``gate`` only: one or more blocking introduced findings)
  2 — config / CLI usage error (bad CLI args, invalid flag/policy value, conflicting flags/stdin)
  3 — input error (malformed or invalid diff/envelope, non-UTF-8; missing file for ``gate``)
  4 — internal unexpected error
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from diff_gate import __version__
from diff_gate.attribution import (
    DEFAULT_MODE,
    VALID_MODES,
    AttributionError,
    attribute_findings,
)
from diff_gate.diff_parser import DiffParseError, parse_unified_diff
from diff_gate.envelope import EnvelopeError, canonical_json_dumps, load_envelope_text
from diff_gate.gate import (
    DEFAULT_FAIL_ON,
    EXIT_FAIL,
    EXIT_PASS,
    VALID_SEVERITIES,
    GateError,
    evaluate_gate,
)
from diff_gate.policy import (
    MAX_POLICY_BYTES,
    PolicyError,
    load_policy_bytes,
    load_policy_file,
)

EXIT_OK = EXIT_PASS
EXIT_BLOCKING = EXIT_FAIL
EXIT_USAGE_ERROR = 2
EXIT_INPUT_ERROR = 3
EXIT_INTERNAL_ERROR = 4


def _read_input(path_arg: str) -> str:
    """Read UTF-8 text from a file path or stdin (``-``)."""
    if path_arg == "-":
        if hasattr(sys.stdin, "buffer"):
            return sys.stdin.buffer.read().decode("utf-8")
        return sys.stdin.read()
    path = Path(path_arg)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path_arg}")
    return path.read_text(encoding="utf-8")


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic LF UTF-8 text to a file path or stdout."""
    encoded = content.encode("utf-8")
    if path_arg is None or path_arg == "-":
        if hasattr(sys.stdout, "buffer"):
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()
        else:
            sys.stdout.write(content)
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as fh:
        fh.write(encoded)


def _load_diff_and_envelope(
    diff_path: str,
    envelope_path: str,
    *,
    missing_file_exit: int = EXIT_USAGE_ERROR,
) -> tuple[dict[str, object], dict[str, object]] | int:
    """Read, parse, and validate diff and envelope inputs, returning an exit code on error."""
    if diff_path == "-" and envelope_path == "-":
        print(
            "error: cannot read both --diff and --envelope from stdin ('-')",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    try:
        diff_text = _read_input(diff_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return missing_file_exit
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: failed to read diff input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        envelope_text = _read_input(envelope_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return missing_file_exit
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: failed to read envelope input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        parsed_diff = parse_unified_diff(diff_text)
    except DiffParseError as exc:
        print(f"error: invalid diff: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        validated_envelope = load_envelope_text(envelope_text)
    except EnvelopeError as exc:
        print(f"error: invalid envelope: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    return parsed_diff, validated_envelope


def _emit_json(out_path: str | None, payload: object) -> int:
    """Serialize ``payload`` canonically and write raw UTF-8 LF bytes."""
    try:
        serialized = canonical_json_dumps(payload)
    except (ValueError, UnicodeEncodeError) as exc:
        print(f"error: failed to serialize canonical JSON: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        _write_output(out_path, serialized)
    except UnicodeEncodeError as exc:
        print(f"error: failed to encode output as UTF-8: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_OK


def _cmd_load(args: argparse.Namespace) -> int:
    """Load one unified diff and one envelope v0 JSON and echo both canonically."""
    loaded = _load_diff_and_envelope(args.diff_path, args.envelope_path)
    if isinstance(loaded, int):
        return loaded
    parsed_diff, validated_envelope = loaded
    return _emit_json(
        args.out_path,
        {
            "diff": parsed_diff,
            "envelope": validated_envelope,
        },
    )


def _cmd_attribute(args: argparse.Namespace) -> int:
    """Attribute findings in an envelope v0 JSON against a unified diff."""
    loaded = _load_diff_and_envelope(args.diff_path, args.envelope_path)
    if isinstance(loaded, int):
        return loaded
    parsed_diff, validated_envelope = loaded
    try:
        attributed = attribute_findings(
            parsed_diff,
            validated_envelope,
            mode=args.mode,
        )
    except AttributionError as exc:
        print(f"error: attribution failed: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    return _emit_json(args.out_path, attributed)


def _cmd_gate(args: argparse.Namespace) -> int:
    """Evaluate a unified diff and envelope v0 JSON into a deterministic gate report."""
    stdin_sources = sum(
        1 for p in (args.diff_path, args.envelope_path, args.policy_path) if p == "-"
    )
    if stdin_sources > 1:
        print(
            "error: cannot read more than one of --diff, --envelope, --policy from stdin ('-')",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    loaded_policy = None
    if args.policy_path is not None:
        if args.fail_on is not None or args.mode is not None:
            print(
                "error: --policy cannot be combined with --fail-on or --mode",
                file=sys.stderr,
            )
            return EXIT_USAGE_ERROR
        try:
            if args.policy_path == "-":
                if hasattr(sys.stdin, "buffer"):
                    raw_policy = sys.stdin.buffer.read(MAX_POLICY_BYTES + 1)
                else:
                    raw_policy = sys.stdin.read(MAX_POLICY_BYTES + 1).encode("utf-8")
                loaded_policy = load_policy_bytes(raw_policy)
            else:
                loaded_policy = load_policy_file(args.policy_path)
        except (PolicyError, OSError, UnicodeDecodeError) as exc:
            print(f"error: invalid policy: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR
        fail_on = loaded_policy["fail_on"]
        mode = loaded_policy["mode"]
    else:
        fail_on = args.fail_on if args.fail_on is not None else DEFAULT_FAIL_ON
        mode = args.mode if args.mode is not None else DEFAULT_MODE

    loaded = _load_diff_and_envelope(
        args.diff_path,
        args.envelope_path,
        missing_file_exit=EXIT_INPUT_ERROR,
    )
    if isinstance(loaded, int):
        return loaded
    parsed_diff, validated_envelope = loaded
    try:
        report = evaluate_gate(
            parsed_diff,
            validated_envelope,
            fail_on=fail_on,
            mode=mode,
            policy=loaded_policy,
        )
    except GateError as exc:
        print(f"error: gate configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    emit_rc = _emit_json(args.out_path, report)
    if emit_rc != EXIT_OK:
        return emit_rc
    return int(report["exit_code"])


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="koality-diff-gate",
        description="Deterministic diff-scoped security gate for pull request CI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    load_parser = subparsers.add_parser(
        "load",
        help="Load one unified diff and one envelope v0 JSON and echo both canonically.",
    )
    load_parser.add_argument(
        "--diff",
        dest="diff_path",
        required=True,
        help="Path to unified diff file ('-' for stdin).",
    )
    load_parser.add_argument(
        "--envelope",
        dest="envelope_path",
        required=True,
        help="Path to findings envelope v0 JSON file ('-' for stdin).",
    )
    load_parser.add_argument(
        "--out",
        dest="out_path",
        default=None,
        help="Output path for canonical JSON (defaults to stdout; '-' for stdout).",
    )
    load_parser.set_defaults(handler=_cmd_load)

    attr_parser = subparsers.add_parser(
        "attribute",
        help="Attribute envelope v0 findings onto unified diff hunks deterministically.",
    )
    attr_parser.add_argument(
        "--diff",
        dest="diff_path",
        required=True,
        help="Path to unified diff file ('-' for stdin).",
    )
    attr_parser.add_argument(
        "--envelope",
        dest="envelope_path",
        required=True,
        help="Path to findings envelope v0 JSON file ('-' for stdin).",
    )
    attr_parser.add_argument(
        "--out",
        dest="out_path",
        default=None,
        help="Output path for canonical JSON (defaults to stdout; '-' for stdout).",
    )
    attr_parser.add_argument(
        "--mode",
        dest="mode",
        choices=VALID_MODES,
        default=DEFAULT_MODE,
        help=f"Attribution filter mode (default: {DEFAULT_MODE}).",
    )
    attr_parser.set_defaults(handler=_cmd_attribute)

    gate_parser = subparsers.add_parser(
        "gate",
        help="Evaluate diff and envelope v0 findings into a blocking/non-blocking gate report.",
    )
    gate_parser.add_argument(
        "--diff",
        dest="diff_path",
        required=True,
        help="Path to unified diff file ('-' for stdin).",
    )
    gate_parser.add_argument(
        "--envelope",
        dest="envelope_path",
        required=True,
        help="Path to findings envelope v0 JSON file ('-' for stdin).",
    )
    gate_parser.add_argument(
        "--policy",
        dest="policy_path",
        default=None,
        help="Path to versioned JSON severity policy file ('-' for stdin; mutually exclusive with --fail-on and --mode).",
    )
    gate_parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=VALID_SEVERITIES,
        default=None,
        help=f"Minimum introduced severity that blocks the gate (default: {DEFAULT_FAIL_ON} when --policy is omitted).",
    )
    gate_parser.add_argument(
        "--mode",
        dest="mode",
        choices=VALID_MODES,
        default=None,
        help=f"Attribution filter mode (default: {DEFAULT_MODE} when --policy is omitted).",
    )
    gate_parser.add_argument(
        "--out",
        dest="out_path",
        default=None,
        help="Output path for canonical JSON report (defaults to stdout; '-' for stdout).",
    )
    gate_parser.set_defaults(handler=_cmd_gate)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher with top-level internal-error safety net."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except Exception as exc:  # noqa: BLE001 — top-level safety net returns exit 4
        print(f"error: internal error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    sys.exit(main())
