"""CLI entrypoint for ``koality-diff-gate``.

Exit codes:
  0 — success
  2 — config / usage error (bad CLI args, missing file, conflicting stdin flags)
  3 — malformed or invalid input (bad diff, traversal path, invalid JSON/envelope)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from diff_gate import __version__
from diff_gate.diff_parser import DiffParseError, parse_unified_diff
from diff_gate.envelope import EnvelopeError, canonical_json_dumps, load_envelope_text

EXIT_OK = 0
EXIT_USAGE_ERROR = 2
EXIT_INPUT_ERROR = 3


def _read_input(path_arg: str) -> str:
    """Read UTF-8 text from a file path or stdin (``-``)."""
    if path_arg == "-":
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


def _cmd_load(args: argparse.Namespace) -> int:
    """Load one unified diff and one envelope v0 JSON and echo both canonically."""
    if args.diff_path == "-" and args.envelope_path == "-":
        print(
            "error: cannot read both --diff and --envelope from stdin ('-')",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    try:
        diff_text = _read_input(args.diff_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: failed to read diff input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        envelope_text = _read_input(args.envelope_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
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

    payload = {
        "diff": parsed_diff,
        "envelope": validated_envelope,
    }
    try:
        serialized = canonical_json_dumps(payload)
    except (ValueError, UnicodeEncodeError) as exc:
        print(f"error: failed to serialize canonical JSON: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        _write_output(args.out_path, serialized)
    except UnicodeEncodeError as exc:
        print(f"error: failed to encode output as UTF-8: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_OK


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
