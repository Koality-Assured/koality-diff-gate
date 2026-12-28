"""Strict findings envelope v0 reader and Draft 2020-12 schema validator.

Vendors the frozen canonical schema from
``Koality-Assured/koality-findings-normalizer@fb3e585``
(``schemas/findings-envelope-v0.schema.json``).
"""

from __future__ import annotations

import importlib.resources
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
MAX_JSON_DEPTH = 64


class EnvelopeError(ValueError):
    """Raised when an envelope document is malformed JSON or violates v0 schema."""


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a dict while rejecting duplicate keys in JSON objects."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key not allowed: {key!r}")
        obj[key] = value
    return obj


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON with nesting deeper than ``max_depth`` before parsing."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise EnvelopeError(
                    f"Invalid strict RFC 8259 JSON: nesting depth exceeds {max_depth}"
                )
        elif ch in "}]" and depth > 0:
            depth -= 1


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects ``NaN``, ``Infinity``, ``-Infinity``, duplicate object keys,
    excessive nesting depth, and catches ``RecursionError`` as ``EnvelopeError``.
    """
    if not isinstance(text, str):
        raise EnvelopeError("Envelope input must be a string")
    _check_json_depth(text)
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise EnvelopeError(f"Invalid strict RFC 8259 JSON: {exc}") from exc


def canonical_json_dumps(obj: Any) -> str:
    """Serialize an object to canonical deterministic JSON.

    Uses sorted keys, 2-space indent, LF line endings, trailing newline, and
    disallows non-standard JSON constants (``NaN``/``Infinity``).
    """
    return (
        json.dumps(
            obj,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def _schema_path() -> Path:
    """Locate the vendored ``findings-envelope-v0.schema.json`` file."""
    try:
        pkg_schema = (
            importlib.resources.files("diff_gate") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate vendored schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _validate_rfc3339_utc(value: str) -> None:
    """Validate that a string is a valid calendar RFC 3339 UTC timestamp."""
    raw = value.strip()
    if not raw or not raw.endswith("Z"):
        raise ValueError(f"Invalid RFC 3339 UTC timestamp: {value!r}")
    parsed = datetime.fromisoformat(raw[:-1] + "+00:00")
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError(f"Timestamp must be UTC: {value!r}")


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker that checks RFC 3339 date-time without extra deps."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        _validate_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against v0 schema and semantic invariants.

    Checks JSON Schema Draft 2020-12 rules plus ``end_line >= start_line``
    when both fields are present on a finding's ``location``.
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )

    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
            location = finding.get("location")
            if not isinstance(location, dict):
                continue
            start_line = location.get("start_line")
            end_line = location.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                errors.append(
                    f"findings.{idx}.location: end_line ({end_line}) must be >= start_line ({start_line})"
                )

    return sorted(errors)


def load_envelope_text(text: str) -> dict[str, Any]:
    """Parse and validate a findings envelope v0 JSON string.

    Raises ``EnvelopeError`` on malformed JSON, excessive nesting, schema
    violation, or invalid line ranges.
    """
    data = strict_json_loads(text)
    errors = validate_envelope(data)
    if errors:
        joined = "; ".join(errors)
        raise EnvelopeError(f"Envelope v0 validation failed: {joined}")
    if not isinstance(data, dict):
        raise EnvelopeError("Envelope root must be a JSON object")
    return data
