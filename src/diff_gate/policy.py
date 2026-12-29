"""Versioned severity policy loader and Draft 2020-12 schema validator.

Enforces:
- Strict RFC 8259 JSON (rejects BOM, duplicate keys, ``NaN``/``Infinity``,
  excessive nesting depth, unpaired UTF-16 surrogates, and control characters
  in policy string fields).
- Strict JSON Schema Draft 2020-12 validation against ``policy-v1.schema.json``.
- Strict SemVer 2.0.0 ``policy_version`` check using ``\\A...\\Z`` and ASCII
  ``[0-9]``, verified for compatibility against the engine's supported version.
- Symlink, NTFS junction, and reparse-point rejection on policy paths (Python
  3.11+ compatible), regular-file verification, and bounded read size.
- Canonical compact UTF-8 policy serialization and deterministic SHA-256 digest.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import os
import re
import unicodedata
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from diff_gate.envelope import EnvelopeError, strict_json_loads
from diff_gate.io_safety import assert_safe_regular_file, safe_read_file_bytes

POLICY_SCHEMA_FILENAME = "policy-v1.schema.json"
SUPPORTED_POLICY_MAJOR = 1
SUPPORTED_POLICY_MINOR = 0
SUPPORTED_POLICY_PATCH = 0
SUPPORTED_POLICY_VERSION = (
    f"{SUPPORTED_POLICY_MAJOR}.{SUPPORTED_POLICY_MINOR}.{SUPPORTED_POLICY_PATCH}"
)

VALID_ACTIONS: tuple[str, ...] = ("block", "warn", "ignore")
MAX_POLICY_BYTES = 1_048_576  # 1 MiB

_UTF8_BOM = b"\xef\xbb\xbf"
_SEMVER_RE = re.compile(
    r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z",
    re.ASCII,
)


class PolicyError(ValueError):
    """Raised when a policy file or document is invalid, unsafe, or incompatible."""


def _schema_path() -> Path:
    """Locate the packaged or repository ``policy-v1.schema.json`` file."""
    try:
        pkg_schema = (
            importlib.resources.files("diff_gate") / "schemas" / POLICY_SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = (
        Path(__file__).resolve().parents[2] / "schemas" / POLICY_SCHEMA_FILENAME
    )
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate policy schema {POLICY_SCHEMA_FILENAME}")


def load_policy_schema() -> dict[str, Any]:
    """Load the Draft 2020-12 severity policy v1 JSON Schema."""
    try:
        raw = _schema_path().read_text(encoding="utf-8")
        schema = strict_json_loads(raw)
    except (OSError, UnicodeDecodeError, EnvelopeError) as exc:
        raise PolicyError(f"Failed to load policy schema: {exc}") from exc
    if not isinstance(schema, dict):
        raise PolicyError("Policy schema root must be a JSON object")
    return schema


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict ASCII ``MAJOR.MINOR.PATCH`` semantic version string."""
    if not isinstance(version, str) or _SEMVER_RE.match(version) is None:
        raise PolicyError(
            f"Invalid policy_version {version!r}; expected strict ASCII MAJOR.MINOR.PATCH"
        )
    major_s, minor_s, patch_s = version.split(".")
    if any(len(part) > 18 for part in (major_s, minor_s, patch_s)):
        raise PolicyError(
            f"Invalid policy_version {version!r}; numeric component exceeds 18 digits"
        )
    try:
        return int(major_s), int(minor_s), int(patch_s)
    except ValueError as exc:
        raise PolicyError(
            f"Invalid policy_version {version!r}; could not parse numeric components"
        ) from exc


def check_policy_version_compatible(version: str) -> tuple[int, int, int]:
    """Verify that ``policy_version`` is compatible with this engine.

    Compatibility requires ``major == SUPPORTED_POLICY_MAJOR`` and
    ``minor <= SUPPORTED_POLICY_MINOR``. Higher major or minor versions are
    rejected so unknown policy semantics can never be silently ignored.
    """
    major, minor, patch = parse_semver(version)
    if major != SUPPORTED_POLICY_MAJOR:
        raise PolicyError(
            f"Unsupported policy_version {version!r}: major version {major} "
            f"is incompatible with engine supported version {SUPPORTED_POLICY_VERSION}"
        )
    if minor > SUPPORTED_POLICY_MINOR:
        raise PolicyError(
            f"Unsupported policy_version {version!r}: minor version {minor} "
            f"exceeds engine supported version {SUPPORTED_POLICY_VERSION}"
        )
    return major, minor, patch


def _has_forbidden_chars(value: str) -> bool:
    """Return True if ``value`` contains Unicode ``Cc`` (C0/C1/DEL) or ``Cf`` (BiDi/ZWSP) chars."""
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in value)


def validate_policy(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a policy object against ``policy-v1.schema.json`` and extra invariants."""
    resolved_schema = schema if schema is not None else load_policy_schema()
    validator = Draft202012Validator(resolved_schema)

    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict):
        version = data.get("policy_version")
        if isinstance(version, str):
            try:
                check_policy_version_compatible(version)
            except PolicyError as exc:
                errors.append(f"policy_version: {exc}")

        rule_overrides = data.get("rule_overrides")
        if isinstance(rule_overrides, dict):
            for rule_id, override in rule_overrides.items():
                if not isinstance(rule_id, str):
                    continue
                if not rule_id.strip():
                    errors.append(
                        f"rule_overrides.{rule_id!r}: rule_id must not be blank"
                    )
                elif rule_id != rule_id.strip():
                    errors.append(
                        f"rule_overrides.{rule_id!r}: rule_id must not have leading or trailing whitespace"
                    )
                elif _has_forbidden_chars(rule_id):
                    errors.append(
                        f"rule_overrides.{rule_id!r}: rule_id must not contain control or format characters"
                    )
                if isinstance(override, dict):
                    reason = override.get("reason")
                    if isinstance(reason, str):
                        if not reason.strip():
                            errors.append(
                                f"rule_overrides.{rule_id}.reason: must not be blank"
                            )
                        elif _has_forbidden_chars(reason):
                            errors.append(
                                f"rule_overrides.{rule_id}.reason: must not contain control or format characters"
                            )

    return sorted(errors)


def normalize_policy(data: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical normalized copy of a validated policy object.

    Fills defaults (``fail_closed: True``, ``rule_overrides: {}``) and sorts
    ``rule_overrides`` keys and override fields so equivalent policy files
    yield identical canonical bytes and SHA-256 digests.
    """
    raw_overrides = data.get("rule_overrides")
    overrides: dict[str, dict[str, str]] = {}
    if isinstance(raw_overrides, dict):
        for rule_id in sorted(raw_overrides):
            entry = raw_overrides[rule_id]
            overrides[rule_id] = {key: entry[key] for key in sorted(entry)}

    return {
        "fail_closed": True,
        "fail_on": data["fail_on"],
        "mode": data["mode"],
        "policy_version": data["policy_version"],
        "rule_overrides": overrides,
    }


def canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    """Serialize a validated policy to compact canonical UTF-8 JSON bytes."""
    normalized = normalize_policy(policy)
    compact = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return compact.encode("utf-8")


def compute_policy_file_digest(policy: dict[str, Any]) -> str:
    """Return lowercase SHA-256 hex digest of ``canonical_policy_bytes(policy)``."""
    return hashlib.sha256(canonical_policy_bytes(policy)).hexdigest()


def load_policy_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Decode strict UTF-8 policy bytes (rejecting BOM and oversized input) and validate."""
    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise PolicyError(
            f"Policy input exceeds maximum size of {MAX_POLICY_BYTES} bytes"
        )
    if raw_bytes.startswith(_UTF8_BOM):
        raise PolicyError("Invalid policy JSON: UTF-8 BOM is not allowed")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError(f"Policy input must be valid UTF-8: {exc}") from exc
    return load_policy_text(text)


def load_policy_text(text: str) -> dict[str, Any]:
    """Parse, validate, and normalize a strict RFC 8259 JSON policy string."""
    if not isinstance(text, str):
        raise PolicyError("Policy input must be a string")
    if text.startswith("\ufeff"):
        raise PolicyError("Invalid policy JSON: UTF-8 BOM is not allowed")
    try:
        data = strict_json_loads(text)
    except EnvelopeError as exc:
        raise PolicyError(str(exc)) from exc
    if not isinstance(data, dict):
        raise PolicyError("Policy root must be a JSON object")
    errors = validate_policy(data)
    if errors:
        joined = "; ".join(errors)
        raise PolicyError(f"Policy validation failed: {joined}")
    return normalize_policy(data)


def _assert_safe_policy_path(path_arg: str) -> tuple[Path, os.stat_result]:
    """Verify ``path_arg`` is a regular file with no symlink/junction components."""
    return assert_safe_regular_file(
        path_arg,
        max_bytes=MAX_POLICY_BYTES,
        label="Policy",
        error_cls=PolicyError,
    )


def load_policy_file(path_arg: str) -> dict[str, Any]:
    """Safely read, validate, and normalize a policy JSON file from disk."""
    raw_bytes = safe_read_file_bytes(
        path_arg,
        max_bytes=MAX_POLICY_BYTES,
        label="Policy",
        error_cls=PolicyError,
    )
    return load_policy_bytes(raw_bytes)
