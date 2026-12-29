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
import stat
import unicodedata
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from diff_gate.envelope import EnvelopeError, strict_json_loads

POLICY_SCHEMA_FILENAME = "policy-v1.schema.json"
SUPPORTED_POLICY_MAJOR = 1
SUPPORTED_POLICY_MINOR = 0
SUPPORTED_POLICY_PATCH = 0
SUPPORTED_POLICY_VERSION = (
    f"{SUPPORTED_POLICY_MAJOR}.{SUPPORTED_POLICY_MINOR}.{SUPPORTED_POLICY_PATCH}"
)

VALID_ACTIONS: tuple[str, ...] = ("block", "warn", "ignore")
MAX_POLICY_BYTES = 1_048_576  # 1 MiB

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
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


def _is_reparse_point_or_symlink(path: Path, st: os.stat_result) -> bool:
    """Return True if ``st``/``path`` indicates a symlink, NTFS junction, or reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):
        return True
    return False


def _expand_prefixes(base: Path, tail: tuple[str, ...]) -> list[Path]:
    """Return every progressive path prefix from the root of ``base`` through ``tail``."""
    base_parts = base.parts
    if not base_parts:
        raise PolicyError(f"Invalid base path: {base!r}")

    current = Path(base_parts[0])
    prefixes: list[Path] = [current]
    for part in base_parts[1:]:
        if part == ".":
            continue
        current = current / part
        prefixes.append(current)
    for part in tail:
        if part == ".":
            continue
        current = current / part
        prefixes.append(current)
    return prefixes


def _assert_safe_policy_path(path_arg: str) -> tuple[Path, os.stat_result]:
    """Verify ``path_arg`` is a regular file with no symlink/junction components."""
    if not path_arg or "\x00" in path_arg:
        raise PolicyError(f"Invalid policy path: {path_arg!r}")

    raw_path = Path(path_arg)
    parts = raw_path.parts
    if not parts:
        raise PolicyError(f"Invalid policy path: {path_arg!r}")

    if raw_path.is_absolute():
        prefixes = _expand_prefixes(Path(parts[0]), parts[1:])
    elif raw_path.drive:
        # Windows drive-relative path (e.g. "C:policy.json" or "C:sub\\..\\p.json"):
        # anchor at that drive's cwd via abspath(drive) without collapsing user ".." segments.
        drive_cwd = Path(os.path.abspath(raw_path.drive))
        prefixes = _expand_prefixes(drive_cwd, parts[1:])
    elif raw_path.root:
        # Windows root-relative path without drive letter (e.g. "\\dir\\policy.json").
        root_anchor = Path(os.path.abspath(raw_path.root)).anchor
        prefixes = _expand_prefixes(Path(root_anchor), parts[1:])
    else:
        # Plain relative path: check every ancestor of cwd as well as user components.
        prefixes = _expand_prefixes(Path.cwd(), parts)

    last_stat: os.stat_result | None = None
    for candidate in prefixes:
        try:
            st = os.lstat(candidate)
        except FileNotFoundError as exc:
            raise PolicyError(f"Policy file not found: {path_arg}") from exc
        except OSError as exc:
            raise PolicyError(
                f"Cannot inspect policy path {path_arg!r}: {exc}"
            ) from exc
        if _is_reparse_point_or_symlink(candidate, st):
            raise PolicyError(
                f"Policy path must not traverse symlink or NTFS junction: {candidate}"
            )
        last_stat = st

    assert last_stat is not None
    if not stat.S_ISREG(last_stat.st_mode):
        raise PolicyError(f"Policy path must be a regular file: {path_arg}")
    if last_stat.st_size > MAX_POLICY_BYTES:
        raise PolicyError(
            f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes: {path_arg}"
        )
    return raw_path, last_stat


def load_policy_file(path_arg: str) -> dict[str, Any]:
    """Safely read, validate, and normalize a policy JSON file from disk."""
    path, lstat_result = _assert_safe_policy_path(path_arg)
    # O_NONBLOCK prevents blocking on FIFOs on POSIX prior to fstat S_ISREG validation.
    # O_NOFOLLOW is unavailable on Windows, where _assert_safe_policy_path plus the
    # post-open (st_dev, st_ino) check below guard against symlink/junction swaps.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PolicyError(f"Failed to open policy file {path_arg!r}: {exc}") from exc

    try:
        with os.fdopen(fd, "rb") as fh:
            fstat_result = os.fstat(fh.fileno())
            if not stat.S_ISREG(fstat_result.st_mode):
                raise PolicyError(f"Policy path must be a regular file: {path_arg}")
            if (
                lstat_result.st_dev != fstat_result.st_dev
                or lstat_result.st_ino != fstat_result.st_ino
            ):
                raise PolicyError(
                    f"Policy file changed during open (possible symlink race): {path_arg}"
                )
            raw_bytes = fh.read(MAX_POLICY_BYTES + 1)
    except PolicyError:
        raise
    except OSError as exc:
        raise PolicyError(f"Failed to read policy file {path_arg!r}: {exc}") from exc

    return load_policy_bytes(raw_bytes)
