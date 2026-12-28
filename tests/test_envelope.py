"""Tests for strict RFC 8259 envelope v0 reader and schema validator."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from diff_gate.envelope import (
    EnvelopeError,
    canonical_json_dumps,
    load_envelope_text,
    strict_json_loads,
    validate_envelope,
)

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SCHEMA_SHA256 = (
    "06b62c70bb63a4c2877073fce19e4976b72968a887fb858f2fc40f6d3d217f1e"
)


def _load_sample() -> dict:
    return json.loads((FIXTURES / "sample_envelope.json").read_text(encoding="utf-8"))


def test_vendored_schema_matches_pinned_sha256() -> None:
    schema_bytes = (
        REPO_ROOT / "schemas" / "findings-envelope-v0.schema.json"
    ).read_bytes()
    assert hashlib.sha256(schema_bytes).hexdigest() == EXPECTED_SCHEMA_SHA256


def test_load_valid_sample_envelope_with_ext_field() -> None:
    raw = (FIXTURES / "sample_envelope.json").read_text(encoding="utf-8")
    env = load_envelope_text(raw)
    assert env["envelope_version"] == "0"
    assert env["ext_synth_meta"] == {"fixture": True}
    assert len(env["findings"]) == 2


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_strict_json_rejects_non_rfc8259_constants(token: str) -> None:
    with pytest.raises(EnvelopeError, match="Non-standard JSON constant"):
        strict_json_loads(f'{{"value": {token}}}')


def test_strict_json_rejects_duplicate_keys() -> None:
    with pytest.raises(EnvelopeError, match="Duplicate JSON object key"):
        strict_json_loads('{"a": 1, "a": 2}')


def test_strict_json_rejects_deep_nesting() -> None:
    deep = "[" * 2000 + "]" * 2000
    with pytest.raises(EnvelopeError, match="nesting depth exceeds"):
        strict_json_loads(deep)


def test_strict_json_ignores_brackets_inside_strings() -> None:
    payload = '{"text": "' + "[" * 200 + '", "escaped": "\\"["}'
    parsed = strict_json_loads(payload)
    assert len(parsed["text"]) == 200


def test_strict_json_catches_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_args, **_kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(json, "loads", _boom)
    with pytest.raises(EnvelopeError, match="Invalid strict RFC 8259 JSON"):
        strict_json_loads("{}")


def test_validate_rejects_end_line_less_than_start_line() -> None:
    data = _load_sample()
    data["findings"][0]["location"]["start_line"] = 10
    data["findings"][0]["location"]["end_line"] = 5
    errors = validate_envelope(data)
    assert any("end_line (5) must be >= start_line (10)" in err for err in errors)


def test_validate_allows_end_line_equal_to_start_line() -> None:
    data = _load_sample()
    data["findings"][0]["location"]["start_line"] = 10
    data["findings"][0]["location"]["end_line"] = 10
    assert validate_envelope(data) == []


def test_validate_rejects_unknown_property_without_ext_prefix() -> None:
    data = _load_sample()
    data["unexpected"] = True
    errors = validate_envelope(data)
    assert errors
    assert any("unexpected" in err for err in errors)


def test_validate_rejects_invalid_calendar_date_time() -> None:
    data = _load_sample()
    data["findings"][0]["timestamps"]["ingested_at"] = "2026-02-30T00:00:00Z"
    errors = validate_envelope(data)
    assert errors


def test_validate_rejects_wrong_envelope_version() -> None:
    data = copy.deepcopy(_load_sample())
    data["envelope_version"] = "1"
    errors = validate_envelope(data)
    assert errors


def test_canonical_json_dumps_uses_lf_and_sorted_keys() -> None:
    rendered = canonical_json_dumps({"b": 1, "a": 2})
    assert rendered == '{\n  "a": 2,\n  "b": 1\n}\n'
    assert "\r" not in rendered
