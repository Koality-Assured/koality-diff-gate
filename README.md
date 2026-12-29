<div align="center">

![Koality Diff Gate Banner](assets/koality-diff-gate-banner.svg)

# Koality Diff Gate

<p align="center">
  <img src="assets/koality-diff-gate-logo.svg" alt="Koality Diff Gate Logo" width="128" height="128" />
</p>

**Deterministic diff-scoped security gate for pull request CI.**

[![CI](https://github.com/Koality-Assured/koality-diff-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-diff-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-diff-gate)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0, 1, 2, 3 & 5 (Foundation, Attribution, Policy, Gate Report & Line Mapping)

This repository implements **Slices 0, 1, 2, 3, and 5** of `koality-diff-gate`:

- **Unified-diff parser** (`src/diff_gate/diff_parser.py`): parses git-formatted (`diff --git`) and standalone (`---` / `+++`) unified diffs, hunk headers (`@@ -a,b +c,d @@`) with exact line-count checks, coalesced `added_ranges` and `removed_ranges`, add/delete via `/dev/null`, rename and copy detection (`rename from`/`rename to`, `copy from`/`copy to`, `similarity index`, rejecting duplicate rename/copy headers), binary file markers (cross-checked against `diff --git` and rename/copy headers, handling filenames containing `" and "`), C-quoted paths, and strict path traversal rejection (null bytes, control characters, `..`, UNC/network paths, absolute paths, Windows drive letters, URI schemes matching `scheme://`). Top-level POSIX filenames containing colons (e.g. `foo:bar.py`) are supported.
- **Envelope v0 reader** (`src/diff_gate/envelope.py`): vendors the frozen `findings-envelope-v0.schema.json` (see [schemas/PROVENANCE.md](schemas/PROVENANCE.md)), parses JSON strictly per RFC 8259 (rejects `NaN`, `Infinity`, `-Infinity`, duplicate object keys, unpaired UTF-16 surrogates, nesting deeper than `MAX_JSON_DEPTH = 64`, and catches `RecursionError`), validates against JSON Schema Draft 2020-12 with strict end-of-string matching (no trailing `\n`/`\r`), RFC 3339 UTC calendar checks, and `end_line >= start_line` when both are present.
- **Hunk attribution engine** (`src/diff_gate/attribution.py`): maps each finding's post-side line region (`start_line`..`end_line`) onto parsed diff hunks using `added` (default, mirroring reviewdog's `added` filter semantics), `diff_context`, or `file` mode. Classifies every finding as `introduced`, `pre-existing`, or `outside-diff` with a deterministic machine-checkable `reason` code. Fails closed: ambiguous findings (missing line, unsafe path, invalid region, binary file, duplicate diff entry, unmatched line in an added file) classify as `introduced` with `reason` prefixed `ambiguous_`. See [docs/attribution.md](docs/attribution.md) for the full decision table.
- **Versioned severity policy loader** (`src/diff_gate/policy.py`): validates JSON policy files against Draft 2020-12 [`schemas/policy-v1.schema.json`](schemas/policy-v1.schema.json) with strict RFC 8259 JSON parsing (rejects UTF-8 BOM, duplicate keys, `NaN`/`Infinity`, non-finite overflowing floats like `1e999`, unpaired surrogates, nesting depth > 64, leading/trailing whitespace on `rule_id`, and Unicode `Cc`/`Cf` control/format characters in rule IDs/reasons), strict ASCII `\A...\Z` SemVer checking on `policy_version` (`major == 1` and `minor <= 0` against supported policy version `1.0.0`; engine version `0.1.0`), symlink/NTFS junction/reparse-point rejection across all path ancestors (Python 3.11+ compatible), regular-file + 1 MiB size checks, and canonical compact SHA-256 `policy_digest`. Ships pinned example [`policies/default-policy.json`](policies/default-policy.json).
- **Deterministic gate report engine** (`src/diff_gate/gate.py`): evaluates attribution results against either a versioned `--policy <path>` file (blocking threshold, attribution mode, and per-rule `severity`/`action` overrides, where `action` takes precedence over both override `severity` and `fail_on` on introduced findings) or inline `--fail-on critical|high|medium|low|info` (default `high`). Pre-existing and outside-diff findings **never** block (even `critical` or with `action: "block"`); introduced findings (including fail-closed `ambiguous_*`) at or above threshold (or `action: "block"`) **always** block (`verdict: "fail"`, exit code `1`). Emits `gate_report_version: "0"`, `policy_digest` (plus `policy_version`, `effective_severity`, and `policy_override` when `--policy` is supplied), `diff_summary`, `summary`, and totally sorted `findings` annotated with `blocking` and `gate_reason`.
- **`koality-diff-gate` CLI** (`src/diff_gate/cli.py`): `load` echoes parsed diff + validated envelope canonically; `attribute` emits deterministic hunk attribution JSON; `gate` emits the deterministic gate report JSON and returns the full CI exit-code matrix (`0/1/2/3/4`).
- **Line-mapping & moved-code module** (`src/diff_gate/line_mapping.py` + `src/diff_gate/io_safety.py`): handles CRLF/LF/CR endings, tabs vs spaces indentation normalization, UTF-8 BOM (`\ufeff`) stripping on diffs and code lines, configurable non-backtracking POSIX glob generated-file exclusion (`--generated-files exclude`, `--generated-pattern`, `--no-default-generated-patterns`), safe binary-file handling (`--binary-files fail-closed|exclude`), and bounded 1-to-1 moved-code matching (`--moved-lines ignore|flag|detect`, `--moved-similarity-threshold (0.0, 1.0]`). All CLI inputs share single-descriptor safe file reading with symlink/junction checks and byte caps. See [docs/line-mapping.md](docs/line-mapping.md).
- **Offline & deterministic**: pure Python, no LLM calls, no network calls, byte-identical LF UTF-8 output for identical inputs.

GitHub Action packaging and v1.0 release are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-diff-gate.git
cd koality-diff-gate
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Headline demo: blocks on introduced high finding (exit 1); pre-existing critical never blocks
koality-diff-gate gate --diff tests/fixtures/demo_pr.diff --envelope tests/fixtures/demo_envelope.json

# Gate using the pinned versioned severity policy file (mutually exclusive with --fail-on / --mode)
koality-diff-gate gate --diff tests/fixtures/demo_pr.diff --envelope tests/fixtures/demo_envelope.json --policy policies/default-policy.json

# Same demo at --fail-on critical: passes (exit 0) even with a pre-existing critical finding
koality-diff-gate gate --diff tests/fixtures/demo_pr.diff --envelope tests/fixtures/demo_envelope.json --fail-on critical

# Load a unified diff and an envelope v0 JSON, echoing canonical JSON to stdout
koality-diff-gate load --diff tests/fixtures/sample_changes.diff --envelope tests/fixtures/sample_envelope.json

# Attribute findings onto diff hunks (default mode: added)
koality-diff-gate attribute --diff tests/fixtures/sample_changes.diff --envelope tests/fixtures/sample_envelope.json

# Write attribution or gate report to a file (or pass --mode diff_context / --mode file)
koality-diff-gate gate --diff changes.diff --envelope findings.json --fail-on medium --out gate-report.json
koality-diff-gate attribute --diff changes.diff --envelope findings.json --out attributed.json

# Write canonical load JSON to a file
koality-diff-gate load --diff changes.diff --envelope findings.json --out loaded.json

# Read diff or envelope from stdin (not both at once)
cat changes.diff | koality-diff-gate gate --diff - --envelope findings.json

# Show version
koality-diff-gate --version
```

`python -m diff_gate.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Pass / success (no blocking findings) |
| `1` | Fail (`gate` only: at least one blocking introduced finding at or above `--fail-on`) |
| `2` | Config / CLI usage error (bad CLI args, invalid `--fail-on`/`--mode`, invalid/incompatible/unsafe `--policy`, combining `--policy` with `--fail-on`/`--mode`, multiple inputs set to `-`; missing file for legacy `load`/`attribute`) |
| `3` | Input error (malformed diff syntax, hunk mismatch, traversal/unsafe path, non-RFC-8259 JSON, excessive nesting, schema violation, `end_line < start_line`, non-UTF-8; missing file for `gate`) |
| `4` | Internal unexpected error |

## Vendored Envelope v0 Contract

This repository consumes — and does not redefine — the frozen Koality Findings Envelope v0 schema from `Koality-Assured/koality-findings-normalizer@fb3e585`. The vendored copy lives at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) with SHA-256 provenance recorded in [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md).

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Unified-diff parser, vendored envelope v0 reader/validator, `koality-diff-gate load` CLI, golden & adversarial tests | **Implemented** |
| Slice 1 | Hunk attribution (`introduced` / `pre-existing` / `outside-diff`) with documented [decision table](docs/attribution.md) and `attribute` CLI | **Implemented** |
| Slice 2 | Versioned severity policy config (`policy_version`, schema validation, per-rule overrides) | **Implemented** |
| Slice 3 | Gate report JSON (`gate_report_version: "0"`, `policy_digest`, `diff_summary`) + `gate` CLI command with exit codes `0/1/2/3/4` | **Implemented** |
| Slice 4 | GitHub Action (`action.yml`) + published container image | Planned |
| Slice 5 | Multi-language line-mapping edge cases, moved-code policy (`ignore\|flag\|detect`), generated/binary handling, shared safe I/O ([docs/line-mapping.md](docs/line-mapping.md)) | **Implemented** |
| Slice 6 | Determinism audit, CI reproducibility check, and `v1.0.0` release | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
