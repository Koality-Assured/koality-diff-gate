# Attribution Decision Table

`koality-diff-gate` classifies every finding from a validated Findings Envelope v0 against a parsed unified diff using a single deterministic, fail-closed decision table (`src/diff_gate/attribution.py`).

## Classifications

Every attributed finding carries exactly one `classification` and a machine-checkable `reason`:

| Classification | Meaning |
| --- | --- |
| `introduced` | Finding overlaps changed code under the active mode, or attribution is ambiguous (fail-closed). |
| `pre-existing` | File appears on the post-side of the diff, but the finding's line region does not overlap changed lines under the active mode. |
| `outside-diff` | File is untouched by the diff, deleted in the diff, or referenced only by its pre-rename path. |

`is_ambiguous` is `true` if and only if `reason` begins with `ambiguous_`. Under the project's fail-closed posture, all ambiguous findings are classified as `introduced` so they block rather than silently slipping through. Severity policy (Slice 2) manages noise.

## Filter Modes

The engine mirrors [reviewdog](https://github.com/reviewdog/reviewdog)'s filter-mode taxonomy:

| Mode | Default | Active post-side range |
| --- | --- | --- |
| `added` | Yes | Coalesced `+` lines (`hunk.added_ranges`) only. Context lines never trigger `introduced`. |
| `diff_context` | No | Full post-side hunk span `[new_start, new_start + new_count - 1]` for hunks with `new_count > 0`. |
| `file` | No | Any non-binary file present on the post-side of the diff (`added`, `modified`, `renamed`, `copied`). |

## Path Canonicalization

Before matching against diff headers, `finding.location.path` is validated as a relative POSIX path:

- **Rejected (fail-closed as `ambiguous_path`)**: non-string, empty/whitespace-only, null byte (`\x00`), ASCII control character (`< 0x20` or `0x7F`), backslash (`\`), UNC/double-slash prefix (`//` or `\\`), absolute path (leading `/`), directory path (trailing `/`), empty segment (`a//b`), Windows drive letter (`^[A-Za-z]:`), URI scheme (`^[A-Za-z][A-Za-z0-9+.-]*://`), any `..` segment, or a path that normalizes to `.` / `..`.
- **Normalized**: redundant `.` segments such as `./src/app.py` collapse to `src/app.py`.
- **Preserved**: valid top-level POSIX filenames containing colons (e.g. `foo:bar.py`), spaces, and UTF-8 characters. Leading `a/` or `b/` prefixes are **not** stripped from finding paths.

## Line Region Semantics

- Each finding targets the inclusive post-side interval `[start_line, end_line]`.
- If `end_line` is omitted or `null`, the interval is the single line `[start_line, start_line]`.
- Two inclusive intervals `[a_start, a_end]` and `[b_start, b_end]` overlap iff `a_start <= b_end` and `b_start <= a_end`.
- Missing or invalid `start_line` fails closed as `ambiguous_no_line`.
- Invalid `end_line` (non-integer or `< start_line`) fails closed as `ambiguous_invalid_region`.

## Decision Table (First Match Wins)

Rules evaluate strictly top-down for each finding:

| # | Condition | `classification` | `reason` | `is_ambiguous` | Rationale |
| --- | --- | --- | --- | --- | --- |
| 1 | `location` missing or `location.path` fails canonicalization | `introduced` | `ambiguous_path` | `true` | Untrusted or malformed path cannot be safely excluded. |
| 2 | `location.start_line` missing or not a positive integer (`>= 1`) | `introduced` | `ambiguous_no_line` | `true` | No line coordinate exists to map against hunks. |
| 3 | `location.end_line` present and invalid or `< start_line` | `introduced` | `ambiguous_invalid_region` | `true` | Malformed span cannot be safely excluded. |
| 4 | Canonical path matches no post-side `new_path` and no deleted/renamed `old_path` | `outside-diff` | `file_not_in_diff` | `false` | File is untouched by the change. |
| 5 | Canonical path matches **multiple** post-side `new_path` entries | `introduced` | `ambiguous_duplicate_file_entry` | `true` | Conflicting diff entries make attribution ambiguous. |
| 6 | Canonical path matches a `deleted` entry's `old_path` (not any `new_path`) | `outside-diff` | `deleted_file` | `false` | File was removed; it no longer exists on the post-side. |
| 7 | Canonical path matches a `renamed` entry's `old_path` (not any `new_path`) | `outside-diff` | `renamed_old_path` | `false` | Post-side findings report `new_path`; `old_path` no longer exists. |
| 8 | Matched post-side entry has `is_binary == true` | `introduced` | `ambiguous_binary_file` | `true` | Binary files carry no line hunks to verify unchanged lines. |
| 9 | Mode is `file` (entry is non-binary) | `introduced` | `file_in_diff` | `false` | Opt-in `file` mode flags every finding in a touched file. |
| 10 | Line region overlaps active hunk ranges (`added_ranges` in `added` mode) | `introduced` | `added_line_overlap` | `false` | Finding touches lines added or replaced in the PR. |
| 11 | Line region overlaps active hunk spans (in `diff_context` mode) | `introduced` | `diff_context_overlap` | `false` | Finding falls inside a hunk's post-side span under `diff_context` mode. |
| 12 | Matched post-side entry has `status == "added"` with no overlapping hunk range | `introduced` | `ambiguous_added_file_unmatched_line` | `true` | A brand-new file cannot have pre-existing findings; an unmatched line fails closed. |
| 13 | Matched post-side entry has `status == "renamed"` with no overlap | `pre-existing` | `renamed_unchanged_line` | `false` | Untouched line in a renamed file (including 100% pure renames). |
| 14 | Matched post-side entry has `status == "copied"` with no overlap | `pre-existing` | `copied_unchanged_line` | `false` | Untouched line copied from an existing file (including 100% pure copies). |
| 15 | Matched post-side entry has `status == "modified"` with no overlap | `pre-existing` | `modified_file_unchanged_line` | `false` | Untouched line in a modified file (including lines shifted by earlier hunks). |

> Note on pure deletions: a hunk with `new_count == 0` (e.g. `@@ -5,2 +4,0 @@`) contributes no post-side lines in either `added` or `diff_context` mode.
>
> Note on copied files' `old_path`: if a finding references only the unchanged source file of a `copy` entry (not any `new_path`), Rule 4 classifies it as `outside-diff` (`file_not_in_diff`).
>
> Note on Slice 5 line-mapping options: opt-in `--generated-files exclude` (`outside-diff` / `generated_file`), `--binary-files exclude` (`outside-diff` / `binary_file_excluded`), and `--moved-lines ignore|detect` (`pre-existing` / `moved_unchanged_line` or `introduced` / `moved_line_detected` with `moved_from` provenance) extend this decision table without changing default Slice 1–3 behavior. See [`docs/line-mapping.md`](line-mapping.md).

## Determinism Contract

- Results are sorted totally by `(canonical_path or "", raw_path or "", start_line or 0, end_line or 0, rule_id, finding_id, severity, classification, reason, diff_status or "", matched_ranges)`.
- `matched_ranges` are sorted by `(start, end)`.
- Output is emitted as canonical UTF-8 JSON with `sort_keys=True`, `indent=2`, LF endings, and a trailing newline.
- Repeated runs on identical inputs produce byte-identical output, with no network or LLM calls.
