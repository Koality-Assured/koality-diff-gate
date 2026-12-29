# Multi-Language Line Mapping & Moved-Code Policy (Slice 5)

`src/diff_gate/line_mapping.py` handles multi-language line-mapping edge cases deterministically with zero network calls, zero LLM calls, and bounded compute/memory complexity.

All Slice 5 options default to backwards-compatible, fail-closed values matching Slices 0–3:

| Flag / Argument | Values | Default | Behavior |
| --- | --- | --- | --- |
| `--moved-lines` | `ignore`, `flag`, `detect` | `flag` | `flag`: disable moved-code matching (relocated lines classify as `introduced` / `added_line_overlap`). `detect`: match moved lines and attach `moved_from` provenance while still classifying as `introduced` (`moved_line_detected`). `ignore`: classify fully relocated-unchanged regions as `pre-existing` (`moved_unchanged_line`, non-blocking) with `moved_from` provenance. |
| `--moved-similarity-threshold` | Finite ASCII float in `[0.80, 1.0]` | `1.0` | `1.0` requires exact normalized line equality. Values in `[0.80, 1.0)` enable bounded linear-time character trigram Sørensen–Dice matching guarded by security-token preservation. Values `< 0.80` are rejected (exit `2`). |
| `--generated-files` | `flag`, `exclude` | `flag` | `flag`: attribute generated paths normally. `exclude`: classify matching paths as `outside-diff` (`generated_file`, non-blocking). |
| `--generated-pattern` | POSIX glob (repeatable) | Built-in defaults | Adds custom case-sensitive POSIX glob patterns (`*`, `**`, `?`). Validated strictly (no `\x00`, `Cc`/`Cf`/`Cs`/`Zl`/`Zp`, backslashes, leading `/`, trailing `/`, empty segments, `.` / `..`, Windows drive prefix, URI scheme, or whitespace edges). |
| `--no-default-generated-patterns` | Flag | `false` | Replace the built-in generated-file patterns with only `--generated-pattern` values. |
| `--binary-files` | `fail-closed`, `exclude` | `fail-closed` | `fail-closed`: classify binary files as `introduced` (`ambiguous_binary_file`). `exclude`: classify as `outside-diff` (`binary_file_excluded`, non-blocking). Binary entries are always excluded from line decoding and moved-code matching. |

## Normalization Rules

- **Line endings**: `parse_unified_diff()` normalizes CRLF (`\r\n`), LF (`\n`), and bare CR (`\r`) transport endings to LF. `normalize_code_line()` also strips trailing `\r`/`\n` characters.
- **UTF-8 BOM (`\ufeff`)**: `parse_unified_diff()` strips a single leading BOM at the start of a diff file. `normalize_code_line()` strips a single leading BOM on line content so a BOM added/removed on line 1 does not break moved-code matching. (Strict policy JSON files still reject BOMs.)
- **Tabs & indentation**: `normalize_code_line()` trims leading and trailing ASCII spaces and tabs (`" \t"`), allowing relocated code re-indented between tabs and spaces (e.g., Go/TypeScript/Python) to match cleanly while preserving internal characters and non-printable control characters.
- **Ineligible anchor lines**: blank lines and punctuation-only lines (e.g., `{`, `}`, `);`, `],`, `---`) containing no alphanumeric or `_` characters are excluded from moved-code matching so formatting braces never suppress newly introduced code.

## Moved-Code Matching & Deterministic Caps

Matching pairs removed lines from non-binary, non-excluded files against added lines with strict **1-to-1 consumption** (deleting one occurrence and adding two matches only the first; the duplicate remains `introduced`):

1. **Pass 1 — Exact normalized match**: hash-indexed in `O(|R| + |A|)`.
2. **Pass 2 — Bounded fuzzy similarity** (only when `threshold < 1.0`): multiset character trigram Sørensen–Dice similarity (`O(L)` per pair; exact mathematical upper-bound length pruning before scoring).
   - **Security-token preservation guard**: fuzzy matches are rejected whenever critical logical/comparison/numeric-mode/policy tokens differ (`===`/`!==`/`==`/`!=`/`<=`/`>=`/`&&`/`||`/`<`/`>`/`!`, octal/hex/decimal literals like `0o600` vs `0o777`, `True`/`False`/`true`/`false`/`None`/`null`/`nil`/`not`/`and`/`or`/`allow`/`deny`/etc.). Thus `verify=True` -> `verify=False`, `==` -> `!=`, `if not ok` -> `if ok`, and `shell=False` -> `shell=True` are never suppressed as moved code.

Hard deterministic caps fail closed (`exact_truncated: true` prevents `moved_unchanged_line` suppression entirely under `ignore`; `fuzzy_truncated: true` prevents fuzzy match suppression while allowing exact matches when `exact_truncated` is `false`):

| Constant | Value | Purpose |
| --- | --- | --- |
| `MIN_SIMILARITY_THRESHOLD` | `0.80` | Minimum permitted `--moved-similarity-threshold` floor. |
| `MAX_TOTAL_EXACT_LINES` | `50,000` | Caps indexed removed/added lines (traversed canonically by `(path, line)`) and region-span expansion. |
| `MAX_MOVED_CANDIDATE_LINES` | `500` | Caps unmatched removed/added candidate pool per side for fuzzy matching. |
| `MAX_FUZZY_LINE_LENGTH` | `512` | Lines longer than 512 chars use exact matching only. |
| `MAX_FUZZY_COMPARISONS` | `25,000` | Caps total pairwise fuzzy similarity evaluations per diff. |
| `MAX_DIFF_PATH_LENGTH` | `4,096` | Caps diff file path length in `validate_diff_path` and glob matching. |
| `MAX_GLOB_DP_STEPS` | `50,000` | Bounds per-path DP steps in `match_glob_path` (fails closed as non-match). |
| `MAX_PATTERN_LENGTH` | `256` | Caps each generated-file glob pattern length. |
| `MAX_GENERATED_PATTERNS` | `128` | Caps total configured generated-file patterns. |

Multi-line finding regions fail closed: a finding is classified as moved **only** when every overlapping added line inside `[start_line, end_line]` matched a removed line.

## Rename-Only Diffs

Pure rename diffs (`similarity index 100%`, zero hunks) classify unchanged lines on `new_path` as `pre-existing` (`renamed_unchanged_line`) and references to `old_path` as `outside-diff` (`renamed_old_path`) under `added` and `diff_context` modes. In `gate` mode, pure renames pass with exit code `0`.

## Built-In Generated-File Patterns

`DEFAULT_GENERATED_PATTERNS` uses a case-sensitive, non-backtracking, step-bounded DP POSIX glob matcher (zero regex compilation, zero ReDoS). Results are memoized per canonical path inside `attribute_findings` and moved-line extraction.

- `**/*.pb.go`, `**/*.pb.gw.go`, `**/*.gen.go`
- `**/*_pb2.py`, `**/*_pb2_grpc.py`
- `**/*.g.dart`, `**/*.generated.*`
- `**/*.min.js`, `**/*.min.css`, `**/*.d.ts`
- `**/package-lock.json`, `**/yarn.lock`, `**/pnpm-lock.yaml`, `**/poetry.lock`, `**/Cargo.lock`, `**/go.sum`
- `**/__generated__/**`, `**/dist/**`, `**/build/**` (broad folder convention matching files *inside* those directories at any depth; a trailing `/**` requires at least one segment, so a bare root file named `build` or `dist` does **not** match).

## Policy Digest Interaction

Slice 5 CLI flags layer on top of `--policy` (unlike `--fail-on` and `--mode`, which are mutually exclusive with `--policy`). When all Slice 5 options are at their defaults, `policy_digest` matches the Slice 2/3 preimage verbatim. Whenever any Slice 5 option is non-default, a canonical `line_mapping` object is folded into the SHA-256 digest preimage so runs with different line-mapping policies never share a digest.

## Input & Output Safety

All CLI file reads (`--diff`, `--envelope`, `--policy`) and file writes (`--out`) share `src/diff_gate/io_safety.py`: forbidden-char rejection (`\x00`, `Cc`, `Cf`, `Cs`, `Zl`, `Zp`) before stripping, Win32 device prefix (`\\.\`, `\\?\`, `//./`, `//?/`) and trailing slash/space/dot rejection, NTFS Alternate Data Stream (`:`) rejection on Windows, symlink/NTFS junction ancestor checks across **both** `os.path.normpath`-collapsed and raw prefixes, single-descriptor `os.open` with `O_BINARY`/`O_NOFOLLOW`/`O_NONBLOCK`, `fstat` regular-file + `(st_dev, st_ino)` swap checks, and bounded byte caps (`16 MiB` diff/envelope, `1 MiB` policy).
