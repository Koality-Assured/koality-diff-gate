"""Line-mapping, generated-file detection, and bounded moved-code matching.

Handles multi-language line-mapping edge cases deterministically without
network access, LLM calls, or unbounded quadratic / regex backtracking:

- CRLF / LF / CR line-ending normalization
- Tabs and indentation normalization for moved-line matching
- UTF-8 BOM (``\\ufeff``) stripping at diff start and line start
- Configurable generated-file POSIX glob matching (non-backtracking DP matcher)
- Safe binary-file exclusion (binary entries are never decoded or matched)
- Configurable moved-line policy (``ignore`` | ``flag`` | ``detect``) with
  1-to-1 deterministic matching between removed and added lines:
  - Pass 1: exact normalized content match in ``O(|R| + |A|)`` via hash index
  - Pass 2: bounded linear-time character trigram Sørensen-Dice similarity
    (capped at ``MAX_MOVED_CANDIDATE_LINES``, ``MAX_FUZZY_LINE_LENGTH``, and
    ``MAX_FUZZY_COMPARISONS``)
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from typing import Any, Sequence

MOVED_LINES_POLICIES: tuple[str, ...] = ("ignore", "flag", "detect")
DEFAULT_MOVED_LINES = "flag"
DEFAULT_MOVED_SIMILARITY_THRESHOLD = 1.0

GENERATED_FILES_POLICIES: tuple[str, ...] = ("flag", "exclude")
DEFAULT_GENERATED_FILES = "flag"

BINARY_FILES_POLICIES: tuple[str, ...] = ("fail-closed", "exclude")
DEFAULT_BINARY_FILES = "fail-closed"

DEFAULT_GENERATED_PATTERNS: tuple[str, ...] = (
    "**/*.pb.go",
    "**/*.pb.gw.go",
    "**/*.gen.go",
    "**/*_pb2.py",
    "**/*_pb2_grpc.py",
    "**/*.g.dart",
    "**/*.generated.*",
    "**/*.min.js",
    "**/*.min.css",
    "**/*.d.ts",
    "**/package-lock.json",
    "**/yarn.lock",
    "**/pnpm-lock.yaml",
    "**/poetry.lock",
    "**/Cargo.lock",
    "**/go.sum",
    "**/__generated__/**",
    "**/dist/**",
    "**/build/**",
)

MAX_MOVED_CANDIDATE_LINES = 500
MAX_FUZZY_COMPARISONS = 25_000
MAX_FUZZY_LINE_LENGTH = 512
MAX_TOTAL_EXACT_LINES = 50_000
MAX_PATTERN_LENGTH = 256
MAX_GENERATED_PATTERNS = 128

_THRESHOLD_NUMBER_RE = re.compile(
    r"\A[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z",
    re.ASCII,
)


class LineMappingError(ValueError):
    """Raised when line-mapping configuration or patterns are invalid."""


def validate_moved_lines_policy(policy: object) -> str:
    """Validate ``moved_lines`` policy value (``ignore`` | ``flag`` | ``detect``)."""
    if not isinstance(policy, str) or policy not in MOVED_LINES_POLICIES:
        supported = ", ".join(MOVED_LINES_POLICIES)
        raise LineMappingError(
            f"Unsupported moved_lines policy {policy!r}; expected one of: {supported}"
        )
    return policy


def validate_generated_files_policy(policy: object) -> str:
    """Validate ``generated_files`` policy value (``flag`` | ``exclude``)."""
    if not isinstance(policy, str) or policy not in GENERATED_FILES_POLICIES:
        supported = ", ".join(GENERATED_FILES_POLICIES)
        raise LineMappingError(
            f"Unsupported generated_files policy {policy!r}; expected one of: {supported}"
        )
    return policy


def validate_binary_files_policy(policy: object) -> str:
    """Validate ``binary_files`` policy value (``fail-closed`` | ``exclude``)."""
    if not isinstance(policy, str) or policy not in BINARY_FILES_POLICIES:
        supported = ", ".join(BINARY_FILES_POLICIES)
        raise LineMappingError(
            f"Unsupported binary_files policy {policy!r}; expected one of: {supported}"
        )
    return policy


def validate_similarity_threshold(threshold: object) -> float:
    """Validate a finite similarity threshold in ``(0.0, 1.0]`` (rejecting bool)."""
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise LineMappingError(
            f"Invalid moved similarity threshold {threshold!r}; expected a number in (0.0, 1.0]"
        )
    value = float(threshold)
    if not math.isfinite(value) or value <= 0.0 or value > 1.0:
        raise LineMappingError(
            f"Invalid moved similarity threshold {threshold!r}; expected a finite value in (0.0, 1.0]"
        )
    return value


def parse_similarity_threshold_arg(raw: str) -> float:
    """Parse a CLI string into a validated finite threshold in ``(0.0, 1.0]``."""
    if not isinstance(raw, str):
        raise LineMappingError(
            f"Invalid moved similarity threshold {raw!r}; expected a number in (0.0, 1.0]"
        )
    if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in raw):
        raise LineMappingError(
            f"Invalid moved similarity threshold {raw!r}; control characters not allowed"
        )
    if not raw or len(raw) > 32 or _THRESHOLD_NUMBER_RE.match(raw) is None:
        raise LineMappingError(
            f"Invalid moved similarity threshold {raw!r}; expected ASCII decimal in (0.0, 1.0]"
        )
    try:
        value = float(raw)
    except ValueError as exc:
        raise LineMappingError(
            f"Invalid moved similarity threshold {raw!r}: {exc}"
        ) from exc
    return validate_similarity_threshold(value)


def validate_generated_patterns(patterns: Sequence[str]) -> tuple[str, ...]:
    """Validate a sequence of POSIX glob patterns for generated-file detection."""
    if len(patterns) > MAX_GENERATED_PATTERNS:
        raise LineMappingError(
            f"Too many generated-file patterns ({len(patterns)}); maximum is {MAX_GENERATED_PATTERNS}"
        )
    validated: list[str] = []
    for raw in patterns:
        if not isinstance(raw, str):
            raise LineMappingError(f"Generated-file pattern must be a string: {raw!r}")
        if "\x00" in raw or any(unicodedata.category(ch) in ("Cc", "Cf") for ch in raw):
            raise LineMappingError(
                f"Generated-file pattern contains control/format characters: {raw!r}"
            )
        if not raw.strip():
            raise LineMappingError("Generated-file pattern must not be blank")
        if raw != raw.strip():
            raise LineMappingError(
                f"Generated-file pattern must not have leading or trailing whitespace: {raw!r}"
            )
        if len(raw) > MAX_PATTERN_LENGTH:
            raise LineMappingError(
                f"Generated-file pattern exceeds maximum length of {MAX_PATTERN_LENGTH}: {raw!r}"
            )
        if "\\" in raw:
            raise LineMappingError(
                f"Backslash rejected in generated-file pattern: {raw!r}"
            )
        if raw.startswith("/"):
            raise LineMappingError(f"Absolute generated-file pattern rejected: {raw!r}")
        if any(seg == ".." for seg in raw.split("/")):
            raise LineMappingError(
                f"Path traversal ('..') rejected in generated-file pattern: {raw!r}"
            )
        validated.append(raw)
    return tuple(validated)


def _match_segment(pattern: str, segment: str) -> bool:
    """Match a single POSIX path segment against a glob using non-backtracking DP.

    Supports ``*`` (zero or more non-``/`` chars) and ``?`` (exactly one char).
    Runs strictly in ``O(len(pattern) * len(segment))`` with zero regex use.
    """
    n = len(segment)
    # Collapse consecutive '*' to minimize state work.
    if "**" in pattern:
        collapsed: list[str] = []
        for ch in pattern:
            if ch == "*" and collapsed and collapsed[-1] == "*":
                continue
            collapsed.append(ch)
        pattern = "".join(collapsed)

    dp = [False] * (n + 1)
    dp[0] = True
    for p_ch in pattern:
        if p_ch == "*":
            for j in range(1, n + 1):
                dp[j] = dp[j] or dp[j - 1]
        else:
            new_dp = [False] * (n + 1)
            for j in range(1, n + 1):
                if dp[j - 1] and (p_ch == "?" or p_ch == segment[j - 1]):
                    new_dp[j] = True
            dp = new_dp
    return dp[n]


def match_glob_path(pattern: str, path: str) -> bool:
    """Match a canonical relative POSIX ``path`` against a POSIX glob ``pattern``.

    Supports ``**`` matching zero or more directory segments, ``*`` matching
    within a single segment, and ``?`` matching a single non-``/`` character.
    Guaranteed non-backtracking (polynomial worst-case, zero ReDoS).
    """
    if not pattern or not path:
        return False
    p_segs = pattern.split("/")
    t_segs = path.split("/")
    pm = len(p_segs)
    tn = len(t_segs)

    dp = [False] * (tn + 1)
    dp[0] = True
    for i in range(pm):
        p_seg = p_segs[i]
        if p_seg == "**":
            for j in range(1, tn + 1):
                dp[j] = dp[j] or dp[j - 1]
        else:
            new_dp = [False] * (tn + 1)
            for j in range(1, tn + 1):
                if dp[j - 1] and _match_segment(p_seg, t_segs[j - 1]):
                    new_dp[j] = True
            dp = new_dp
    return dp[tn]


def is_generated_path(
    path: str,
    patterns: Sequence[str] = DEFAULT_GENERATED_PATTERNS,
) -> bool:
    """Return True iff canonical POSIX ``path`` matches any configured generated glob."""
    return any(match_glob_path(pat, path) for pat in patterns)


def normalize_code_line(text: str, *, strip_bom: bool = True) -> str:
    """Normalize a single source code line for moved-code comparison.

    Strips a single leading UTF-8 BOM (when ``strip_bom`` is True), trailing
    CR/LF characters, and leading/trailing ASCII spaces and tabs. Internal
    characters and non-printable control characters are preserved.
    """
    if strip_bom and text.startswith("\ufeff"):
        text = text[1:]
    # Remove trailing line endings without stripping arbitrary control chars.
    text = text.rstrip("\r\n")
    return text.strip(" \t")


def is_eligible_moved_line(normalized: str) -> bool:
    """Return True iff ``normalized`` is substantive enough to anchor a moved-code match.

    Excludes blank lines and pure punctuation/brace lines (e.g. ``{``, ``}``,
    ``);``, ``---``) so routine formatting delimiters never suppress new code.
    """
    if not normalized:
        return False
    return any(ch.isalnum() or ch == "_" for ch in normalized)


def _char_ngrams(text: str) -> Counter[str]:
    """Return character trigram multiset (bigrams for len 2, unigrams for len 1)."""
    length = len(text)
    if length >= 3:
        return Counter(text[i : i + 3] for i in range(length - 2))
    if length == 2:
        return Counter([text])
    return Counter(text)


def trigram_dice_similarity(a: str, b: str) -> float:
    """Compute linear-time multiset character trigram Sørensen-Dice similarity.

    Returns a deterministic float in ``[0.0, 1.0]``. Identical non-empty
    strings return ``1.0``; empty strings return ``0.0``.
    """
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    ga = _char_ngrams(a)
    gb = _char_ngrams(b)
    total = sum(ga.values()) + sum(gb.values())
    if total == 0:
        return 0.0
    overlap = sum((ga & gb).values())
    return (2.0 * overlap) / total


def _extract_hunk_lines(
    parsed_diff: dict[str, Any],
    *,
    generated_files: str,
    generated_patterns: tuple[str, ...],
) -> tuple[list[tuple[str, int, str]], list[tuple[str, int, str]], int]:
    """Collect eligible ``(path, line, normalized_text)`` removed and added lines.

    Binary files are always excluded safely. Generated files are excluded from
    moved-code matching when ``generated_files == "exclude"``.
    """
    removed: list[tuple[str, int, str]] = []
    added: list[tuple[str, int, str]] = []
    skipped_exact = 0

    for entry in parsed_diff.get("files", ()):
        if entry.get("is_binary"):
            continue
        old_path = entry.get("old_path")
        new_path = entry.get("new_path")

        skip_old = (
            generated_files == "exclude"
            and old_path is not None
            and is_generated_path(old_path, generated_patterns)
        )
        skip_new = (
            generated_files == "exclude"
            and new_path is not None
            and is_generated_path(new_path, generated_patterns)
        )

        for hunk in entry.get("hunks", ()):
            if old_path is not None and not skip_old:
                for item in hunk.get("removed_lines", ()):
                    norm = normalize_code_line(item["text"])
                    if is_eligible_moved_line(norm):
                        if len(removed) < MAX_TOTAL_EXACT_LINES:
                            removed.append((old_path, int(item["line"]), norm))
                        else:
                            skipped_exact += 1
            if new_path is not None and not skip_new:
                for item in hunk.get("added_lines", ()):
                    norm = normalize_code_line(item["text"])
                    if is_eligible_moved_line(norm):
                        if len(added) < MAX_TOTAL_EXACT_LINES:
                            added.append((new_path, int(item["line"]), norm))
                        else:
                            skipped_exact += 1

    removed.sort(key=lambda t: (t[0], t[1]))
    added.sort(key=lambda t: (t[0], t[1]))
    return removed, added, skipped_exact


def build_line_map(
    parsed_diff: dict[str, Any],
    *,
    moved_lines: str = DEFAULT_MOVED_LINES,
    moved_similarity_threshold: float = DEFAULT_MOVED_SIMILARITY_THRESHOLD,
    generated_files: str = DEFAULT_GENERATED_FILES,
    generated_patterns: Sequence[str] | None = None,
    binary_files: str = DEFAULT_BINARY_FILES,
) -> dict[str, Any]:
    """Build a deterministic line-mapping and moved-code match index for ``parsed_diff``."""
    moved_policy = validate_moved_lines_policy(moved_lines)
    threshold = validate_similarity_threshold(moved_similarity_threshold)
    gen_policy = validate_generated_files_policy(generated_files)
    bin_policy = validate_binary_files_policy(binary_files)
    patterns = (
        DEFAULT_GENERATED_PATTERNS
        if generated_patterns is None
        else validate_generated_patterns(generated_patterns)
    )

    matches: dict[tuple[str, int], dict[str, Any]] = {}
    fuzzy_comparisons = 0
    fuzzy_truncated = False
    exact_matches = 0
    fuzzy_matches = 0
    exact_truncated = False

    if moved_policy in ("ignore", "detect"):
        removed, added, skipped_exact = _extract_hunk_lines(
            parsed_diff,
            generated_files=gen_policy,
            generated_patterns=patterns,
        )
        exact_truncated = skipped_exact > 0

        # Pass 1: exact normalized 1-to-1 match in O(|R| + |A|).
        removed_by_norm: dict[str, list[int]] = {}
        for r_idx, (_, _, norm) in enumerate(removed):
            removed_by_norm.setdefault(norm, []).append(r_idx)
        removed_cursors: dict[str, int] = {norm: 0 for norm in removed_by_norm}
        used_removed: set[int] = set()
        unmatched_added: list[tuple[str, int, str]] = []

        for a_path, a_line, a_norm in added:
            bucket = removed_by_norm.get(a_norm)
            if bucket is not None:
                cursor = removed_cursors[a_norm]
                if cursor < len(bucket):
                    r_idx = bucket[cursor]
                    removed_cursors[a_norm] = cursor + 1
                    used_removed.add(r_idx)
                    r_path, r_line, _ = removed[r_idx]
                    matches[(a_path, a_line)] = {
                        "line": r_line,
                        "match_kind": "exact",
                        "path": r_path,
                        "similarity": 1.0,
                    }
                    exact_matches += 1
                    continue
            unmatched_added.append((a_path, a_line, a_norm))

        # Pass 2: bounded fuzzy trigram Dice matching when threshold < 1.0.
        if threshold < 1.0 and unmatched_added:
            unmatched_removed = [
                (r_path, r_line, r_norm)
                for r_idx, (r_path, r_line, r_norm) in enumerate(removed)
                if r_idx not in used_removed and len(r_norm) <= MAX_FUZZY_LINE_LENGTH
            ]
            fuzzy_added = [
                (a_path, a_line, a_norm)
                for a_path, a_line, a_norm in unmatched_added
                if len(a_norm) <= MAX_FUZZY_LINE_LENGTH
            ]

            if len(unmatched_removed) > MAX_MOVED_CANDIDATE_LINES:
                unmatched_removed = unmatched_removed[:MAX_MOVED_CANDIDATE_LINES]
                fuzzy_truncated = True
            if len(fuzzy_added) > MAX_MOVED_CANDIDATE_LINES:
                fuzzy_added = fuzzy_added[:MAX_MOVED_CANDIDATE_LINES]
                fuzzy_truncated = True

            # Precompute n-grams once per candidate line.
            rem_meta = [
                (r_path, r_line, _char_ngrams(r_norm))
                for r_path, r_line, r_norm in unmatched_removed
            ]
            rem_totals = [sum(ng.values()) for _, _, ng in rem_meta]
            rem_used = [False] * len(rem_meta)

            for a_path, a_line, a_norm in fuzzy_added:
                if fuzzy_comparisons >= MAX_FUZZY_COMPARISONS:
                    fuzzy_truncated = True
                    break
                a_ng = _char_ngrams(a_norm)
                a_total = sum(a_ng.values())
                if a_total == 0:
                    continue

                best_idx = -1
                best_score = -1.0

                for r_idx, (_, _, r_ng) in enumerate(rem_meta):
                    if rem_used[r_idx]:
                        continue
                    r_total = rem_totals[r_idx]
                    if r_total == 0:
                        continue
                    # Exact mathematical upper bound for Dice similarity on n-gram counts.
                    if (2.0 * min(a_total, r_total)) / (a_total + r_total) < threshold:
                        continue
                    if fuzzy_comparisons >= MAX_FUZZY_COMPARISONS:
                        fuzzy_truncated = True
                        break
                    fuzzy_comparisons += 1
                    overlap = sum((a_ng & r_ng).values())
                    score = (2.0 * overlap) / (a_total + r_total)
                    if score >= threshold and score > best_score:
                        best_score = score
                        best_idx = r_idx

                if best_idx >= 0:
                    rem_used[best_idx] = True
                    r_path, r_line, _ = rem_meta[best_idx]
                    matches[(a_path, a_line)] = {
                        "line": r_line,
                        "match_kind": "fuzzy",
                        "path": r_path,
                        "similarity": round(best_score, 4),
                    }
                    fuzzy_matches += 1

    return {
        "binary_files_policy": bin_policy,
        "exact_matches": exact_matches,
        "exact_truncated": exact_truncated,
        "fuzzy_comparisons": fuzzy_comparisons,
        "fuzzy_matches": fuzzy_matches,
        "fuzzy_truncated": fuzzy_truncated,
        "generated_files_policy": gen_policy,
        "generated_patterns": patterns,
        "matches": matches,
        "moved_lines_policy": moved_policy,
        "moved_similarity_threshold": threshold,
    }


def summarize_line_map(line_map: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical JSON-serializable summary of a ``build_line_map`` result."""
    return {
        "binary_files_policy": line_map["binary_files_policy"],
        "exact_matches": line_map["exact_matches"],
        "exact_truncated": line_map["exact_truncated"],
        "fuzzy_comparisons": line_map["fuzzy_comparisons"],
        "fuzzy_matches": line_map["fuzzy_matches"],
        "fuzzy_truncated": line_map["fuzzy_truncated"],
        "generated_files_policy": line_map["generated_files_policy"],
        "moved_lines_policy": line_map["moved_lines_policy"],
        "moved_matches": line_map["exact_matches"] + line_map["fuzzy_matches"],
        "moved_similarity_threshold": line_map["moved_similarity_threshold"],
    }


def resolve_moved_region(
    line_map: dict[str, Any],
    canonical_path: str,
    matched_added_ranges: list[dict[str, int]],
    region_start: int,
    region_end: int,
) -> tuple[bool, list[dict[str, Any]]]:
    """Check whether every overlapping added line in ``[region_start, region_end]`` moved.

    Fails closed: returns ``(False, [])`` if any overlapping added line is not
    matched as moved (or if the overlapping span is empty or huge).
    """
    matches: dict[tuple[str, int], dict[str, Any]] = line_map["matches"]
    if not matches:
        return False, []

    moved_from: list[dict[str, Any]] = []
    saw_line = False
    for rng in matched_added_ranges:
        lo = max(region_start, int(rng["start"]))
        hi = min(region_end, int(rng["end"]))
        # Bound region expansion so a crafted finding spanning millions of lines cannot hang.
        if hi - lo + 1 > MAX_TOTAL_EXACT_LINES:
            return False, []
        for line_no in range(lo, hi + 1):
            saw_line = True
            match = matches.get((canonical_path, line_no))
            if match is None:
                return False, []
            moved_from.append(
                {
                    "from_line": match["line"],
                    "from_path": match["path"],
                    "match_kind": match["match_kind"],
                    "similarity": match["similarity"],
                    "to_line": line_no,
                }
            )
    if not saw_line:
        return False, []
    moved_from.sort(
        key=lambda m: (
            m["to_line"],
            m["from_path"],
            m["from_line"],
            m["match_kind"],
            m["similarity"],
        )
    )
    return True, moved_from
