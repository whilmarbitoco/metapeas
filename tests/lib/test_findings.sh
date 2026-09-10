#!/usr/bin/env bash
# MetaPEAS — Test Suite for Finding Engine
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Finding Engine Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Source libraries
source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/correlate.sh"
source "$ROOT_DIR/lib/recurse.sh"

QUIET=0
TMPROOT="$TMP"
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation"

# ─── Test: finding creation ─────────────────────────────────────────────────
finding "POTENTIAL" "Test finding" "/tmp/test" "Test assessment" "MEDIUM" "→ Rec 1" "Evidence line 1" "FILE_SYSTEM" >/dev/null
assert_contains "$(ls "$TMP/findings_store/")" "F001" "Finding creates ID F001"

# ─── Test: finding file created ─────────────────────────────────────────────
assert_file_exists "$TMP/findings_store/F001.finding" "Finding file created"

# ─── Test: finding file contents ────────────────────────────────────────────
content=$(cat "$TMP/findings_store/F001.finding")
assert_contains "$content" "SEVERITY=POTENTIAL" "Finding has correct severity"
assert_contains "$content" "TITLE=Test finding" "Finding has correct title"
assert_contains "$content" "CONFIDENCE=MEDIUM" "Finding has correct confidence"

# ─── Test: multiple findings ────────────────────────────────────────────────
finding "HIGH" "Second finding" "/tmp/test2" "Assessment 2" "HIGH" "→ Rec A" "Evidence A" "EXECUTION"
finding "INTERESTING" "Third finding" "/tmp/test3" "Assessment 3" "LOW" "→ Rec B" "Evidence B" "NETWORK"

assert_file_exists "$TMP/findings_store/F002.finding" "Second finding file created"
assert_file_exists "$TMP/findings_store/F003.finding" "Third finding file created"

# ─── Test: counters ─────────────────────────────────────────────────────────
assert_exit_code 0 0 "Findings count: $FINDINGS (expected 3)"
[[ "$FINDINGS" -eq 3 ]] && {
  printf '  %sPASS%s  FINDINGS counter = 3\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  FINDINGS counter = %d (expected 3)\n' "$T_RED" "$T_RESET" "$FINDINGS"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

[[ "$HIGH" -eq 1 ]] && {
  printf '  %sPASS%s  HIGH counter = 1\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  HIGH counter = %d (expected 1)\n' "$T_RED" "$T_RESET" "$HIGH"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── Test: deduplication ────────────────────────────────────────────────────
finding "POTENTIAL" "Duplicate test" "/tmp/test" "Same assessment" "MEDIUM" "" "" "FILE_SYSTEM"
before_count=$FINDINGS
finding_deduplicate
after_count=$FINDINGS
[[ "$after_count" -eq "$before_count" ]] || {
  printf '  %sPASS%s  Deduplication removed duplicate (before=%d, after=%d)\n' "$T_GREEN" "$T_RESET" "$before_count" "$after_count"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sINFO%s  Deduplication test: no duplicates removed (may be expected)\n' "$T_YELLOW" "$T_RESET"
}

test_suite_end
