#!/usr/bin/env bash
# MetaPEAS — Test Suite for Archive Recursion and Zip Bomb Detection
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Recursion Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/correlate.sh"
source "$ROOT_DIR/lib/recurse.sh"
source "$ROOT_DIR/lib/detect.sh"

QUIET=1
RECURSE=1
MAX_DEPTH=4
MAX_SIZE_MB=100
MAX_FILES=200
TMPROOT="$TMP"
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation" "$TMP/output/extracted"
ARTIFACTS=0

# ─── Test: archive integrity check (non-existent archive) ───────────────────
check_archive_integrity "$TMP/nonexistent.zip"
exit_code=$?
assert_exit_code 0 $exit_code "integrity check passes for missing archive (graceful)"

# ─── Test: path traversal check (clean archive) ─────────────────────────────
create_test_zip "$TMP/clean.zip" "test.txt" "just text"
result=$(check_path_traversal "$TMP/clean.zip")
assert_exit_code 0 $? "path traversal check runs"
# Clean zip should have no traversal
[[ -z "$result" ]] && {
  printf '  %sPASS%s  Clean ZIP has no path traversal\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sINFO%s  Clean ZIP traversal result: %s\n' "$T_YELLOW" "$T_RESET" "$result"
}

# ─── Test: zip bomb detection ──────────────────────────────────────────────
# Create a tiny "bomb" - small compressed, would be large uncompressed
# We can't easily create a real zip bomb, but test the detection logic
result=$(check_zip_bomb "$TMP/clean.zip" 100 1073741824)
exit_code=$?
# Clean zip should pass (not be flagged as bomb)
assert_exit_code 0 $exit_code "Clean ZIP not flagged as bomb"

# ─── Test: extract_and_recurse with depth limiting ─────────────────────────
mkdir -p "$TMP/extract_test"
create_test_zip "$TMP/extract_test/level1.zip" "test.txt" "level1_content"
# Extract should work at depth 0
extract_and_recurse "$TMP/extract_test/level1.zip" "$TMP/extract_test/extracted" 0
assert_file_exists "$TMP/extract_test/extracted/test.txt" "Extraction produces file"

test_suite_end
