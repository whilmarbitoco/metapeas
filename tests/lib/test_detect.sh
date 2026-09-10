#!/usr/bin/env bash
# MetaPEAS — Test Suite for Artifact Detection
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Artifact Detection Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/correlate.sh"
source "$ROOT_DIR/lib/recurse.sh"
source "$ROOT_DIR/lib/detect.sh"

QUIET=1
TMPROOT="$TMP"
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation" "$TMP/output/extracted"
ARTIFACTS=0
MAX_FILES=200

# ─── Test: PNG identification ──────────────────────────────────────────────
create_test_png "$TMP/test.png"
id_output=$(artifact_type "$TMP/test.png" "$(identify_file "$TMP/test.png")")
assert_contains "$id_output" "type=image" "PNG identified as image"

# ─── Test: ELF identification ──────────────────────────────────────────────
create_test_elf "$TMP/test.elf"
id_output=$(artifact_type "$TMP/test.elf" "$(identify_file "$TMP/test.elf")")
assert_contains "$id_output" "type=executable" "ELF identified as executable"

# ─── Test: PDF identification ──────────────────────────────────────────────
create_test_pdf "$TMP/test.pdf"
id_output=$(artifact_type "$TMP/test.pdf" "$(identify_file "$TMP/test.pdf")")
assert_contains "$id_output" "type=document" "PDF identified as document"

# ─── Test: JPEG identification ─────────────────────────────────────────────
create_test_jpeg "$TMP/test.jpg"
id_output=$(artifact_type "$TMP/test.jpg" "$(identify_file "$TMP/test.jpg")")
assert_contains "$id_output" "type=image" "JPEG identified as image"

# ─── Test: WAV identification ──────────────────────────────────────────────
create_test_wav "$TMP/test.wav"
id_output=$(artifact_type "$TMP/test.wav" "$(identify_file "$TMP/test.wav")")
assert_contains "$id_output" "type=audio" "WAV identified as audio"

# ─── Test: ZIP identification ──────────────────────────────────────────────
create_test_zip "$TMP/test.zip"
id_output=$(artifact_type "$TMP/test.zip" "$(identify_file "$TMP/test.zip")")
assert_contains "$id_output" "type=archive" "ZIP identified as archive"

# ─── Test: file_magic returns correct type ─────────────────────────────────
result=$(file_magic "$TMP/test.png")
assert_contains "$result" "PNG" "file_magic returns PNG for PNG file"

result=$(file_magic "$TMP/test.elf")
assert_contains "$result" "ELF" "file_magic returns ELF for ELF file"

test_suite_end
