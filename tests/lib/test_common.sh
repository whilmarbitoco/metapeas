#!/usr/bin/env bash
# MetaPEAS — Test Suite for Core Library Functions
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Core Library Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Source the library
source "$ROOT_DIR/lib/common.sh"
QUIET=1
TMPROOT="$TMP"
mkdir -p "$TMP/findings_store"
: > "$TMP/findings_store/.placeholder"

# ─── Test: sha256 ───────────────────────────────────────────────────────────
printf 'test' > "$TMP/test_hash"
result=$(sha256 "$TMP/test_hash")
assert_contains "$result" "9f86d08" "sha256 returns correct hash prefix"

# ─── Test: size_bytes ──────────────────────────────────────────────────────
printf 'hello world' > "$TMP/test_size"
result=$(size_bytes "$TMP/test_size")
assert_exit_code 0 $? "size_bytes runs"
# 11 bytes for "hello world"
[[ "$result" -ge 10 ]] && [[ "$result" -le 12 ]] && {
  printf '  %sPASS%s  size_bytes returns correct size\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  size_bytes returned %s (expected ~11)\n' "$T_RED" "$T_RESET" "$result"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── Test: file_magic ──────────────────────────────────────────────────────
create_test_png "$TMP/magic.png"
result=$(file_magic "$TMP/magic.png")
assert_exit_code 0 $? "file_magic runs"
assert_contains "$result" "PNG" "file_magic identifies PNG"

create_test_elf "$TMP/magic.elf"
result=$(file_magic "$TMP/magic.elf")
assert_contains "$result" "ELF" "file_magic identifies ELF"

# ─── Test: entropy_calc ────────────────────────────────────────────────────
printf 'AAAA' > "$TMP/test_entropy_low"
dd if=/dev/urandom bs=1024 count=1 2>/dev/null > "$TMP/test_entropy_high"

low_ent=$(entropy_calc "$TMP/test_entropy_low")
high_ent=$(entropy_calc "$TMP/test_entropy_high")

awk "BEGIN { exit ($low_ent < $high_ent) ? 0 : 1 }" && {
  printf '  %sPASS%s  entropy_calc: low entropy (%s) < high entropy (%s)\n' "$T_GREEN" "$T_RESET" "$low_ent" "$high_ent"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  entropy_calc: low=%s high=%s\n' "$T_RED" "$T_RESET" "$low_ent" "$high_ent"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── Test: label_entropy ────────────────────────────────────────────────────
ent_random=$(label_entropy "xk3jf9as2d")
ent_repeated=$(label_entropy "aaaaaaaaaa")
awk "BEGIN { exit ($ent_random > $ent_repeated) ? 0 : 1 }" && {
  printf '  %sPASS%s  label_entropy: random (%s) > repeated (%s)\n' "$T_GREEN" "$T_RESET" "$ent_random" "$ent_repeated"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  label_entropy: random=%s repeated=%s\n' "$T_RED" "$T_RESET" "$ent_random" "$ent_repeated"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── Test: cmd_exists ──────────────────────────────────────────────────────
cmd_exists bash && {
  printf '  %sPASS%s  cmd_exists identifies bash\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  cmd_exists failed for bash\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

cmd_exists nonexistent_tool_xyz && {
  printf '  %sFAIL%s  cmd_exists false positive\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
} || {
  printf '  %sPASS%s  cmd_exists rejects nonexistent tool\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
}

# ─── Test: normalize_timestamp ─────────────────────────────────────────────
result=$(normalize_timestamp epoch 1693500000)
assert_contains "$result" "2023" "normalize_timestamp epoch to 2023"

test_suite_end
