#!/usr/bin/env bash
# MetaPEAS — Test Suite for MAC Timeline / Timestomping Engine
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "MAC Timeline Engine Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Source libraries (analyzer needs common + mactimeline only)
source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/mactimeline.sh"

QUIET=1
TMPROOT="$TMP"
MODE="quick"
JUICY_SCAN=1
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation"

FUTURE=$(( $(date +%s 2>/dev/null) + 7200 ))

# ─── Fixture: clean bodyfile (normal timestamps) ───────────────────────────
cat > "$TMP/clean.body" <<EOF
0|/etc/passwd|1|r/r|0|0|100|1700000000|1700000000|1700000100|1700000000
0|/home/a.txt|2|r/r|1000|1000|20|1700000100|1700000101|1700000102|1700000100
0|/etc/conf|3|d/drwx|0|0|4096|1700000000|1700000005|1700000005|1700000005
EOF

# ─── Fixture: tampered bodyfile (all rules) ────────────────────────────────
cat > "$TMP/bad.body" <<EOF
0|/etc/passwd|1|r/r|0|0|100|1700000000|1700000000|1700000100|1700000000
0|/stomp/r1|3|r/r|0|0|10|1700000000|1700000200|1700000100|1700000000
0|/stomp/r2|4|r/r|0|0|10|1700000000|1700000000|1700000100|1700000500
0|/stomp/r3|5|r/r|0|0|10|1700000000|0|1700000100|1700000000
0|/stomp/r4|6|r/r|0|0|10|${FUTURE}|${FUTURE}|${FUTURE}|0
0|/stomp/r5|7|r/r|0|0|10|1700000000|1700000000|1707776001|1700000000
0|/stomp/r6|8|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|9|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|10|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|11|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|12|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|13|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|14|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|15|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|16|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|17|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|18|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
0|/stomp/r6|19|r/r|0|0|10|1700000111|1700000111|1700000111|1700000111
EOF

# ─── Test: clean file produces no anomalies ────────────────────────────────
clean_out=$(mac_timestomp_analyze "$TMP/clean.body")
[[ -z "$clean_out" ]] && {
  printf '  %sPASS%s  clean bodyfile produces no anomalies\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  clean bodyfile produced: %s\n' "$T_RED" "$T_RESET" "$clean_out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── Test: R1 mtime > ctime ────────────────────────────────────────────────
r1=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R1' | cut -f1-2)
assert_contains "$r1" "R1" "R1 rule triggers on mtime > ctime"

# ─── Test: R2 birth-time violation ─────────────────────────────────────────
r2=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R2' | cut -f1-2)
assert_contains "$r2" "R2" "R2 rule triggers on crtime > ctime"

# ─── Test: R3 zeroed mtime ────────────────────────────────────────────────
r3=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R3' | cut -f1-2)
assert_contains "$r3" "R3" "R3 rule triggers on zeroed timestamp"

# ─── Test: R4 future-dated ────────────────────────────────────────────────
r4=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R4' | cut -f1-2)
assert_contains "$r4" "R4" "R4 rule triggers on future-dated timestamp"

# ─── Test: R5 change long after mtime ─────────────────────────────────────
r5=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R5' | cut -f1-2)
assert_contains "$r5" "R5" "R5 rule triggers on ctime-mtime > 90d"

# ─── Test: R6 identical timestamp batch (>=10 files) ──────────────────────
r6=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R6' | cut -f1-2)
assert_contains "$r6" "R6" "R6 rule triggers on >=10 identical timestamp sets"

# ─── Test: R6 aggregates (single rule line, not per-signature) ─────────────
r6_lines=$(mac_timestomp_analyze "$TMP/bad.body" | grep -c '^R6' || true)
assert_exit_code 1 "$r6_lines" "R6 emits exactly one aggregated line"

# ─── Test: analyzer reports file evidence path ─────────────────────────────
ev=$(mac_timestomp_analyze "$TMP/bad.body" | grep '^R1' | cut -f3)
assert_contains "$ev" "/stomp/r1" "R1 evidence includes flagged path"

# ─── Test: pre-normalized mtime (activity before birth) is NOT flagged ─────
# A preserved-timestamp copy (mtime < crtime) must not trigger R2.
printf '0|/copied/file|20|r/r|0|0|10|1700000000|1700000000|1800000000|1800000000\n' > "$TMP/copy.body"
copy_r2=$(mac_timestomp_analyze "$TMP/copy.body" | grep -c '^R2' || true)
assert_exit_code 0 "$copy_r2" "Preserved-timestamp copy does not trigger R2"

test_suite_end