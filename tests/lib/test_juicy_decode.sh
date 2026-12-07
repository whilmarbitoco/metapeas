#!/usr/bin/env bash
# MetaPEAS — Tests for the chained decode resolver and the encoded-secret
# juicy pass (b64/hex/URL single + multi-hop resolution, evidence offsets).
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Juicy Decode Resolver Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/report.sh"
source "$ROOT_DIR/lib/juicy.sh"

QUIET=1
TMPROOT="$TMP"
MODE="quick"
JUICY_SCAN=1
JUICE_MAX_MB=512
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation" "$TMP/anomaly"

# ─── decode_resolve: single-hop b64 ─────────────────────────────────────────
tok=$(printf 'flag{b64_unit}' | base64 | tr -d '\n')
decode_resolve "$tok" > "$TMP/dec.out"
rc=$?
out=$(<"$TMP/dec.out")
steps="$DECODE_STEPS"
assert_exit_code 0 $rc "decode_resolve resolves base64"
[[ "$out" == "flag{b64_unit}" ]] && {
  printf '  %sPASS%s  base64 decoded text matches\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
assert_contains "$steps" "b64" "base64 hop recorded in steps"

# ─── decode_resolve: single-hop hex ─────────────────────────────────────────
tok=$(printf 'flag{hex_unit}' | xxd -p | tr -d '\n')
decode_resolve "$tok" > "$TMP/dec.out"
rc=$?
out=$(<"$TMP/dec.out")
steps="$DECODE_STEPS"
assert_exit_code 0 $rc "decode_resolve resolves hex"
[[ "$out" == "flag{hex_unit}" ]] && {
  printf '  %sPASS%s  hex decoded text matches\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
assert_contains "$steps" "hex" "hex hop recorded in steps"

# ─── decode_resolve: single-hop URL-encoding ────────────────────────────────
tok=$(python3 -c 'import urllib.parse,sys; sys.stdout.write(urllib.parse.quote(sys.argv[1], safe=""))' 'flag{url_unit}')
decode_resolve "$tok" > "$TMP/dec.out"
rc=$?
out=$(<"$TMP/dec.out")
steps="$DECODE_STEPS"
assert_exit_code 0 $rc "decode_resolve resolves URL-encoding"
[[ "$out" == "flag{url_unit}" ]] && {
  printf '  %sPASS%s  url-decoded text matches\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
assert_contains "$steps" "url" "url hop recorded in steps"

# ─── decode_resolve: multi-hop b64→hex chain ────────────────────────────────
tok=$(printf 'flag{b64hex_unit}' | xxd -p | tr -d '\n' | base64 | tr -d '\n')
decode_resolve "$tok" 4 > "$TMP/dec.out"
rc=$?
out=$(<"$TMP/dec.out")
steps="$DECODE_STEPS"
assert_exit_code 0 $rc "decode_resolve walks a b64→hex chain"
[[ "$out" == "flag{b64hex_unit}" ]] && {
  printf '  %sPASS%s  chained decode matches plaintext\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
assert_contains "$steps" "b64" "chain steps include base64"
assert_contains "$steps" "hex" "chain steps include hex"

# ─── decode_resolve: garbage does not decode ────────────────────────────────
set +e
decode_resolve '????????????????' > "$TMP/dec.out"
rc=$?
set -e
out=$(<"$TMP/dec.out")
steps="$DECODE_STEPS"
assert_exit_code 1 $rc "decode_resolve refuses undecodable strings"
[[ -z "$steps" ]] && {
  printf '  %sPASS%s  no steps recorded for garbage\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  steps=%s for garbage\n' "$T_RED" "$T_RESET" "$steps"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── printable_ratio ────────────────────────────────────────────────────────
r=$(printable_ratio "flag{X}")
[[ "$r" == "1.0000" ]] && {
  printf '  %sPASS%s  fully printable string scores 1.0000\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  printable_ratio=%s\n' "$T_RED" "$T_RESET" "$r"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
r2=$(printable_ratio "$(printf 'abc\x01\x02def')")
[[ -n "$r2" ]] && [[ "$r2" != "1.0000" ]] && {
  printf '  %sPASS%s  binary bytes lower the ratio (%s)\n' "$T_GREEN" "$T_RESET" "$r2"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  printable_ratio=%s\n' "$T_RED" "$T_RESET" "$r2"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── juicy decode pass: encoded flag recovered with evidence ────────────────
# The pass only extracts tokens of >=24 chars (b64 of an 18-char plaintext).
tok24=$(printf 'flag{post_b64_hunt}' | base64 | tr -d '\n')
[[ "$tok24" == *'=' ]] && [[ "${#tok24}" -ge 24 ]]
check_result_none() { return 0; }

f="$TMP/encoded.bin"
printf '%s\n' "$tok24" > "$f"
pre=$(ls "$TMP/findings_store"/*.finding 2>/dev/null | wc -l)
juicy_scan "$f" "pcap"
post=$(ls "$TMP/findings_store"/*.finding 2>/dev/null | wc -l)
[[ "$((post - pre))" -ge 1 ]] && {
  printf '  %sPASS%s  decode pass emitted a finding\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  no finding emitted for encoded flag\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
dfind=$(grep -rl "revealed by decode" "$TMP/findings_store" 2>/dev/null | head -1)
[[ -n "$dfind" ]] && {
  assert_contains "$(cat "$dfind")" "Decoded: flag{post_b64_hunt}" "decode finding reports plaintext"
  assert_contains "$(cat "$dfind")" "Offset: 0x" "decode finding reports a byte offset"
  assert_contains "$(cat "$dfind")" "Steps: b64" "decode finding reports the decode chain"
  assert_contains "$(cat "$dfind")" "Encoded: $tok24" "decode finding preserves the encoded token"
} || {
  printf '  %sFAIL%s  no reveal-by-decode finding file\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

test_suite_end