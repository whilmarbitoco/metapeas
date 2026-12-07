#!/usr/bin/env bash
# MetaPEAS — Content-first routing and coverage reporting tests
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Artifact Routing & Coverage Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/detect.sh"

# ─── Test: text-like .img is routed to text, not disk ──────────────────────
printf 'RAIJIN{routing_test}\n' > "$TMP/sample.img"
id_output=$(artifact_type "$TMP/sample.img" "$(identify_file "$TMP/sample.img")")
type_line=$(printf '%s\n' "$id_output" | grep '^type=')
assert_contains "$type_line" "type=text" "text-like .img classified as text"
assert_not_contains "$type_line" "type=disk" "text-like .img not classified as disk"

# ─── Test: small binary .img still routes to disk ──────────────────────────
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 16)' > "$TMP/binary.img"
else
  head -c 4096 /dev/urandom > "$TMP/binary.img"
fi
id_output=$(artifact_type "$TMP/binary.img" "$(identify_file "$TMP/binary.img")")
type_line=$(printf '%s\n' "$id_output" | grep '^type=')
assert_contains "$type_line" "type=disk" "binary .img still classified as disk"

# ─── Test: coverage helper DEGRADED when a probed tool is missing ──────────
declare -A TOOL_AVAILABLE=()
for tool in "${TOOL_LIST[@]}"; do
  TOOL_AVAILABLE["$tool"]=1
done
out=$(coverage_summary)
assert_contains "$out" "Coverage: full" "coverage full when all probed tools present"

unset 'TOOL_AVAILABLE[tshark]'
out=$(coverage_summary)
assert_contains "$out" "Coverage: DEGRADED" "coverage degraded when a tool is missing"
assert_contains "$out" "missing: tshark" "missing probe tool listed"

# ─── Test: E2E text .img with configured prefix is flagged ─────────────────
printf 'RAIJIN{routing_test}\n' > "$TMP/evidence.img"
out=$(cd "$ROOT_DIR" && "$ROOT_DIR/metapeas" --no-color \
  --config "$ROOT_DIR/metapeas.conf" "$TMP/evidence.img" 2>&1)
assert_contains "$out" "Type:      text" "E2E routes text .img to text"
assert_contains "$out" "Juicy strings: CTF flag" "E2E flags RAIJIN token in text .img"

test_suite_end
