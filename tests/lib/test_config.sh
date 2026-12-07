#!/usr/bin/env bash
# MetaPEAS — Tests for metapeas.conf loading, precedence, and flag regexes
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Configuration (metapeas.conf) Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/report.sh"
source "$ROOT_DIR/lib/juicy.sh"
source "$ROOT_DIR/lib/config.sh"

QUIET=1
TMPROOT="$TMP"
MODE="quick"
JUICY_SCAN=1
JUICE_MAX_MB=512
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation" "$TMP/anomaly"

# ─── Test: parser maps keys to CONFIG_* globals ────────────────────────────
cat > "$TMP/parse.conf" <<'EOF'
[flags]
prefixes = raijin

[scan]
mode = deep
max_depth = 2
recurse = false
EOF

config_load "$TMP/parse.conf"
assert_contains "${CONFIG_FLAG_PREFIXES:-}" "raijin" "prefixes parsed into CONFIG_FLAG_PREFIXES"
assert_contains "${CONFIG_MODE:-}" "deep" "mode parsed into CONFIG_MODE"
assert_contains "${CONFIG_MAX_DEPTH:-}" "2" "max_depth parsed into CONFIG_MAX_DEPTH"
assert_contains "${CONFIG_RECURSE:-}" "0" "recurse=false parsed as 0"

# ─── Test: config_apply_flags extends the flags regex ──────────────────────
config_apply_flags
assert_contains "${JUICY_GROUP_RE[flags]}" "raijin" "configured prefix added to JUICY_GROUP_RE[flags]"
assert_contains "${JUICY_GROUP_RE[flags]}" '\{' "flags regex keeps its brace shape"
assert_contains "${CONFIG_FLAG_PREFIXES_CSV:-}" "raijin" "sanitized prefixes exported as CSV"

# ─── Test: --print-config reports effective values ─────────────────────────
output=$("$ROOT_DIR/metapeas" --print-config --config "$TMP/parse.conf" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "--print-config exits 0"
assert_contains "$output" "flags.prefixes=raijin" "--print-config shows flags.prefixes"
assert_contains "$output" "mode=deep" "--print-config shows scan mode"
assert_contains "$output" "scan.recurse=false" "--print-config shows false booleans"

# ─── Test: end-to-end flag recognition with configured prefix ──────────────
printf 'RAIJIN{config_test_flag}\n' > "$TMP/flag.txt"

cat > "$TMP/raijin.conf" <<'EOF'
[flags]
prefixes = raijin
EOF

output=$("$ROOT_DIR/metapeas" --no-color --config "$TMP/raijin.conf" "$TMP/flag.txt" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "configured prefix scan exits 0"
assert_contains "$output" "Juicy strings: CTF flag" "configured prefix recognized as CTF flag"
assert_contains "$output" "RAIJIN{config_test_flag}" "configured flag token surfaced"

# ─── Test: empty config leaves the token unrecognized ──────────────────────
: > "$TMP/empty.conf"
output=$("$ROOT_DIR/metapeas" --no-color --quiet --config "$TMP/empty.conf" "$TMP/flag.txt" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "empty config scan exits 0"
assert_contains "$output" "Unrecognized brace-shaped flag token" "unconfigured prefix falls back to generic detection"
assert_not_contains "$output" "Juicy strings: CTF flag" "unconfigured prefix is not a CTF flag"

# ─── Test: ./metapeas.conf discovery from current working directory ────────
mkdir -p "$TMP/cwd"
cat > "$TMP/cwd/metapeas.conf" <<'EOF'
[flags]
prefixes = raijin
EOF
output=$(cd "$TMP/cwd" && "$ROOT_DIR/metapeas" --print-config 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "cwd auto-discovery exits 0"
assert_contains "$output" "flags.prefixes=raijin" "cwd metapeas.conf auto-discovered"

test_suite_end
