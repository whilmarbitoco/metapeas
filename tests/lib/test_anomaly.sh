#!/usr/bin/env bash
# MetaPEAS — Tests for the shared anomaly engine
# (burst_top / periodic / record_gap / time_gap / fail_then_success /
#  first_seen / entropy_str reducers + suspicious-host-profile gating)
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Anomaly Engine Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/anomaly.sh"

QUIET=1
TMPROOT="$TMP"
MODE="quick"
mkdir -p "$TMP/findings_store" "$TMP/anomaly" "$TMP/timeline" "$TMP/correlation"

anomaly_init

# ─── burst_top fires on a population outlier ────────────────────────────────
burst="$TMP/burst.tsv"
{
  for i in $(seq 1 12); do printf '%s\tnormal%s\n' "$i" "$i"; done
  for i in $(seq 1 25); do printf '%s\tattacker\n' "$i"; done
} > "$burst"
out=$(anomaly_run burst_top "$burst")
rc=$?
assert_exit_code 0 $rc "burst_top flags population outlier"
assert_contains "$out" "attacker" "burst_top reports the outlier key"
if [[ "$out" == *$'\t'* ]]; then
  printf '  %sPASS%s  burst_top emitted a matched row\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
else
  printf '  %sFAIL%s  burst_top emitted nothing\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# ─── burst_top stays silent below the absolute floor ────────────────────────
small="$TMP/burst_small.tsv"
for i in $(seq 1 8); do printf '%s\tlone\n' "$i"; done > "$small"
set +e
out=$(anomaly_run burst_top "$small")
rc=$?
set -e
assert_exit_code 1 $rc "burst_top ignores sub-threshold lone activity"
[[ -z "$out" ]] && {
  printf '  %sPASS%s  lone host below floor not flagged\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  burst_top flagged a sub-threshold host: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── periodic: regular intervals fire ───────────────────────────────────────
periodic="$TMP/periodic.tsv"
for i in $(seq 0 10); do printf '%d\tbeacon:target\n' "$((100 + i * 30))"; done > "$periodic"
out=$(anomaly_run periodic "$periodic")
rc=$?
assert_exit_code 0 $rc "periodic detects regular 30s cadence"
assert_contains "$out" "beacon:target" "periodic names the periodic key"

# ─── periodic: irregular spacing is ignored ─────────────────────────────────
irregular="$TMP/irregular.tsv"
ts=(0 7 13 22 31 44 58 71 90 105 123 140 161 188)
for t in "${ts[@]}"; do printf '%s\tchat:host\n' "$t"; done > "$irregular"
set +e
out=$(anomaly_run periodic "$irregular")
rc=$?
set -e
assert_exit_code 1 $rc "periodic ignores jittery traffic"
[[ -z "$out" ]] && {
  printf '  %sPASS%s  jittery cadence not flagged\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  periodic flagged jitter: %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── record_gap: discontinuity in an id sequence ────────────────────────────
gap="$TMP/record_gap.tsv"
printf '1\tA\t1\n2\tA\t2\n5\tA\t5\n6\tA\t6\n' > "$gap"
out=$(anomaly_run record_gap "$gap")
assert_exit_code 0 $? "record_gap detects sequence discontinuity"
assert_contains "$out" "$(printf 'A\t2\t3')" "record_gap reports prev_id and gap size"

# ─── time_gap: missing spans between timestamps ─────────────────────────────
tgap="$TMP/time_gap.tsv"
printf '100\tk\n200\tk\n600\tk\n' > "$tgap"
out=$(anomaly_run time_gap "$tgap")
assert_exit_code 0 $? "time_gap detects a >300s span"
assert_contains "$out" "$(printf '200\t600\t400')" "time_gap reports the suspended span"

# ─── fail_then_success: N failures followed by success fires ────────────────
fts="$TMP/fts.tsv"
printf '1\tbob\tweb\tfail\n2\tbob\tweb\tfail\n3\tbob\tweb\tfail\n4\tbob\tweb\tsuccess\n' >> "$fts"
printf '1\teve\twww\tfail\n2\teve\twww\tfail\n3\teve\twww\tsuccess\n' >> "$fts"
out=$(anomaly_run fail_then_success "$fts")
assert_exit_code 0 $? "fail_then_success fires for 3-fail then success"
assert_contains "$out" "bob:web" "fail_then_success names the failing account/host"
assert_contains "$out" "then-success" "fail_then_success marks the recovery"
if [[ "$(printf '%s\n' "$out" | grep -c 'then-success' || true)" -eq 1 ]]; then
  printf '  %sPASS%s  short failure runs do not fire\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
else
  printf '  %sFAIL%s  then-success count was %s\n' "$T_RED" "$T_RESET" "$(printf '%s\n' "$out" | grep -c 'then-success' || true)"
  FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# ─── first_seen: earliest observation per entity→target pair ────────────────
fs="$TMP/first_seen.tsv"
printf '5\tE\tT\n3\tE\tT\n9\tE\tU\n' > "$fs"
out=$(anomaly_run first_seen "$fs")
assert_contains "$out" "$(printf '3\tE\tT')" "first_seen keeps earliest pair timestamp"
assert_contains "$out" "$(printf '9\tE\tU')" "first_seen emits each unique pair"
[[ "$(printf '%s\n' "$out" | grep -c .)" -eq 2 ]] && {
  printf '  %sPASS%s  first_seen emits no duplicate pairs\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  first_seen emitted %s rows (expected 2)\n' "$T_RED" "$T_RESET" "$(printf '%s\n' "$out" | grep -c .)"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── entropy_str: entropy threshold via explicit argument ───────────────────
low="$TMP/ent_low.tsv"
printf '%s\t%s\n' "lowvalue" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" > "$low"
set +e
out=$(anomaly_run entropy_str "$low" 3.0)
rc=$?
set -e
assert_exit_code 1 $rc "entropy_str ignores low-entropy strings"

high="$TMP/ent_high.tsv"
printf '%s\t%s\n' "highvalue" "abcdefghijklmnopqrstuvwxyz0123456789!?" > "$high"
out=$(anomaly_run entropy_str "$high" 3.0)
assert_exit_code 0 $? "entropy_str flags high-entropy strings"
assert_contains "$out" "highvalue" "entropy_str reports the high-entropy key"

# ─── suspicious host profile: >=3 indicators on one host fires ──────────────
f="$TMP/correlation/host_profile.tsv"
printf '10.0.0.1\tbeaconing\t5\n' >> "$f"
printf '10.0.0.1\tlabel-exfil\t2\n' >> "$f"
printf '10.0.0.1\tsyn-scan\t8\n' >> "$f"
printf '10.0.0.2\tbeaconing\t3\n' >> "$f"
printf '10.0.0.2\texfil\t1\n' >> "$f"
pre=$(ls "$TMP/findings_store"/*.finding 2>/dev/null | wc -l)
host_profile_findings "/tmp/evidence.pcap"
post=$(ls "$TMP/findings_store"/*.finding 2>/dev/null | wc -l)
[[ "$((post - pre))" -eq 1 ]] && {
  printf '  %sPASS%s  host profile emits one aggregate finding\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  expected 1 profile finding, got %s\n' "$T_RED" "$T_RESET" "$((post - pre))"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
profile=$(grep -rl "Suspicious host profile" "$TMP/findings_store" 2>/dev/null | head -1)
[[ -n "$profile" ]] && {
  assert_contains "$(cat "$profile")" "10.0.0.1" "profile finding flags the 3-indicator host"
  if grep -q "10.0.0.2" "$profile"; then
    printf '  %sFAIL%s  profile finding wrongly includes 2-indicator host\n' "$T_RED" "$T_RESET"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  else
    printf '  %sPASS%s  profile finding excludes the 2-indicator host\n' "$T_GREEN" "$T_RESET"
    PASS_COUNT=$((PASS_COUNT + 1))
  fi
} || {
  printf '  %sFAIL%s  no host-profile finding was emitted\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

test_suite_end