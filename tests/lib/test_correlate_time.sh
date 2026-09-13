#!/usr/bin/env bash
# MetaPEAS — Tests for evidence-timestamp correlation anchors.
# Chains must be built from real artifact timestamps (epoch passthrough),
# never analysis wall-clock, and findings records (stamped at analysis time)
# must not appear inside activity chains.
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Correlation Timestamp Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

source "$ROOT_DIR/lib/common.sh"
source "$ROOT_DIR/lib/findings.sh"
source "$ROOT_DIR/lib/timeline.sh"
source "$ROOT_DIR/lib/correlate.sh"

QUIET=1
TMPROOT="$TMP"
mkdir -p "$TMP/findings_store" "$TMP/timeline" "$TMP/correlation"

correlate_init

# ─── correlate_ts_epoch: numeric epoch → UTC, passthrough otherwise ─────────
out=$(correlate_ts_epoch "1700000000")
[[ "$out" == "2023-11-14 22:13:20" ]] && {
  printf '  %sPASS%s  epoch 1700000000 → %s\n' "$T_GREEN" "$T_RESET" "$out"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got %s (expected 2023-11-14 22:13:20)\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

out=$(correlate_ts_epoch "not-a-number")
[[ "$out" == "not-a-number" ]] && {
  printf '  %sPASS%s  non-numeric evidence time passes through unchanged\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got %s\n' "$T_RED" "$T_RESET" "$out"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── correlate_event_evidence: records epoch-anchored time, not now ─────────
correlate_event_evidence "1700000000" "connect" "CONNECT" "tcp 1.2.3.4:80"
row=$(grep "tcp 1.2.3.4:80" "$TMP/correlation/events.tsv" | head -1)
assert_contains "$row" "2023-11-14 22:13:20" "evidence event carries the artifact timestamp"

# ─── correlate_record: textual timestamps pass through ──────────────────────
correlate_event_evidence "2024-01-02 03:04:05" "disk" "MC_TIMELINE" "mft bodyfile note"
row=$(grep "mft bodyfile note" "$TMP/correlation/events.tsv" | head -1)
assert_contains "$row" "2024-01-02 03:04:05" "textual evidence time passes through unmodified"
assert_not_contains "$row" "1700000000" "raw epoch never stored"

# ─── correlate_connection_record: 7-field row ───────────────────────────────
correlate_connection_record "2023-11-14 22:13:20" "10.0.0.5" "9.9.9.9" "4444" "53" "udp"
conn=$(grep "10.0.0.5" "$TMP/correlation/connections.tsv" | head -1)
rowfields=$(printf '%s' "$conn" | awk -F'\t' '{print NF}')
[[ "$rowfields" -eq 7 ]] && {
  printf '  %sPASS%s  connection record has 7 tab fields\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  got %s fields\n' "$T_RED" "$T_RESET" "$rowfields"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ─── chains exclude finding src (analysis-time stamps) ──────────────────────
rm -rf "$TMP/correlation"
correlate_init
correlate_event_evidence "1700000000" "connect"  "CONNECT"  "tcp 10.0.0.5:53"
correlate_event_evidence "1700000050" "connect"  "DOWNLOAD" "payload.bin"
correlate_event_evidence "1700000100" "finding"  "FINDING"  "analysis-time note" "F001"
correlate_event_evidence "1700000150" "connect"  "EXPORT"   "data.zip"
correlate_build_chains 300

# 4 events were recorded but only 3 (all connect-scoped) may enter chains.
[[ "$(wc -l < "$TMP/correlation/events_sorted.tsv")" -eq 4 ]] && {
  printf '  %sPASS%s  all 4 events recorded to events.tsv\n' "$T_GREEN" "$T_RESET"
  PASS_COUNT=$((PASS_COUNT + 1))
} || {
  printf '  %sFAIL%s  events_sorted has %s lines\n' "$T_RED" "$T_RESET" "$(wc -l < "$TMP/correlation/events_sorted.tsv")"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}
[[ -s "$TMP/correlation/chains_detail.tsv" ]] && {
  assert_contains "$(cat "$TMP/correlation/chains.tsv")" "CHAIN_001" "evidence chain was built"
  [[ "$(grep -c 'finding' "$TMP/correlation/chains_detail.tsv" || true)" -eq 0 ]] && {
    printf '  %sPASS%s  no analysis-time finding records inside chains\n' "$T_GREEN" "$T_RESET"
    PASS_COUNT=$((PASS_COUNT + 1))
  } || {
    printf '  %sFAIL%s  finding record leaked into a chain\n' "$T_RED" "$T_RESET"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  }
  chainrows=$(awk -F'\t' '$1 == 1' "$TMP/correlation/chains_detail.tsv" | wc -l)
  [[ "$chainrows" -eq 3 ]] && {
    printf '  %sPASS%s  chain contains exactly the 3 raw events\n' "$T_GREEN" "$T_RESET"
    PASS_COUNT=$((PASS_COUNT + 1))
  } || {
    printf '  %sFAIL%s  chain event count = %s (expected 3)\n' "$T_RED" "$T_RESET" "$chainrows"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  }
} || {
  printf '  %sFAIL%s  no chains_detail.tsv produced\n' "$T_RED" "$T_RESET"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

test_suite_end