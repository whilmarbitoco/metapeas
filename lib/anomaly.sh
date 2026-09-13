#!/usr/bin/env bash
# MetaPEAS — Shared Anomaly Engine
# Generic pure-awk reducers over a `ts \t key \t subkey` stream. Precision-first:
# population statistics (median/IQR) gate the burst/periodic reducers so noise on
# small populations does not fire. Reducers are reusable across every module.
#
# API:
#   anomaly_init                                  # after TMPROOT is set
#   anomaly_run <reducer> <tsv-file> [thresholds...]
#       Runs the reducer, writes $ANOM_WORK/anomaly_<reducer>.tsv (matched rows),
#       echoes the rows, sets ANOM_MATCH (count) and returns 0 if any matched.
#   anomaly_emit <reducer> <sev> <cat> <title> <target> [--detail <text>]
#       Emits a finding_detailed owned by the calling module but backed by the
#       reducer's evidence rows and statistics.

ANOM_WORK=""
ANOM_MATCH=0

# Tunables (documented defaults; modules/playbooks override before anomaly_run)
ANOM_BURST_N=10              # burst_top absolute floor
ANOM_WIN_S=600               # sliding window seconds
ANOM_GAP_S=300               # time_gap threshold
ANOM_FAIL_N=3                # failures before success for fail_then_success
ANOM_PERIOD_JITTER=0.20      # beacon jitter tolerance
ANOM_PERIOD_MIN_N=6          # minimum samples for periodic
ANOM_ENTROPY_MIN=7.0         # entropy_str threshold
ANOM_OFFHOURS_MIN=5          # min events in the bad-hours window
ANOM_OFFHOURS="00:00-06:00"  # off-hours window

anomaly_init() {
  ANOM_WORK="$TMPROOT/anomaly"
  mkdir -p "$ANOM_WORK" 2>/dev/null
}

_anom_out() { echo "${ANOM_WORK:-$TMPROOT/anomaly}/anomaly_${1}.tsv"; }

anomaly_run() {
  local reducer="$1" tsv="$2"
  shift 2
  [[ -f "$tsv" ]] && [[ -s "$tsv" ]] || { ANOM_MATCH=0; return 1; }
  [[ -n "$ANOM_WORK" ]] || anomaly_init

  local out
  out=$(_anom_out "$reducer")
  : > "$out"

  case "$reducer" in
    burst_top)          _anom_burst_top "$tsv" "$out" "$@" ;;
    periodic)           _anom_periodic "$tsv" "$out" "$@" ;;
    record_gap)         _anom_record_gap "$tsv" "$out" "$@" ;;
    time_gap)           _anom_time_gap "$tsv" "$out" "$@" ;;
    offhours)           _anom_offhours "$tsv" "$out" "$@" ;;
    fail_then_success)  _anom_fail_then_success "$tsv" "$out" "$@" ;;
    first_seen)         _anom_first_seen "$tsv" "$out" "$@" ;;
    entropy_str)        _anom_entropy_str "$tsv" "$out" "$@" ;;
    *)                  return 1 ;;
  esac

  [[ -f "$out" ]] || { ANOM_MATCH=0; return 1; }
  ANOM_MATCH=$(wc -l < "$out" 2>/dev/null || echo 0)
  (( ANOM_MATCH > 0 )) && { cat "$out"; return 0; }
  return 1
}

anomaly_emit() {
  local reducer="$1" sev="$2" cat="$3" title="$4" target="$5"
  shift 5
  local detail=""
  while (($#)); do
    [[ "$1" == "--detail" ]] && { detail="$2"; shift 2; }
    shift
  done

  local out rows
  out=$(_anom_out "$reducer")
  rows=""
  [[ -f "$out" ]] && rows=$(head -10 "$out" | sed 's/^/  /')

  finding_detailed \
    "$sev" "$cat" "$title" "$target" \
    "Anomaly reducer '${reducer}' flagged population outliers in this artifact. Findings are precision-filtered by population statistics (median/IQR gating) rather than absolute cutoffs, and warrant manual review before escalation." \
    "MEDIUM" \
    --evidence "Anomaly reducer: ${reducer}" \
    ${detail:+--evidence "Detail: ${detail}"} \
    --evidence "Matched rows:" \
    --evidence "$rows" \
    --recommend "Manually review the flagged entities and their surrounding context" \
    --recommend "Cross-correlate flagged hosts/keys with juicy-string and file findings" \
    --recommend "Re-run with a wider population baseline before declaring a compromise"
}

# ─── Reducers ────────────────────────────────────────────────────────────────

# burst_top: `ts \t key [subkey]` counting per key, median/IQR-gated.
_anom_burst_top() {
  local tsv="$1" out="$2"
  shift 2
  local thresh="${1:-$ANOM_BURST_N}"
  local counts="$out.counts"
  awk -F'\t' '$2 != "" { c[$2]++ } END { for (k in c) print c[k] "\t" k }' "$tsv" \
    | sort -t$'\t' -k1,1rn > "$counts"

  awk -F'\t' -v thresh="$thresh" '
  {
    c[NR] = $1; key[NR] = $2; n = NR
  }
  END {
    if (n == 0) exit
    for (i = 1; i <= n; i++) v[i] = c[i]
    for (i = 1; i <= n; i++)
      for (j = i + 1; j <= n; j++)
        if (v[j] < v[i]) { t = v[i]; v[i] = v[j]; v[j] = t }
    med = (n % 2) ? v[int((n + 1) / 2)] : (v[n / 2] + v[n / 2 + 1]) / 2
    qi = int((n + 1) / 4); if (qi < 1) qi = 1
    q3i = int(3 * (n + 1) / 4); if (q3i > n) q3i = n
    iqr = v[q3i] - v[qi]
    cut = med + 2 * iqr
    if (iqr == 0) cut = med + 1
    if (cut < thresh) cut = thresh
    for (i = 1; i <= n; i++)
      if (c[i] >= cut) print key[i] "\t" c[i]
  }' "$counts" | sort -t$'\t' -k2,2rn > "$out"
  rm -f "$counts"
}

# periodic: sorted `ts \t key [subkey]`; regular-interval beaconing per key.
_anom_periodic() {
  local tsv="$1" out="$2"
  shift 2
  local jitter="${1:-$ANOM_PERIOD_JITTER}" min_n="${2:-$ANOM_PERIOD_MIN_N}"
  sort -t$'\t' -k2,2 -k1,1n "$tsv" | awk -F'\t' -v jit="$jitter" -v minn="$min_n" '
  {
    key = $2; ts = $1 + 0
    if (key == prev_key) {
      delta = ts - prev_ts
      if (delta > 0 && delta < 3600) {
        deltas[key] = deltas[key] ? deltas[key] "\t" delta : delta
        count[key]++
      }
    }
    prev_key = key; prev_ts = ts
  }
  END {
    for (k in deltas) {
      n = split(deltas[k], d, "\t")
      if (n < minn) continue
      sum = 0; sum2 = 0
      for (i = 1; i <= n; i++) { sum += d[i]; sum2 += d[i] * d[i] }
      mean = sum / n
      variance = (sum2 / n) - (mean * mean)
      if (variance < 0) variance = 0
      stddev = sqrt(variance)
      j = (mean > 0) ? (stddev / mean) : 1
      if (j < jit) printf "%s\t%d\t%.2f\t%.2f\n", k, n, mean, j
    }
  }' | sort -t$'\t' -k3,3rn > "$out"
}

# record_gap: `ts \t key \t id`; discontinuity in a monotonic id sequence.
_anom_record_gap() {
  local tsv="$1" out="$2"
  sort -t$'\t' -k2,2 -k1,1n "$tsv" | awk -F'\t' '
  {
    key = $2; id = $3 + 0
    if (key == prev_key && prev_id + 0 > 0) {
      gap = id - prev_id
      if (gap > 1) printf "%s\t%s\t%d\n", key, prev_id, gap
    }
    prev_key = key; prev_id = id
  }' > "$out"
}

# time_gap: `ts [key subkey]`; missing spans between consecutive timestamps.
_anom_time_gap() {
  local tsv="$1" out="$2"
  shift 2
  local gap_s="${1:-$ANOM_GAP_S}"
  sort -t$'\t' -k1,1n "$tsv" | awk -v g="$gap_s" -F'\t' '
  NR > 1 {
    diff = $1 - prev
    if (diff > g) printf "%s\t%s\t%.0f\n", prev, $1, diff
  }
  { prev = $1 }
  ' > "$out"
}

# offhours: `ts [key subkey]`; density inside the configured bad-hours window.
_anom_offhours() {
  local tsv="$1" out="$2"
  shift 2
  local mins="${1:-$ANOM_OFFHOURS_MIN}" window="${2:-$ANOM_OFFHOURS}"
  local start_h end_h
  start_h=$(printf '%s' "$window" | cut -d- -f1 | cut -d: -f1)
  end_h=$(printf '%s' "$window" | cut -d- -f2 | cut -d: -f1)
  awk -v s="$start_h" -v e="$end_h" -v mins="$mins" -F'\t' '
  {
    # ts accepted as epoch (%Y-%m-%d HH:MM:SS also tolerated: hour parsed below)
    h = $1
    if (h ~ /^[0-9]+$/) {
      cmd = "date -u -d @" h " +%H"
      cmd | getline h
      close(cmd)
    } else if (match(h, / [0-9]{2}:/)) {
      h = substr(h, RSTART + 1, 2) + 0
    } else h = -1
    if (h >= s && h <= e) hours[h]++
  }
  END {
    for (hh = s; hh <= e; hh++)
      if (hours[hh] >= mins) printf "%02d:00\t%d\n", hh, hours[hh]
  }' > "$out"
}

# fail_then_success: ordered `ts \t key \t subkey \t status` stream. A run of
# ANOM_FAIL_N failures followed by a success for the SAME key+subkey fires.
_anom_fail_then_success() {
  local tsv="$1" out="$2"
  shift 2
  local fail_n="${1:-$ANOM_FAIL_N}"
  sort -t$'\t' -k3,3 -k1,1n "$tsv" | awk -v fn="$fail_n" -F'\t' 'BEGIN { IGNORECASE = 1 }
  NR > 1 && $3 != prev_sub {
    # boundary in key/subkey: flush pending runs
    for (sk in pending)
      if (pending[sk] >= fn)
        printf "%s\t%s\t%d\t%s\n", sk, "no-success", pending[sk], "-"
    delete pending
  }
  {
    sk = $2 ":" $3
    st = $4
    if (st ~ /fail|denied|401|403|4625|error|invalid|rejected/) {
      if (!pending[sk]) pending[sk] = 0
      pending[sk]++
    } else if (st ~ /success|ok|200|4624|accepted|valid|logged/) {
      if (pending[sk] >= fn)
        printf "%s\t%s\t%d\t%s\n", sk, "then-success", pending[sk], $1
      delete pending[sk]
    } else {
      # neutral event does not break a failure run
      if (!pending[sk]) pending[sk] = 0
    }
    prev_sub = $3
  }
  ' > "$out"
}

# first_seen: `ts \t entity \t target` — earliest observation per pair.
# (The calling module decides what this means; the reducer is a pure transform.)
_anom_first_seen() {
  local tsv="$1" out="$2"
  sort -t$'\t' -k3,3 -k2,2 -k1,1n "$tsv" | awk -F'\t' '
  !seen[$2 FS $3] { print $1 "\t" $2 "\t" $3; seen[$2 FS $3] = 1 }
  ' > "$out"
}

# entropy_str: `string` or `key \t string` — Shannon entropy over bytes.
_anom_entropy_str() {
  local tsv="$1" out="$2"
  shift 2
  local thresh="${1:-$ANOM_ENTROPY_MIN}"
  awk -F'\t' -v t="$thresh" '
  {
    s = (NF >= 2) ? $2 : $1
    k = (NF >= 2) ? $1 : s
    n = split(s, chars, "")
    delete f
    for (i = 1; i <= n; i++) f[chars[i]]++
    e = 0
    for (c in f) { p = f[c] / n; e -= p * log(p) / log(2) }
    if (e >= t) printf "%s\t%.4f\n", k, e
  }' "$tsv" | sort -t$'\t' -k2,2rn > "$out"
}

# ─── Module: Suspicious Host Profile (pcap M9) ──────────────────────────────
# Collects per-host evidence rows (metric \t count) across checks and emits a
# single gated "Suspicious host profile" finding when a host carries several
# independent anomaly indicators — the precision-first top-tier signal.

# host_profile_add <host> <metric> <count>
host_profile_add() {
  local host="$1" metric="$2" count="${3:-1}"
  local f="$TMPROOT/correlation/host_profile.tsv"
  mkdir -p "$(dirname "$f")" 2>/dev/null
  printf '%s\t%s\t%s\n' "$host" "$metric" "$count" >> "$f"
}

# host_profile_findings <target>: emits per-host findings for hosts with >=3
# distinct anomaly indicators. Rows are (re)computed from the accumulator.
host_profile_findings() {
  local target="$1"
  local f="$TMPROOT/correlation/host_profile.tsv"
  [[ -f "$f" ]] || return 0

  local host hlist
  hlist=$(awk -F'\t' '$1 != "" { print $1 }' "$f" | sort -u)

  local metrics rows
  for host in $hlist; do
    metrics=$(awk -F'\t' -v h="$host" '$1 == h { n++ } END { print n + 0 }' "$f")
    (( metrics >= 3 )) || continue
    rows=$(awk -F'\t' -v h="$host" '$1 == h { print }' "$f" | sort -k2,2 | head -8 | sed 's/^/  /')
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_NETWORK" \
      "Suspicious host profile (multiple network anomalies)" \
      "$target" \
      "Host ${host} accumulated $metrics independent anomaly indicators across separate analysis signals (beaconing, encoding/exfil, scans, credential material, file extraction). Multiple weak signals on one host raise the joint confidence of attacker activity without relying on any single threshold." \
      "HIGH" \
      --evidence "Host: ${host}" \
      --evidence "Independent indicators: ${metrics}" \
      --evidence "$rows" \
      --recommend "Trace all flows involving this host end to end" \
      --recommend "Correlate with extracted files and juicy-string findings" \
      --recommend "Check host artifacts (execution, persistence) on the corresponding endpoints"
  done
}