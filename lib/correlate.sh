#!/usr/bin/env bash
# MetaPEAS — Correlation Engine
# Builds activity chains by linking events (files, processes, network, time) across artifact types.

# ─── Data Structures (TSV-based) ────────────────────────────────────────────
# events.tsv:       timestamp | source | event_type | detail | finding_id
# files.tsv:        hash | filepath | timestamps | finding_id
# connections.tsv:  timestamp | src_ip | dst_ip | src_port | dst_port | protocol | pid
# chains.tsv:       chain_id | step_order | event_type | event_detail | finding_id
# provenance.tsv:   timestamp | source_hash | source_path | result_hash | result_path

# CORR_DIR is set by correlate_init() after TMPROOT is set
CORR_DIR=""

correlate_init() {
  CORR_DIR="$TMPROOT/correlation"
  mkdir -p "$CORR_DIR" 2>/dev/null
}

_corr_dir() { echo "${CORR_DIR:-$TMPROOT/correlation}"; }

# ─── Record Functions ───────────────────────────────────────────────────────

correlate_event_record() {
  local timestamp="$1" source="$2" event_type="$3" detail="$4" finding_id="${5:-}"
  local dir; dir=$(_corr_dir)
  mkdir -p "$dir" 2>/dev/null
  printf '%s\t%s\t%s\t%s\t%s\n' "$timestamp" "$source" "$event_type" "$detail" "$finding_id" \
    >> "$dir/events.tsv"
}

# correlate_ts_epoch <epoch>: UTC 'YYYY-MM-DD HH:MM:SS' from an evidence epoch.
correlate_ts_epoch() {
  local epoch="${1:-}"
  [[ "$epoch" =~ ^[0-9]+$ ]] || { echo "$epoch"; return; }
  date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$epoch"
}

# Evidence-timestamp event record: chains must be anchored to real observation
# times coming from the artifact, never to analysis wall-clock time. Modules
# pass the epoch/time seen in the evidence (frame.time_epoch, NTFS filetime…).
correlate_event_evidence() {
  local epoch="$1" source="$2" event_type="$3" detail="$4" finding_id="${5:-}"
  correlate_event_record "$(correlate_ts_epoch "$epoch")" "$source" "$event_type" "$detail" "$finding_id"
}

correlate_file_record() {
  local filepath="$1" hash="$2" timestamps="${3:-}" finding_id="${4:-}"
  local dir; dir=$(_corr_dir)
  mkdir -p "$dir" 2>/dev/null
  printf '%s\t%s\t%s\t%s\n' "$hash" "$filepath" "$timestamps" "$finding_id" \
    >> "$dir/files.tsv"
}

correlate_connection_record() {
  local timestamp="$1" src_ip="$2" dst_ip="$3" src_port="$4" dst_port="$5" protocol="$6" pid="${7:-}"
  local dir; dir=$(_corr_dir)
  mkdir -p "$dir" 2>/dev/null
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$timestamp" "$src_ip" "$dst_ip" "$src_port" "$dst_port" "$protocol" "$pid" \
    >> "$dir/connections.tsv"
}

# ─── Chain Building ─────────────────────────────────────────────────────────
# Links events within a time window into activity chains.
# Default window: 300 seconds (5 minutes)

correlate_build_chains() {
  local window="${1:-300}"
  local events_file="$(_corr_dir)/events.tsv"

  [[ -f "$events_file" ]] || return
  [[ -s "$events_file" ]] || return

  local chain_counter=0
  local -a chain_events=()
  local chain_start=""
  local prev_epoch=""

  # Sort events by timestamp
  sort -t$'\t' -k1,1 "$events_file" > "$(_corr_dir)/events_sorted.tsv"

  while IFS=$'\t' read -r ts src etype detail fid; do
    # Evidence-only chains: findings records are stamped at *analysis* time by
    # finding_detailed, so they are excluded — chains must reflect real artifact
    # timestamps (connections, downloads, executions) or they mislead the case.
    [[ "$src" == "finding" ]] && continue

    # Convert timestamp to epoch for comparison
    local epoch
    epoch=$(date -d "$ts" +%s 2>/dev/null || true)
    [[ -n "$epoch" ]] || continue

    if [[ -z "$chain_start" ]]; then
      # Start a new chain
      chain_start="$epoch"
      chain_events=("$ts|$src|$etype|$detail|$fid")
    elif (( epoch - chain_start <= window )); then
      # Events within window — add to current chain
      chain_events+=("$ts|$src|$etype|$detail|$fid")
    else
      # Window exceeded — emit the current chain if it has multiple events
      if (( ${#chain_events[@]} >= 2 )); then
        chain_counter=$((chain_counter + 1))
        _emit_chain "$chain_counter" "${chain_events[@]}"
      fi
      # Start new chain
      chain_start="$epoch"
      chain_events=("$ts|$src|$etype|$detail|$fid")
    fi
    prev_epoch="$epoch"
  done < "$(_corr_dir)/events_sorted.tsv"

  # Emit final chain
  if (( ${#chain_events[@]} >= 2 )); then
    chain_counter=$((chain_counter + 1))
    _emit_chain "$chain_counter" "${chain_events[@]}"
  fi
}

_emit_chain() {
  local chain_id="$1"
  shift
  local -a events=("$@")

  printf '%s\n' "" >> "$(_corr_dir)/chains.tsv"
  printf 'CHAIN_%03d\n' "$chain_id" >> "$(_corr_dir)/chains.tsv"

  local step=0
  for event in "${events[@]}"; do
    step=$((step + 1))
    IFS='|' read -r ts src etype detail fid <<< "$event"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$chain_id" "$step" "$ts" "$etype" "$detail" "$fid" \
      >> "$(_corr_dir)/chains_detail.tsv"
  done
}

# ─── Chain Rendering ────────────────────────────────────────────────────────

correlate_render_chains() {
  (( QUIET )) && return

  local chains_file="$(_corr_dir)/chains_detail.tsv"
  [[ -f "$chains_file" ]] || return
  [[ -s "$chains_file" ]] || return

  section "CORRELATION — ACTIVITY CHAINS"

  local current_chain=""
  while IFS=$'\t' read -r chain_id step ts etype detail fid; do
    if [[ "$chain_id" != "$current_chain" ]]; then
      [[ -n "$current_chain" ]] && printf '\n'
      current_chain="$chain_id"
      printf '%s  [%s]%s %s\n' "${CLR_CHAIN:-}$BOLD" "$chain_id" "$RESET" "$(_chain_title "$chain_id")"
    fi
    printf '%s    →%s %s %s%s%s\n' "${CLR_CHAIN:-}$BOLD" "$RESET" "$ts" "$W" "$detail" "$RESET"
  done < "$chains_file"

  printf '\n'
}

_chain_title() {
  local chain_id="$1"
  local chains_file="$(_corr_dir)/chains_detail.tsv"

  # Analyze chain content to generate a descriptive title
  local has_download=0 has_execution=0 has_network=0 has_persistence=0 has_cleanup=0
  while IFS=$'\t' read -r cid _ _ etype detail _; do
    [[ "$cid" != "$chain_id" ]] && continue
    case "$detail" in
      *download*|*Download*|*extract*|*Extract*) has_download=1 ;;
      *execut*|*Execut*|*Prefetch*|*ran*)         has_execution=1 ;;
      *network*|*Network*|*connect*|*Connect*|*connection*) has_network=1 ;;
      *persist*|*Persist*|*"Run key"*|*scheduled*)  has_persistence=1 ;;
      *delet*|*Delet*|*clean*|*Clean*)             has_cleanup=1 ;;
    esac
  done < "$chains_file"

  local title=""
  (( has_download )) && title="${title}Download → "
  (( has_execution )) && title="${title}Execute → "
  (( has_network )) && title="${title}Network → "
  (( has_persistence )) && title="${title}Persistence → "
  (( has_cleanup )) && title="${title}Cleanup"

  # Remove trailing " → "
  title="${title% → }"
  [[ -z "$title" ]] && title="Related events"
  echo "$title"
}

# ─── Find Related Findings ─────────────────────────────────────────────────
correlate_find_related() {
  local finding_id="$1"
  local files_file="$(_corr_dir)/files.tsv"
  local events_file="$(_corr_dir)/events.tsv"

  [[ -f "$files_file" ]] || return

  # Find file hash for this finding
  local target_hash
  target_hash=$(grep -F "$finding_id" "$files_file" 2>/dev/null | cut -f1 | head -1)
  [[ -n "$target_hash" ]] || return

  # Find other findings with same hash
  local related
  related=$(grep -F "$target_hash" "$files_file" 2>/dev/null | grep -vF "$finding_id" | cut -f4 | sort -u)
  echo "$related"
}

# ─── Correlation Summary ────────────────────────────────────────────────────

correlate_summary() {
  local events_file="$(_corr_dir)/events.tsv"
  local connections_file="$(_corr_dir)/connections.tsv"
  local chains_detail="$(_corr_dir)/chains_detail.tsv"

  local event_count=0 chain_count=0 connection_count=0

  [[ -f "$events_file" ]] && event_count=$(wc -l < "$events_file")
  [[ -f "$chains_detail" ]] && chain_count=$(sort -u -t$'\t' -k1,1 "$chains_detail" 2>/dev/null | wc -l)
  [[ -f "$connections_file" ]] && connection_count=$(wc -l < "$connections_file")

  log "    Events recorded           : $event_count"
  log "    Activity chains          : $chain_count"
  log "    Network connections      : $connection_count"
}
