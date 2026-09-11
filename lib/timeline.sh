#!/usr/bin/env bash
# MetaPEAS — Timeline Engine
# Normalizes timestamps from multiple sources, aggregates events, and renders chronological timelines.

# ─── Timeline Data Store ────────────────────────────────────────────────────
# events.tsv: timestamp | source | event_type | detail | finding_id

TIMELINE_DIR=""
TIMELINE_FILE=""

timeline_init() {
  TIMELINE_DIR="$TMPROOT/timeline"
  TIMELINE_FILE="$TIMELINE_DIR/events.tsv"
  mkdir -p "$TIMELINE_DIR" 2>/dev/null
  : > "$TIMELINE_FILE" 2>/dev/null
}

_timeline_file() { echo "${TIMELINE_FILE:-$TMPROOT/timeline/events.tsv}"; }

# ─── Add Event ──────────────────────────────────────────────────────────────
timeline_add_event() {
  local timestamp="$1" source="$2" event_type="$3" detail="$4" finding_id="${5:-}"
  local f; f=$(_timeline_file)
  mkdir -p "$(dirname "$f")" 2>/dev/null
  printf '%s\t%s\t%s\t%s\t%s\n' "$timestamp" "$source" "$event_type" "$detail" "$finding_id" \
    >> "$f"
}

# ─── Timestamp Normalization ────────────────────────────────────────────────
# Converts various timestamp formats to YYYY-MM-DD HH:MM:SS (UTC)

timeline_normalize() {
  local format="$1" raw="$2"
  case "$format" in
    epoch)
      date -u -d "@$raw" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    epoch_ms)
      local sec=$((raw / 1000))
      date -u -d "@$sec" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    epoch_us)
      local sec=$((raw / 1000000))
      date -u -d "@$sec" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    ntfs_filetime)
      # NTFS timestamps: 100-nanosecond intervals since 1601-01-01
      local epoch=$(( (raw - 116444736000000000) / 10000000 ))
      date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    mac_absolute)
      # macOS absolute time: seconds since 2001-01-01
      local epoch=$((raw + 978307200))
      date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    unix)
      date -u -d "@$raw" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
    iso8601|*)
      # Assume already parseable or pass through
      date -u -d "$raw" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw" ;;
  esac
}

# ─── NTFS Timestamp Parsing ────────────────────────────────────────────────
# Parses the 8-byte hex NTFS timestamp from fls/mmls output

timeline_ntfs_parse() {
  local hex_ts="$1"
  # Remove 0x prefix if present
  hex_ts="${hex_ts#0x}"
  hex_ts="${hex_ts#0X}"
  # Convert hex to decimal
  local decimal
  decimal=$(printf '%d' "0x${hex_ts}" 2>/dev/null)
  if (( decimal > 0 )); then
    timeline_normalize ntfs_filetime "$decimal"
  else
    echo "$hex_ts"
  fi
}

# ─── Event Clustering ──────────────────────────────────────────────────────
# Groups events into clusters based on time proximity

timeline_cluster_events() {
  local window="${1:-60}"  # default 60 seconds
  local file; file=$(_timeline_file)

  [[ -f "$file" ]] || return
  [[ -s "$file" ]] || return

  local cluster_id=0
  local cluster_start=""
  local cluster_events=0

  sort -t$'\t' -k1,1 "$file" | while IFS=$'\t' read -r ts src etype detail fid; do
    local epoch
    epoch=$(date -d "$ts" +%s 2>/dev/null || true)

    if [[ -z "$cluster_start" ]]; then
      cluster_start="$epoch"
      cluster_events=1
    elif (( epoch - cluster_start <= window )); then
      cluster_events=$((cluster_events + 1))
    else
      if (( cluster_events > 1 )); then
        echo "CLUSTER:${cluster_start}:${cluster_events}"
      fi
      cluster_start="$epoch"
      cluster_events=1
    fi
  done
}

# ─── Timeline Rendering ────────────────────────────────────────────────────

timeline_render() {
  (( QUIET )) && return
  local file; file=$(_timeline_file)

  [[ -f "$file" ]] || return
  [[ -s "$file" ]] || return

  section "TIMELINE"

  # Count events
  local total
  total=$(wc -l < "$file")

  # Render table header
  printf '  %s%-22s  %-30s  %-14s  %s%s\n' "$DIM" "Time" "Event" "Source" "Ref" "$RESET"
  printf '  %s%s%s\n' "$DIM" "────────────────────────────────────────────────────────────────────────────────────────" "$RESET"

  # Render sorted events
  sort -t$'\t' -k1,1 "$file" | while IFS=$'\t' read -r ts src etype detail fid; do
    local src_color="$DIM"
    case "$src" in
      *finding*)   src_color="$CLR_ARROW" ;;
      *network*)   src_color="$M" ;;
      *filesystem*) src_color="$C" ;;
      *memory*)    src_color="$Y" ;;
      *browser*)   src_color="$G" ;;
      *registry*)  src_color="$R" ;;
      *prefetch*)  src_color="$W" ;;
    esac

    local etype_color=""
    case "$etype" in
      FINDING)   etype_color="$CLR_POTENTIAL" ;;
      CREATE)    etype_color="$G" ;;
      EXECUTE)   etype_color="$R" ;;
      DELETE)    etype_color="$Y" ;;
      DOWNLOAD)  etype_color="$C" ;;
      CONNECT)   etype_color="$M" ;;
      PERSIST)   etype_color="$CLR_POTENTIAL" ;;
      MODIFIED)  etype_color="$G" ;;
      ACCESSED)  etype_color="$C" ;;
      CHANGED)   etype_color="$Y" ;;
      BORN)      etype_color="$M" ;;
      FILESYSTEM_ACTIVITY) etype_color="$C" ;;
    esac

    printf '  %-22s  %s%-30s%s  %s%-14s%s  %s%s%s\n' \
      "$DIM$ts$RESET" \
      "${etype_color:-$W}" "$detail" "$RESET" \
      "$src_color" "$src" "$RESET" \
      "$DIM" "$fid" "$RESET"
  done

  printf '\n  %sNote: All timestamps are UTC. Events span %s occurrence(s).%s\n\n' "$DIM" "$total" "$RESET"
}

# ─── Compact Timeline (for terminal) ───────────────────────────────────────

timeline_render_compact() {
  (( QUIET )) && return
  local file; file=$(_timeline_file)
  [[ -f "$file" ]] && [[ -s "$file" ]] || return

  local total
  total=$(wc -l < "$file")

  # Show only significant events (exclude routine ones)
  printf '  %sTimeline events: %d total%s\n' "$DIM" "$total" "$RESET"
  sort -t$'\t' -k1,1 "$file" | while IFS=$'\t' read -r ts src etype detail fid; do
    case "$etype" in
      FINDING|EXECUTE|CONNECT|PERSIST|DOWNLOAD)
        printf '  %s→%s %s %s%s%s\n' "$CLR_ARROW" "$RESET" "$ts" "$W" "$detail" "$RESET" ;;
    esac
  done
}

# ─── Timeline Statistics ───────────────────────────────────────────────────

timeline_stats() {
  local file; file=$(_timeline_file)
  [[ -f "$file" ]] || { echo "0 0 0"; return; }
  [[ -s "$file" ]] || { echo "0 0 0"; return; }

  local total
  total=$(wc -l < "$file")
  local first_ts last_ts
  first_ts=$(sort -t$'\t' -k1,1 "$file" | head -1 | cut -f1)
  last_ts=$(sort -t$'\t' -k1,1 "$file" | tail -1 | cut -f1)

  local first_epoch last_epoch duration=0
  first_epoch=$(date -d "$first_ts" +%s 2>/dev/null || true)
  last_epoch=$(date -d "$last_ts" +%s 2>/dev/null || true)
  (( first_epoch > 0 && last_epoch > 0 )) && duration=$((last_epoch - first_epoch))

  echo "$total $duration $first_ts"
}

# ─── Timeline Bucket Helper (used by mactimeline) ──────────────────────────
# Usage: timeline_add_bucket <ts> <verb> <count> <etype>
# verb/count are informational text; etype is MODIFIED|ACCESSED|CHANGED|BORN|FILESYSTEM_ACTIVITY
timeline_add_bucket() {
  local ts="$1" verb="$2" count="$3" etype="$4"
  timeline_add_event "$ts" "filesystem" "$etype" "$count file(s) $verb" ""
}

# ─── Initialize (deferred — called after TMPROOT is set) ───────────────────
