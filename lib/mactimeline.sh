#!/usr/bin/env bash
# MetaPEAS — MAC Timeline & Timestomping Engine
# Builds a M/A/C/B (Modified / Accessed / Changed / Born) timeline from a
# filesystem bodyfile (fls -m) and detects timestamp-manipulation anomalies.
# Shared by the disk (EXT) and NTFS playbooks.

# ─── Bodyfile Build ─────────────────────────────────────────────────────────
# fls -m output is a bodyfile: MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime
# (epoch seconds; crtime may be 0 on filesystems without birth time).
mac_timeline_build() {
  local f="$1" body="$2" sectors="${3:-}"
  if ! command -v fls >/dev/null 2>&1; then
    return 1
  fi
  local -a opts=(-r -m /)
  [[ -n "$sectors" && "$sectors" =~ ^[0-9]+$ ]] && opts+=(-o "$sectors")
  fls "${opts[@]}" "$f" > "$body" 2>/dev/null
  [[ -s "$body" ]]
}

# ─── Event File (epoch | TAG | name), used for rendering + buckets ──────────
_mac_events_file() {
  local body="$1"
  local out="${TMPROOT:-/tmp}/mac_events.tsv"
  [[ -s "$body" ]] || { : > "$out"; echo "$out"; return 0; }

  # Single pass over the bodyfile: 4 events per file (A/M/C/B), skipping
  # non-numeric or zero timestamps. One awk process, no per-line bash.
  awk -F'|' '
    {
      if (NF < 11) next
      if ($2 == "") next
      if ($8  ~ /^[0-9]+$/ && $8  > 0) print $8  "\tA\t" $2
      if ($9  ~ /^[0-9]+$/ && $9  > 0) print $9  "\tM\t" $2
      if ($10 ~ /^[0-9]+$/ && $10 > 0) print $10 "\tC\t" $2
      if ($11 ~ /^[0-9]+$/ && $11 > 0) print $11 "\tB\t" $2
    }' "$body" > "$out"
  echo "$out"
}

declare -A _MAC_DT_CACHE
_mac_epoch_dt() {
  local e="$1" v
  v="${_MAC_DT_CACHE[$e]:-}"
  if [[ -n "$v" ]]; then
    printf '%s' "$v"
    return
  fi
  v=$(date -u -d "@$e" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
  [[ -n "$v" ]] && _MAC_DT_CACHE[$e]="$v"
  printf '%s' "$v"
}

# Feed per-minute activity buckets into the global TIMELINE + correlation store
# so filesystem history shows up there (not just at scan time).
_mac_record_buckets() {
  local events="$1" buckets="${TMPROOT:-/tmp}/mac_buckets.tsv"
  local minute verb count ts etype
  [[ -s "$events" ]] || return 0

  # Bucket raw events into per-minute activity counts with a single pipeline:
  # awk buckets/minute, sort, count, keep minutes with >=3 events, newest first.
  local agg
  agg=$(awk -F'\t' '$1 ~ /^[0-9]+$/ { print int($1/60) "\t" $2 }' "$events" \
    | sort -n | uniq -c \
    | awk '$1 >= 3 { printf "%d\t%s\t%d\n", $2, $3, $1 }' | sort -t$'\t' -k1,1nr)
  [[ -n "$agg" ]] || return 0

  local n=0 total=0
  while IFS=$'\t' read -r minute verb count; do
    ((n++))
    if (( n > 50 )); then
      total=$((total + count))
      continue
    fi
    ts=$(_mac_epoch_dt $(( minute * 60 )))
    [[ -n "$ts" ]] || continue
    case "$verb" in
      modified) etype="MODIFIED" ;;
      accessed) etype="ACCESSED" ;;
      changed)  etype="CHANGED"  ;;
      created)  etype="BORN"     ;;
      *)        continue ;;
    esac
    timeline_add_bucket "$ts" "$verb" "$count" "$etype"
  done <<< "$agg"

  if (( total > 0 )); then
    local gmin
    gmin=$(cut -f1 "$agg" | head -1)
    timeline_add_bucket "$(_mac_epoch_dt $(( gmin * 60 )))" "processed" "$total" "FILESYSTEM_ACTIVITY"
  fi
}

# Record MAC buckets into global stores (always, even in quiet snapshots).
mac_record_timeline() {
  local body="$1"
  local events
  events=$(_mac_events_file "$body")
  _mac_record_buckets "$events"
}

# ─── MAC TIMELINE Rendering ─────────────────────────────────────────────────
mac_timeline_render() {
  (( QUIET )) && return
  local f="$1" body="$2" dump="${3:-}"
  [[ -n "$dump" ]] || dump="${INIT_OUT:-${TMPROOT:-/tmp}}/extracted/mactime.txt"
  mkdir -p "$(dirname "$dump")" 2>/dev/null

  [[ -f "$body" ]] && [[ -s "$body" ]] || { check_result_none "MAC timeline entries"; return 0; }

  report_check_header "MAC timeline"

  local events sorted epochmap
  events=$(_mac_events_file "$body")
  sorted="${TMPROOT:-/tmp}/mac_events_sorted.tsv"
  epochmap="${TMPROOT:-/tmp}/mac_epoch_map.tsv"
  sort -t$'\t' -k1,1nr "$events" > "$sorted"

  # Build epoch → "YYYY-MM-DD HH:MM:SS" map for UNIQUE epochs only (a handful
  # of date calls instead of one per timeline row).
  {
    while IFS=$'\t' read -r epoch tag name; do
      printf '%s\n' "$epoch"
    done < "$events"
  } | sort -nu | while read -r e; do
    printf '%s\t%s\n' "$e" "$(date -u -d "@$e" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
  done > "$epochmap"

  local total range min_e max_e
  total=$(wc -l < "$body")
  range=$(awk -F'|' '{
      for (i=8; i<=11; i++)
        if ($i ~ /^[0-9]+$/ && $i > 0) { if (m==0 || $i<m) m=$i; if ($i>M) M=$i }
    }
    END { printf "%s|%s", m, M }' "$body")
  min_e="${range%%|*}"; max_e="${range##*|}"

  # ─── Persist the FULL timeline (unlimited) for later review ───────────────
  # Join sorted events with the epoch map in awk (single pass, no per-row bash
  # subshells), preserving newest-first order.
  {
    printf '# MetaPEAS MAC timeline — %s\n' "$f"
    printf '# Exported: %s UTC\n' "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'unknown')"
    printf '# Time (UTC)          Type  Path\n'
    awk -F'\t' -v OFS='\t' 'NR==FNR { m[$1]=$2; next }
      { printf "%s\t[%s]\t%s\n", ($1 in m ? m[$1] : $1), $2, $3 }' \
      "$epochmap" "$sorted"
  } > "$dump"

  local limit=40
  [[ "$MODE" == "quick" ]] && limit=15
  (( ${MACMODE:-0} )) && limit=999999

  log_value "Files" "$total"
  log_value "Activity spans" "$(_mac_epoch_dt "$min_e") → $(_mac_epoch_dt "$max_e")"
  log_value "Full MACTIME timeline" "$dump"

  printf '  %s%s  %-6s  %s%s\n' "$DIM" "Time" "Type" "Path" "$RESET"
  printf '  %s──────────────────────────────────────────────────────────%s\n' "$DIM" "$RESET"

  # Display rows come from the formatted dump (already newest-first); only a
  # bounded count is colorized so per-row date formatting is never needed here.
  tail -n "+4" "$dump" | head -n "$limit" | while IFS=$'\t' read -r dt tagcell name; do
    local tag tagcolor extra=""
    tag="${tagcell//[\[\]]/}"
    case "$tag" in
      M) tagcolor="$G" ;;
      A) tagcolor="$C" ;;
      C) tagcolor="$Y" ;;
      B) tagcolor="$M" ;;
    esac
    [[ "$name" == *"(deleted"* ]] && extra=" ${R}[del]${RESET}"
    printf '  %s%s%s  %s[%s]%s  %s%s%s%s\n' \
      "$DIM" "$dt" "$RESET" "$tagcolor" "$tag" "$RESET" "$DIM" "$name" "$extra" "$RESET"
  done

  if (( limit < 999999 )) && (( total > limit )); then
    log_dim "Displaying the $limit most recent events — full MAC timeline saved at: $dump"
  fi
}

# ─── Timestomping Analyzer (pure; one line per triggered rule) ──────────────
# Output: RULE|COUNT|ev1||ev2||...||ev5
# Rules:
#   R1 mtime after ctime          (impossible without tampering)          HIGH
#   R2 birth-time violations                                             HIGH
#   R3 zeroed timestamps                                                 POTENTIAL
#   R4 future-dated timestamps                                           POTENTIAL
#   R5 recent change on long-unmodified file >90d                        INTERESTING
#   R6 >=10 files with identical timestamp set                           INTERESTING
mac_timestomp_analyze() {
  local body="$1"
  [[ -s "$body" ]] || return 0

  local now now_cap
  now=$(date +%s 2>/dev/null || echo 0)
  now_cap=$(( now + 120 ))

  local md5 name inode mode uid gid size atime mtime ctime crtime
  local r1=0 r2=0 r3=0 r4=0 r5=0
  local -a e1=() e2=() e3=() e4=() e5=()
  declare -A sigs

  while IFS='|' read -r md5 name inode mode uid gid size atime mtime ctime crtime; do
    [[ -n "$md5" ]] || continue
    [[ -n "$name" ]] || continue
    [[ "$atime" =~ ^[0-9]+$ ]] || atime=0
    [[ "$mtime" =~ ^[0-9]+$ ]] || mtime=0
    [[ "$ctime" =~ ^[0-9]+$ ]] || ctime=0
    [[ "$crtime" =~ ^[0-9]+$ ]] || crtime=0

    # R1: mtime recorded after metadata-change time — impossible under normal
    # operations (any mtime change bumps ctime to >= that value).
    if (( mtime > 0 && ctime > 0 && mtime > ctime )); then
      r1=$((r1 + 1))
      (( ${#e1[@]} < 5 )) && e1+=("$name (atime=$atime mtime=$mtime ctime=$ctime crtime=$crtime)")
    fi

    # R2: birth time recorded AFTER the metadata-change (ctime) time —
    # impossible under normal operation. Every metadata update (touch,
    # chmod, link, write) advances ctime to "now", so a file cannot be born
    # after its own later metadata changes. Excluded by design: mtime/atime
    # EARLIER than birth is common on preserved-timestamp copies
    # (rsync -a, cp -p) and is not itself an anomaly.
    if (( crtime > 0 && ctime > 0 && crtime > ctime )); then
      r2=$((r2 + 1))
      (( ${#e2[@]} < 5 )) && e2+=("$name (atime=$atime mtime=$mtime ctime=$ctime crtime=$crtime)")
    fi

    # R3: zeroed mtime/atime/ctime (crtime may legitimately be 0 on some FS).
    if (( mtime == 0 )) || (( ctime == 0 )) || (( atime == 0 )); then
      r3=$((r3 + 1))
      (( ${#e3[@]} < 5 )) && e3+=("$name (atime=$atime mtime=$mtime ctime=$ctime crtime=$crtime)")
    fi

    # R4: any timestamp ahead of the acquisition window.
    if (( (atime > 0 && atime > now_cap) || (mtime > 0 && mtime > now_cap) \
      || (ctime > 0 && ctime > now_cap) || (crtime > 0 && crtime > now_cap) )); then
      r4=$((r4 + 1))
      (( ${#e4[@]} < 5 )) && e4+=("$name (atime=$atime mtime=$mtime ctime=$ctime crtime=$crtime)")
    fi

    # R5: metadata changed long after the file was last modified (touch/rewrite).
    if (( mtime > 0 && ctime > 0 && (ctime - mtime) > 7776000 )); then
      r5=$((r5 + 1))
      (( ${#e5[@]} < 5 )) && e5+=("$name (mtime=$mtime ctime=$ctime)")
    fi

    # R6 batch: identical (atime,mtime,ctime) sets shared by many files.
    if (( atime > 0 && mtime > 0 && ctime > 0 )); then
      local sig="$atime|$mtime|$ctime"
      sigs["$sig"]=$(( ${sigs["$sig"]:-0} + 1 ))
    fi
  done < "$body"

  local sig cnt
  local r6=0
  local -a e6=()
  for sig in "${!sigs[@]}"; do
    cnt="${sigs[$sig]}"
    if (( cnt >= 10 )); then
      r6=$((r6 + cnt))
      (( ${#e6[@]} < 5 )) && {
        local iat imt ict
        IFS='|' read -r iat imt ict <<< "$sig"
        e6+=("$cnt files: atime=$iat mtime=$imt ctime=$ict")
      }
    fi
  done
  (( r6 > 0 )) && printf 'R6\t%d\t%s\n' "$r6" "$(IFS='||'; echo "${e6[*]}")"

  (( r1 > 0 )) && printf 'R1\t%d\t%s\n' "$r1" "$(IFS='||'; echo "${e1[*]}")"
  (( r2 > 0 )) && printf 'R2\t%d\t%s\n' "$r2" "$(IFS='||'; echo "${e2[*]}")"
  (( r3 > 0 )) && printf 'R3\t%d\t%s\n' "$r3" "$(IFS='||'; echo "${e3[*]}")"
  (( r4 > 0 )) && printf 'R4\t%d\t%s\n' "$r4" "$(IFS='||'; echo "${e4[*]}")"
  (( r5 > 0 )) && printf 'R5\t%d\t%s\n' "$r5" "$(IFS='||'; echo "${e5[*]}")"
  return 0
}

# ─── Timestomping Findings (wraps the pure analyzer) ────────────────────────
_mac_emit_finding() {
  local sev="$1" cat="$2" title="$3" f="$4" assess="$5" conf="$6"
  shift 6
  local -a fev=()
  local entry
  for entry in "$@"; do
    fev+=( --evidence "$entry" )
  done
  finding_detailed \
    "$sev" "$cat" "$title" "$f" "$assess" "$conf" \
    "${fev[@]}" \
    --recommend "Confirm the flagged entries with istat/fsstat on the original evidence" \
    --recommend "Cross-correlate the anomaly window with network, log, and user activity" \
    --recommend "Recover original times from filesystem journaling where available"
}

mac_check_timestomp() {
  local f="$1" body="$2"

  report_check_header "Timestamp anomaly analysis"

  local out total=0 rule count evidence
  out=$(mac_timestomp_analyze "$body")

  if [[ -z "$out" ]]; then
    check_result_none "Timestamp anomalies"
    return 0
  fi

  local -a ev=() recs
  local entry
  while IFS=$'\t' read -r rule count evidence; do
    [[ -n "$rule" ]] || continue
    total=$((total + count))
    ev=()
    while IFS= read -r entry; do
      [[ -n "$entry" ]] && ev+=( "$entry" )
    done <<< "$(printf '%s' "$evidence" | sed 's/||/\n/g')"

    case "$rule" in
      R1)
        _mac_emit_finding \
          "HIGH" "$CATEGORY_ANTI_FORENSICS" \
          "Timestomped modification time" "$f" \
          "$count file(s) have a modification time recorded AFTER their metadata-change (ctime) time. Changing mtime always updates ctime to >= that value under normal operations, so mtime > ctime is a strong anti-forensic timestomping indicator; the recorded times cannot be produced by normal file operations." \
          "MEDIUM" "${ev[@]}" ;;
      R2)
        _mac_emit_finding \
          "HIGH" "$CATEGORY_ANTI_FORENSICS" \
          "Impossible timestamp sequence (birth-time violation)" "$f" \
          "$count file(s) show activity predating their recorded creation (birth) time, or a birth time after other timestamps. Such sequences are impossible under normal filesystem behavior and indicate metadata manipulation, clock rollback, or corruption." \
          "MEDIUM" "${ev[@]}" ;;
      R3)
        _mac_emit_finding \
          "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
          "Zeroed timestamps detected" "$f" \
          "$count file(s) have one or more zeroed mtime/atime/ctime values (epoch 0) — the classic result of timestamp-clear timestomping (e.g. touch -t 197001010000), which hides when files were created or modified." \
          "MEDIUM" "${ev[@]}" ;;
      R4)
        _mac_emit_finding \
          "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
          "Future-dated timestamps" "$f" \
          "$count file(s) carry timestamps ahead of the acquisition time. Future dates indicate clock anomalies or deliberate manipulation that moves evidence activity out of the observed window." \
          "MEDIUM" "${ev[@]}" ;;
      R5)
        _mac_emit_finding \
          "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
          "Recent metadata change on long-unmodified file" "$f" \
          "$count file(s) were unchanged for over 90 days yet show a recent metadata-change timestamp — consistent with content writes, permission edits, archive restores, or utilities that rewrite metadata." \
          "LOW" "${ev[@]}" ;;
      R6)
        _mac_emit_finding \
          "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
          "Batch timestamp modification" "$f" \
          "$count files share identical (atime, mtime, ctime) sets — a signature of batch timestamp-modification tools stamping an entire tree to one value in a single pass." \
          "LOW" "${ev[@]}" ;;
    esac
  done <<< "$out"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "Timestamp analysis: $total anomaly record(s)" ""
}

# ─── Juicy Hunt Over Timestomped File Contents ──────────────────────────────
# Files flagged by the timestamp rules are carved with icat and run through the
# juicy engine — a timestomped flag.txt / config / key may still hold the prize.
# Emits a guidance finding with the exact extraction command.
mac_check_flagged_content() {
  local f="$1" body="$2" sectors="${3:-}" dumpdir="${4:-}"

  [[ -s "$body" ]] || return 0
  (( JUICY_SCAN )) || return 0
  command -v icat >/dev/null 2>&1 || return 0

  local out
  out=$(mac_timestomp_analyze "$body")
  [[ -n "$out" ]] || return 0

  local -a flagged=()
  local rule count evidence entry nam
  while IFS=$'\t' read -r rule count evidence; do
    [[ -n "$rule" ]] || continue
    while IFS= read -r entry; do
      [[ -n "$entry" ]] || continue
      nam="${entry%% (*}"
      [[ -n "$nam" ]] && flagged+=("$nam")
    done <<< "$(printf '%s' "$evidence" | sed 's/||/\n/g')"
  done <<< "$out"

  [[ ${#flagged[@]} -gt 0 ]] || return 0

  [[ -n "$dumpdir" ]] || dumpdir="${INIT_OUT:-${TMPROOT:-/tmp}}/extracted/timestomped"
  mkdir -p "$dumpdir" 2>/dev/null

  report_check_header "Juicy scan of timestomped file contents"

  local before=$FINDINGS carved=0 inode carvefile
  local seen=""
  for nam in "${flagged[@]}"; do
    case "$seen" in *"|$nam"*) continue ;; esac
    seen+="|$nam"
    inode=$(awk -F'|' -v n="$nam" '$2 == n { print $3; exit }' "$body")
    [[ -n "$inode" && "$inode" =~ ^[0-9]+$ ]] || continue
    carvefile="$dumpdir/$inode"
    [[ -f "$carvefile" ]] && continue
    if icat ${sectors:+-o "$sectors"} "$f" "$inode" > "$carvefile" 2>/dev/null && [[ -s "$carvefile" ]]; then
      carved=$((carved + 1))
      juicy_scan "$carvefile" "timestomped-content"
    else
      rm -f "$carvefile"
    fi
  done

  if (( carved > 0 )); then
    log_value "Timestomped files carved" "$carved"
    log_value "Carved contents" "$dumpdir"
  else
    check_result_none "Carveable timestomped contents"
  fi

  local delta=$((FINDINGS - before))
  if (( delta > 0 )); then
    local icmd="icat ${sectors:+-o $sectors }$f <inode>"
    finding_detailed \
      "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Flag indicators in timestomped files" "$f" \
      "$delta juicy marker(s) (flags/credentials/keys) surfaced from $carved file(s) whose metadata the timestamp analysis flagged — tampered files can still carry recoverable secrets." \
      "MEDIUM" \
      --evidence "Tool source: icat (Sleuth Kit)" \
      --evidence "Carved contents stored at: $dumpdir" \
      --recommend "Manually re-carve a flagged file with: $icmd" \
      --recommend "Cross-check the full MAC timeline saved during the scan for the flagged paths" \
      --recommend "Recover deleted copies of these paths with tsk_recover"
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Juicy markers in timestomped contents" ""
  fi
}