#!/usr/bin/env bash
# MetaPEAS — Disk Image Playbook
# Partition analysis, filesystem detection, deleted data recovery, unallocated space analysis.

source "$ROOT/playbooks/_common.sh"
source "$ROOT/lib/mactimeline.sh"

playbook_disk() {
  local f="$1"
  local work="$TMPROOT/disk-$RANDOM"
  mkdir -p "$work"

  playbook_header "DISK / FILESYSTEM"

  # ─── Step 1: Image Format & Metadata ──────────────────────────────────
  _disk_check_format "$f" "$work"

  # ─── Step 2: Partition Analysis ───────────────────────────────────────
  _disk_check_partitions "$f" "$work"

  # ─── Step 3: Per-Partition Filesystem Analysis ────────────────────────
  _disk_check_filesystems "$f" "$work"

  # ─── Step 4: Deleted Data ─────────────────────────────────────────────
  _disk_check_deleted "$f" "$work"

  # ─── Step 4b: Deleted Content Juicy Hunt ───────────────────────────────
  _disk_hunt_deleted_content "$f" "$work" "$(_disk_first_partition_sector "$work")"

  # ─── Step 5: MAC Timeline & Timestomping ──────────────────────────────
  _disk_check_mac_timeline "$f" "$work"

  # ─── Step 6: Unallocated Space ────────────────────────────────────────
  _disk_check_unallocated "$f" "$work"

  # ─── Step 6: Dispatch to Filesystem-Specific Playbooks ────────────────
  _disk_dispatch_filesystem "$f" "$work"
}

# ─── Format Check ───────────────────────────────────────────────────────────
_disk_check_format() {
  local f="$1" work="$2"

  report_check_header "Image format analysis"

  # Detect format
  local magic
  magic=$(file_magic "$f")
  local desc
  desc=$(identify_file "$f")
  local fmt="RAW"
  case "$magic" in
    E01*)  fmt="E01 (Expert Witness Format)" ;;
    AFF*)  fmt="AFF (Advanced Forensic Format)" ;;
    VHD*)  fmt="VHD (Virtual Hard Disk)" ;;
    VHDX*) fmt="VHDX (Virtual Hard Disk Extended)" ;;
    QCOW*) fmt="QCOW2" ;;
    ZIP*)  fmt="ZIP (compressed image)" ;;
  esac

  log_value "Format" "$fmt"
  log_value "Magic"  "$magic"
  log_dim  "File: $desc"

  # Image integrity check
  local img_hash
  img_hash=$(sha256 "$f")
  log_value "SHA256" "${img_hash:0:32}"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "Disk image format: $fmt" ""
}

# ─── Partition Analysis ─────────────────────────────────────────────────────
_disk_check_partitions() {
  local f="$1" work="$2"
  local partition_info="$work/partitions.tsv"
  : > "$partition_info"

  report_check_header "Partition analysis"

  # GPT check via sgdisk
  if playbook_require sgdisk "GPT partition analysis"; then
    local sgdisk_out
    sgdisk_out=$(sgdisk -p "$f" 2>/dev/null)

    if printf '%s' "$sgdisk_out" | grep -q 'GPT'; then
      log_value "Scheme" "GPT"

      # Parse partitions
      parse_sgdisk_partitions "$sgdisk_out" > "$partition_info"

      # Verify GPT integrity
      local verify
      verify=$(sgdisk -v "$f" 2>&1)
      local primary_valid=1 backup_valid=1

      if printf '%s' "$verify" | grep -Eqi 'problem|mismatch|corrupt|invalid|error|backup'; then
        if printf '%s' "$verify" | grep -qi 'backup'; then
          backup_valid=0
        else
          primary_valid=0
        fi
      fi

      if (( ! primary_valid )) || (( ! backup_valid )); then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_ANTI_FORENSICS" \
          "GPT structure anomaly" \
          "$f" \
          "GPT validation reported an inconsistency. Primary and backup headers may not match, indicating possible corruption or tampering." \
          "MEDIUM" \
          --evidence "GPT validation output: $(printf '%s' "$verify" | head -5)" \
          --recommend "Compare primary and backup GPT headers manually" \
          --recommend "Inspect partition boundaries and unallocated space" \
          --recommend "Validate against acquisition records"
      else
        log_result_positive "GPT integrity" "valid (primary + backup)"
      fi

      # Check for overlapping partitions
      _disk_check_overlapping "$partition_info" "$f"
    fi

  elif playbook_require fdisk "Partition enumeration"; then
    local fdisk_out
    fdisk_out=$(fdisk -l "$f" 2>/dev/null)
    if printf '%s' "$fdisk_out" | grep -qi 'GPT'; then
      local scheme="unknown"
      printf '%s' "$fdisk_out" | grep -qi 'GPT' && scheme="GPT"
      printf '%s' "$fdisk_out" | grep -qi 'DOS\|MBR' && scheme="MBR"
      log_value "Scheme" "$scheme"
      parse_fdisk_output "$fdisk_out" > "$partition_info"
    fi
  fi

  # Also try mmls (TSK)
  if playbook_require mmls "TSK partition enumeration"; then
    local mmls_out
    mmls_out=$(playbook_run "mmls" mmls "$f" 2>/dev/null)
    playbook_output "TSK partition table" "$mmls_out" 30
  fi

  local part_count
  part_count=$(wc -l < "$partition_info" 2>/dev/null || true)
  log_value "Partitions found" "$part_count"
}

_disk_check_overlapping() {
  local part_file="$1" target="$2"
  [[ -s "$part_file" ]] || return

  # Simple overlap detection: check if any partition start falls within another
  while IFS=$'\t' read -r _ start1 end1 _ _; do
    [[ "$start1" =~ ^[0-9]+$ ]] || continue
    [[ "$end1" =~ ^[0-9]+$ ]] || continue
    while IFS=$'\t' read -r _ start2 end2 _ _; do
      [[ "$start2" =~ ^[0-9]+$ ]] || continue
      [[ "$start1" == "$start2" ]] && continue
      if (( start2 > start1 && start2 < end1 )); then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_ANTI_FORENSICS" \
          "Overlapping partitions detected" \
          "$target" \
          "Two partitions overlap in the partition table. This is unusual and may indicate partition table manipulation or intentional obfuscation." \
          "HIGH" \
          --evidence "Partition at sector $start1 overlaps with partition at sector $start2" \
          --recommend "Examine both partition contents" \
          --recommend "Check for hidden data in overlapping regions" \
          --recommend "Verify against original acquisition"
        return
      fi
    done < "$part_file"
  done < "$part_file"
}

# ─── Filesystem Detection ──────────────────────────────────────────────────
_disk_check_filesystems() {
  local f="$1" work="$2"

  report_check_header "Filesystem detection"

  if playbook_require fsstat "Filesystem metadata"; then
    local fs_out
    fs_out=$(playbook_run "fsstat" fsstat "$f" 2>/dev/null)
    playbook_output "Filesystem info" "$fs_out" 30

    # Detect filesystem type from output
    local fs_type=""
    if printf '%s' "$fs_out" | grep -qi 'NTFS'; then
      fs_type="NTFS"
    elif printf '%s' "$fs_out" | grep -qi 'FAT32\|FAT16\|FAT12'; then
      fs_type="FAT"
    elif printf '%s' "$fs_out" | grep -qi 'EXT4\|EXT3\|EXT2'; then
      fs_type="EXT"
    elif printf '%s' "$fs_out" | grep -qi 'exFAT'; then
      fs_type="exFAT"
    fi

    [[ -n "$fs_type" ]] && log_value "Filesystem" "$fs_type"
  fi
}

# ─── Deleted Data ──────────────────────────────────────────────────────────
_disk_check_deleted() {
  local f="$1" work="$2"

  report_check_header "Deleted file analysis"

  if playbook_require fls "Deleted file enumeration"; then
    local deleted
    deleted=$(playbook_run "fls-deleted" fls -r -d "$f" 2>/dev/null)
    local deleted_count
    deleted_count=$(printf '%s\n' "$deleted" | grep -c '[0-9]' || true)

    if (( deleted_count > 0 )); then
      log_value "Deleted entries" "$deleted_count"

      # Check for deleted executables
      local deleted_exes
      deleted_exes=$(printf '%s\n' "$deleted" | grep -Ei '\.(exe|dll|scr|com|msi|ps1|bat|cmd|vbs)$' | head -n 20)
      if [[ -n "$deleted_exes" ]]; then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_FILE_SYSTEM" \
          "Deleted executables found" \
          "$f" \
          "Deleted executable files detected in the filesystem. These may preserve evidence of attacker activity or user actions." \
          "MEDIUM" \
          --evidence "Deleted executables found:" \
          --evidence "$deleted_exes" \
          --recommend "Recover deleted executables with tsk_recover" \
          --recommend "Analyze recovered files (PE structure, strings, imports)" \
          --recommend "Check execution artifacts (Prefetch, Amcache) for recovered files"
      fi

      # Check for deleted archives
      local deleted_archives
      deleted_archives=$(printf '%s\n' "$deleted" | grep -Ei '\.(zip|7z|rar|tar|gz)$' | head -n 10)
      if [[ -n "$deleted_archives" ]]; then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_FILE_SYSTEM" \
          "Deleted archives found" \
          "$f" \
          "Deleted archive files detected. Archives may contain exfiltrated data or attacker tools." \
          "MEDIUM" \
          --evidence "Deleted archives:" \
          --evidence "$deleted_archives" \
          --recommend "Recover deleted archives" \
          --recommend "Analyze archive contents"
      fi

      # General deleted files finding if many entries
      if (( deleted_count > 10 )); then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_FILE_SYSTEM" \
          "Multiple deleted filesystem entries detected" \
          "$f" \
          "$deleted_count deleted entries found. This may indicate file cleanup activity or normal user behavior." \
          "LOW" \
          --evidence "Total deleted entries: $deleted_count" \
          --recommend "Review deleted entry types and timestamps" \
          --recommend "Correlate deletion timestamps with other activity" \
          --recommend "Prioritize high-value files for recovery"
      fi

      # Record for timeline
      correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
        "filesystem" "DISCOVERED" "$deleted_count deleted entries" ""
    else
      check_result_none "Deleted entries"
    fi
  fi
}

# ─── Deleted Content Juicy Hunt ─────────────────────────────────────────────
# Deleted files can still hold the flag/secret (tsk_recover restores their
# contents). Recover them, run the juicy engine over the contents, and give the
# user the exact extraction command for manual follow-up.
_disk_hunt_deleted_content() {
  local f="$1" work="$2" sectors="${3:-}"

  (( JUICY_SCAN )) || return 0
  command -v icat >/dev/null 2>&1 || return 0
  command -v tsk_recover >/dev/null 2>&1 || return 0

  report_check_header "Deleted content juicy analysis"

  local rec_dir="${INIT_OUT:-$work}/extracted/deleted-carvings"
  mkdir -p "$rec_dir"
  tsk_recover ${sectors:+-o "$sectors"} "$f" "$rec_dir" >/dev/null 2>&1
  local rec_count
  rec_count=$(find "$rec_dir" -type f 2>/dev/null | wc -l)

  if (( rec_count == 0 )); then
    rm -rf "$rec_dir"
    check_result_none "Recoverable deleted content"
    return
  fi
  log_value "Deleted files recovered" "$rec_count"

  local idx=0 before=$FINDINGS rf cap=25
  [[ "$MODE" == "deep" ]] && cap=100
  while IFS= read -r -d '' rf; do
    ((idx++))
    (( idx > cap )) && { log_dim "Capped juicy scan at $cap recovered deleted files"; break; }
    juicy_scan "$rf" "deleted-content"
  done < <(find "$rec_dir" -type f -print0 2>/dev/null | sort -z)

  local delta=$((FINDINGS - before))
  if (( delta > 0 )); then
    local icmd="icat ${sectors:+-o $sectors }$f <inode>"
    finding_detailed \
      "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Flag indicators in deleted file contents" "$f" \
      "$delta juicy marker(s) (flags/credentials/keys) surfaced from $rec_count deleted file(s) recovered out of the filesystem — deleted evidence can still yield the objective." \
      "MEDIUM" \
      --evidence "Tool source: tsk_recover / icat (Sleuth Kit)" \
      --evidence "Recovered contents stored at: $rec_dir" \
      --recommend "Re-run full extraction with: tsk_recover ${sectors:+-o $sectors }$f <outdir>" \
      --recommend "Manually carve one entry with: $icmd" \
      --recommend "Review the entry type and surrounding files for the recovered marker"
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Juicy markers in deleted contents" ""
  else
    log_dim "No juicy markers in recovered deleted content"
  fi
}

# Best-effort filesystem offset from sgdisk partition info (start sector).
_disk_first_partition_sector() {
  local work="$1"
  [[ -s "$work/partitions.tsv" ]] || return 0
  local s
  s=$(head -1 "$work/partitions.tsv" | cut -f2 2>/dev/null)
  [[ "$s" =~ ^[0-9]+$ ]] && printf '%s' "$s"
}

# ─── MAC Timeline & Timestomping ────────────────────────────────────────────
_disk_check_mac_timeline() {
  local f="$1" work="$2"

  local body="$work/mac_body.txt"
  local sectors
  sectors=$(_disk_first_partition_sector "$work")

  mac_timeline_build "$f" "$body" "$sectors" || { check_result_none "MAC timeline entries"; return 0; }

  mac_record_timeline "$body"
  mac_timeline_render "$f" "$body" "${INIT_OUT:-$work}/extracted/mactime.txt"
  mac_check_timestomp "$f" "$body"
  mac_check_flagged_content "$f" "$body" "$sectors" "${INIT_OUT:-$work}/extracted/timestomped"
}

# ─── Unallocated Space ─────────────────────────────────────────────────────
_disk_check_unallocated() {
  local f="$1" work="$2"

  [[ "$MODE" == "quick" ]] && return

  report_check_header "Unallocated space analysis"

  if cmd_exists tsk_recover; then
    local unalloc_dir="$work/unallocated"
    mkdir -p "$unalloc_dir"
    local recovered
    recovered=$(playbook_run "tsk_recover" tsk_recover -e "$f" "$unalloc_dir" 2>/dev/null)
    local recovered_count
    recovered_count=$(find "$unalloc_dir" -type f 2>/dev/null | wc -l)

    if (( recovered_count > 0 )); then
      log_value "Files recovered from unallocated" "$recovered_count"
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_FILE_SYSTEM" \
        "Data recovered from unallocated space" \
        "$f" \
        "$recovered_count file(s) recovered from unallocated space using file carving. These may contain relevant evidence." \
        "MEDIUM" \
        --evidence "Recovered $recovered_count files from unallocated space" \
        --recommend "Analyze recovered files by type" \
        --recommend "Check for executables, archives, and documents" \
        --recommend "Examine file contents for relevant data"

      # Recursively analyze recovered files
      while IFS= read -r -d '' rf; do
        analyze_one "$rf"
      done < <(find "$unalloc_dir" -type f -print0 2>/dev/null)
    else
      check_result_none "Recoverable files in unallocated space"
    fi
  fi
}

# ─── Filesystem Dispatch ───────────────────────────────────────────────────
_disk_dispatch_filesystem() {
  local f="$1" work="$2"

  # Whole-image detection (raw filesystem images without a partition table)
  if cmd_exists fsstat; then
    local fs_out
    fs_out=$(fsstat "$f" 2>/dev/null | head -20)

    if printf '%s' "$fs_out" | grep -qi 'NTFS'; then
      log "    ${C}Dispatching to NTFS analysis...${RESET}"
      if [[ -f "$ROOT/playbooks/ntfs.sh" ]]; then
        source "$ROOT/playbooks/ntfs.sh"
        playbook_ntfs "$f" "$work"
      fi
    elif printf '%s' "$fs_out" | grep -qi 'FAT'; then
      log "    ${C}Dispatching to FAT analysis...${RESET}"
      _disk_fat_analysis "$f" "$work"
    elif printf '%s' "$fs_out" | grep -qi 'EXT4\|EXT3\|EXT2'; then
      log "    ${C}Dispatching to EXT/Linux analysis...${RESET}"
      if [[ -f "$ROOT/playbooks/ext.sh" ]]; then
        source "$ROOT/playbooks/ext.sh"
        playbook_ext "$f" "$work" "$(_disk_first_partition_sector "$work")"
      fi
    fi
  fi

  # Per-partition dispatch for partitioned images (whole-image fsstat fails
  # on a partition table). Delivers EXT analysis at each partition offset.
  if [[ -s "$work/partitions.tsv" ]] && cmd_exists fsstat && [[ -f "$ROOT/playbooks/ext.sh" ]]; then
    local num ptype sec
    local pindex=0
    local -A dispatched=()
    while IFS=$'\t' read -r num _ _ _ _; do
      ((pindex++))
      sec=$(sed -n "${pindex}p" "$work/partitions.tsv" | cut -f2)
      [[ "$sec" =~ ^[0-9]+$ ]] || continue
      (( sec == 0 )) && continue
      [[ -n "${dispatched[$sec]:-}" ]] && continue
      ptype=$(fsstat -o "$sec" "$f" 2>/dev/null | grep -Eio 'Ext[234]' | head -1)
      if [[ -n "$ptype" ]]; then
        dispatched[$sec]=1
        log "    ${C}Dispatching to EXT/Linux analysis (partition @ sector $sec)...${RESET}"
        source "$ROOT/playbooks/ext.sh"
        playbook_ext "$f" "$work" "$sec" "$pindex"
      fi
    done < "$work/partitions.tsv"
  fi
}

_disk_fat_analysis() {
  local f="$1" work="$2"

  report_check_header "FAT Filesystem Analysis"

  if cmd_exists fls; then
    local files
    files=$(fls -r "$f" 2>/dev/null | head -n 100)
    playbook_output "File listing" "$files" 30
  fi

  if cmd_exists fsstat; then
    local stats
    stats=$(fsstat "$f" 2>/dev/null | head -n 40)
    playbook_output "FAT statistics" "$stats" 20
  fi
}

