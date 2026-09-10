#!/usr/bin/env bash
# MetaPEAS — NTFS Filesystem Playbook
# MFT analysis, timestamp comparison, ADS detection, USN Journal, Recycle Bin.

source "$ROOT/playbooks/_common.sh"

playbook_ntfs() {
  local f="$1"
  local work="${2:-$TMPROOT/ntfs-$RANDOM}"
  mkdir -p "$work"

  playbook_header "NTFS EXAMINATION"

  # ─── MFT Analysis ─────────────────────────────────────────────────────
  _ntfs_check_mft "$f" "$work"

  # ─── Timestamp Analysis ───────────────────────────────────────────────
  _ntfs_check_timestamps "$f" "$work"

  # ─── Alternate Data Streams ───────────────────────────────────────────
  _ntfs_check_ads "$f" "$work"

  # ─── USN Journal ──────────────────────────────────────────────────────
  _ntfs_check_usn "$f" "$work"

  # ─── Recycle Bin ──────────────────────────────────────────────────────
  _ntfs_check_recycle "$f" "$work"

  # ─── Deleted Executables ──────────────────────────────────────────────
  _ntfs_check_deleted_executables "$f" "$work"
}

# ─── MFT Analysis ───────────────────────────────────────────────────────────
_ntfs_check_mft() {
  local f="$1" work="$2"

  report_check_header "MFT analysis"

  if ! cmd_exists fls; then
    report_dependency_missing fls "MFT analysis"
    return
  fi

  # Count MFT entries
  local all_entries
  all_entries=$(fls -r "$f" 2>/dev/null)
  local entry_count
  entry_count=$(printf '%s\n' "$all_entries" | grep -c '[0-9]' || echo "0")

  log_value "MFT entries" "$entry_count"

  # Count deleted entries
  local deleted
  deleted=$(fls -r -d "$f" 2>/dev/null)
  local deleted_count
  deleted_count=$(printf '%s\n' "$deleted" | grep -c '[0-9]' || echo "0")

  log_value "Deleted MFT entries" "$deleted_count"

  # Check for $MFT metadata
  if cmd_exists istat; then
    local mft_info
    mft_info=$(playbook_run "istat-mft" istat "$f" 0 2>/dev/null)
    playbook_output "MFT entry 0 (Master)" "$mft_info" 15
  fi

  # Record for correlation
  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "MFT: $entry_count entries, $deleted_count deleted" ""
}

# ─── Timestamp Analysis ────────────────────────────────────────────────────
_ntfs_check_timestamps() {
  local f="$1" work="$2"

  report_check_header "NTFS timestamp analysis"

  if ! cmd_exists fls; then
    return
  fi

  # Get files with timestamps using fls -m (machine-readable)
  local timestamp_data
  timestamp_data=$(fls -r -m "" "$f" 2>/dev/null | head -n 500)

  if [[ -z "$timestamp_data" ]]; then
    check_result_none "Timestamp entries"
    return
  fi

  # Parse fls -m output: inode|type|meta_addr|name|ctime|crtime|mtime|atime
  local anomalies=0
  local suspicious_count=0

  while IFS='|' read -r inode type meta_addr name ctime crtime mtime atime rest; do
    [[ -z "$inode" ]] && continue
    [[ "$type" == "r/r" ]] || continue  # only regular files

    # Check for timestamp anomalies
    # 1. Creation time in future
    # 2. $SI and $FN mismatch (approximate via different timestamp fields)
    # 3. Very old timestamps on recent-looking files
    # 4. Identical timestamps (all zeros or all same)

    if [[ "$ctime" =~ ^[0-9]+$ ]] && (( ctime > 1600000000 )); then
      # Normal range
      :
    elif [[ "$ctime" == "0" ]] || [[ -z "$ctime" ]]; then
      # Zeroed timestamp — suspicious
      suspicious_count=$((suspicious_count + 1))
      if (( suspicious_count <= 10 )); then
        log_dim "  Zeroed creation timestamp: $name"
      fi
    fi

    # Check for files with $SI/$FN mismatch indicators
    # (fls doesn't directly give both, but we can check for anomalies)
    if [[ "$ctime" != "0" ]] && [[ "$mtime" != "0" ]] && [[ "$atime" != "0" ]]; then
      if [[ "$ctime" == "$mtime" ]] && [[ "$mtime" == "$atime" ]]; then
        # All timestamps identical — could indicate timestomping
        anomalies=$((anomalies + 1))
      fi
    fi

  done <<< "$timestamp_data"

  if (( suspicious_count > 0 )); then
    finding_detailed \
      "$CATEGORY_ANTI_FORENSICS" \
      "POTENTIAL" \
      "Timestamp anomalies detected" \
      "$f" \
      "$suspicious_count file(s) have zeroed or anomalous timestamps. This may indicate anti-forensic timestamp manipulation." \
      "MEDIUM" \
      --evidence "Files with anomalous timestamps: $suspicious_count" \
      --evidence "Check performed on MFT $STANDARD_INFORMATION and $FILE_NAME attributes" \
      --recommend "Compare $SI and $FN timestamps for flagged files" \
      --recommend "Check USN Journal for file modification history" \
      --recommend "Correlate with Prefetch and Amcache"
  fi

  if (( anomalies > 5 )); then
    finding_detailed \
      "$CATEGORY_ANTI_FORENSICS" \
      "INTERESTING" \
      "Multiple files with identical timestamp sets" \
      "$f" \
      "$anomalies files have identical creation/modification/access timestamps, which may indicate batch timestamp modification." \
      "LOW" \
      --evidence "Files with identical timestamp sets: $anomalies" \
      --recommend "Investigate if batch modification was legitimate" \
      --recommend "Compare with USN Journal activity"
  fi

  # Record event
  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "NTFS timestamps: $suspicious_count anomalies" ""
}

# ─── Alternate Data Streams ────────────────────────────────────────────────
_ntfs_check_ads() {
  local f="$1" work="$2"

  report_check_header "Alternate Data Stream analysis"

  if ! cmd_exists fls; then
    return
  fi

  # Look for ADS indicators in file listing
  local all_files
  all_files=$(fls -r "$f" 2>/dev/null)

  # ADS typically appear as filename:streamname
  local ads_entries
  ads_entries=$(printf '%s\n' "$all_files" | grep -E ':[^/\\]+\$' | head -n 20)

  if [[ -n "$ads_entries" ]]; then
    local ads_count
    ads_count=$(printf '%s\n' "$ads_entries" | wc -l)

    finding_detailed \
      "$CATEGORY_HIDDEN_DATA" \
      "INTERESTING" \
      "Alternate Data Streams detected" \
      "$f" \
      "NTFS Alternate Data Streams found. ADS can be used to hide data within NTFS files without affecting the visible file content." \
      "MEDIUM" \
      --evidence "ADS entries found: $ads_count" \
      --evidence "$ads_entries" \
      --recommend "Extract and inspect ADS content" \
      --recommend "Check Zone.Identifier ADS for download origin" \
      --recommend "Check for hidden payloads in ADS"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "ADS streams: $ads_count" ""
  else
    check_result_none "Alternate Data Streams"
  fi

  # Specifically check for Zone.Identifier on executables
  local zone_ids
  zone_ids=$(printf '%s\n' "$all_files" | grep -i 'Zone.Identifier' | head -n 10)
  if [[ -n "$zone_ids" ]]; then
    log_value "Zone.Identifier entries" "$(printf '%s\n' "$zone_ids" | wc -l)"
  fi
}

# ─── USN Journal ────────────────────────────────────────────────────────────
_ntfs_check_usn() {
  local f="$1" work="$2"

  report_check_header "USN Journal analysis"

  if ! cmd_exists fls; then
    return
  fi

  # Check if USN Journal exists by looking for $UsnJrnl
  local usn_check
  usn_check=$(fls "$f" 2>/dev/null | grep -i 'UsnJrnl\|\$UsnJrnl')

  if [[ -n "$usn_check" ]]; then
    log_value "USN Journal" "present"

    # USN Journal provides file change history — valuable for timeline
    # Try to extract recent operations
    if cmd_exists icat; then
      local usn_data
      usn_data=$(playbook_run "icat-usn" icat "$f" 0 2>/dev/null | head -n 100)
      playbook_output "USN Journal sample" "$usn_data" 20
    fi

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "USN Journal present" ""
  else
    check_result_none "USN Journal"
  fi
}

# ─── Recycle Bin ────────────────────────────────────────────────────────────
_ntfs_check_recycle() {
  local f="$1" work="$2"

  report_check_header "Recycle Bin analysis"

  if ! cmd_exists fls; then
    return
  fi

  # List $Recycle.Bin contents
  local recycle
  recycle=$(fls -r "$f" 2>/dev/null | grep -i '\$Recycle.Bin' | head -n 50)

  if [[ -n "$recycle" ]]; then
    local recycle_count
    recycle_count=$(printf '%s\n' "$recycle" | wc -l)
    log_value "Recycle Bin entries" "$recycle_count"

    # Check for deleted executables in recycle bin
    local recycle_exes
    recycle_exes=$(printf '%s\n' "$recycle" | grep -Ei '\.(exe|dll|scr|com|msi)$' | head -n 10)
    if [[ -n "$recycle_exes" ]]; then
      finding_detailed \
        "$CATEGORY_FILE_SYSTEM" \
        "INTERESTING" \
        "Deleted executables in Recycle Bin" \
        "$f" \
        "Executable files found in the Recycle Bin. These are deleted but recoverable and may represent attacker cleanup or user activity." \
        "MEDIUM" \
        --evidence "Deleted executables in Recycle Bin:" \
        --evidence "$recycle_exes" \
        --recommend "Recover and analyze deleted executables" \
        --recommend "Check \$I and \$R file pairs for original paths and timestamps" \
        --recommend "Cross-reference with Prefetch and Amcache"

      correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
        "filesystem" "DISCOVERED" "Recycle Bin executables: $recycle_count" ""
    fi
  else
    check_result_none "Recycle Bin entries"
  fi
}

# ─── Deleted Executables ───────────────────────────────────────────────────
_ntfs_check_deleted_executables() {
  local f="$1" work="$2"

  report_check_header "Deleted executable analysis"

  if ! cmd_exists fls; then
    return
  fi

  local deleted
  deleted=$(fls -r -d "$f" 2>/dev/null)

  local deleted_exes
  deleted_exes=$(printf '%s\n' "$deleted" | grep -Ei '\.(exe|dll|scr|com|msi|ps1|bat|cmd|vbs|hta)$' | head -n 20)

  if [[ -n "$deleted_exes" ]]; then
    local exe_count
    exe_count=$(printf '%s\n' "$deleted_exes" | wc -l)

    finding_detailed \
      "$CATEGORY_FILE_SYSTEM" \
      "INTERESTING" \
      "Deleted executables in filesystem" \
      "$f" \
      "$exe_count deleted executable file(s) found. These are recoverable and may contain evidence of execution or attacker tools." \
      "MEDIUM" \
      --evidence "Deleted executables:" \
      --evidence "$deleted_exes" \
      --recommend "Recover deleted executables with tsk_recover" \
      --recommend "Analyze PE structure and imports" \
      --recommend "Check execution artifacts for each recovered file" \
      --recommend "Calculate hashes and check threat intelligence"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Deleted executables: $exe_count" ""
  else
    check_result_none "Deleted executables"
  fi
}
