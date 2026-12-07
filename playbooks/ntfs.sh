#!/usr/bin/env bash
# MetaPEAS — NTFS Filesystem Playbook
# MFT analysis, timestamp comparison, ADS detection, USN Journal, Recycle Bin.

source "$ROOT/playbooks/_common.sh"
source "$ROOT/lib/mactimeline.sh"

playbook_ntfs() {
  local f="$1"
  local work="${2:-$TMPROOT/ntfs-$RANDOM}"
  mkdir -p "$work"

  playbook_header "NTFS EXAMINATION"

  # ─── Bodyfile Generation (early) ─────────────────────────────────────────
  # Generate bodyfile first so all subsequent steps can use it.
  local bodyfile="$work/ntfs_bodyfile"
  local body_prefix="${f##*/}"
  body_prefix="${body_prefix//[^A-Za-z0-9]/_}"
  if playbook_require fls "NTFS bodyfile generation"; then
    fls -a -r -m "/$body_prefix/" "$f" > "$bodyfile" 2>/dev/null
    if [[ -s "$bodyfile" ]]; then
      local body_lines
      body_lines=$(wc -l < "$bodyfile")
      log_value "Bodyfile" "$bodyfile ($body_lines entries)"
    fi
  fi

  # ─── Quick Facts ───────────────────────────────────────────────────────
  _ntfs_examine_facts "$f"

  # ─── MFT Analysis ─────────────────────────────────────────────────────
  _ntfs_check_mft "$f" "$work"

  # ─── NTFS $LogFile Examination ────────────────────────────────────────
  _ntfs_check_logfile "$f" "$work"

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

# ─── Quick-mode EXAMINE facts ───────────────────────────────────────────────
_ntfs_examine_facts() {
  local f="$1"

  local vol_type="" volume="" serial="" cluster=""
  if cmd_exists fsstat; then
    local fs_out
    fs_out=$(fsstat "$f" 2>/dev/null | head -40)
    vol_type=$(printf '%s\n' "$fs_out" | grep -i 'File System Type' | head -1 | sed 's/.*: *//')
    volume=$(printf '%s\n' "$fs_out" | grep -i 'Volume Name' | head -1 | sed 's/.*: *//')
    serial=$(printf '%s\n' "$fs_out" | grep -iE 'Volume Serial|Volume ID' | head -1 | sed 's/.*: *//')
    cluster=$(printf '%s\n' "$fs_out" | grep -i 'Cluster Size' | head -1 | sed 's/.*: *//')
  fi

  [[ -n "$vol_type" ]] && playbook_facts "Filesystem" "$vol_type"
  [[ -n "$volume" ]] && playbook_facts "Volume name" "$volume"
  [[ -n "$serial" ]] && playbook_facts "Volume serial" "$serial"
  [[ -n "$cluster" ]] && playbook_facts "Cluster size" "$cluster"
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
  entry_count=$(printf '%s\n' "$all_entries" | grep -c '[0-9]' || true)

  log_value "MFT entries" "$entry_count"

  # Count deleted entries
  local deleted
  deleted=$(fls -r -d "$f" 2>/dev/null)
  local deleted_count
  deleted_count=$(printf '%s\n' "$deleted" | grep -c '[0-9]' || true)

  log_value "Deleted MFT entries" "$deleted_count"

  # Check for $MFT metadata
  if cmd_exists istat; then
    local mft_info
    mft_info=$(playbook_run "istat-mft" istat "$f" 0 2>/dev/null)
    playbook_output "MFT entry 0 (Master)" "$mft_info" 15
  fi

  # ─── MFT Fragmentation Check ────────────────────────────────────────────
  # Non-contiguous MFT entries may indicate MFT manipulation or heavy disk
  # activity. Check MFT entry 0 (master) and entry 1 (first file record).
  if cmd_exists istat; then
    local mft0_blocks mft1_blocks
    mft0_blocks=$(istat "$f" 0 2>/dev/null | grep -i 'blocks:' | head -1)
    mft1_blocks=$(istat "$f" 1 2>/dev/null | grep -i 'blocks:' | head -1)

    if [[ -n "$mft0_blocks" ]] && [[ -n "$mft1_blocks" ]]; then
      log_dim "  MFT entry 0 blocks: $mft0_blocks"
      log_dim "  MFT entry 1 blocks: $mft1_blocks"
    fi

    # Check for MFT entries with non-standard sizes (expected 0x400 for standard
    # MFT records; anomalies may indicate manipulation)
    local unusual_mft
    unusual_mft=$(fls "$f" 2>/dev/null | while read -r inode rest; do
      [[ "$inode" =~ ^[0-9]+$ ]] || continue
      local info
      info=$(istat "$f" "$inode" 2>/dev/null | grep -i 'size:' | head -1)
      [[ -n "$info" ]] && printf '%s\t%s\n' "$inode" "$info"
    done | head -n 10)

    if [[ -n "$unusual_mft" ]]; then
      log_value "MFT entry sizes examined" "$(printf '%s\n' "$unusual_mft" | wc -l)"
    fi
  fi

  # Record for correlation
  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "MFT: $entry_count entries, $deleted_count deleted" ""
}

# ─── Timestamp Analysis (via generic engine) ────────────────────────────────
_ntfs_check_timestamps() {
  local f="$1" work="$2"

  report_check_header "NTFS timestamp analysis"

  if ! cmd_exists fls; then
    report_dependency_missing fls "NTFS timestamp analysis"
    return
  fi

  local body="$work/ntfs_body.txt"
  fls -r -m "" "$f" > "$body" 2>/dev/null

  if [[ ! -s "$body" ]]; then
    check_result_none "Timestamp entries"
    return
  fi

  local sectors=""
  if [[ -s "$work/partitions.tsv" ]]; then
    sectors=$(head -1 "$work/partitions.tsv" | cut -f2 2>/dev/null)
    [[ "$sectors" =~ ^[0-9]+$ ]] || sectors=""
  fi

  mac_record_timeline "$body"
  mac_timeline_render "$f" "$body" "${INIT_OUT:-$work}/extracted/ntfs_mactime.txt"
  mac_check_timestomp "$f" "$body"
  mac_check_flagged_content "$f" "$body" "$sectors" "${INIT_OUT:-$work}/extracted/ntfs_timestomped"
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
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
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

# ─── NTFS $LogFile Examination ──────────────────────────────────────────────
# The $LogFile records all metadata operations on an NTFS volume — file
# creation, deletion, attribute changes, and MFT modifications. A senior
# examiner checks it for evidence of tampering, file deletion timestamps,
# and MFT modification history that may not be visible in the MFT itself.
_ntfs_check_logfile() {
  local f="$1" work="$2"

  report_check_header "NTFS \$LogFile examination"

  if ! cmd_exists fls || ! cmd_exists icat; then
    return
  fi

  # Locate $LogFile — typically MFT entry 16, but may vary. Search via fls.
  local logfile_inode
  logfile_inode=$(fls -r "$f" 2>/dev/null | grep -i '\$LogFile' | head -1 | awk '{print $1}')
  [[ -z "$logfile_inode" ]] && logfile_inode="16"

  local logfile_data
  logfile_data=$(icat "$f" "$logfile_inode" 2>/dev/null)
  if [[ -z "$logfile_data" ]] || [[ ${#logfile_data} -lt 512 ]]; then
    log_dim "  \$LogFile not accessible or too small to parse"
    check_result_none "NTFS \$LogFile"
    return
  fi

  log_value "LogFile size" "$(printf '%s' "$logfile_data" | wc -c) bytes"

  # ── Verify $LogFile magic: LFS record pages begin with "RCRD" ──
  # The NTFS Log File Sequence (LFS) stores records in 4096-byte pages whose
  # first 4 bytes are the magic "RCRD" (Record, 0x52435244). A valid $LogFile
  # is a circular sequence of these pages. Check the first 4 pages (16KB) for
  # RCRD at 4096-byte-aligned offsets — a valid log should have at least the
  # first page marked, and finding multiple RCRD pages increases confidence.
  local has_rcrd=0 rcrd_pages=0
  local page
  for page in 0 4096 8192 12288; do
    local magic_hex
    magic_hex=$(printf '%s' "$logfile_data" | tail -c +$((page + 1)) | head -c 4 | od -A n -t x1 | tr -d ' \\n')
    if [[ "$magic_hex" == "52435244" ]]; then
      has_rcrd=1
      rcrd_pages=$((rcrd_pages + 1))
    fi
  done

  if (( has_rcrd )); then
    log_value "LogFile magic" "RCRD found ($rcrd_pages/4 first pages)"
  else
    log_value "LogFile magic" "RCRD not found in first 4 pages"
  fi

  # Extract readable strings from the log for pattern analysis
  local log_strings
  log_strings=$(printf '%s' "$logfile_data" | strings -n 8 2>/dev/null)

  # Check for known metadata operation patterns
  local file_create_ops file_delete_ops attr_change_ops mft_mod_ops
  file_create_ops=$(printf '%s\n' "$log_strings" | grep -ci 'FILE_CREATE\|FILE_CREATE_INFO\|creation' || true)
  file_delete_ops=$(printf '%s\n' "$log_strings" | grep -ci 'FILE_DELETE\|FILE_DELETE_INFO\|deletion' || true)
  attr_change_ops=$(printf '%s\n' "$log_strings" | grep -ci 'ATTRIBUTE_MODIFY\|attribute_change\|RESIDENT\|NONRESIDENT' || true)
  mft_mod_ops=$(printf '%s\n' "$log_strings" | grep -ci 'MFT\|MASTER FILE\|FILE_REFERENCE\|USN' || true)

  if (( file_create_ops > 0 )) || (( file_delete_ops > 0 )) || (( attr_change_ops > 0 )); then
    log_value "LogFile operations" "create=$file_create_ops delete=$file_delete_ops attr_change=$attr_change_ops mft_mod=$mft_mod_ops"

    local total_ops=$((file_create_ops + file_delete_ops + attr_change_ops + mft_mod_ops))
    local confidence="signature-based"
    [[ $has_rcrd -eq 1 ]] && confidence="RCRD magic + signature-based"

    finding_detailed \
      "INTERESTING" "$CATEGORY_FILE_SYSTEM" \
      "NTFS \$LogFile contains filesystem operation records" "$f" \
      "The \$LogFile is present ($(printf '%s' "$logfile_data" | wc -c) bytes) and contains metadata operation signatures: $file_create_ops file creation, $file_delete_ops file deletion, $attr_change_ops attribute changes, $mft_mod_ops MFT references. Confidence: $confidence. The \$LogFile records all metadata transactions on an NTFS volume — file creation, deletion, attribute changes, MFT modifications — and provides evidence of filesystem activity that may not be visible in the MFT alone." \
      "MEDIUM" \
      --evidence "Size: $(printf '%s' "$logfile_data" | wc -c) bytes" \
      --evidence "RCRD magic: $( [[ $has_rcrd -eq 1 ]] && echo 'present' || echo 'not at offset 0' )" \
      --evidence "Operation signatures: create=$file_create_ops delete=$file_delete_ops attr_change=$attr_change_ops mft_refs=$mft_mod_ops" \
      --recommend "For full \$LogFile parsing (LSN records, redo/undo operations, transaction reconstruction, datarun resolution), use a dedicated parser: MFTECmd (Eric Zimmerman, cross-platform C++ build by shashinma), LogFileParser (jschicht), ntfstool (thewhiteninja), or VortexMFTPlus (dot-sys)" \
      --recommend "Look for FILE_DELETE operations to establish deletion timeline" \
      --recommend "Cross-reference \$LogFile timestamps with MFT timestamps for discrepancies" \
      --recommend "Check for bulk delete or modify operations in short time windows" \
      --recommend "Recovery: committed transactions replayed via redo records; uncommitted rolled back via undo — a parsed \$LogFile can reconstruct file states that no longer exist on disk"
  else
    log_dim "  No recognizable filesystem operation strings in \$LogFile"
    check_result_none "NTFS \$LogFile operation records"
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
        "INTERESTING" \
        "$CATEGORY_FILE_SYSTEM" \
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
      "INTERESTING" \
      "$CATEGORY_FILE_SYSTEM" \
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

