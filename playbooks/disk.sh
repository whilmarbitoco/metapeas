#!/usr/bin/env bash
# MetaPEAS — Disk Image Playbook
# Partition analysis, filesystem detection, deleted data recovery, unallocated space analysis.

source "$ROOT/playbooks/_common.sh"
source "$ROOT/lib/mactimeline.sh"

playbook_disk() {
  local f="$1"
  local work="$TMPROOT/disk-$RANDOM"
  mkdir -p "$work"
  _DISK_RAW_JUICY_DONE=0

  playbook_header "DISK / FILESYSTEM"

  # ─── Step 1: Image Format & Metadata ──────────────────────────────────
  _disk_check_format "$f" "$work"

  # ─── Step 1b: Encryption Container Detection ──────────────────────────
  _disk_check_encryption "$f" "$work"

  # ─── Step 2: Partition Analysis ───────────────────────────────────────
  _disk_check_partitions "$f" "$work"

  # ─── Step 3: Per-Partition Filesystem Analysis ────────────────────────
  _disk_check_filesystems "$f" "$work"

  # ─── Step 4: Deleted Data ─────────────────────────────────────────────
  _disk_check_deleted "$f" "$work"

  # ─── Step 4b: Deleted Content Juicy Hunt ───────────────────────────────
  _disk_hunt_deleted_content "$f" "$work" "$(_disk_first_partition_sector "$work")"

  # ─── Step 4c: Full Filesystem Juicy String Scan ───────────────────────
  # Enumerates ALL files (allocated + deleted) via fls -a -r with partition
  # offsets, extracts each file's content via icat, and runs the juicy pattern
  # engine over the strings. Equivalent to:
  #   fls -o <offset> disk.img -a -r | while read inode path; do
  #     icat disk.img inode | strings | grep -E 'flag|password|key|...'
  #   done
  # Bounded: max files scanned, max size per file, partition-aware offsets.
  _disk_check_juicy_filesystem "$f" "$work"

  # ─── Step 5: MAC Timeline & Timestomping ──────────────────────────────
  _disk_check_mac_timeline "$f" "$work"

  # ─── Step 6: Unallocated Space ────────────────────────────────────────
  _disk_check_unallocated "$f" "$work"

  # ─── Step 7: Slack Space Examination ───────────────────────────────────
  _disk_check_slack "$f" "$work"

  # ─── Step 8: Signature-Based File Carving ──────────────────────────────
  _disk_check_carving "$f" "$work"

  # ─── Step 9: Disk Wiping / Destruction Artifacts ──────────────────────
  _disk_check_wiping "$f" "$work"

  # ─── Step 10: Dispatch to Filesystem-Specific Playbooks ───────────────
  _disk_dispatch_filesystem "$f" "$work"
}

# ─── Raw-image juicy fallback ───────────────────────────────────────────────
# When TSK recovery yields no files (tools missing or nothing recovered), run
# the base juicy scan directly on the raw image so the disk module never
# silently no-ops. Once per artifact.
_disk_juicy_raw_fallback() {
  local f="$1"
  (( JUICY_SCAN )) || return 0
  (( ${_DISK_RAW_JUICY_DONE:-0} )) && return 0
  _DISK_RAW_JUICY_DONE=1
  if declare -F juicy_scan >/dev/null 2>&1; then
    log_dim "  No recovered files scanned — running base juicy scan on raw image"
    juicy_scan "$f" "disk"
  fi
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

# ─── Encryption Container Detection ─────────────────────────────────────────
# Scans the first 1MB of the image for known disk encryption signatures.
# Covers BitLocker (FVE), LUKS, VeraCrypt, TrueCrypt, and Cryptomator.
_disk_check_encryption() {
  local f="$1" work="$2"
  local sig
  sig=$(check_encryption_magic "$f")

  if [[ -n "$sig" ]]; then
    log_value "Encryption signature" "detected: $sig"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "Encrypted volume detected" "$f" \
      "A known disk encryption container signature was detected in the image. Encrypted volumes may contain critical evidence that is inaccessible without the encryption key or password. This finding does not confirm the volume is encrypted — only that the signature is present." \
      "MEDIUM" \
      --evidence "Detected signature: $sig" \
      --evidence "Image: $f" \
      --recommend "Attempt to identify the encryption type and assess key availability" \
      --recommend "Document any passphrases, recovery keys, or key escrow in case records" \
      --recommend "Check for adjacent unencrypted metadata partitions"
  else
    check_result_none "Encryption signatures"
  fi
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

    # ─── Bodyfile Generation ────────────────────────────────────────────────
    # The bodyfile (fls -a -r -m) is the foundation for all timeline work.
    # Generate it once here so the NTFS/EXT sub-playbooks and correlation
    # engine can consume it without re-running fls.
    if playbook_require fls "bodyfile generation"; then
      local bodyfile="$work/bodyfile"
      local body_prefix="${f##*/}"
      body_prefix="${body_prefix//[^A-Za-z0-9]/_}"
      fls -a -r -m "/$body_prefix/" "$f" > "$bodyfile" 2>/dev/null
      if [[ -s "$bodyfile" ]]; then
        local body_lines
        body_lines=$(wc -l < "$bodyfile")
        log_value "Bodyfile" "$bodyfile ($body_lines entries)"
        log_dim "  Foundation for MAC timeline and all correlation work"
      else
        log_dim "  Bodyfile generation produced no output"
      fi
    fi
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

        # Deep-dive into each deleted executable's inode metadata
        while IFS= read -r exe_line; do
          local exe_inode
          exe_inode=$(printf '%s' "$exe_line" | awk '{print $1}')
          [[ "$exe_inode" =~ ^[0-9]+$ ]] || continue
          _disk_examine_inode "$f" "$work" "$exe_inode"
        done <<< "$deleted_exes"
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
  if ! command -v icat >/dev/null 2>&1 || ! command -v tsk_recover >/dev/null 2>&1; then
    _disk_juicy_raw_fallback "$f"
    return 0
  fi

  report_check_header "Deleted content juicy analysis"

  local rec_dir="${INIT_OUT:-$work}/extracted/deleted-carvings"
  mkdir -p "$rec_dir"
  tsk_recover ${sectors:+-o "$sectors"} "$f" "$rec_dir" >/dev/null 2>&1
  local rec_count
  rec_count=$(find "$rec_dir" -type f 2>/dev/null | wc -l)

  if (( rec_count == 0 )); then
    rm -rf "$rec_dir"
    check_result_none "Recoverable deleted content"
    _disk_juicy_raw_fallback "$f"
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

# ─── Full Filesystem Juicy String Scan ──────────────────────────────────────
# The core pattern: walk EVERY file in the filesystem (allocated + deleted)
# using fls -a -r, extract each file's content via icat, run strings, and
# let the juicy engine find flags/credentials/keys.
#
# This is the scripted equivalent of what a senior examiner does manually:
#   fls -o <offset> disk.img -a -r | while read inode path; do
#     icat -o <offset> disk.img inode | strings -n 8 | grep -E 'flag|pass|key|...'
#   done
#
# We bound it: max files, max size per file, partition-aware. For partitioned
# images we try icat with each known partition offset until extraction succeeds.
_disk_check_juicy_filesystem() {
  local f="$1" work="$2"

  (( JUICY_SCAN )) || return 0
  if ! cmd_exists fls || ! cmd_exists icat; then
    _disk_juicy_raw_fallback "$f"
    return 0
  fi

  report_check_header "Filesystem-wide juicy string scan"

  local fls_out="$work/fls_full.txt"
  fls -a -r "$f" 2>/dev/null > "$fls_out"

  local total_entries
  total_entries=$(wc -l < "$fls_out" 2>/dev/null || echo 0)
  log_value "Filesystem entries" "$total_entries"

  if (( total_entries == 0 )); then
    check_result_none "Filesystem juicy scan"
    _disk_juicy_raw_fallback "$f"
    return
  fi

  # Collect all partition offsets so we can try each one with icat
  local offsets
  offsets=$(_disk_collect_partition_offsets "$work")

  # Walk the fls listing, extract content, run juicy on each file
  local before=$FINDINGS
  local scanned=0 skipped=0 skipped_size=0 failed_extract=0 cap=200
  [[ "$MODE" == "deep" ]] && cap=1000

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    (( scanned >= cap )) && { log_dim "Capped juicy filesystem scan at $cap files"; break; }

    # Parse fls output: inode first, then metadata, then path
    local inode path raw_inode isize
    raw_inode=$(printf '%s' "$line" | awk '{print $1}')
    [[ "$raw_inode" =~ ^[0-9]+$ ]] || continue
    inode="$raw_inode"
    path=$(printf '%s' "$line" | cut -d' ' -f3-)

    # Skip files that are too large (>50MB) — extraction wastes time
    isize=$(printf '%s' "$line" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+$/ && $(i-2) ~ /^[0-9]+$/) {print $i; exit}}' 2>/dev/null)
    [[ -n "$isize" ]] && [[ "$isize" =~ ^[0-9]+$ ]] && (( isize > 52428800 )) && {
      (( skipped++ )); (( skipped_size += isize ))
      continue
    }

    (( scanned++ ))

    # Try icat extraction: first without offset, then with each partition offset
    local extract_tmp
    extract_tmp=$(mktemp "${TMPDIR:-/tmp}/metapeas.juicy.XXXXXX")
    local extracted=0

    icat "$f" "$inode" 2>/dev/null > "$extract_tmp" 2>/dev/null
    local esize
    esize=$(wc -c < "$extract_tmp" 2>/dev/null || echo 0)
    if (( esize >= 8 )); then
      extracted=1
    fi

    # If no offset worked, try each partition offset
    if (( extracted == 0 )) && [[ -n "$offsets" ]]; then
      while IFS= read -r off; do
        [[ -z "$off" ]] && continue
        icat -o "$off" "$f" "$inode" 2>/dev/null > "$extract_tmp" 2>/dev/null
        esize=$(wc -c < "$extract_tmp" 2>/dev/null || echo 0)
        if (( esize >= 8 )); then
          extracted=1
          break
        fi
      done <<< "$offsets"
    fi

    if (( extracted == 0 )); then
      (( failed_extract++ ))
      rm -f "$extract_tmp"
      continue
    fi

    # Double-check extracted size after partition-aware attempt
    esize=$(wc -c < "$extract_tmp" 2>/dev/null || echo 0)
    (( esize > 52428800 )) && { rm -f "$extract_tmp"; continue; }
    (( esize < 8 )) && { rm -f "$extract_tmp"; continue; }

    juicy_scan "$extract_tmp" "filesystem"
    rm -f "$extract_tmp"
  done < "$fls_out"

  # No filesystem entries could be extracted/scanned — fall back to raw bytes.
  if (( scanned == 0 )); then
    _disk_juicy_raw_fallback "$f"
  fi

  # Summary finding
  local delta=$((FINDINGS - before))
  if (( delta > 0 )); then
    local skipped_mb=$(( skipped_size / 1048576 ))
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Juicy content found across filesystem" "$f" \
      "$delta juicy marker(s) (flags/credentials/keys/tokens) surfaced from $scanned file(s) across the full filesystem entry listing ($total_entries total, $skipped skipped >50MB, $failed_extract failed extraction). The scan covered both allocated and deleted files — the scripted equivalent of fls -a -r | icat | strings | juicy-engine." \
      "HIGH" \
      --evidence "Files scanned: $scanned / $total_entries" \
      --evidence "Files skipped (too large): $skipped ($skipped_mb MB)" \
      --evidence "Failed extractions: $failed_extract" \
      --evidence "Tool: fls -a -r + icat (per-partition offset) + strings + juicy engine" \
      --recommend "Review each matched finding for investigative value" \
      --recommend "Cross-reference juicy hits with MAC timeline for temporal context" \
      --recommend "Correlate found credentials/flags with other artifacts in the case"
  else
    log_dim "No juicy markers found across $scanned filesystem files ($failed_extract failed extractions, $skipped skipped >50MB)"
  fi

  # Report skipped large files
  if (( skipped > 0 )); then
    log_dim "  Skipped $skipped files >50MB ($skipped_mb MB total) — contents not scanned for juicy patterns"
  fi
  if (( failed_extract > 0 )); then
    log_dim "  $failed_extract files could not be extracted via icat — may be corrupt or in unrecognized partitions"
  fi
}

# ─── Iterate over all partition offsets in the fls listing ──────────────────
# For a partitioned image, fls -a -r runs against the whole image and entries
# belong to different partitions at different offsets. We collect all unique
# partition start sectors so icat can target the right one per entry.
_disk_collect_partition_offsets() {
  local work="$1"
  local offsets=""
  if [[ -s "$work/partitions.tsv" ]]; then
    while IFS=$'\t' read -r _ sec _ _ _; do
      [[ "$sec" =~ ^[0-9]+$ ]] || continue
      (( sec == 0 )) && continue
      offsets+="$sec"$'\n'
    done < "$work/partitions.tsv"
  fi
  printf '%s' "$offsets"
}

# ─── Full Filesystem Juicy String Scan ──────────────────────────────────────
# The core pattern: walk EVERY file in the filesystem (allocated + deleted)
# using fls -a -r with partition offsets, extract each file's content via
# icat, run strings, and let the juicy engine find flags/credentials/keys.
#
# This is what a senior examiner does manually:
#   fls -o <offset> disk.img -a -r | while read inode path; do
#     icat disk.img inode | strings -n 8 | grep -E 'flag|password|key|...'
#   done
#
# We bound it: max files, max size per file, partition-aware (iterates all
# partition offsets), skip huge files. Two-pass: first collect offsets, then
# scan with partition-aware icat targeting.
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

# ─── Slack Space Examination ───────────────────────────────────────────────
# Examines cluster slack and unallocated block residuals for remnant data.
_disk_check_slack() {
  local f="$1" work="$2"

  [[ "$MODE" == "quick" ]] && return
  cmd_exists blkls || return 0

  report_check_header "Slack space examination"

  local slack_dir="$work/slack"
  mkdir -p "$slack_dir"

  # List all blocks including unallocated
  local all_blocks
  all_blocks=$(blkls -a "$f" 2>/dev/null)
  if [[ -z "$all_blocks" ]]; then
    check_result_none "Slack space blocks"
    return
  fi

  # Filter for unallocated blocks — blocks not in any known partition
  local unalloc_blocks
  unalloc_blocks=$(printf '%s\n' "$all_blocks" | grep -E '^-|[0-9]+$' | awk '{print $1}' | sort -n)
  local unalloc_count
  unalloc_count=$(printf '%s\n' "$unalloc_blocks" | wc -l)

  if (( unalloc_count == 0 )); then
    check_result_none "Unallocated blocks"
    return
  fi

  log_value "Unallocated blocks" "$unalloc_count"

  # Sample up to 15 unallocated blocks for strings analysis
  local sample_count=0 max_sample=15
  local slack_strings=""
  while IFS= read -r blk; do
    [[ -z "$blk" ]] && continue
    [[ "$blk" =~ ^[0-9]+$ ]] || continue
    (( sample_count >= max_sample )) && break
    (( sample_count++ ))

    local sample_file="$slack_dir/blk_${blk}.bin"
    blkcat "$f" "$blk" 2>/dev/null > "$sample_file" 2>/dev/null
    [[ -s "$sample_file" ]] || continue

    local strs
    strs=$(strings -n 8 "$sample_file" 2>/dev/null | head -n 20)
    if [[ -n "$strs" ]]; then
      slack_strings+="$strs"$'\n'
    fi
  done <<< "$unalloc_blocks"

  if [[ -n "$slack_strings" ]]; then
    local slack_str_count
    slack_str_count=$(printf '%s\n' "$slack_strings" | grep -c . || true)
    log_value "Slack strings found" "$slack_str_count (from $sample_count sampled blocks)"

    # Look for notable patterns in slack space
    local notable
    notable=$(printf '%s\n' "$slack_strings" | grep -Ei '(\./etc/|/etc/shadow|/etc/passwd|password|secret|token|credential|key=|api_key|flag\{|ctf\{|C:\\\\Windows|SAM|NTDS|wp-config|\.env|ssh-rsa|AKIA|BEGIN.*PRIVATE)' | head -n 15)

    if [[ -n "$notable" ]]; then
      finding_detailed \
        "HIGH" "$CATEGORY_HIDDEN_DATA" \
        "Sensitive data remnants in slack space" "$f" \
        "$slack_str_count string(s) recovered from $sample_count unallocated block(s). Slack space often contains remnants of overwritten files that were not properly wiped." \
        "HIGH" \
        --evidence "Sample strings from unallocated blocks:" \
        --evidence "$notable" \
        --recommend "Manually examine slack space with blkcat for specific blocks of interest" \
        --recommend "Use blkls/blkcat to explore all unallocated block residuals" \
        --recommend "Check if these remnants correlate with deleted file entries"
    else
      log_dim "  No sensitive patterns found in sampled slack space"
    fi
  else
    log_dim "  No strings recovered from sampled slack space"
  fi
}

# ─── Signature-Based File Carving ──────────────────────────────────────────
# foremost/photorec carve files based on header/footer signatures from raw
# disk bytes — catches fragments and files that TSK metadata-based recovery
# misses (corrupted inodes, heavily fragmented files, raw unallocated bytes).
_disk_check_carving() {
  local f="$1" work="$2"

  [[ "$MODE" == "quick" ]] && return
  cmd_exists foremost || return 0

  report_check_header "Signature-based file carving"

  local carve_dir="$work/carved"
  mkdir -p "$carve_dir"

  # Run foremost bounded (120s timeout) on the image
  local carve_out
  carve_out=$(timeout 120 foremost -i "$f" -o "$carve_dir" -q 2>/dev/null)
  local carve_exit=$?

  if (( carve_exit != 0 && carve_exit != 124 )); then
    check_result_none "foremost carving"
    return
  fi

  # Count recovered files by type from foremost output directories
  local total_carved=0
  local -a carve_types=()
  for dir in "$carve_dir"/*/; do
    [[ -d "$dir" ]] || continue
    local type="${dir%/}"
    type="${type##*/}"
    local count
    count=$(find "$dir" -type f 2>/dev/null | wc -l)
    (( count > 0 )) && {
      carve_types+=("$type: $count")
      total_carved=$((total_carved + count))
    }
  done

  if (( total_carved > 0 )); then
    log_value "Files carved (foremost)" "$total_carved"
    local type_summary
    type_summary=$(printf '%s, ' "${carve_types[@]}")
    type_summary="${type_summary%, }"
    log_dim "  Types: $type_summary"

    finding_detailed \
      "INTERESTING" "$CATEGORY_FILE_SYSTEM" \
      "Signature-based file carving recovered data" "$f" \
      "$total_carved file(s) carved from raw disk bytes using foremost signature detection. These files were not recoverable via TSK metadata-based recovery and may include fragmented files, files with corrupted inodes, or data in raw unallocated space." \
      "MEDIUM" \
      --evidence "Total carved files: $total_carved" \
      --evidence "Types: $type_summary" \
      --evidence "Carved files stored at: $carve_dir" \
      --recommend "Analyze carved files by type for relevant evidence" \
      --recommend "Cross-reference carved files against TSK recovery set — files only in carved set are fragmentation artifacts" \
      --recommend "Check carved executables, archives, and documents for relevant content"
  else
    check_result_none "Signature-based carved files"
  fi
}

# ─── Inode-Level Deep Examination ──────────────────────────────────────────
# Uses istat to get full metadata for a specific inode: block list, link count,
# MACB timestamps, file size. Called for suspicious deleted executables.
_disk_examine_inode() {
  local f="$1" work="$2" inode="$3"

  [[ -z "$inode" ]] && return
  cmd_exists istat || return 0

  local istat_out
  istat_out=$(playbook_run "istat-$inode" istat "$f" "$inode" 2>/dev/null)
  [[ -z "$istat_out" ]] && return

  log_dim "  Inode $inode metadata:"
  printf '%s\n' "$istat_out" | while IFS= read -r line; do
    log_dim "    $line"
  done

  # Extract MACB timestamps for correlation
  local mtime atext ctext btext
  mtime=$(printf '%s\n' "$istat_out" | grep -i 'Modify:' | head -1 | awk '{print $2}')
  atext=$(printf '%s\n' "$istat_out" | grep -i 'Access:' | head -1 | awk '{print $2}')
  ctext=$(printf '%s\n' "$istat_out" | grep -i 'Change:' | head -1 | awk '{print $2}')
  btext=$(printf '%s\n' "$istat_out" | grep -i 'Birth:' | head -1 | awk '{print $2}')

  [[ -n "$mtime" ]] && correlate_event_record "$mtime" "filesystem" "ANALYZE" "Inode $inode modification time" ""
  [[ -n "$ctext" ]] && correlate_event_record "$ctext" "filesystem" "ANALYZE" "Inode $inode change time" ""
}

# ─── Disk Wiping / Ransomware Artifact Detection ───────────────────────────
# Scans unallocated space and raw image for signatures of disk wiping tools,
# ransomware notes, and evidence of deliberate data destruction.
_disk_check_wiping() {
  local f="$1" work="$2"

  [[ "$MODE" == "quick" ]] && return
  cmd_exists strings || return 0

  report_check_header "Disk wiping and destruction artifact detection"

  # Scan unallocated space carved output for wiping tool signatures
  local unalloc_dir="$work/unallocated"
  local wipe_hits=""
  local ransomware_hits=""

  if [[ -d "$unalloc_dir" ]]; then
    wipe_hits=$(find "$unalloc_dir" -type f -exec strings -n 8 {} \; 2>/dev/null \
      | grep -Ei '(sdelete|secure delete|zero free space|cipher /w|DBAN|bootable*defrag|boot and nuke|wiped|crypto_malware|RYUK|CONTI|LOCKBIT|ALPHV|BLACKCAT|HIVE|MOVESTOP|PLAY|LOCKER|DECRYPT|RECOVER|RESTORE_FILES|README_TO_DECRYPT|DONOT_RENAME|WHITNEY|readme.*txt|pHp.*rAnSoM)' | head -n 20)
  fi

  # Also scan the raw image (first 10MB) for wiping tool strings
  if [[ -z "$wipe_hits" ]] && cmd_exists dd; then
    local sample
    sample=$(dd if="$f" bs=1M count=10 2>/dev/null | strings -n 8 | grep -Ei '(sdelete|DBAN|boot and nuke|wiped|securely.*erased|cipher /w|zero free space|do not rename|restore your files|decrypt your files|your files have been encrypted)' | head -n 20)
    [[ -n "$sample" ]] && wipe_hits="$sample"
  fi

  # Check for classic ransomware note filenames in the fls listing
  local all_listing="$work/fls_all.txt"
  if [[ -f "$all_listing" ]]; then
    local ransomware_names
    ransomware_names=$(grep -iE '(README|DECRYPT|RESTORE|RECOVER|LOCKED|ENCRYPTED|HOW_TO|INSTRUCTIONS|WALLET|BITCOIN|ETH|MONERO)' "$all_listing" | head -n 15)
    [[ -n "$ransomware_names" ]] && ransomware_hits="$ransomware_hits"$'\n'"$ransomware_names"
  fi

  # Report wiping tool signatures
  if [[ -n "$wipe_hits" ]]; then
    local wipe_count
    wipe_count=$(printf '%s\n' "$wipe_hits" | grep -c . || true)
    local ransomware_count=0
    [[ -n "$ransomware_hits" ]] && ransomware_count=$(printf '%s\n' "$ransomware_hits" | grep -c . || true)

    log_value "Wiping/ransomware indicators" "$wipe_count string(s)"

    if (( ransomware_count > 0 )); then
      finding_detailed \
        "HIGH" "$CATEGORY_IMPACT" \
        "Ransomware artifact indicators detected" "$f" \
        "$ransomware_count indicator(s) of ransomware activity found — possible ransom notes or encrypted file references detected in the filesystem." \
        "HIGH" \
        --evidence "Ransomware indicators:" \
        --evidence "$ransomware_hits" \
        --recommend "Examine the full context of these artifacts in the filesystem" \
        --recommend "Check for encrypted file extensions and mass file renaming patterns" \
        --recommend "Cross-reference with timeline for encryption activity window" \
        --recommend "Preserve all ransomware artifacts for law enforcement / threat intelligence"
    fi

    if (( wipe_count > 0 && ransomware_count == 0 )); then
      finding_detailed \
        "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
        "Disk wiping tool artifacts detected" "$f" \
        "$wipe_count string(s) consistent with disk wiping or secure deletion tools detected. These tools deliberately destroy forensic evidence and their presence may indicate anti-forensics activity." \
        "HIGH" \
        --evidence "Wiping indicators:" \
        --evidence "$wipe_hits" \
        --recommend "Identify the specific wiping tool used from the signature patterns" \
        --recommend "Correlate wiping activity with other events in the timeline" \
        --recommend "Check for live system logs referencing the wiping tool" \
        --recommend "Treat surrounding evidence as potentially compromised by the wiping activity"
    fi
  else
    check_result_none "Wiping tool artifacts"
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

