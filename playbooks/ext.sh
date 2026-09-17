#!/usr/bin/env bash
# MetaPEAS — EXT (ext2/ext3/ext4) Linux Filesystem Playbook
# Quick-mode EXAMINE facts, superblock metadata, file-listing intelligence,
# setuid/setgid persistence scan, orphaned-inode recovery, and a MAC timeline
# at the correct partition offset.

source "$ROOT/playbooks/_common.sh"
source "$ROOT/lib/mactimeline.sh"

playbook_ext() {
  local f="$1"
  local work="${2:-$TMPROOT/ext-$RANDOM}"
  local sectors="${3:-}"
  local plabel="${4:-}"
  mkdir -p "$work"

  playbook_header "EXT / LINUX EXAMINATION"

  _ext_check_superblock "$f" "$sectors"
  _ext_check_file_listing "$f" "$sectors"
  _ext_check_setuid "$f" "$sectors"
  _ext_check_deleted_entries "$f" "$sectors"
  _ext_check_orphaned "$f" "$sectors"
  _ext_check_timeline "$f" "$work" "$sectors" "$plabel"
}

# Build a TSK offset argument array from a partition start sector.
_tsk_offset_args() {
  local sectors="${1:-}"
  if [[ "$sectors" =~ ^[0-9]+$ ]]; then
    printf '%s\n' '-o'
    printf '%s\n' "$sectors"
  fi
}

# ─── Superblock / Filesystem facts ──────────────────────────────────────────
_ext_check_superblock() {
  local f="$1" sectors="${2:-}"
  local -a off=()
  mapfile -t off < <(_tsk_offset_args "$sectors")

  if ! playbook_require fsstat "EXT superblock metadata"; then
    return
  fi

  local fs_out
  fs_out=$(playbook_run "fsstat-ext" fsstat "${off[@]}" "$f" 2>/dev/null)

  local fstype blocks block_size free_blocks inodes free_inodes lastmount feature
  fstype=$(printf '%s\n' "$fs_out" | grep -i 'File System Type' | head -1 | sed 's/.*: *//')
  blocks=$(printf '%s\n' "$fs_out" | grep -iE '^Blocks:' | head -1 | sed 's/.*: *//' | tr -d ',')
  block_size=$(printf '%s\n' "$fs_out" | grep -i 'Block Size' | head -1 | sed 's/.*: *//' | tr -d ',')
  free_blocks=$(printf '%s\n' "$fs_out" | grep -iE '^Free Blocks:' | head -1 | sed 's/.*: *//' | tr -d ',')
  inodes=$(printf '%s\n' "$fs_out" | grep -iE '^Inodes:' | head -1 | sed 's/.*: *//' | tr -d ',')
  free_inodes=$(printf '%s\n' "$fs_out" | grep -iE '^Free Inodes:' | head -1 | sed 's/.*: *//' | tr -d ',')
  lastmount=$(printf '%s\n' "$fs_out" | grep -i 'Last Mount Point' | head -1 | sed 's/.*: *//')

  local version="${fstype:-unknown}"
  printf '%s\n' "$fs_out" | grep -qi 'Journal ID' && version="$version (journaled)"

  # ── Journal detection: ext3/ext4 journals are a high-value forensic asset ──
  local journal_inode journal_id journal_device
  journal_inode=$(printf '%s\n' "$fs_out" | grep -i 'Journal Inode' | head -1 | sed 's/.*: *//')
  journal_id=$(printf '%s\n' "$fs_out" | grep -i 'Journal ID' | head -1 | sed 's/.*: *//')
  journal_device=$(printf '%s\n' "$fs_out" | grep -i 'Journal Device' | head -1 | sed 's/.*: *//')

  if [[ -n "$journal_inode" ]]; then
    playbook_facts "Journal inode" "$journal_inode"
    [[ -n "$journal_id" ]] && playbook_facts "Journal ID" "$journal_id"
    [[ -n "$journal_device" ]] && playbook_facts "Journal device" "$journal_device"
  fi

  # ── Block addressing mode (extent vs indirect) ──────────────────────────────
  # ext4 uses extent trees in each inode rather than the classic direct/indirect
  # block pointer chain. Deleted-file block-chain recovery is therefore not
  # possible by walking pointers; extent-tree parsing or orphan recovery is
  # required. Surface this so the examiner sets correct expectations.
  local block_mode="classic (direct/indirect block pointers)"
  if [[ "$fstype" == EXT4* ]] || printf '%s\n' "$fs_out" | grep -qi 'extents'; then
    block_mode="extents (ext4 extent trees)"
  fi
  playbook_facts "Block addressing" "$block_mode"

  # ── Filesystem UUID ─────────────────────────────────────────────────────────
  # The ext4 superblock carries a 128-bit UUID that is unique per filesystem
  # and survives format/reinstall on the same partition. It's useful for
  # correlating multiple disk images, snapshots, or VM clones that share the
  # same origin — and for ruling out unrelated filesystems that happen to
  # share a label or mount point.
  local fs_uuid
  fs_uuid=$(printf '%s\n' "$fs_out" | grep -i 'UUID\|Filesystem UUID' | head -1 | sed 's/.*: *//')
  if [[ -n "$fs_uuid" ]]; then
    playbook_facts "Filesystem UUID" "$fs_uuid"
  fi

  # ── Flex block group / feature flags ───────────────────────────────────────
  # ext4 feature flags tell the examiner which advanced structures are present:
  # flex_bg (flex block groups), 64bit (supports >2TiB/16TiB), dir_index
  # (htree hashed directories), metadata_csum (per-inode checksums), etc.
  # These affect what recovery and timeline techniques are viable.
  local features
  features=$(printf '%s\n' "$fs_out" | grep -iE 'Feature|features|flex|64bit|dir_index|metadata_csum|extent|resize|dir_nlink' | head -10)
  if [[ -n "$features" ]]; then
    playbook_facts "Feature flags" "$(printf '%s\n' "$features" | tr '\n' ', ' | sed 's/,*$//')"
  fi

  # Quick-mode EXAMINE facts pane
  playbook_facts "Filesystem" "$version"
  [[ -n "$lastmount" ]] && playbook_facts "Last mount point" "$lastmount"
  [[ -n "$block_size" ]] && playbook_facts "Block size" "$block_size bytes"
  [[ -n "$inodes" ]] && playbook_facts "Total inodes" "$inodes"
  [[ -n "$free_inodes" ]] && playbook_facts "Free inodes" "$free_inodes"
  [[ -n "$blocks" ]] && playbook_facts "Total blocks" "$blocks"
  [[ -n "$free_blocks" ]] && playbook_facts "Free blocks" "$free_blocks"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "ANALYZE" "EXT metadata: $version, $inodes inodes, $blocks blocks" ""
}

# ─── File listing intelligence ──────────────────────────────────────────────
_ext_check_file_listing() {
  local f="$1" sectors="${2:-}"
  local -a off=()
  mapfile -t off < <(_tsk_offset_args "$sectors")

  if ! playbook_require fls "EXT file listing"; then
    return
  fi

  local root_list files list
  root_list=$(fls "${off[@]}" -l "$f" 2>/dev/null)
  files=$(fls "${off[@]}" -r "$f" 2>/dev/null)
  list=$(fls "${off[@]}" -r -m / "$f" 2>/dev/null)

  local entry_count
  entry_count=$(printf '%s\n' "$files" | grep -c '[0-9]' || true)
  playbook_facts "Total entries" "$entry_count"

  local top_dirs
  top_dirs=$(printf '%s\n' "$root_list" | awk -F'\t' '$1 ~ /^d\// { print $2 }' | tr -d ':' | paste -sd' ' -)
  [[ -n "$top_dirs" ]] && playbook_facts "Top-level dirs" "$top_dirs"

  # High-value Linux locations worth surfacing for the analyst
  local shadow_home tmp
  shadow_home=$(printf '%s\n' "$list" | grep -E '/etc/(shadow|passwd)' | head -3)
  tmp=$(printf '%s\n' "$list" | grep -E '/tmp/' | head -3)

  if [[ -n "$shadow_home" ]]; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_FILE_SYSTEM" \
      "EXT credential databases present" \
      "$f" \
      "The filesystem contains /etc/shadow and/or /etc/passwd. These hold hashed credentials that may be cracked or correlated against the objective." \
      "MEDIUM" \
      --evidence "Located entries:" \
      --evidence "$shadow_home" \
      --recommend "Recover and crack password hashes (e.g. john/john the ripper)" \
      --recommend "Extract each file with: icat ${sectors:+-o $sectors }$f <inode>"
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "EXT credential databases: /etc/shadow" ""
  fi

  if [[ -n "$tmp" ]]; then
    log_value "/tmp contents" "$(printf '%s\n' "$tmp" | wc -l) temp artifact(s)"
  fi

  playbook_output "Root directory listing" "$root_list" 20
}

# ─── Setuid / Setgid persistence scan ───────────────────────────────────────
_ext_check_setuid() {
  local f="$1" sectors="${2:-}"
  local -a off=()
  mapfile -t off < <(_tsk_offset_args "$sectors")

  command -v fls >/dev/null 2>&1 || return 0

  local suid
  suid=$(fls "${off[@]}" -l -r "$f" 2>/dev/null | awk -F'\t' '
    $1 ~ /^[dlcbsp-]\/[-/]/ {
      m=$1; if (length(m) >= 8 && (substr(m,5,1)=="s" || substr(m,8,1)=="s")) print
    }')

  if [[ -n "$suid" ]]; then
    local suid_count
    suid_count=$(printf '%s\n' "$suid" | wc -l)
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Setuid/setgid executables present" \
      "$f" \
      "$suid_count setuid/setgid binary(ies) found on the filesystem. These retain privilege when executed and are a classic Linux persistence/privesc vector.\n      Beyond typical system tools, unexpected setuid binaries or unusual owners are suspicious." \
      "MEDIUM" \
      --evidence "Setuid/setgid entries:" \
      --evidence "$suid" \
      --recommend "Extract each binary and compare its hash against a clean base image" \
      --recommend "Check for root-owned setuid binaries in user-writable paths" \
      --recommend "Inspect inode metadata with: istat ${sectors:+-o $sectors }$f <inode>"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Setuid/setgid executables: $suid_count" ""
  else
    check_result_none "Setuid/setgid executables"
  fi
}

# ─── Orphaned inode recovery ────────────────────────────────────────────────
_ext_check_orphaned() {
  local f="$1" sectors="${2:-}"

  command -v debugfs >/dev/null 2>&1 || return 0

  local dbg=()
  if [[ "$sectors" =~ ^[0-9]+$ ]] && (( sectors > 0 )); then
    dbg=(-o "$sectors")
  fi

  local orphans
  orphans=$(debugfs "${dbg[@]}" -R 'lsdel' "$f" 2>/dev/null)

  local orphan_count=0
  [[ -n "$orphans" ]] && orphan_count=$(printf '%s\n' "$orphans" | grep -c '^ *[0-9]' || true)

  if (( orphan_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Orphaned ext inodes recovered" \
      "$f" \
      "$orphan_count orphaned inode(s) found via the filesystem journal's deleted-inode list (debugfs lsdel). These are inodes whose link count reached zero but whose blocks were never reused — they may contain evidence that was unlinked but not yet overwritten. Note: ext4's extent-based block addressing means deleted-file block-chain recovery is not possible by walking pointers; orphan recovery and journal carving are the primary deleted-data avenues on modern ext4." \
      "MEDIUM" \
      --evidence "Orphaned inodes via debugfs lsdel: $orphan_count" \
      --recommend "Carve each orphaned inode with: icat ${sectors:+-o $sectors }$f <inode>" \
      --recommend "Recover all file slack from deleted regions with tsk_recover" \
      --recommend "Cross-correlate orphan creation times with other activity" \
      --recommend "Parse the ext3/ext4 journal (jbd2) for transaction history — inode creation/deletion/rename events survive in journal blocks even when the MFT-equivalent inode entry is zeroed. Tools: ext4magic, ext4tfmalloc, or custom jbd2 parsing" \
      --recommend "Search raw unallocated blocks for keyword strings with blkcat + strings — fragment carving can recover partial content from overwritten inodes"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Orphaned ext inodes: $orphan_count" ""
  else
    check_result_none "Orphaned inodes"
  fi
}

# ─── MAC timeline (only for partitions not already covered by disk step 5) ──
_ext_check_timeline() {
  local f="$1" work="$2" sectors="${3:-}" plabel="${4:-}"

  # Sector 0 / raw-filesystem images and the first partition are analyzed by
  # _disk_check_mac_timeline at the disk level; avoid duplicating findings.
  local first_sector=""
  if [[ -s "$work/partitions.tsv" ]]; then
    first_sector=$(head -1 "$work/partitions.tsv" | cut -f2 2>/dev/null)
  fi

  if [[ -z "$sectors" ]] || [[ -n "$first_sector" && "$sectors" == "$first_sector" ]]; then
    return 0
  fi

  report_check_header "Partition MAC timeline"

  local body="$work/mac_body_ext.txt"
  mac_timeline_build "$f" "$body" "$sectors" || { check_result_none "MAC timeline entries"; return 0; }

  local part="${plabel:+_part$plabel}"
  mac_record_timeline "$body"
  mac_timeline_render "$f" "$body" "${INIT_OUT:-$work}/extracted/mactime-ext${part}.txt"
  mac_check_timestomp "$f" "$body"
  mac_check_flagged_content "$f" "$body" "$sectors" "${INIT_OUT:-$work}/extracted/timestomped-ext${part}"
}