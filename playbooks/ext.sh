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
      "$orphan_count orphaned inode(s) found via the filesystem journal's deleted-inode list. These may contain evidence that was unlinked but never overwritten." \
      "MEDIUM" \
      --evidence "Orphaned inodes via debugfs lsdel: $orphan_count" \
      --recommend "Carve each orphaned inode with: icat ${sectors:+-o $sectors }$f <inode>" \
      --recommend "Recover all file slack from deleted regions with tsk_recover" \
      --recommend "Cross-correlate orphan creation times with other activity"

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