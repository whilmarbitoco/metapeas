#!/usr/bin/env bash
# MetaPEAS — Shared Playbook Helpers
# Common functions used across all playbooks for structured checks and output.

# ─── Playbook Header ────────────────────────────────────────────────────────
playbook_header() {
  local name="$1"
  (( QUIET )) && return
  section "$name"
}

# ─── Tool Requirement Check ────────────────────────────────────────────────
# Returns 0 if tool available, 1 if missing (with finding)
playbook_require() {
  local tool="$1" purpose="$2"
  if ! cmd_exists "$tool"; then
    report_dependency_missing "$tool" "$purpose"
    return 1
  fi
  # Record tool version
  check_tool "$tool" 2>/dev/null
  return 0
}

# ─── Structured Tool Runner ────────────────────────────────────────────────
# Runs a command, captures output, exit code, and duration
playbook_run() {
  local label="$1"
  shift
  local start_time end_time duration exit_code output=""

  start_time=$(date +%s%N 2>/dev/null || echo "0")
  output=$("$@" 2>&1)
  exit_code=$?
  end_time=$(date +%s%N 2>/dev/null || echo "0")

  if [[ "$start_time" != "0" ]] && [[ "$end_time" != "0" ]]; then
    duration=$(( (end_time - start_time) / 1000000 ))
  else
    duration=0
  fi

  # Log audit trail
  local audit_file="$TMPROOT/correlation/tool_audit.tsv"
  printf '%s\t%s\t%s\t%d\t%d\t%s\n' \
    "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "$label" \
    "$*" \
    "$exit_code" \
    "$duration" \
    "${output:0:200}" \
    >> "$audit_file" 2>/dev/null

  echo "$output"
  return $exit_code
}

# ─── Conditional Output ─────────────────────────────────────────────────────
playbook_output() {
  local label="$1" output="$2" max_lines="${3:-40}"
  [[ -z "$output" ]] && return
  (( QUIET )) && return

  if [[ "$MODE" == "quick" ]]; then
    # In quick mode, only show if there's a finding
    return
  fi

  report_tool_output "$label" "$output" "$max_lines"
}

# ─── Check Summary Helpers ──────────────────────────────────────────────────

check_result_positive() {
  local label="$1" value="$2"
  (( QUIET )) && return
  printf '%s[+]%s %s: %s%s%s\n' "$G" "$RESET" "$label" "$C" "$value" "$RESET"
}

check_result_none() {
  local label="$1"
  (( QUIET )) && return
  [[ "$MODE" == "quick" ]] && return
  printf '%s[-]%s %s: %snone detected%s\n' "$DIM" "$RESET" "$label" "$DIM" "$RESET"
}

# ─── File Analysis Helpers ─────────────────────────────────────────────────

analyze_file_strings() {
  local f="$1" pattern="${2:-flag\{|ctf\{|password|secret|token|credential|key=|api_key}"
  local max="${3:-20}"
  if cmd_exists strings; then
    strings -n 8 "$f" 2>/dev/null | grep -Ei "$pattern" | head -n "$max"
  fi
}

analyze_file_hashes() {
  local f="$1"
  local md5 sha
  md5=$(md5_hash "$f")
  sha=$(sha256 "$f")
  printf 'MD5: %s\nSHA256: %s\n' "$md5" "$sha"
}

# ─── Partition Helpers ──────────────────────────────────────────────────────

parse_mmls_output() {
  local output="$1"
  printf '%s\n' "$output" | grep -E '^[0-9]' | awk '{
    slot=$1; start=$2; end=$3; length=$4; type=""
    for(i=5;i<=NF;i++) type=type (i>5?" ":"") $i
    printf "%s\t%s\t%s\t%s\t%s\n", slot, start, end, length, type
  }'
}

parse_fdisk_output() {
  local output="$1"
  printf '%s\n' "$output" | grep -E '^/dev|^[0-9]' | head -n 20
}

parse_sgdisk_partitions() {
  local output="$1"
  printf '%s\n' "$output" | grep -E '^[0-9]' | awk '{
    printf "%s\t%s\t%s\t%s\t%s\n", $1, $2, $3, $4, $5
  }'
}

# ─── NTFS Helpers ───────────────────────────────────────────────────────────

ntfs_parse_timestamp() {
  local raw="$1"
  # If hex (0x...), convert
  if [[ "$raw" =~ ^0x ]]; then
    local decimal
    decimal=$(printf '%d' "$raw" 2>/dev/null)
    timeline_normalize ntfs_filetime "$decimal"
  # If decimal > 116444736000000000 (NTFS epoch range)
  elif [[ "$raw" =~ ^[0-9]+$ ]] && (( raw > 116444736000000000 )); then
    timeline_normalize ntfs_filetime "$raw"
  else
    echo "$raw"
  fi
}

# ─── DNS Helpers ────────────────────────────────────────────────────────────

dns_calculate_entropy() {
  local domain="$1"
  label_entropy "$domain"
}

dns_is_randomized() {
  local domain="$1" entropy_threshold="${2:-3.5}" length_threshold="${3:-30}"
  local label
  label=$(printf '%s' "$domain" | rev | cut -d. -f1 | rev)
  local len=${#label}
  local entropy
  entropy=$(label_entropy "$label")

  awk "BEGIN { exit ($entropy > $entropy_threshold && $len > $length_threshold) ? 0 : 1 }"
}

# ─── PE Analysis Helpers ────────────────────────────────────────────────────

pe_section_entropy() {
  local f="$1"
  if cmd_exists objdump; then
    objdump -h "$f" 2>/dev/null | grep -E '^\s+[0-9]' | while read -r line; do
      local name size vma offset
      name=$(echo "$line" | awk '{print $2}')
      size=$(echo "$line" | awk '{print $3}')
      offset=$(echo "$line" | awk '{print $6}')

      if [[ "$name" == ".text" ]] || [[ "$name" == ".rdata" ]] || [[ "$name" == ".data" ]] || \
         [[ "$name" == ".rsrc" ]] || [[ "$name" == ".reloc" ]]; then
        local hex_offset=$((16#$offset))
        local hex_size=$((16#$size))
        if (( hex_size > 0 )); then
          local ent
          ent=$(section_entropy "$f" "$hex_offset" "$hex_size")
          printf '%s\t%s\n' "$name" "$ent"
        fi
      fi
    done
  fi
}

# ─── Process Tree Helpers ──────────────────────────────────────────────────

identify_suspicious_parent() {
  local parent_name="$1" child_name="$2"
  case "$parent_name" in
    # Normal parent-child relationships in Windows
    "System"|"smss.exe"|"services.exe"|"wininit.exe"|"svchost.exe")
      return 1 ;;  # normal
  esac

  case "$child_name" in
    # What processes should have specific parents
    "cmd.exe"|"powershell.exe")
      [[ "$parent_name" != "explorer.exe" ]] && [[ "$parent_name" != "cmd.exe" ]] && \
        [[ "$parent_name" != "powershell.exe" ]] && return 0 ;;
    "whoami.exe"|"net.exe"|"nltest.exe")
      return 0 ;;  # suspicious child
  esac
  return 1
}
