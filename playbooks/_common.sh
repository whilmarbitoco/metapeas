#!/usr/bin/env bash
# MetaPEAS — Shared Playbook Helpers
# Common functions used across all playbooks for structured checks and output.

# ─── Playbook Header ────────────────────────────────────────────────────────
playbook_header() {
  local name="$1"
  _PBFACTS_SHOWN=0
  (( QUIET )) && return
  section "$name"
}

# ─── Quick-mode EXAMINE facts pane ──────────────────────────────────────────
# Renders compact filesystem facts even in quick mode (playbook_output is
# suppressed there). The "EXAMINE — quick facts" header is emitted once per
# playbook, on the first fact.
playbook_facts() {
  local label="$1" value="$2"
  (( QUIET )) && return
  if (( ! _PBFACTS_SHOWN )); then
    info "EXAMINE — quick facts"
    _PBFACTS_SHOWN=1
  fi
  log_value "$label" "$value"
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
# Runs a command, captures output to a temp file (avoids memory exhaustion on
# large outputs), reads it back, and returns both the output and exit code.
# Output larger than PLAYBOOK_RUN_MAX_BYTES (default 100 MB) is truncated on read.
playbook_run() {
  local label="$1"
  shift
  local start_time end_time duration exit_code
  local tmpfile="${TMPROOT}/playbook_run_$$_${RANDOM}.tmp"
  local max_bytes="${PLAYBOOK_RUN_MAX_BYTES:-104857600}"  # 100 MB default

  start_time=$(date +%s%N 2>/dev/null || true)
  # Run command, write output to temp file (both stdout and stderr)
  "$@" > "$tmpfile" 2>&1
  exit_code=$?
  end_time=$(date +%s%N 2>/dev/null || true)

  local output=""
  if [[ -f "$tmpfile" ]]; then
    local fsize
    fsize=$(stat -c%s "$tmpfile" 2>/dev/null || stat -f%z "$tmpfile" 2>/dev/null || echo 0)
    if [[ "$fsize" -gt "$max_bytes" ]]; then
      # File too large — read only the first max_bytes
      output=$(head -c "$max_bytes" "$tmpfile" 2>/dev/null)
      log_dim "  playbook_run: output truncated to ${max_bytes} bytes (file was ${fsize} bytes)"
    else
      output=$(cat "$tmpfile" 2>/dev/null)
    fi
    rm -f "$tmpfile"
  fi

  if [[ "$start_time" != "0" ]] && [[ "$end_time" != "0" ]]; then
    duration=$(( (end_time - start_time) / 1000000 ))
  else
    duration=0
  fi

  # Log audit trail
  local audit_file="${TMPROOT}/correlation/tool_audit.tsv"
  mkdir -p "${TMPROOT}/correlation" 2>/dev/null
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

# Fast native signature scan (instant, no external tools). Returns grep -aobP
# hits (offset:hexmatch) for embedded archives/executables/media, skipping the
# file's own signature at offset 0. Used as the quick primary check before the
# much slower binwalk scan.
fast_embedded_scan() {
  local f="$1"
  grep -aobP \
    '\x50\x4b\x03\x04|\x50\x4b\x05\x06|\x52\x61\x72\x21\x1a\x07' \
    '\x1f\x8b\x08|\x7f\x45\x4c\x46|\x4d\x5a\x90\x00|\x37\x7a\xbc\xaf\x27\x1c' \
    '\xfd\x37\x7a\x58\x5a\x00|\xca\xfe\xba\xbe|\xfe\xed\xfa\xce|\xfe\xed\xfa\xcf' \
    '\x47\x49\x46\x38\x37\x61|\x47\x49\x46\x38\x39\x61|\x49\x44\x33\x03|\x49\x44\x33\x04' \
    "$f" 2>/dev/null | awk -F: '$1 > 0 { print }'
}

# Runs binwalk bounded and quiet (no tee leakage). Writes full output to $out if
# provided and echoes the compact signature summary.
bounded_binwalk() {
  local f="$1" out="${2:-}"
  local raw
  raw=$(timeout 15 binwalk "$f" 2>/dev/null)
  [[ -n "$out" ]] && printf '%s\n' "$raw" > "$out"
  printf '%s\n' "$raw" | grep -E '^\s*[0-9]+\s+0x|DECIMAL' | head -80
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
  printf '%s\n' "$output" | grep -E '[0-9]' |
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]\+/\t/g' |
    awk -F'\t' '/^[0-9]/ && $2 ~ /^[0-9]+$/ { printf "%s\t%s\t%s\t%s\t%s\n", $1, $2, $3, $4, $5 }'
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
