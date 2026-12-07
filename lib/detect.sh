#!/usr/bin/env bash
# MetaPEAS — Artifact Identification Engine
# Identifies artifact type using magic bytes, file signatures, extensions, and `file` command.
# Cross-validates identification methods and flags discrepancies.

# ─── Identification ─────────────────────────────────────────────────────────
identify_file() {
  local f="$1"
  if cmd_exists file; then file -b "$f" 2>/dev/null; else echo "unknown"; fi
}

_first_hex() {
  local f="$1" n="${2:-4}"
  if cmd_exists xxd; then
    xxd -l "$n" -p "$f" 2>/dev/null | tr -d '\n'
  else
    od -An -tx1 -N "$n" "$f" 2>/dev/null | tr -d ' \n'
  fi
}

_zip_has_ooxml() {
  local f="$1"
  cmd_exists unzip || return 1
  unzip -Z1 "$f" 2>/dev/null | grep -aqiE '(\[Content_Types\]\.xml|^word/|^xl/|^ppt/)'
}

# ─── Artifact Type Detection ────────────────────────────────────────────────
# Returns structured identification: type, magic, extension, cross-validation
artifact_type() {
  local f="$1"
  local desc="$2"
  local base ext_type magic_type file_type agreed_type

  base="$(basename "$f" | tr '[:upper:]' '[:lower:]')"

  # Extension-based type (claimed type)
  ext_type=$(_extension_type "$base")

  # Magic-byte type (actual type)
  magic_type=$(file_magic "$f")

  # `file` command type
  file_type=$(_file_cmd_type "$desc")

  # Content-based refinements. Some formats are indistinguishable by extension
  # or generic magic alone (OOXML is a ZIP, SQLite may lack an extension,
  # pcapng/hive/git-config may be reported as plain "data").
  local refined=""
  if [[ "$magic_type" == "ZIP" ]] && _zip_has_ooxml "$f"; then
    refined="document"
  elif [[ "$magic_type" == *UNKNOWN* || -z "$magic_type" ]]; then
    if head -c 16 "$f" 2>/dev/null | grep -aqi 'SQLite format 3'; then
      refined="database"
    elif [[ "$(_first_hex "$f" 4)" == "0a0d0d0a" ]]; then
      refined="pcap"
    elif [[ "$(_first_hex "$f" 4)" == "72656766" ]]; then
      refined="log"
    elif head -c 512 "$f" 2>/dev/null | grep -aqiE 'repositoryformatversion|\[core\]' ; then
      if basename "$f" | grep -aqiE 'config|gitconfig'; then
        refined="log"
      fi
    fi
  fi

  # Content-first override: a disk/memory extension on an unknown-magic,
  # text-like file is really text (renamed log/script), not an image. Bounded
  # to <=10MB so large images keep extension routing; real disk/memory images
  # have recognized magic or a low printable ratio and are unaffected. The
  # magic-based refinements above take precedence.
  if [[ -z "$refined" ]] && [[ "$magic_type" == *UNKNOWN* || -z "$magic_type" ]] && \
     { [[ "$ext_type" == "disk" ]] || [[ "$ext_type" == "memory" ]]; }; then
    local fsize
    fsize=$(size_bytes "$f")
    if [[ "$fsize" =~ ^[0-9]+$ ]] && (( fsize <= 10485760 )); then
      local content pr
      # Replace NUL bytes (which command substitution would drop) with a
      # non-printable byte so the ratio still reflects the true file bytes.
      content=$(LC_ALL=C tr '\000' '\001' < "$f" 2>/dev/null || true)
      pr=$(printable_ratio "$content")
      if awk -v p="$pr" 'BEGIN { exit !(p >= 0.80) }'; then
        refined="text"
      fi
    fi
  fi

  # Cross-validate and determine agreed type
  if [[ -n "$refined" ]]; then
    agreed_type="$refined"
  else
    agreed_type=$(_cross_validate "$ext_type" "$magic_type" "$file_type" "$desc")
  fi

  # Check for discrepancy
  local discrepancy=0
  if [[ "$ext_type" != "unknown" ]] && [[ "$magic_type" != "UNKNOWN" ]] && \
     [[ "$ext_type" != "$agreed_type" ]]; then
    discrepancy=1
  fi

  # Emit structured identification
  printf 'type=%s\n' "$agreed_type"
  printf 'magic=%s\n' "$magic_type"
  printf 'extension_type=%s\n' "$ext_type"
  printf 'file_type=%s\n' "$file_type"
  printf 'discrepancy=%d\n' "$discrepancy"
  printf 'original_ext=%s\n' "${base##*.}"
}

_extension_type() {
  local base="$1"
  case "$base" in
    *.pcap|*.pcapng)                                        echo "pcap" ;;
    *.dd|*.img|*.raw|*.001)                                 echo "disk" ;;
    *.e01)                                                  echo "disk" ;;
    *.aff|*.aff4)                                           echo "disk" ;;
    *.vhd|*.vhdx)                                           echo "disk" ;;
    *.qcow2)                                                echo "disk" ;;
    *.dmp|*.rawmem|*.mem|*.lime|*.elfcore)                 echo "memory" ;;
    *.vmem|*.vmsn|*.vmss|*.vmtm)                           echo "memory" ;;
    *.zip|*.jar|*.apk|*.xapk)                              echo "archive" ;;
    *.7z)                                                   echo "archive" ;;
    *.tar|*.tgz|*.tar\.gz|*.tar\.bz2|*.tar\.xz)           echo "archive" ;;
    *.gz|*.bz2|*.xz|*.zst)                                 echo "archive" ;;
    *.rar)                                                  echo "archive" ;;
    *.png|*.jpg|*.jpeg|*.gif|*.bmp|*.tif|*.tiff|*.webp|*.ico|*.svg) echo "image" ;;
    *.wav|*.mp3|*.flac|*.ogg|*.m4a|*.aac|*.wma|*.opus)    echo "audio" ;;
    *.mp4|*.mkv|*.avi|*.mov|*.webm|*.wmv|*.flv|*.m4v|*.3gp) echo "video" ;;
    *.db|*.sqlite|*.sqlite3|*.mdb|*.dbf)                   echo "database" ;;
    *.pdf)                                                  echo "document" ;;
    *.doc|*.docx|*.xls|*.xlsx|*.ppt|*.pptx|*.odt|*.ods|*.odp|*.rtf) echo "document" ;;
    *.exe|*.dll|*.sys|*.scr|*.com|*.msi|*.appx|*.bundle)  echo "executable" ;;
    *.elf|*.so|*.o|*.bin|*.ko)                             echo "executable" ;;
    *.sh|*.bash|*.zsh|*.csh|*.ksh)                         echo "executable" ;;
    *.py|*.pl|*.rb|*.js)                                   echo "executable" ;;
    *.ps1|*.psm1|*.psd1|*.bat|*.cmd|*.vbs|*.vbe|*.js|*.wsf|*.hta) echo "executable" ;;
    *.evtx)                                                 echo "evtx" ;;
    *.log|*.txt|*.audit|*.syslog|*.messages|*.json|*.xml)         echo "log" ;;
    *)                                                      echo "unknown" ;;
  esac
}

_file_cmd_type() {
  local desc="$1"
  if printf '%s' "$desc" | grep -Eiq 'pcap|capture file|tcpdump'; then echo "pcap"
  elif printf '%s' "$desc" | grep -Eiq 'filesystem|disk image|DOS/MBR|GPT|partition|boot sector'; then echo "disk"
  elif printf '%s' "$desc" | grep -Eiq 'memory dump|crash dump|core file|VMCORE'; then echo "memory"
  elif printf '%s' "$desc" | grep -Eiq 'PNG|JPEG|image data|GIF|bitmap|TIFF|WebP'; then echo "image"
  elif printf '%s' "$desc" | grep -Eiq 'Audio|WAVE|MPEG audio|FLAC|Ogg|Opus'; then echo "audio"
  elif printf '%s' "$desc" | grep -Eiq 'ISO Media|Matroska|AVI|video|MP4|WebM'; then echo "video"
  elif printf '%s' "$desc" | grep -Eiq 'Zip archive|7-zip|tar archive|RAR archive|gzip compressed|XZ compressed'; then echo "archive"
  elif printf '%s' "$desc" | grep -Eiq 'PDF|Microsoft Word|Microsoft Excel|Microsoft PowerPoint|OpenDocument|Rich Text'; then echo "document"
  elif printf '%s' "$desc" | grep -Eiq 'PE32|PE32\+|ELF|executable|script|text.*executable'; then echo "executable"
  elif printf '%s' "$desc" | grep -Eiq 'SQLite|database'; then echo "database"
  elif printf '%s' "$desc" | grep -Eiq 'Windows Event Log|EVTX|event log'; then echo "evtx"
  elif printf '%s' "$desc" | grep -Eiq 'ASCII text|UTF-8 Unicode text|text file|JSON'; then echo "log"
  else echo "unknown"
  fi
}

_cross_validate() {
  local ext="$1" magic="$2" filecmd="$3" desc="$4"

  # Priority: magic bytes > file command > extension
  case "$magic" in
    ZIP|PNG|JPEG|ELF|PE|RAR|7Z|GZIP|BZ2|ZSTD|XZ|GIF|ICO|MKV|PDF|OLE|SQLITE|LZMA|PCAP|HIVE)
      echo "$(_magic_to_type "$magic")" ;;
    *UNKNOWN*)
      # Fall back to file command
      case "$filecmd" in
        pcap|disk|memory|image|audio|video|archive|document|executable|log|database)
          echo "$filecmd" ;;
        *)
          # Fall back to extension
          echo "$ext" ;;
      esac ;;
    MBR|GPT)
      echo "disk" ;;
    *)
      echo "$ext" ;;
  esac
}

_magic_to_type() {
  local magic="$1"
  case "$magic" in
    ZIP)         echo "archive" ;;
    PNG)         echo "image" ;;
    JPEG)        echo "image" ;;
    ELF)         echo "executable" ;;
    PE)          echo "executable" ;;
    RAR)         echo "archive" ;;
    7Z)          echo "archive" ;;
    GZIP)        echo "archive" ;;
    BZ2)         echo "archive" ;;
    ZSTD)        echo "archive" ;;
    XZ)          echo "archive" ;;
    GIF)         echo "image" ;;
    ICO)         echo "image" ;;
    MKV)         echo "video" ;;
    PDF)         echo "document" ;;
    OLE)         echo "document" ;;
    SQLITE)      echo "database" ;;
    PCAP)        echo "pcap" ;;
    HIVE)        echo "log" ;;
    LZMA)        echo "archive" ;;
    *)           echo "unknown" ;;
  esac
}

# ─── Target Runner ──────────────────────────────────────────────────────────
run_target() {
  local target="$1"
  LAST_TYPE="directory"

  if [[ -d "$target" ]]; then
    section "DIRECTORY SCAN"
    info "Target: $target"
    local count=0
    while IFS= read -r -d '' f; do
      [[ "$f" == "$REPORT_JSON" ]] && continue
      (( count++ ))
      (( count > MAX_FILES )) && { warn "Reached max file limit ($MAX_FILES). Stopping directory scan."; break; }
      analyze_one "$f"
    done < <(find "$target" -type f -print0 2>/dev/null | sort -z)
    return
  fi

  # Structured identification
  local id_output
  id_output=$(artifact_type "$target" "$(identify_file "$target")")

  local type="" magic="" discrepancy=0 original_ext=""
  while IFS='=' read -r key val; do
    case "$key" in
      type)         type="$val" ;;
      magic)        magic="$val" ;;
      discrepancy)  discrepancy="$val" ;;
      original_ext) original_ext="$val" ;;
    esac
  done <<< "$id_output"

  ARTIFACTS=$((ARTIFACTS + 1))
  LAST_TYPE="$type"

  section "IDENTIFICATION"
  info "Target:    $target"
  info "Type:      $type"
  info "Magic:     $magic"
  info "Extension: .${original_ext}"
  info "Size:      $(size_h "$target")"
  info "SHA256:    $(sha256 "$target")"

  # Flag discrepancy
  if (( discrepancy )); then
    local actual_type
    actual_type=$(_magic_to_type "$magic")
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_ANTI_FORENSICS" \
      "File extension does not match actual content type" \
      "$target" \
      "File claims to be '.${original_ext}' but magic bytes indicate ${actual_type} (${magic}). This may indicate deliberate renaming to evade detection." \
      "MEDIUM" \
      --evidence "Extension suggests: ${original_ext}" \
      --evidence "Magic bytes indicate: ${magic} (${actual_type})" \
      --evidence "File command reports: $(identify_file "$target")" \
      --recommend "Treat file as ${actual_type}, not ${original_ext}" \
      --recommend "Analyze using the ${actual_type} playbook" \
      --recommend "Check for other renamed files in the same location"
  fi

  # Dispatch to playbook. Unknown types go through the same dispatch so the
  # universal juicy-string scan still runs for them (single-file targets).
  _playbook_dispatch "$target" "$type" "$(identify_file "$target")"
}

_playbook_dispatch() {
  local target="$1" type="$2" desc="${3:-}"
  local pb="$ROOT/playbooks/${type}.sh"
  if [[ -f "$pb" ]]; then
    source "$pb"
    "playbook_${type}" "$target"
  elif [[ -n "$desc" ]]; then
    playbook_unknown "$target" "$desc"
  else
    playbook_unknown "$target" "No playbook available for type: $type"
  fi

  # Universal juicy-string scan: every dispatched artifact (top-level AND
  # recursively extracted) gets flag/credential/key pattern matching.
  if declare -F juicy_scan >/dev/null 2>&1; then
    juicy_scan "$target" "$type"
  fi

  # Rule engine: playbooks dump a module context file (KEY<TAB>VALUE) and the
  # module's own loaded rules evaluate thresholds against those evidence
  # statistics. Rules scoped to other modules (disk/executable/…) never run
  # against this context, so positional-arg rules stay untouched.
  if declare -F rule_evaluate_all >/dev/null 2>&1; then
    local ctx="$TMPROOT/correlation/context_${type}.tsv"
    if [[ -s "$ctx" ]]; then
      rule_evaluate_all "$ctx" "$type"
    fi
  fi
}

# ─── Budgeted Playbook Dispatch ─────────────────────────────────────────────
# Playbook functions share shell globals (including associative arrays such as
# JUICY_GROUP_RE), so they must run in-process. A background subshell keeps
# that state while coreutils `timeout` enforces the wall-clock budget: the
# child reports its status through a FIFO and a timed `cat` unblocks only if it
# finishes in time. Findings are file-backed under TMPROOT, so any emitted
# before the deadline survives; in-memory counters are resynced from disk.
# Returns 124 when the budget is exhausted, otherwise the playbook status.
_analyze_dispatch_budgeted() {
  local f="$1" type="$2" desc="$3"
  local budget="${PER_ARTIFACT_TIMEOUT_S:-0}"

  if ! [[ "$budget" =~ ^[1-9][0-9]*$ ]] || ! cmd_exists timeout; then
    _playbook_dispatch "$f" "$type" "$desc"
    return $?
  fi

  local fifo="$TMPROOT/.budget.$$.$RANDOM"
  if ! mkfifo "$fifo" 2>/dev/null; then
    _playbook_dispatch "$f" "$type" "$desc"
    return $?
  fi

  # Reserve unique finding ids across the subshell boundary.
  declare -F finding_recount >/dev/null 2>&1 && finding_recount

  ( _playbook_dispatch "$f" "$type" "$desc"; printf '%s %s\n' "$?" "$ARTIFACTS" > "$fifo" ) &
  local child=$!

  local status rc_str art_str trc
  status=$(timeout "$budget" cat "$fifo" 2>/dev/null)
  trc=$?
  rm -f "$fifo"

  if (( trc == 124 )); then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
    declare -F finding_recount >/dev/null 2>&1 && finding_recount
    return 124
  fi

  wait "$child" 2>/dev/null || true
  read -r rc_str art_str <<< "$status"
  if [[ "${art_str:-}" =~ ^[0-9]+$ ]] && (( art_str > ARTIFACTS )); then
    ARTIFACTS=$art_str
  fi
  declare -F finding_recount >/dev/null 2>&1 && finding_recount
  return "${rc_str:-0}"
}

# ─── Recursive Analysis Entry ───────────────────────────────────────────────
analyze_one() {
  local f="$1"
  (( ARTIFACTS >= MAX_FILES )) && return
  [[ -f "$f" ]] || return

  local id_output
  id_output=$(artifact_type "$f" "$(identify_file "$f")")

  local type=""
  while IFS='=' read -r key val; do
    [[ "$key" == "type" ]] && type="$val"
  done <<< "$id_output"

  ARTIFACTS=$((ARTIFACTS + 1))
  log "${DIM}[+] Recursive artifact: $(basename "$f") [$type]${RESET}"

  local rc=0
  _analyze_dispatch_budgeted "$f" "$type" "$(identify_file "$f")" || rc=$?
  if (( rc == 124 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_IMPACT" \
      "Artifact analysis budget exhausted" \
      "$f" \
      "Per-artifact analysis exceeded the configured wall-clock budget. Remaining checks for this artifact were stopped and analysis continued with the other targets." \
      "MEDIUM" \
      --evidence "Artifact: $f" \
      --evidence "Budget seconds: ${PER_ARTIFACT_TIMEOUT_S}" \
      --recommend "Re-run this artifact alone with a larger --artifact-timeout for deeper analysis" \
      --recommend "Extract and analyze suspicious members individually"
  fi
}

# ─── Unknown Artifact ──────────────────────────────────────────────────────
playbook_unknown() {
  local f="$1" desc="$2"
  section "TRIAGE"
  info "No specialized playbook matched this artifact."
  info "Description: $desc"

  if [[ -r "$f" ]] && cmd_exists strings; then
    local sample
    sample=$(strings -n 8 "$f" 2>/dev/null | head -n 20)
    local count
    count=$(echo "$sample" | wc -l)
    (( count > 0 )) && info "Printable strings sample ($count lines):"
    (( count > 0 )) && printf '%s\n' "$sample" | head -n 10 | while IFS= read -r line; do log_dim "  $line"; done
  fi

  # Cap generic findings: recursive extraction of archives/PCAPs can otherwise
  # produce dozens of identical low-value "unsupported artifact" findings.
  GENERIC_UNSUPPORTED_COUNT=$(( ${GENERIC_UNSUPPORTED_COUNT:-0} + 1 ))
  (( GENERIC_UNSUPPORTED_COUNT <= 1 )) || return 0

  finding_detailed \
    "INTERESTING" \
    "$CATEGORY_HIDDEN_DATA" \
    "Unsupported or unidentified artifact" \
    "$f" \
    "MetaPEAS could not select a specialized playbook for this artifact. Manual inspection is recommended." \
    "LOW" \
    --evidence "File identification: $desc" \
    --evidence "Magic bytes: $(file_magic "$f")" \
    --recommend "Inspect file signature and metadata manually" \
    --recommend "Determine file type with specialized tools" \
    --recommend "Add a playbook if this artifact type is relevant to the investigation"
}

