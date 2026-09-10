#!/usr/bin/env bash
# MetaPEAS — Core utilities, color system, logging, and shared helpers

# ─── Color System ────────────────────────────────────────────────────────────
NO_COLOR="${NO_COLOR:-0}"
FORCE_COLOR="${FORCE_COLOR:-0}"

if [[ "$NO_COLOR" == 1 ]] || [[ -n "${NO_COLOR:-}" ]] || { [[ -t 0 ]] && [[ -t 1 ]] && (( ! FORCE_COLOR )); } 2>/dev/null; then
  if [[ -t 1 ]] || (( FORCE_COLOR )); then
    R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[34m'
    M=$'\033[35m'; C=$'\033[36m'; W=$'\033[97m'
    BOLD=$'\033[1m'; DIM=$'\033[2m'; ITALIC=$'\033[3m'; UNDER=$'\033[4m'
    RESET=$'\033[0m'
    CLR_HIGH=$'\033[1;97;41m'; CLR_POTENTIAL=$'\033[1;31m'
    CLR_INTERESTING=$'\033[1;33m'; CLR_NORMAL=$'\033[1;32m'
    CLR_INFO=$'\033[36m'; CLR_LABEL=$'\033[1;37m'; CLR_VALUE=$'\033[33m'
    CLR_SECTION=$'\033[1;34m'; CLR_CHAIN=$'\033[35m'; CLR_ARROW=$'\033[1;36m'
  else
    R=''; G=''; Y=''; B=''; M=''; C=''; W=''
    BOLD=''; DIM=''; ITALIC=''; UNDER=''; RESET=''
    CLR_HIGH=''; CLR_POTENTIAL=''; CLR_INTERESTING=''; CLR_NORMAL=''
    CLR_INFO=''; CLR_LABEL=''; CLR_VALUE=''; CLR_SECTION=''
    CLR_CHAIN=''; CLR_ARROW=''
  fi
else
  R=''; G=''; Y=''; B=''; M=''; C=''; W=''
  BOLD=''; DIM=''; ITALIC=''; UNDER=''; RESET=''
  CLR_HIGH=''; CLR_POTENTIAL=''; CLR_INTERESTING=''; CLR_NORMAL=''
  CLR_INFO=''; CLR_LABEL=''; CLR_VALUE=''; CLR_SECTION=''
  CLR_CHAIN=''; CLR_ARROW=''
fi

# ─── Logging Functions ──────────────────────────────────────────────────────
QUIET="${QUIET:-0}"

log()    { (( QUIET )) || printf '%s\n' "$*"; }
info()   { (( QUIET )) || printf '%s[+]%s %s\n' "$G" "$RESET" "$*"; }
warn()   { printf '%s[?]%s %s\n' "$Y" "$RESET" "$*" >&2; }
die()    { printf '%s[!]%s %s\n' "$R" "$RESET" "$*" >&2; exit 1; }

section() {
  (( QUIET )) && return
  printf '\n%s════════════════════════════════════════════════════════════════════════════════%s\n' "$B" "$RESET"
  printf '%s%s%s%s\n' "$CLR_SECTION" "$1" "$RESET" ""
  printf '%s════════════════════════════════════════════════════════════════════════════════%s\n\n' "$B" "$RESET"
}

log_label() { (( QUIET )) || printf '%s    %-24s%s %s\n' "$CLR_LABEL" "$1" "$RESET" "$2"; }
log_value() { (( QUIET )) || printf '%s    %-24s%s %s\n' "$CLR_LABEL" "$1" "$RESET" "${C}$2${RESET}"; }
log_dim()   { (( QUIET )) || printf '%s    %s%s\n' "$DIM" "$*" "$RESET"; }
log_arrow() { (( QUIET )) || printf '%s      → %s%s\n' "$CLR_ARROW" "$*" "$RESET"; }

# ─── Banner ──────────────────────────────────────────────────────────────────
banner() {
  local version="${1:-0.1.0}"
  local banner_path
  banner_path="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/banner.sh"
  [[ -f "$banner_path" ]] || return
  # shellcheck source=banner.sh
  source "$banner_path"
  print_banner "$version"
}

# ─── Tool Management ────────────────────────────────────────────────────────
declare -A TOOL_VERSIONS
declare -A TOOL_AVAILABLE
declare -a TOOL_LIST=(
  file sha256sum md5sum strings xxd binwalk exiftool tshark capinfos \
  fls mmls fsstat istat icat tsk_recover sgdisk fdisk \
  vol volatility3 unzip 7z unrar tar \
  pngcheck zsteg steghide stegseek foremost \
  ffprobe pdfinfo pdftotext oleid objdump
)

cmd_exists() { command -v "$1" >/dev/null 2>&1; }

# Cheap startup scan: existence only (never runs slow version probes here).
probe_tools_available() {
  local tool
  for tool in "${TOOL_LIST[@]}"; do
    cmd_exists "$tool" && TOOL_AVAILABLE["$tool"]=1
  done
}

check_tool() {
  local tool="$1"
  if ! cmd_exists "$tool"; then
    return 1
  fi
  TOOL_AVAILABLE["$tool"]=1
  # Session cache: avoid re-running slow version probes for the same tool.
  [[ -n "${TOOL_VERSIONS["$tool"]:-}" ]] && return 0

  local ver=""
  case "$tool" in
    binwalk)  ver="installed" ;;  # binwalk python startup is ~1.7s; probe once, cheap
    tshark)   ver=$(tshark --version 2>/dev/null | head -1 | awk '{print $2}') ;;
    capinfos) ver=$(capinfos --version 2>/dev/null | head -1 | awk '{print $2}') ;;
    exiftool) ver=$(exiftool -ver 2>/dev/null) ;;
    vol|volatility3|volatility)
      if cmd_exists vol; then ver=$(vol --version 2>/dev/null | head -1)
      elif cmd_exists volatility3; then ver=$(volatility3 --version 2>/dev/null | head -1)
      else ver=$(volatility --version 2>/dev/null | head -1); fi ;;
    pngcheck) ver=$(pngcheck -v 2>&1 | head -1 | grep -oP '[0-9.]+' || echo "unknown") ;;
    zsteg)    ver=$(zsteg --version 2>&1 | head -1) ;;
    steghide) ver=$(steghide --version 2>&1 | head -1) ;;
    stegseek) ver=$(stegseek --version 2>&1 | head -1) ;;
    foremost) ver=$(foremost -V 2>&1 | head -1) ;;
    ffprobe)  ver=$(ffprobe -version 2>/dev/null | head -1 | awk '{print $3}') ;;
    *)        ver=$("$tool" --version 2>/dev/null | head -1) ;;
  esac
  TOOL_VERSIONS["$tool"]="${ver:-unknown}"
  return 0
}

require_tool() {
  local tool="$1" purpose="$2"
  if ! cmd_exists "$tool"; then
    printf '%s[!] DEPENDENCY MISSING%s\n' "$CLR_POTENTIAL" "$RESET" >&2
    printf '    %sTool:%s      %s%s%s\n' "$CLR_LABEL" "$RESET" "$R" "$tool" "$RESET" >&2
    printf '    %sRequired for:%s  %s\n' "$CLR_LABEL" "$RESET" "$purpose" >&2
    printf '    %sAction:%s     %sContinuing with available checks.%s\n' "$CLR_LABEL" "$RESET" "$DIM" "$RESET" >&2
    return 1
  fi
  return 0
}

# ─── Hash & Size ────────────────────────────────────────────────────────────
sha256() {
  if cmd_exists sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif cmd_exists shasum; then shasum -a 256 "$1" | awk '{print $1}'
  else echo "unknown"; fi
}

md5_hash() {
  if cmd_exists md5sum; then md5sum "$1" | awk '{print $1}'
  elif cmd_exists md5; then md5 -r "$1" | awk '{print $1}'
  else echo "unknown"; fi
}

size_bytes() { stat -c '%s' "$1" 2>/dev/null || stat -f '%z' "$1" 2>/dev/null || true; }

size_h() {
  local bytes
  bytes=$(size_bytes "$1")
  if cmd_exists numfmt; then numfmt --to=iec "$bytes"
  else du -h "$1" | awk '{print $1}'; fi
}

# ─── Magic Bytes ────────────────────────────────────────────────────────────
file_magic() {
  local f="$1"
  local magic
  magic=$(xxd -l 16 -p "$f" 2>/dev/null)
  case "$magic" in
    554141*)            echo "MBR" ;;
    4546492050415254*)  echo "GPT" ;;
    504b0304*)          echo "ZIP" ;;
    89504e47*)          echo "PNG" ;;
    ffd8ff*)            echo "JPEG" ;;
    7f454c46*)          echo "ELF" ;;
    4d5a*)              echo "PE" ;;
    52617221*)          echo "RAR" ;;
    377abcaf271c*)      echo "7Z" ;;
    1f8b*)              echo "GZIP" ;;
    425a683031*)        echo "BZ2" ;;
    28b52ffd*)          echo "ZSTD" ;;
    fd377a585a00*)      echo "XZ" ;;
    52415220312e376a*)  echo "RAR5" ;;
    00000100*)          echo "ICO" ;;
    47494638*)          echo "GIF" ;;
    0000001c66747970*)  echo "MP4" ;;
    1a45dfa3*)          echo "MKV" ;;
    25504446*)          echo "PDF" ;;
    d0cf11e0a1b11ae1*)  echo "OLE" ;;
    53514c6974652066*)  echo "SQLITE" ;;
    4c5a4d41*)          echo "LZMA" ;;
    62766831*)          echo "BROTLI" ;;
    *)
      if [[ -r "$f" ]]; then
        head -c 4 "$f" 2>/dev/null | od -A n -t x1 | tr -d ' \n' | head -c 8
      fi
      echo "UNKNOWN"
      ;;
  esac
}

# ─── Timestamp Utilities ────────────────────────────────────────────────────
normalize_timestamp() {
  local format="$1" raw="$2"
  case "$format" in
    epoch)
      if cmd_exists date; then
        date -u -d "@$raw" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw"
      else echo "$raw"; fi ;;
    epoch_ms)
      local sec=$((raw / 1000))
      if cmd_exists date; then
        date -u -d "@$sec" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw"
      else echo "$raw"; fi ;;
    ntfs_filetime)
      local epoch=$(( (raw - 116444736000000000) / 10000000 ))
      if cmd_exists date; then
        date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$raw"
      else echo "$raw"; fi ;;
   *)
      echo "$raw" ;;
  esac
}

# ─── Entropy Calculation ────────────────────────────────────────────────────
entropy_calc() {
  local f="$1"
  local max_bytes="${2:-65536}"
  if [[ ! -r "$f" ]]; then echo "0.0000"; return; fi
  head -c "$max_bytes" "$f" 2>/dev/null | _entropy_awk
}

section_entropy() {
  local f="$1" offset="$2" length="$3"
  local sample=$(( length > 65536 ? 65536 : length ))
  (( sample <= 0 )) && { echo "0.0000"; return; }
  head -c "$(( offset + sample ))" "$f" 2>/dev/null | tail -c "$sample" | _entropy_awk
}

_entropy_awk() {
    od -A n -t u1 | tr ' ' '\n' | grep -v '^$' | \
    awk '{
      freq[$1]++
      total++
    }
    END {
      if (total == 0) { print "0.0000"; exit }
      entropy = 0
      for (i = 0; i <= 255; i++) {
        if (freq[i] > 0) {
          p = freq[i] / total
          entropy -= p * log(p) / log(2)
        }
      }
      printf "%.4f", entropy
    }'
}

label_entropy() {
  local label="$1"
  printf '%s' "$label" | fold -w1 | sort | uniq -c | awk '{
    freq[$2]++
    total++
  }
  END {
    if (total == 0) { print "0.0000"; exit }
    entropy = 0
    for (c in freq) {
      p = freq[c] / total
      entropy -= p * log(p) / log(2)
    }
    printf "%.4f", entropy
  }'
}

# ─── Runtime Management ─────────────────────────────────────────────────────
INIT_OUT=""
REPORT_JSON=""
TMPROOT=""
FINDINGS=0
HIGH=0
POTENTIAL=0
INTERESTING=0
NORMAL=0
ARTIFACTS=0
LAST_TYPE="unknown"
CURRENT_DEPTH=0
declare -A TOOL_VERSIONS
declare -A EVIDENCE_SOURCES

mktempdir() { mktemp -d "${TMPDIR:-/tmp}/metapeas.XXXXXX"; }

init_runtime() {
  INIT_OUT="$1"
  local json="$2"
  TMPROOT="$(mktempdir)"
  trap 'rm -rf "$TMPROOT"' EXIT

  [[ -n "$INIT_OUT" ]] || INIT_OUT="$TMPROOT/output"
  mkdir -p "$INIT_OUT"
  mkdir -p "$INIT_OUT/extracted"
  REPORT_JSON="$INIT_OUT/report.json"
  : > "$REPORT_JSON"

  # Initialize correlation and timeline directories
  mkdir -p "$TMPROOT/correlation" "$TMPROOT/timeline" "$TMPROOT/findings_store"
}

finish_runtime() {
  local json="$1"
  if (( json )); then
    # Build JSON report
    printf '{"metapeas_version":"%s",' "$VERSION" > "$REPORT_JSON"
    printf '"targets":[' >> "$REPORT_JSON"

    if [[ -f "$TMPROOT/targets.tsv" ]]; then
      local first=1 tpath ttype tmagic thash
      while IFS=$'\t' read -r tpath ttype tmagic thash; do
        [[ -n "$tpath" ]] || continue
        (( first )) || printf ',' >> "$REPORT_JSON"
        first=0
        printf '{"path":%s,"type":%s,"magic":%s,"hash":%s}' \
          "$(_json_escape "$tpath")" "$(_json_escape "$ttype")" \
          "$(_json_escape "$tmagic")" "$(_json_escape "$thash")" >> "$REPORT_JSON"
      done < "$TMPROOT/targets.tsv"
    fi

    # Emit findings JSON
    printf '],"findings":[' >> "$REPORT_JSON"
    local first=1
    for f in "$TMPROOT/findings_store"/*.finding; do
      [[ -f "$f" ]] || continue
      (( first )) || printf ',' >> "$REPORT_JSON"
      first=0
      _finding_to_json "$f" >> "$REPORT_JSON"
    done
    printf ']' >> "$REPORT_JSON"

    # Emit timeline
    printf ',"timeline":[' >> "$REPORT_JSON"
    if [[ -f "$TMPROOT/timeline/events.tsv" ]]; then
      first=1
      while IFS=$'\t' read -r ts src etype detail fid; do
        (( first )) || printf ',' >> "$REPORT_JSON"
        first=0
        printf '{"timestamp":"%s","source":"%s","event_type":"%s","detail":"%s","finding_id":"%s"}' \
          "$ts" "$src" "$etype" "$detail" "$fid" >> "$REPORT_JSON"
      done < "$TMPROOT/timeline/events.tsv"
    fi
    printf ']' >> "$REPORT_JSON"

    # Emit summary
    printf ',"summary":{"findings":%d,"high":%d,"potential":%d,"interesting":%d,"normal":%d,"artifacts":%d}\n' \
      "$FINDINGS" "$HIGH" "$POTENTIAL" "$INTERESTING" "$NORMAL" "$ARTIFACTS" >> "$REPORT_JSON"
    printf '}\n' >> "$REPORT_JSON"

    info "JSON report: $REPORT_JSON"
  else
    section "SUMMARY"
    log "    Artifacts examined       : $ARTIFACTS"
    log "    Findings                 : $FINDINGS"
    log "    ${CLR_FINDING_H:-}${BOLD}High priority             : $HIGH${RESET}"
    log "    ${CLR_FINDING_P:-}${BOLD}Potential               : $POTENTIAL${RESET}"
    log "    ${CLR_FINDING_I:-}${BOLD}Interesting             : $INTERESTING${RESET}"
    log "    ${CLR_FINDING_N:-}${BOLD}Normal                  : $NORMAL${RESET}"
  fi
}

_finding_to_json() {
  local f="$1" sev="" title="" target="" assessment="" confidence="" category=""
  local -a evidences=() recommendations=()
  while IFS='=' read -r key val; do
    case "$key" in
      SEVERITY)   sev="$val" ;;
      CATEGORY)   category="$val" ;;
      TITLE)      title="$val" ;;
      TARGET)     target="$val" ;;
      ASSESSMENT) assessment="$val" ;;
      CONFIDENCE) confidence="$val" ;;
      EVIDENCE_*) evidences+=("$val") ;;
      RECOMMENDATION_*) recommendations+=("$val") ;;
    esac
  done < "$f"

  printf '{"severity":"%s","category":"%s","title":%s,"target":%s,"assessment":%s,"confidence":"%s","evidence":[' \
    "$sev" "$category" \
    "$(printf '%s' "$title" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()),end="")' 2>/dev/null || echo "\"$title\"")" \
    "$(printf '%s' "$target" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()),end="")' 2>/dev/null || echo "\"$target\"")" \
    "$(printf '%s' "$assessment" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()),end="")' 2>/dev/null || echo "\"$assessment\"")" \
    "$confidence"

  local first=1
  for e in "${evidences[@]}"; do
    (( first )) || printf ','
    first=0
    printf '%s' "$(printf '%s' "$e" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()),end="")' 2>/dev/null || echo "\"$e\"")"
  done

  printf '],"recommendations":['
  first=1
  for r in "${recommendations[@]}"; do
    (( first )) || printf ','
    first=0
    printf '%s' "$(printf '%s' "$r" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()),end="")' 2>/dev/null || echo "\"$r\"")"
  done
  printf ']}'
}

# ─── Utility Helpers ────────────────────────────────────────────────────────
run() {
  local c="$1"; shift
  if cmd_exists "$c"; then "$c" "$@"; else return 127; fi
}

killring_push() { KILLRING="${KILLRING:-}$(printf '\n%s' "$1")"; }

is_true() { [[ "${1:-0}" =~ ^(1|yes|true|on)$ ]]; }

clamp() {
  local val="$1" min="$2" max="$3"
  (( val < min )) && val=$min
  (( val > max )) && val=$max
  echo "$val"
}
