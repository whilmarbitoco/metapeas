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

# ─── Coverage Reporting ─────────────────────────────────────────────────────
# Comma-separated list of probed tools that are unavailable (empty if none).
_coverage_missing_tools() {
  local tool out=""
  for tool in "${TOOL_LIST[@]}"; do
    [[ -n "${TOOL_AVAILABLE[$tool]:-}" ]] && continue
    out="${out:+$out, }$tool"
  done
  printf '%s' "$out"
}

# coverage_summary — prints the coverage line block used in the SUMMARY section.
# Distinguishes "0 findings" from "0 checks ran": if any probed tool is missing,
# the run was degraded. Callable by tests with TOOL_AVAILABLE preset.
coverage_summary() {
  local missing
  missing=$(_coverage_missing_tools)
  if [[ -n "$missing" ]]; then
    printf 'Coverage: DEGRADED — missing: %s\n' "$missing"
  else
    printf 'Coverage: full — all probed tools available\n'
  fi
}

# metapeas_core_dir — echo the directory containing the metapeas_core Python
# modules (decode.py, pcapscan.py), or nothing. Handles both layouts:
# dev tree ($ROOT/metapeas_core) and installed ($prefix/share/metapeas/metapeas_core,
# with the launcher's ROOT rewritten to the share dir by bin/install.sh).
metapeas_core_dir() {
  local root="${ROOT:-}"
  if [[ -z "$root" ]]; then
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)"
  fi
  local candidates=(
    "$root/metapeas_core"
    "$root/share/metapeas/metapeas_core"
    "$(dirname "$root")/share/metapeas/metapeas_core"
  )
  [[ -n "${PREFIX:-}" ]] && candidates+=("$PREFIX/share/metapeas/metapeas_core")
  local c
  for c in "${candidates[@]}"; do
    if [[ -d "$c" ]]; then
      printf '%s' "$c"
      return 0
    fi
  done
  return 1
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
    d4c3b2a1*|a1b2c3d4*|4d3c2b1a*|0a0d0d0a*) echo "PCAP" ;;
    72656766*)          echo "HIVE" ;;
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

# ─── String Analysis & Decode Resolver ──────────────────────────────────────
# Shared chained decode resolver (base64 -> hex -> URL), bounded depth and
# content-checked per hop. Used by the pcap DNS/payload decode layer and the
# juicy encoded-secret pass. Globals DECODE_STEPS / DECODE_ORIG are set for
# evidence ("Encoded: …" / "Decoded: … / steps: …").

DECODE_ORIG=""
DECODE_STEPS=""

# printable_ratio <string>: fraction (0..1) of characters that are printable.
printable_ratio() {
  local s="$1" printable
  [[ -n "$s" ]] || { echo "1.0000"; return; }
  printable=$(printf '%s' "$s" | tr -cd '[:print:]' | wc -c)
  awk -v p="$printable" -v t="${#s}" 'BEGIN{ printf "%.4f", (t ? p/t : 1) }'
}

url_decode() {
  local s="$1"
  if cmd_exists python3; then
    printf '%s' "$s" | python3 -c 'import sys,urllib.parse
s=sys.stdin.read()
try:
    out=urllib.parse.unquote_to_bytes(s).decode("utf-8", "replace")
except Exception:
    out=s
sys.stdout.write(out)' 2>/dev/null || printf '%s' "$s"
  else
    printf '%s' "$s"
  fi
}

# _hex_to_bytes <hex>: prints raw bytes
_hex_to_bytes() { printf '%s' "$1" | xxd -r -p 2>/dev/null; }

# _has_printable_run <string>: true if the string contains a 4+ char ASCII run
_has_printable_run() {
  printf '%s' "$1" | strings -n 4 2>/dev/null | grep -q .
}

# _normalize_decoded <string>: mangles decoded raw bytes into a single-line
# printable form (concatenated printable runs) for evidence/matching.
_normalize_decoded() {
  printf '%s' "$1" | strings -n 4 2>/dev/null | paste -sd' ' - 2>/dev/null
}

# decode_resolve <candidate> [maxdepth]: attempts url -> b64 -> hex (repeated,
# bounded). Content check per hop: a hop is only accepted when the result gains
# a printable run and does not collapse to garbage. Prints the final decoded
# form and returns 0 when at least one hop was applied; otherwise prints nothing
# and returns 1. Sets DECODE_STEPS (e.g. "b64 -> hex") and DECODE_ORIG.
decode_resolve() {
  local cand="$1" maxdepth="${2:-4}"
  local cur="$cand" steps="" applied="" i=0
  DECODE_ORIG="$cand"
  DECODE_STEPS=""

  [[ -n "$cand" ]] || return 1

  for (( i = 0; i < maxdepth; i++ )); do
    applied=""
    local len=${#cur}

    # URL-encode: only when %xx escapes present
    if [[ -z "$applied" ]] && [[ "$cur" == *%[0-9a-fA-F][0-9a-fA-F]* ]]; then
      local nd
      nd=$(url_decode "$cur")
      if [[ "$nd" != "$cur" ]] && _has_printable_run "$nd" && (( ${#nd} > 0 )); then
        cur="$nd"; steps="${steps:+$steps -> }url"; applied=1
      fi
    fi

    # base64: charset-clean and len%4 != 1 (a base64 length can never be 1 mod 4)
    if [[ -z "$applied" ]] && (( len >= 12 )) && [[ "$cur" =~ ^[A-Za-z0-9+/]{4,}={0,2}$ ]]; then
      if (( len % 4 != 1 )); then
        local bd
        bd=$(printf '%s' "$cur" | base64 -d 2>/dev/null | tr -d '\000')
        if [[ -n "$bd" ]] && _has_printable_run "$bd" && (( ${#bd} >= len / 4 )); then
          cur=$(_normalize_decoded "$bd")
          steps="${steps:+$steps -> }b64"; applied=1
        fi
      fi
    fi

    # pure hex (even length)
    if [[ -z "$applied" ]] && (( len >= 12 )) && [[ "$cur" =~ ^[0-9a-fA-F]+$ ]] && (( len % 2 == 0 )); then
      local hd
      hd=$(_hex_to_bytes "$cur" | tr -d '\000')
      if [[ -n "$hd" ]] && _has_printable_run "$hd"; then
        cur=$(_normalize_decoded "$hd")
        steps="${steps:+$steps -> }hex"; applied=1
      fi
    fi

    # ROT13: pico-style case-spin obfuscation. First-hop only — never mid-chain,
    # because rot13(x) twice returns x and would toggle forever between two
    # printable forms (b64-decoded flag -> rot13'd -> back). Guards also stop
    # all-digit identity strings.
    if [[ -z "$applied" ]] && [[ -z "$steps" ]] && [[ "$cur" == *[A-Za-z]* ]] && (( ${#cur} >= 6 )); then
      local rd
      rd=$(printf '%s' "$cur" | tr 'A-Za-z' 'N-ZA-Mn-za-m')
      if [[ "$rd" != "$cur" ]] && _has_printable_run "$rd" && [[ "$rd" == *[A-Za-z]* ]]; then
        cur="$rd"; steps="${steps:+$steps -> }rot13"; applied=1
      fi
    fi

    [[ -n "$applied" ]] || break
  done

  DECODE_STEPS="$steps"
  if [[ -n "$steps" ]]; then
    printf '%s' "$cur"
    return 0
  fi
  return 1
}

# dec_run <candidate> [maxdepth]: runs decode_resolve in the CURRENT shell (no
# command substitution) so the DECODE_STEPS / DECODE_ORIG globals survive for
# evidence. Prints nothing; sets DEC to the plaintext, DEC_STEPS to the chain.
# Returns 0 when at least one hop was applied. Reads only its own args/stdout
# into a temp file — safe inside while-loops that consume stdin.
dec_run() {
  local df
  df=$(mktemp)
  if decode_resolve "$1" "${2:-4}" > "$df" 2>/dev/null; then
    DEC=$(<"$df")
    DEC_STEPS="$DECODE_STEPS"
    rm -f "$df"
    [[ -n "$DEC" ]]
  else
    DEC=""
    rm -f "$df"
    return 1
  fi
}

# Runtime Management
# ─── Runtime Management ─────────────────────────────────────────────────────
INIT_OUT=""
OUT_GIVEN=0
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
  export INIT_OUT
  mkdir -p "$INIT_OUT"
  mkdir -p "$INIT_OUT/extracted"
  REPORT_JSON="$INIT_OUT/report.json"
  : > "$REPORT_JSON"

  # Initialize correlation and timeline directories
  mkdir -p "$TMPROOT/correlation" "$TMPROOT/timeline" "$TMPROOT/findings_store"
}

# Persist a playbook's temp workspace into the user-requested output dir.
# Without --output everything lives under $TMPROOT and is removed at exit, so
# the report's claimed file paths would otherwise vanish after the run.
_persist_extracted() {
  local src="$1" label="$2"
  (( OUT_GIVEN )) || return 0
  [[ -n "$INIT_OUT" ]] || return 0
  [[ -e "$src" ]] || return 0
  if [[ -n "$(find "$src" -mindepth 1 2>/dev/null | head -1)" ]]; then
    local dst="$INIT_OUT/extracted/${label}"
    mkdir -p "$dst"
    cp -a "$src"/. "$dst/" 2>/dev/null || return 0
    info "Extracted artifacts persisted: $dst"
  fi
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
    local cov_missing cov_status cov_line
    cov_missing=$(_coverage_missing_tools)
    cov_line=$(coverage_summary)
    if [[ -n "$cov_missing" ]]; then cov_status="degraded"; else cov_status="full"; fi
    printf ',"summary":{"findings":%d,"high":%d,"potential":%d,"interesting":%d,"normal":%d,"artifacts":%d,"coverage":{"status":"%s","missing":%s,"message":%s}}\n' \
      "$FINDINGS" "$HIGH" "$POTENTIAL" "$INTERESTING" "$NORMAL" "$ARTIFACTS" \
      "$cov_status" "$(_json_escape "$cov_missing")" "$(_json_escape "$cov_line")" >> "$REPORT_JSON"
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
    log ""
    log "    $(coverage_summary)"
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

# ─── Encryption Container Detection ─────────────────────────────────────────
# Scans the first 1MB of a disk image for known encryption signatures.
# Returns the detected encryption type, or empty string if none found.
check_encryption_magic() {
  local f="$1" sample magic=""
  [[ ! -r "$f" ]] && return
  [[ $(size_bytes "$f" 2>/dev/null || echo 0) -lt 512 ]] && return

  sample=$(dd if="$f" bs=1M count=1 2>/dev/null | xxd -p -l 1048576 2>/dev/null)

  # BitLocker FVE (Full Volume Encryption)
  if printf '%s' "$sample" | grep -q '424c4b45'; then
    magic="BitLocker (FVE)"
  # LUKS
  elif printf '%s' "$sample" | grep -q '4c554b53babb'; then
    magic="LUKS"
  # VeraCrypt
  elif printf '%s' "$sample" | grep -q '56455241'; then
    magic="VeraCrypt"
  # TrueCrypt
  elif printf '%s' "$sample" | grep -q '54525545'; then
    magic="TrueCrypt"
  fi

  printf '%s' "$magic"
}
