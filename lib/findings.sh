#!/usr/bin/env bash
# MetaPEAS — Structured Finding Engine
# Creates, manages, deduplicates, and outputs findings with categories, evidence, and provenance.

FINDING_COUNTER=0

# ─── Finding Categories ─────────────────────────────────────────────────────
# Maps to investigative questions / MITRE ATT&CK-like taxonomy
CATEGORY_EXECUTION="EXECUTION"
CATEGORY_PERSISTENCE="PERSISTENCE"
CATEGORY_LATERAL="LATERAL_MOVEMENT"
CATEGORY_CREDENTIAL="CREDENTIAL_ACCESS"
CATEGORY_NETWORK="NETWORK"
CATEGORY_FILE_SYSTEM="FILE_SYSTEM"
CATEGORY_ANTI_FORENSICS="ANTI_FORENSICS"
CATEGORY_DATA_EXFIL="DATA_EXFILTRATION"
CATEGORY_INITIAL_ACCESS="INITIAL_ACCESS"
CATEGORY_PRIVILEGE_ESCAL="PRIVILEGE_ESCALATION"
CATEGORY_HIDDEN_DATA="HIDDEN_DATA"
CATEGORY_CORRUPTION="CORRUPTION"
CATEGORY_RECONNAISSANCE="RECONNAISSANCE"
CATEGORY_COLLECTION="COLLECTION"
CATEGORY_IMPACT="IMPACT"

# ─── Severity Colors ────────────────────────────────────────────────────────
_severity_color() {
  local sev="$1"
  case "$sev" in
    HIGH)         echo "${CLR_HIGH:-}${BOLD}" ;;
    POTENTIAL)    echo "${CLR_POTENTIAL:-}${BOLD}" ;;
    INTERESTING)  echo "${CLR_INTERESTING:-}${BOLD}" ;;
    NORMAL)       echo "${CLR_NORMAL:-}${BOLD}" ;;
    *)            echo "${CLR_INTERESTING:-}${BOLD}" ;;
  esac
}

_severity_tag() {
  local sev="$1"
  case "$sev" in
    HIGH)         echo "!!" ;;
    POTENTIAL)    echo "!" ;;
    INTERESTING)  echo "?" ;;
    NORMAL)       echo "+" ;;
    *)            echo "?" ;;
  esac
}

# ─── Finding Creation ───────────────────────────────────────────────────────
finding() {
  local sev="$1" title="$2" target="$3" assessment="$4" confidence="$5"
  local recommendations="${6:-}" evidence="${7:-}" category="${8:-UNSPECIFIED}"

  FINDING_COUNTER=$((FINDING_COUNTER + 1))
  FINDINGS=$((FINDINGS + 1))
  local fid="F$(printf '%03d' "$FINDING_COUNTER")"

  case "$sev" in
    HIGH)         HIGH=$((HIGH + 1)) ;;
    POTENTIAL)    POTENTIAL=$((POTENTIAL + 1)) ;;
    INTERESTING)  INTERESTING=$((INTERESTING + 1)) ;;
    NORMAL)       NORMAL=$((NORMAL + 1)) ;;
  esac

  # Write structured finding to temp file
  local fpath="$TMPROOT/findings_store/${fid}.finding"
  {
    echo "FID=$fid"
    echo "SEVERITY=$sev"
    echo "CATEGORY=$category"
    echo "TITLE=$title"
    echo "TARGET=$target"
    echo "ASSESSMENT=$assessment"
    echo "CONFIDENCE=$confidence"
    echo "TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'unknown')"

    # Parse evidence (newline-separated, stored as indexed keys)
    local eidx=1
    if [[ -n "$evidence" ]]; then
      while IFS= read -r line; do
        [[ -n "$line" ]] && echo "EVIDENCE_${eidx}=$line"
        ((eidx++))
      done <<< "$evidence"
    fi
    echo "EVIDENCE_COUNT=$((eidx - 1))"

    # Parse recommendations (newline-separated or semicolon-separated)
    local ridx=1
    if [[ -n "$recommendations" ]]; then
      local rec_clean="${recommendations//;/\\n}"
      while IFS= read -r line; do
        line="${line#      → }"
        line="${line#→ }"
        line="${line#  }"
        [[ -n "$line" ]] && echo "RECOMMENDATION_${ridx}=$line"
        ((ridx++))
      done <<< "$(printf '%b' "$rec_clean")"
    fi
    echo "RECOMMENDATION_COUNT=$((ridx - 1))"

  } > "$fpath"

  # Output to terminal
  _finding_output_terminal "$fpath"

  # Record event for timeline
  timeline_add_event "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "finding" "FINDING" "$sev: $title" "$fid"

  echo "$fid"
}

# ─── Enhanced Finding Function with Explicit Evidence List ──────────────────
finding_detailed() {
  local sev="$1" category="$2" title="$3" target="$4" assessment="$5"
  local confidence="$6"
  shift 6

  FINDING_COUNTER=$((FINDING_COUNTER + 1))
  FINDINGS=$((FINDINGS + 1))
  local fid="F$(printf '%03d' "$FINDING_COUNTER")"

  case "$sev" in
    HIGH)         HIGH=$((HIGH + 1)) ;;
    POTENTIAL)    POTENTIAL=$((POTENTIAL + 1)) ;;
    INTERESTING)  INTERESTING=$((INTERESTING + 1)) ;;
    NORMAL)       NORMAL=$((NORMAL + 1)) ;;
  esac

  local fpath="$TMPROOT/findings_store/${fid}.finding"
  {
    echo "FID=$fid"
    echo "SEVERITY=$sev"
    echo "CATEGORY=$category"
    echo "TITLE=$title"
    echo "TARGET=$target"
    echo "ASSESSMENT=$assessment"
    echo "CONFIDENCE=$confidence"
    echo "TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'unknown')"

    local eidx=1
    local ridx=1
    local in_evidence=0
    local in_recommendations=0

    for arg in "$@"; do
      case "$arg" in
        --evidence)    in_evidence=1; in_recommendations=0; continue ;;
        --recommend)   in_evidence=0; in_recommendations=1; continue ;;
        --provenance)  in_evidence=0; in_recommendations=0; continue ;;
      esac
      if (( in_evidence )); then
        echo "EVIDENCE_${eidx}=$arg"
        ((eidx++))
      elif (( in_recommendations )); then
        echo "RECOMMENDATION_${ridx}=$arg"
        ((ridx++))
      fi
    done
    echo "EVIDENCE_COUNT=$((eidx - 1))"
    echo "RECOMMENDATION_COUNT=$((ridx - 1))"

  } > "$fpath"

  _finding_output_terminal "$fpath"

  timeline_add_event "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "finding" "FINDING" "$sev: $title" "$fid"

  echo "$fid"
}

# ─── Terminal Output ────────────────────────────────────────────────────────
_finding_output_terminal() {
  local fpath="$1"
  local sev="" title="" target="" assessment="" confidence="" category=""
  local -a evidences=() recommendations=()
  local ecount=0 rcount=0

  while IFS='=' read -r key val; do
    case "$key" in
      SEVERITY)   sev="$val" ;;
      CATEGORY)   category="$val" ;;
      TITLE)      title="$val" ;;
      TARGET)     target="$val" ;;
      ASSESSMENT) assessment="$val" ;;
      CONFIDENCE) confidence="$val" ;;
      EVIDENCE_COUNT) ecount="$val" ;;
      RECOMMENDATION_COUNT) rcount="$val" ;;
    esac
    if [[ "$key" =~ ^EVIDENCE_[0-9]+$ ]]; then
      evidences+=("$val")
    fi
    if [[ "$key" =~ ^RECOMMENDATION_[0-9]+$ ]]; then
      recommendations+=("$val")
    fi
  done < "$fpath"

  (( QUIET )) && {
    local sev_color
    sev_color=$(_severity_color "$sev")
    local tag
    tag=$(_severity_tag "$sev")
    printf '%s[%s] %s — %s%s\n' "$sev_color" "$tag" "$sev" "$title" "$RESET"
    return
  }

  local sev_color
  sev_color=$(_severity_color "$sev")
  local tag
  tag=$(_severity_tag "$sev")

  printf '\n%s[%s] %s — %s%s\n' "$sev_color" "$tag" "$sev" "$title" "$RESET"
  printf '    %sTarget:%s\n' "$CLR_LABEL" "$RESET"
  printf '      %s%s%s\n' "$C" "$target" "$RESET"

  if (( ecount > 0 )); then
    printf '    %sEvidence:%s\n' "$CLR_LABEL" "$RESET"
    for e in "${evidences[@]}"; do
      printf '      %s→ %s%s\n' "$CLR_ARROW" "$W" "$e" "$RESET"
    done
  fi

  printf '    %sAssessment:%s\n' "$CLR_LABEL" "$RESET"
  printf '      %s%s%s\n' "$W" "$assessment" "$RESET"

  printf '    %sConfidence:%s %s%s%s\n' "$CLR_LABEL" "$RESET" "$C" "$confidence" "$RESET"

  if (( rcount > 0 )); then
    printf '    %sRecommended:%s\n' "$CLR_LABEL" "$RESET"
    for r in "${recommendations[@]}"; do
      printf '      %s→ %s%s%s\n' "$CLR_ARROW" "$W" "$r" "$RESET"
    done
  fi
}

# ─── Finding Helpers ────────────────────────────────────────────────────────
rec() { printf '→ %s' "$*"; }

# ─── Deduplication ──────────────────────────────────────────────────────────
finding_deduplicate() {
  local dedup_file="$TMPROOT/findings_store/.dedup_keys"
  : > "$dedup_file"

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    local sev="" category="" title="" target=""
    while IFS='=' read -r key val; do
      case "$key" in
        SEVERITY) sev="$val" ;;
        CATEGORY) category="$val" ;;
        TITLE)    title="$val" ;;
        TARGET)   target="$val" ;;
      esac
    done < "$fpath"

    local dedup_key="${category}:${target}:${title}"
    if grep -qF "$dedup_key" "$dedup_file" 2>/dev/null; then
      rm -f "$fpath"
      FINDINGS=$((FINDINGS - 1))
      case "$sev" in
        HIGH)       HIGH=$((HIGH - 1)) ;;
        POTENTIAL)  POTENTIAL=$((POTENTIAL - 1)) ;;
        INTERESTING) INTERESTING=$((INTERESTING - 1)) ;;
        NORMAL)     NORMAL=$((NORMAL - 1)) ;;
      esac
    else
      echo "$dedup_key" >> "$dedup_file"
    fi
  done
  rm -f "$dedup_file"
}

# ─── Cross-Referencing ─────────────────────────────────────────────────────
finding_link() {
  local fid1="$1" fid2="$2"
  local f1="$TMPROOT/findings_store/${fid1}.finding"
  local f2="$TMPROOT/findings_store/${fid2}.finding"
  [[ -f "$f1" ]] && echo "LINKED=$fid2" >> "$f1"
  [[ -f "$f2" ]] && echo "LINKED=$fid1" >> "$f2"
}

# ─── Priority Queue ────────────────────────────────────────────────────────
finding_priority_queue() {
  (( QUIET )) && return

  section "PRIORITY QUEUE"

  local -a high_findings=()
  local -a potential_findings=()
  local -a interesting_findings=()

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    local sev="" title="" target=""
    while IFS='=' read -r key val; do
      case "$key" in
        SEVERITY) sev="$val" ;;
        TITLE)    title="$val" ;;
        TARGET)   target="$val" ;;
      esac
    done < "$fpath"

    case "$sev" in
      HIGH)       high_findings+=("$sev|$title|$target") ;;
      POTENTIAL)  potential_findings+=("$sev|$title|$target") ;;
      INTERESTING) interesting_findings+=("$sev|$title|$target") ;;
    esac
  done

  local rank=0
  for item in "${high_findings[@]}" "${potential_findings[@]}" "${interesting_findings[@]}"; do
    ((rank++))
    IFS='|' read -r sev title target <<< "$item"
    local sev_color
    sev_color=$(_severity_color "$sev")
    local tag
    tag=$(_severity_tag "$sev")

    printf '  %s[%d]%s  %s[%s] %-12s%s %s%s%s\n' \
      "$CLR_ARROW" "$rank" "$RESET" \
      "$sev_color" "$tag" "$sev" "$RESET" \
      "$Y" "$target" "$RESET"
    printf '       %sReason:%s  %s%s%s\n' "$CLR_LABEL" "$RESET" "$W" "$title" "$RESET"
  done

  (( rank == 0 )) && log_dim "No prioritized findings."
}

# ─── Render All Findings ────────────────────────────────────────────────────
finding_render_all() {
  local sort_by_severity=1

  if (( sort_by_severity )); then
    # Render in severity order: HIGH → POTENTIAL → INTERESTING → NORMAL
    for sev in HIGH POTENTIAL INTERESTING NORMAL; do
      for fpath in "$TMPROOT/findings_store"/*.finding; do
        [[ -f "$fpath" ]] || continue
        local fsev=""
        while IFS='=' read -r key val; do
          [[ "$key" == "SEVERITY" ]] && { fsev="$val"; break; }
        done < "$fpath"
        [[ "$fsev" == "$sev" ]] && _finding_output_terminal "$fpath"
      done
    done
  else
    for fpath in "$TMPROOT/findings_store"/*.finding; do
      [[ -f "$fpath" ]] || continue
      _finding_output_terminal "$fpath"
    done
  fi
}
