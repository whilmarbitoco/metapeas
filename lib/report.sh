#!/usr/bin/env bash
# MetaPEAS — Report Formatting Engine
# Renders structured output for terminal, JSON, and coordinates all output sections.

# ─── Identification Report ──────────────────────────────────────────────────

report_identification() {
  local target="$1" type="$2" magic="$3" ext="$4" size="$5" hash="$6"
  local extra_label="${7:-}" extra_value="${8:-}"

  (( QUIET )) && return

  section "IDENTIFICATION"
  log_label "Target:" "$target"
  log_label "Type:" "$type"
  log_label "Magic:" "$magic"
  log_label "Extension:" "$ext"
  log_label "Size:" "$size"
  log_label "SHA256:" "${hash:0:16}..."

  [[ -n "$extra_label" ]] && log_label "$extra_label:" "$extra_value"
}

# ─── Check Output Helpers ──────────────────────────────────────────────────

report_check_header() {
  local label="$1"
  (( QUIET )) && return
  info "$label"
}

report_check_item() {
  local label="$1" value="$2"
  (( QUIET )) && return
  log_value "$label" "$value"
}

report_tool_output() {
  local label="$1" output="$2" max_lines="${3:-40}"
  (( QUIET )) && return
  [[ -z "$output" ]] && return
  info "$label"
  printf '%s\n' "$output" | head -n "$max_lines" | while IFS= read -r line; do
    log_dim "  $line"
  done
}

# ─── Dependency Report ──────────────────────────────────────────────────────

report_dependency_missing() {
  local tool="$1" purpose="$2"
  printf '%s[!] DEPENDENCY MISSING%s\n' "$CLR_POTENTIAL" "$RESET" >&2
  printf '    %sTool:%s          %s%s%s\n' "$CLR_LABEL" "$RESET" "$R" "$tool" "$RESET" >&2
  printf '    %sRequired for:%s  %s\n' "$CLR_LABEL" "$RESET" "$purpose" >&2
  printf '    %sAction:%s        %sContinuing with available checks.%s\n' "$CLR_LABEL" "$RESET" "$DIM" "$RESET" >&2
  printf '    %sInstall:%s       %sSee README for dependency installation instructions.%s\n\n' "$CLR_LABEL" "$RESET" "$DIM" "$RESET" >&2
}

# ─── Tool Versions Report ──────────────────────────────────────────────────

report_tool_versions() {
  (( QUIET )) && return
  [[ "$MODE" == "quick" ]] && return

  local has_versions=0
  for tool in "${!TOOL_VERSIONS[@]}"; do
    has_versions=1
    break
  done

  (( has_versions == 0 )) && return

  info "Tool versions:"
  for tool in $(echo "${!TOOL_VERSIONS[@]}" | tr ' ' '\n' | sort); do
    log_dim "    ${tool}    ${TOOL_VERSIONS[$tool]}"
  done
}

# ─── Severity Summary Rendering ────────────────────────────────────────────

report_summary_colors() {
  log "    Artifacts examined       : $ARTIFACTS"
  if (( HIGH > 0 )); then
    log "    ${CLR_HIGH:-}${BOLD}High priority             : $HIGH${RESET}"
  else
    log "    High priority            : $HIGH"
  fi
  if (( POTENTIAL > 0 )); then
    log "    ${CLR_POTENTIAL:-}${BOLD}Potential               : $POTENTIAL${RESET}"
  else
    log "    Potential                 : $POTENTIAL"
  fi
  if (( INTERESTING > 0 )); then
    log "    ${CLR_INTERESTING:-}${BOLD}Interesting             : $INTERESTING${RESET}"
  else
    log "    Interesting              : $INTERESTING"
  fi
  log "    Findings                   : $FINDINGS"
  log "    Normal                     : $NORMAL"
}

# ─── Overall Assessment ────────────────────────────────────────────────────

report_overall_assessment() {
  (( QUIET )) && return

  local overall=""
  local color=""

  if (( HIGH > 0 )); then
    overall="POTENTIAL COMPROMISE"
    color="${CLR_HIGH:-}${BOLD}"
  elif (( POTENTIAL > 2 )); then
    overall="SUSPICIOUS ACTIVITY"
    color="${CLR_POTENTIAL:-}${BOLD}"
  elif (( POTENTIAL > 0 )); then
    overall="ANOMALIES DETECTED"
    color="${CLR_INTERESTING:-}${BOLD}"
  elif (( INTERESTING > 0 )); then
    overall="REVIEW RECOMMENDED"
    color="${CLR_INTERESTING:-}${BOLD}"
  else
    overall="NO SIGNIFICANT FINDINGS"
    color="${CLR_NORMAL:-}${BOLD}"
  fi

  printf '\n  %sOverall assessment:    %s%s%s\n\n' "$W" "$color" "$overall" "$RESET"
}

# ─── JSON Report Helpers ────────────────────────────────────────────────────

_json_escape() {
  printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()), end="")' 2>/dev/null || \
    printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g;s/"/\\"/g;s/\t/\\t/g;s/\r/\\r/g;s/\n/\\n/g')"
}

report_json_init() {
  local version="$1"
  printf '{"metapeas_version":"%s","targets":[' "$version" > "$REPORT_JSON"
}

report_json_target() {
  local target="$1" type="$2" magic="$3" hash="$4"
  printf '{"path":%s,"type":%s,"magic":%s,"hash":%s}' \
    "$(_json_escape "$target")" \
    "$(_json_escape "$type")" \
    "$(_json_escape "$magic")" \
    "$(_json_escape "$hash")" \
    >> "$REPORT_JSON"
}

report_json_close_targets() {
  printf '],' >> "$REPORT_JSON"
}

report_json_findings_start() {
  printf '"findings":[' >> "$REPORT_JSON"
}

report_json_findings_end() {
  printf ']' >> "$REPORT_JSON"
}

report_json_summary() {
  printf ',"summary":{"findings":%d,"high":%d,"potential":%d,"interesting":%d,"normal":%d,"artifacts":%d}' \
    "$FINDINGS" "$HIGH" "$POTENTIAL" "$INTERESTING" "$NORMAL" "$ARTIFACTS" >> "$REPORT_JSON"
}

report_json_finalize() {
  printf '}\n' >> "$REPORT_JSON"
}
