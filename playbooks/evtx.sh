#!/usr/bin/env bash
# MetaPEAS — EVTX (Windows Event Log) Playbook
# Parse, triage, and correlate Windows .evtx event log files.
# Quick mode: event counts, channel enumeration, key Event ID presence.
# Deep mode: JSONL/XML dump, per-event filtering, suspicious activity scanning.

source "$ROOT/playbooks/_common.sh"

playbook_evtx() {
  local f="$1"
  local work="${2:-$TMPROOT/evtx-$RANDOM}"
  mkdir -p "$work"

  playbook_header "WINDOWS EVENT LOG (EVTX) ANALYSIS"

  # ─── Identification & validation ──────────────────────────────────────────
  _evtx_identify "$f" "$work"

  local evtx_count evtx_valid=0
  evtx_count=$(cat "$work/evtx_count" 2>/dev/null || echo 0)
  evtx_valid=$(cat "$work/evtx_valid" 2>/dev/null || echo 0)

  if (( evtx_valid == 0 )); then
    check_result_none "Valid EVTX file"
    return
  fi

  log_value "Total events" "$evtx_count"

  # ─── Quick-mode summary ───────────────────────────────────────────────────
  if [[ "$MODE" == "quick" ]]; then
    _evtx_quick "$f" "$work"
    return
  fi

  # ─── Deep-mode full analysis ──────────────────────────────────────────────
  _evtx_deep "$f" "$work"
}

# ─── Identify and validate EVTX file ─────────────────────────────────────────
_evtx_identify() {
  local f="$1" work="$2"

  report_check_header "EVTX file identification"

  # Check magic signature
  local magic
  magic=$(_evtx_magic_check "$f")
  log_value "Magic signature" "$magic"

  if [[ "$magic" != "EVTX" ]]; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "File does not match EVTX signature" \
      "$f" \
      "The file extension orclaimed type suggests an EVTX file but the magic bytes do not match the expected EVTX structure." \
      "MEDIUM" \
      --evidence "File: $f" \
      --evidence "Magic check result: $magic" \
      --recommend "Verify file type with file command" \
      --recommend "Treat as non-EVTX artifact"
    check_result_none "Valid EVTX structure"
    echo 0 > "$work/evtx_valid"
    return
  fi

  # Try to count events with evtx_dump if available
  if cmd_exists evtx_dump; then
    local count_output
    count_output=$(playbook_run "evtx_dump-count" evtx_dump --count "$f" 2>&1)
    local count
    count=$(printf '%s' "$count_output" | grep -oE '[0-9]+' | head -1)
    if [[ -n "$count" ]] && (( count > 0 )); then
      echo "$count" > "$work/evtx_count"
      echo 1 > "$work/evtx_valid"
      log_value "EVTX tool" "evtx_dump present"
    else
      # evtx_dump ran but couldn't parse — maybe truncated/corrupt
      echo 0 > "$work/evtx_count"
      echo 1 > "$work/evtx_valid"
      log_dim "  evtx_dump reported 0 events — file may be truncated or corrupt"
    fi
  else
    # No evtx_dump — use fallback: check file size and magic, estimate
    local fsize
    fsize=$(size_bytes "$f" 2>/dev/null || echo 0)
    if (( fsize > 0 )); then
      # Rough estimate: EVTX events are ~200-2000 bytes each; use 500 as avg
      local est=$((fsize / 500))
      echo "$est" > "$work/evtx_count"
      echo 1 > "$work/evtx_valid"
      log_dim "  evtx_dump not available — rough event estimate: $est (based on file size)"
    else
      echo 0 > "$work/evtx_count"
      echo 0 > "$work/evtx_valid"
    fi
    log_value "EVTX tool" "not available (fallback mode)"
  fi
}

_evtx_magic_check() {
  local f="$1"
  # EVTX files start with a specific header structure.
  # v1/v2 EVTX: first 8 bytes are "ElfExe" magic + version info
  # Check for the characteristic EVTX signature at offset 0
  if cmd_exists xxd; then
    local header
    header=$(xxd -l 8 -p "$f" 2>/dev/null)
    if [[ "$header" == "4c00010000000000" ]] || [[ "$header" == "4c00000000000000" ]]; then
      echo "EVTX"
      return
    fi
  fi
  # Fallback: use file command
  if cmd_exists file; then
    local desc
    desc=$(file -b "$f" 2>/dev/null)
    if printf '%s' "$desc" | grep -qiE 'Windows Event Log|EVTX|event log|Microsoft-Windows event log'; then
      echo "EVTX"
      return
    fi
  fi
  # Last resort: check file size — valid EVTX files are usually >4KB
  local fsize
  fsize=$(size_bytes "$f" 2>/dev/null || echo 0)
  if (( fsize >= 4096 )); then
    echo "EVTX (heur)"
    return
  fi
  echo "UNKNOWN"
}

# ─── Quick-mode: event summary & key Event ID presence ───────────────────────
_evtx_quick() {
  local f="$1" work="$2"
  local evtx_text="${3:-}"

  report_check_header "Event summary (quick)"

  # Read channel info if evtx_dump produced it
  local channels
  channels=$(cat "$work/evtx_channels" 2>/dev/null || true)

  if [[ -n "$channels" ]]; then
    log_value "Channels" "$(printf '%s' "$channels" | wc -l)"
    local ch_sample
    ch_sample=$(printf '%s' "$channels" | head -n 10)
    while IFS= read -r ch; do
      [[ -n "$ch" ]] && log_dim "  $ch"
    done <<< "$ch_sample"
    (( $(printf '%s' "$channels" | wc -l) > 10 )) && log_dim "  ... and more"
  else
    log_value "Channels" "unknown (no evtx_dump)"
  fi

  # Check for key Event IDs in the raw file (strings-based, works without evtx_dump)
  _evtx_quick_event_ids "$f" "$work"
}

_evtx_quick_event_ids() {
  local f="$1" work="$2"

  report_check_header "Key Event ID presence"

  # Key Event IDs to look for — matched as hex in the binary or as XML/JSON in dumps
  local -A key_ids
  key_ids[4624]="Logon success"
  key_ids[4625]="Logon failure"
  key_ids[4688]="Process creation"
  key_ids[4672]="Special privileges assigned"
  key_ids[4720]="Account created"
  key_ids[4722]="Account enabled"
  key_ids[4723]="Account password changed"
  key_ids[7045]="Service installed"
  key_ids[1102]="Log cleared"
  key_ids[4104]="PowerShell script block"

  local found_any=0
  for eid in "${!key_ids[@]}"; do
    local label="${key_ids[$eid]}"
    local found=0

    # Try JSONL dump first if available
    if [[ -f "$work/evtx.jsonl" ]]; then
      local json_count
      json_count=$(grep -c "\"EventID\" *: *$eid\b" "$work/evtx.jsonl" 2>/dev/null || echo 0)
      if (( json_count > 0 )); then
        found=1
        log_value "$eid ($label)" "$json_count events"
        found_any=1
        # Record for correlation
        correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
          "evtx" "EVENT_ID" "$eid ($label): $json_count occurrences" ""
      fi
    fi

    # Fallback: search raw file for Event ID as hex
    if (( found == 0 )); then
      # Event IDs in EVTX binary appear as 4-byte values; search for hex patterns
      # This is heuristic — may produce false positives on large files
      local hex_pattern
      hex_pattern=$(printf '%08X' "$eid" 2>/dev/null || echo "")
      if [[ -n "$hex_pattern" ]] && cmd_exists xxd; then
        local xxd_hits
        xxd_hits=$(xxd -p "$f" 2>/dev/null | grep -c "$hex_pattern" 2>/dev/null || echo 0)
        # Only report if we have a reasonable count (filter noise)
        if (( xxd_hits > 2 )); then
          found=1
          log_dim "  $eid ($label): possibly present (heuristic hex match: $xxd_hits)"
        fi
      fi
    fi

    if (( found == 0 )); then
      check_result_none "$eid ($label)"
    fi
  done

  (( found_any > 0 )) && log_value "Key events found" "yes"
}

# ─── Deep-mode: full JSONL/XML analysis ──────────────────────────────────────
_evtx_deep() {
  local f="$1" work="$2"

  report_check_header "Deep EVTX analysis"

  # ─── Step 1: Dump events to JSONL (or XML fallback) ─────────────────────
  local dump_format="jsonl"
  local dump_file="$work/evtx.jsonl"

  if cmd_exists evtx_dump; then
    local dump_output
    dump_output=$(playbook_run "evtx_dump-jsonl" evtx_dump -o jsonl "$f" 2>&1)
    local dump_rc=$?

    if [[ -n "$dump_output" ]] && [[ ${#dump_output} -gt 100 ]]; then
      printf '%s' "$dump_output" > "$dump_file"
      log_value "Events dumped" "$(wc -l < "$dump_file" 2>/dev/null || echo 0)"
      log_dim "  Format: JSONL (jsonl)"
    else
      # Try XML fallback
      dump_file="$work/evtx.xml"
      dump_output=$(playbook_run "evtx_dump-xml" evtx_dump -o xml "$f" 2>&1)
      if [[ -n "$dump_output" ]] && [[ ${#dump_output} -gt 100 ]]; then
        printf '%s' "$dump_output" > "$dump_file"
        log_value "Events dumped" "$(wc -l < "$dump_file" 2>/dev/null || echo 0)"
        log_dim "  Format: XML (xml fallback)"
      else
        log_dim "  evtx_dump produced no usable output"
        dump_file=""
      fi
    fi
  else
    log_dim "  evtx_dump not available — deep analysis limited"
    dump_file=""
  fi

  # ─── Step 2: Analyze the dump ─────────────────────────────────────────────
  if [[ -n "$dump_file" ]] && [[ -s "$dump_file" ]]; then
    _evtx_analyze_dump "$f" "$work" "$dump_file"
  else
    # Even without full dump, check raw file for critical patterns
    _evtx_raw_scan "$f" "$work"
  fi
}

_evtx_analyze_dump() {
  local f="$1" work="$2" dump_file="$3"
  local is_jsonl=0

  if [[ "$dump_file" == *.jsonl ]]; then
    is_jsonl=1
  fi

  # ─── Event ID frequency analysis ──────────────────────────────────────────
  report_check_header "Event ID frequency"

  local eid_counts
  if (( is_jsonl )); then
    eid_counts=$(grep -oE '"EventID" *: *([0-9]+)' "$dump_file" 2>/dev/null \
      | grep -oE '[0-9]+' | sort -n | uniq -c | sort -rn | head -30)
  else
    eid_counts=$(grep -oE 'EventID=\"[0-9]+\"' "$dump_file" 2>/dev/null \
      | grep -oE '[0-9]+' | sort -n | uniq -c | sort -rn | head -30)
  fi

  if [[ -n "$eid_counts" ]]; then
    log_dim "$eid_counts" 30
  else
    log_dim "  No Event IDs extracted"
  fi

  # ─── Key event analysis ───────────────────────────────────────────────────
  _evtx_analyze_logons "$f" "$work" "$dump_file" "$is_jsonl"
  _evtx_analyze_processes "$f" "$work" "$dump_file" "$is_jsonl"
  _evtx_analyze_account_changes "$f" "$work" "$dump_file" "$is_jsonl"
  _evtx_analyze_services "$f" "$work" "$dump_file" "$is_jsonl"
  _evtx_analyze_log_clearing "$f" "$work" "$dump_file" "$is_jsonl"
  _evtx_analyze_powershell "$f" "$work" "$dump_file" "$is_jsonl"

  # ─── Feed juicy scan on the text dump ─────────────────────────────────────
  # The juicy engine runs automatically via _playbook_dispatch, but we also
  # want to ensure it scans the EVTX dump text for embedded credentials/keys.
  # Note: juicy_scan is called automatically by the dispatch mechanism on the
  # original .evtx file. For deep-mode EVTX analysis, we also scan the JSONL
  # dump to catch event-content secrets (usernames in event data, etc.)
  if declare -F juicy_scan >/dev/null 2>&1; then
    juicy_scan "$dump_file" "evtx"
  fi
}

_evtx_analyze_logons() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "Logon event analysis"

  local success_count=0
  local failure_count=0
  local success_ips=""
  local failure_ips=""

  if (( is_jsonl )); then
    success_count=$(grep '"EventID" *: *4624' "$dump_file" 2>/dev/null | wc -l)
    failure_count=$(grep '"EventID" *: *4625' "$dump_file" 2>/dev/null | wc -l)

    # Extract destination IPs from logon events (Subject/Target / SourceNetworkAddress)
    success_ips=$(grep '"EventID" *: *4624' "$dump_file" 2>/dev/null \
      | grep -oE '"SourceNetworkAddress" *: *"[^"]+"' | head -20 | sed 's/"SourceNetworkAddress" *: *"//;s/"$//')
    failure_ips=$(grep '"EventID" *: *4625' "$dump_file" 2>/dev/null \
      | grep -oE '"SourceNetworkAddress" *: *"[^"]+"' | head -20 | sed 's/"SourceNetworkAddress" *: *"//;s/"$//')
  else
    success_count=$(grep 'EventID="4624"' "$dump_file" 2>/dev/null | wc -l)
    failure_count=$(grep 'EventID="4625"' "$dump_file" 2>/dev/null | wc -l)
    success_ips=$(grep 'EventID="4624"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="SourceNetworkAddress">[^<]+</Data>' | head -20 \
      | sed 's/<Data Name="SourceNetworkAddress">//;s/<\/Data>//')
    failure_ips=$(grep 'EventID="4625"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="SourceNetworkAddress">[^<]+</Data>' | head -20 \
      | sed 's/<Data Name="SourceNetworkAddress">//;s/<\/Data>//')
  fi

  log_value "Logon successes (4624)" "$success_count"
  log_value "Logon failures (4625)" "$failure_count"

  # Flag high failure counts
  if (( failure_count > 0 )); then
    # Apply rule
    if declare -F RULE_LOGON_FAILURE_SPIKE >/dev/null 2>&1; then
      local spike=0
      RULE_LOGON_FAILURE_SPIKE "$failure_count" && spike=1
      if (( spike )); then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_INITIAL_ACCESS" \
          "High volume of logon failures" \
          "$f" \
          "$failure_count failed logon attempts (Event ID 4625) detected in this event log. This volume is consistent with brute-force, password spraying, or automated credential-guessing activity." \
          "MEDIUM" \
          --evidence "Failed logons: $failure_count" \
          --evidence "Event ID: 4625 (Logon Failure)" \
          --evidence "Sample source IPs:" \
          --evidence "$failure_ips" \
          --recommend "Identify the source IPs of failed attempts" \
          --recommend "Check for successful logons from the same IPs after failures" \
          --recommend "Correlate with process creation events from the source hosts" \
          --recommend "Check if any account lockouts were triggered"
      fi
    fi
  fi

  # Show sample IPs if present
  if [[ -n "$success_ips" ]]; then
    log_dim "  Successful logon source IPs (sample):"
    printf '%s\n' "$success_ips" | head -5 | while IFS= read -r ip; do
      [[ -n "$ip" ]] && log_dim "    $ip"
    done
  fi
  if [[ -n "$failure_ips" ]]; then
    log_dim "  Failed logon source IPs (sample):"
    printf '%s\n' "$failure_ips" | head -5 | while IFS= read -r ip; do
      [[ -n "$ip" ]] && log_dim "    $ip"
    done
  fi
}

_evtx_analyze_processes() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "Process creation analysis (4688)"

  local proc_count=0
  local suspicious_count=0
  local proc_lines=""

  if (( is_jsonl )); then
    proc_count=$(grep '"EventID" *: *4688' "$dump_file" 2>/dev/null | wc -l)
    # Extract command lines
    proc_lines=$(grep '"EventID" *: *4688' "$dump_file" 2>/dev/null \
      | grep -oE '"CommandLine" *: *"[^"]+"' | sed 's/"CommandLine" *: *"//;s/"$//')
  else
    proc_count=$(grep 'EventID="4688"' "$dump_file" 2>/dev/null | wc -l)
    proc_lines=$(grep 'EventID="4688"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="CommandLine">[^<]+</Data>' | head -50 \
      | sed 's/<Data Name="CommandLine">//;s/<\/Data>//')
  fi

  log_value "Process creations (4688)" "$proc_count"

  # Check for suspicious command lines
  if [[ -n "$proc_lines" ]]; then
    local suspicious_lines
    suspicious_lines=$(printf '%s\n' "$proc_lines" | while IFS= read -r line; do
      if [[ -n "$line" ]] && printf '%s' "$line" | grep -aqiE '(?:certutil|bitsadmin|wmic|powershell|pwsh|mshta|cscript|wscript|reg\\s+save|cmd\\s+/c|wget|curl|net\\s+use|net\\s+user|whoami|ipconfig|nslookup)'; then
        printf '%s\n' "$line"
      fi
    done)

    if [[ -n "$suspicious_lines" ]]; then
      suspicious_count=$(printf '%s\n' "$suspicious_lines" | wc -l)
      log_value "Suspicious command lines" "$suspicious_count"

      # Rule check
      if declare -F RULE_SUSPICIOUS_PROCESS_CREATE >/dev/null 2>&1; then
        local rule_hit=0
        while IFS= read -r line; do
          [[ -z "$line" ]] && continue
          RULE_SUSPICIOUS_PROCESS_CREATE "$line" && rule_hit=1 && break
        done <<< "$suspicious_lines"

        if (( rule_hit )); then
          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Suspicious process creation command detected" \
            "$f" \
            "Process creation events (Event ID 4688) contain command-line patterns associated with fileless execution, payload delivery, or system manipulation." \
            "HIGH" \
            --evidence "Suspicious process creations: $suspicious_count" \
            --evidence "Event ID: 4688 (Process Creation)" \
            --evidence "Sample suspicious commands:" \
            --evidence "$(printf '%s\n' "$suspicious_lines" | head -10)" \
            --recommend "Extract full process creation events for the flagged commands" \
            --recommend "Identify the parent process for each suspicious execution" \
            --recommend "Correlate with network connections at the same timestamps" \
            --recommend "Check for corresponding file creation events"
        fi
      fi

      log_dim "  Sample suspicious command lines:"
      printf '%s\n' "$suspicious_lines" | head -10 | while IFS= read -r line; do
        [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-120)"
      done
    else
      check_result_none "Suspicious command lines in process events"
    fi
  else
    check_result_none "Process creation command lines"
  fi
}

_evtx_analyze_account_changes() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "Account change analysis"

  local acct_create=0
  local acct_enable=0
  local acct_pwd_change=0
  local created_users=""

  if (( is_jsonl )); then
    acct_create=$(grep '"EventID" *: *4720' "$dump_file" 2>/dev/null | wc -l)
    acct_enable=$(grep '"EventID" *: *4722' "$dump_file" 2>/dev/null | wc -l)
    acct_pwd_change=$(grep '"EventID" *: *4723' "$dump_file" 2>/dev/null | wc -l)

    created_users=$(grep '"EventID" *: *4720' "$dump_file" 2>/dev/null \
      | grep -oE '"TargetUserName" *: *"[^"]+"' | head -20 \
      | sed 's/"TargetUserName" *: *"//;s/"$//')
  else
    acct_create=$(grep 'EventID="4720"' "$dump_file" 2>/dev/null | wc -l)
    acct_enable=$(grep 'EventID="4722"' "$dump_file" 2>/dev/null | wc -l)
    acct_pwd_change=$(grep 'EventID="4723"' "$dump_file" 2>/dev/null | wc -l)

    created_users=$(grep 'EventID="4720"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="TargetUserName">[^<]+</Data>' | head -20 \
      | sed 's/<Data Name="TargetUserName">//;s/<\/Data>//')
  fi

  log_value "Accounts created (4720)" "$acct_create"
  log_value "Accounts enabled (4722)" "$acct_enable"
  log_value "Password changes (4723)" "$acct_pwd_change"

  # Report account creation findings
  if (( acct_create > 0 )); then
    log_dim "  Created user accounts:"
    printf '%s\n' "$created_users" | while IFS= read -r user; do
      [[ -n "$user" ]] && log_dim "    $user"
    done

    if declare -F RULE_ACCOUNT_CREATION >/dev/null 2>&1; then
      RULE_ACCOUNT_CREATION "system" "${created_users%%$'\n'*}" && {
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_PERSISTENCE" \
          "New account created" \
          "$f" \
          "$acct_create new user account creation event(s) detected (Event ID 4720). If these accounts are unexpected, this may indicate attacker persistence or lateral movement preparation." \
          "MEDIUM" \
          --evidence "Account creations: $acct_create" \
          --evidence "Event ID: 4720 (Account Created)" \
          --evidence "Created users: $(printf '%s\n' "$created_users" | head -10 | tr '\n' ', ')" \
          --recommend "Identify who created each account (check SubjectUserName)" \
          --recommend "Verify whether each account is authorized" \
          --recommend "Check for logon events from newly created accounts" \
          --recommend "Review account group memberships for privileged groups"
      }
    fi
  else
    check_result_none "Account creation events"
  fi
}

_evtx_analyze_services() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "Service installation analysis (7045)"

  local svc_count=0
  local svc_lines=""

  if (( is_jsonl )); then
    svc_count=$(grep '"EventID" *: *7045' "$dump_file" 2>/dev/null | wc -l)
    svc_lines=$(grep '"EventID" *: *7045' "$dump_file" 2>/dev/null \
      | grep -oE '"ImagePath" *: *"[^"]+"' | sed 's/"ImagePath" *: *"//;s/"$//')
  else
    svc_count=$(grep 'EventID="7045"' "$dump_file" 2>/dev/null | wc -l)
    svc_lines=$(grep 'EventID="7045"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="ImagePath">[^<]+</Data>' | head -50 \
      | sed 's/<Data Name="ImagePath">//;s/<\/Data>//')
  fi

  log_value "Service installations (7045)" "$svc_count"

  if [[ -n "$svc_lines" ]]; then
    log_dim "  Installed service paths:"
    printf '%s\n' "$svc_lines" | head -15 | while IFS= read -r path; do
      [[ -n "$path" ]] && log_dim "    $(printf '%s' "$path" | cut -c1-120)"
    done

    # Check for suspicious paths
    local suspicious_svcs
    suspicious_svcs=$(printf '%s\n' "$svc_lines" | while IFS= read -r path; do
      if [[ -n "$path" ]] && printf '%s' "$path" | grep -aqiE '(?:\\Temp\\|\\AppData\\|\\Downloads\\|\\Public\\|\\.\\Temp\\|\\.\\Downloads\\)'; then
        printf '%s\n' "$path"
      fi
    done)

    if [[ -n "$suspicious_svcs" ]]; then
      local suspicious_count
      suspicious_count=$(printf '%s\n' "$suspicious_svcs" | wc -l)
      log_value "Suspicious service paths" "$suspicious_count"

      if declare -F RULE_SERVICE_INSTALL_SUSPICIOUS_PATH >/dev/null 2>&1; then
        RULE_SERVICE_INSTALL_SUSPICIOUS_PATH "${suspicious_svcs%%$'\n'*}" && {
          finding_detailed \
            "HIGH" \
            "$CATEGORY_PERSISTENCE" \
            "Service installed from suspicious path" \
            "$f" \
            "$suspicious_count Windows service(s) were installed with executables located in user-writable or temporary directories. This is a common persistence technique used by malware." \
            "HIGH" \
            --evidence "Suspicious services: $suspicious_count" \
            --evidence "Event ID: 7045 (Service Installed)" \
            --evidence "Service paths:" \
            --evidence "$(printf '%s\n' "$suspicious_svcs" | head -10)" \
            --recommend "Extract the full service installation event for each flagged service" \
            --recommend "Identify the service name and binary for each" \
            --recommend "Correlate with process creation events for the same executable" \
            --recommend "Check if the service is still present on the system"
        }
      fi
    else
      check_result_none "Suspicious service paths"
    fi
  else
    check_result_none "Service installation events"
  fi
}

_evtx_analyze_log_clearing() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "Log clearing detection (1102)"

  local clear_count=0

  if (( is_jsonl )); then
    clear_count=$(grep '"EventID" *: *1102' "$dump_file" 2>/dev/null | wc -l)
  else
    clear_count=$(grep 'EventID="1102"' "$dump_file" 2>/dev/null | wc -l)
  fi

  log_value "Log clearing events (1102)" "$clear_count"

  if (( clear_count > 0 )); then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Security log cleared" \
      "$f" \
      "$clear_count Windows Security log clearing event(s) detected (Event ID 1102). This is a deliberate anti-forensics action and strongly indicates the actor was aware of auditing and logging." \
      "HIGH" \
      --evidence "Log clearing events: $clear_count" \
      --evidence "Event ID: 1102 (Log Clear)" \
      --recommend "Establish the timeline: when were logs cleared and what preceded it" \
      --recommend "Check for gaps in the event timeline before and after clearing" \
      --recommend "Correlate with process creation and logon events around the clearing time" \
      --recommend "Investigate what the actor was trying to hide"
  else
    check_result_none "Log clearing events"
  fi
}

_evtx_analyze_powershell() {
  local f="$1" work="$2" dump_file="$3" is_jsonl="$4"

  report_check_header "PowerShell script block analysis (4104)"

  local ps_count=0
  local ps_lines=""

  if (( is_jsonl )); then
    ps_count=$(grep '"EventID" *: *4104' "$dump_file" 2>/dev/null | wc -l)
    ps_lines=$(grep '"EventID" *: *4104' "$dump_file" 2>/dev/null \
      | grep -oE '"ScriptBlockText" *: *"[^"]+"' | sed 's/"ScriptBlockText" *: *"//;s/"$//')
  else
    ps_count=$(grep 'EventID="4104"' "$dump_file" 2>/dev/null | wc -l)
    ps_lines=$(grep 'EventID="4104"' "$dump_file" 2>/dev/null \
      | grep -oE '<Data Name="ScriptBlockText">[^<]+</Data>' | head -50 \
      | sed 's/<Data Name="ScriptBlockText">//;s/<\/Data>//')
  fi

  log_value "PowerShell script blocks (4104)" "$ps_count"

  if [[ -n "$ps_lines" ]]; then
    # Check for encoded commands
    local encoded_ps
    encoded_ps=$(printf '%s\n' "$ps_lines" | while IFS= read -r line; do
      if [[ -n "$line" ]] && printf '%s' "$line" | grep -aqiE '(?:[- ev]{0,20}-[eE][nN][cC][ \\t]|\\b[A-Za-z0-9+/=]{40,}\\b)'; then
        printf '%s\n' "$line"
      fi
    done)

    if [[ -n "$encoded_ps" ]]; then
      local enc_count
      enc_count=$(printf '%s\n' "$encoded_ps" | wc -l)
      log_value "Encoded PowerShell commands" "$enc_count"

      if declare -F RULE_POWERSHELL_ENCODED >/dev/null 2>&1; then
        RULE_POWERSHELL_ENCODED "${encoded_ps%%$'\n'*}" && {
          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Encoded PowerShell command execution" \
            "$f" \
            "$enc_count PowerShell script block(s) contain encoded command patterns — a common technique to obfuscate malicious intent from casual inspection and to bypass AMSI in some configurations." \
            "HIGH" \
            --evidence "Encoded PowerShell blocks: $enc_count" \
            --evidence "Event ID: 4104 (PowerShell Script Block)" \
            --evidence "Sample encoded commands:" \
            --evidence "$(printf '%s\n' "$encoded_ps" | head -5 | cut -c1-120)" \
            --recommend "Decode each encoded command and analyze the resulting PowerShell" \
            --recommend "Identify the parent process that launched PowerShell" \
            --recommend "Check for corresponding network connections" \
            --recommend "Correlate with process creation events (4688) for powershell.exe"
        }
      fi

      log_dim "  Sample encoded PowerShell commands:"
      printf '%s\n' "$encoded_ps" | head -5 | while IFS= read -r line; do
        [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-120)"
      done
    else
      check_result_none "Encoded PowerShell commands"
    fi
  else
    check_result_none "PowerShell script block events"
  fi
}

_evtx_raw_scan() {
  local f="$1" work="$2"

  report_check_header "Raw file scan (no EVTX parser)"

  log_dim "  Scanning raw file for event-related strings (heuristic — may have false positives)"

  # Extract readable strings and look for event channel names, Event IDs as text
  if cmd_exists strings; then
    local str_output
    str_output=$(timeout 10 strings -n 8 "$f" 2>/dev/null | head -200 || true)

    if [[ -n "$str_output" ]]; then
      # Look for channel names
      local channels
      channels=$(printf '%s\n' "$str_output" | grep -iE 'Microsoft-Windows/[A-Za-z0-9-]+|Application|System|Security|Setup' | sort -u | head -20)

      if [[ -n "$channels" ]]; then
        log_value "Channel references (strings)" "$(printf '%s\n' "$channels" | wc -l)"
        log_dim "  Sample channels:"
        printf '%s\n' "$channels" | head -10 | while IFS= read -r ch; do
          [[ -n "$ch" ]] && log_dim "    $ch"
        done
      fi

      # Look for common event strings
      local event_strings
      event_strings=$(printf '%s\n' "$str_output" | grep -iE 'Logon|Logoff|Process Creation|Service Installation|Account Creation|Special Logon|Credential Validation|Policy Change' | sort -u | head -10)

      if [[ -n "$event_strings" ]]; then
        log_dim "  Event type references (strings):"
        printf '%s\n' "$event_strings" | while IFS= read -r es; do
          [[ -n "$es" ]] && log_dim "    $es"
        done
      fi
    fi
  fi

  check_result_none "Full event parsing (requires evtx_dump)"
  log_dim "  Recommendation: install evtx_dump for complete analysis"
}

# ─── Playbook dispatch helper: make EVTX text available for juicy ────────────
# Called by _playbook_dispatch after playbook_evtx completes; ensures the juicy
# engine also sees the JSONL/XML dump for deep-mode event content scanning.
_evtx_juicy_target() {
  local f="$1" work="$2"
  # The juicy engine runs on the original file automatically via dispatch.
  # For EVTX, we additionally expose the text dump if we created one.
  if [[ -f "$work/evtx.jsonl" ]]; then
    echo "$work/evtx.jsonl"
  elif [[ -f "$work/evtx.xml" ]]; then
    echo "$work/evtx.xml"
  fi
}
