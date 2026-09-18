#!/usr/bin/env bash
# MetaPEAS — Text / System Log File Analysis Playbook
# Classify, triage, and correlate plain-text and structured log files.
# Quick mode: format detection, summary stats, failed auth / sudo / suspicious cmd counts.
# Deep mode: per-line timestamp normalization, IP clustering, command extraction, rule evaluation.

source "$ROOT/playbooks/_common.sh"

playbook_logs() {
  local f="$1"
  local work="${2:-$TMPROOT/logs-$RANDOM}"
  mkdir -p "$work"

  playbook_header "TEXT / SYSTEM LOG ANALYSIS"

  log_value "Target" "$f"
  log_value "Size" "$(size_h "$f")"
  log_value "SHA256" "$(sha256 "$f")"

  # ─── Step 1: Classify log format ───────────────────────────────────────────
  _logs_classify "$f" "$work"

  local fmt="unknown"
  if [[ -f "$work/log_fmt" ]]; then
    fmt=$(cat "$work/log_fmt" 2>/dev/null || echo "unknown")
  fi
  log_value "Detected format" "$fmt"

  # ─── Quick-mode summary ────────────────────────────────────────────────────
  if [[ "$MODE" == "quick" ]]; then
    _logs_quick "$f" "$work" "$fmt"
    return
  fi

  # ─── Deep-mode per-line analysis ───────────────────────────────────────────
  _logs_deep "$f" "$work" "$fmt"
}

# ─── Classify log format from first 50 lines ────────────────────────────────
_logs_classify() {
  local f="$1" work="$2"
  report_check_header "Log format classification"

  local first50
  first50=$(head -n 50 "$f" 2>/dev/null || echo "")
  local line_count
  line_count=$(wc -l < "$f" 2>/dev/null || echo 0)
  log_value "Total lines" "$line_count"

  if [[ -z "$first50" ]]; then
    echo "empty" > "$work/log_fmt"
    log_dim "  File is empty — no format detectable"
    return
  fi

  # JSON array: starts with [ or each line is a JSON object
  if printf '%s' "$first50" | grep -qE '^\s*\[' || printf '%s' "$first50" | grep -qE '^\s*\{'; then
    if printf '%s' "$first50" | jq empty 2>/dev/null; then
      echo "json" > "$work/log_fmt"
      log_value "Format" "JSON"
      log_dim "  Structured JSON log — line-by-line object or array"
      return
    fi
  fi

  # CSV: header line with comma-separated values
  if printf '%s' "$first50" | grep -qE '^\s*[^,]+,[^,]+'; then
    echo "csv" > "$work/log_fmt"
    log_value "Format" "CSV"
    log_dim "  Comma-separated value log"
    return
  fi

  # Apache/Nginx combined format: remote_addr - - [timestamp] "method uri proto" status size ...
  if printf '%s' "$first50" | grep -qE '^\s*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\s+-\s+-\s+\['; then
    echo "apache" > "$work/log_fmt"
    log_value "Format" "Apache/Nginx combined"
    log_dim "  Web server access log (combined format)"
    return
  fi

  # Syslog: MMM DD HH:MM:SS hostname process[pid]: message
  if printf '%s' "$first50" | grep -qE '^\s*[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}\s'; then
    echo "syslog" > "$work/log_fmt"
    log_value "Format" "Syslog"
    log_dim "  Standard syslog format"
    return
  fi

  # Windows Event XML export: <Event xmlns= or <EventID=
  if printf '%s' "$first50" | grep -qE '<Event[^>]*xmlns=|<EventID='; then
    echo "windows_xml" > "$work/log_fmt"
    log_value "Format" "Windows Event XML export"
    log_dim "  Windows Event Log XML format"
    return
  fi

  # Elasticsearch JSON: "@timestamp" + "_index" fields
  if printf '%s' "$first50" | grep -qE '"@timestamp"|"_index"'; then
    echo "es_json" > "$work/log_fmt"
    log_value "Format" "Elasticsearch JSON"
    log_dim "  Elasticsearch bulk JSON format detected"
    return
  fi

  # Splunk JSON: "_raw" or "sourcetype" fields
  if printf '%s' "$first50" | grep -qE '"_raw"|"sourcetype"'; then
    echo "splunk_json" > "$work/log_fmt"
    log_value "Format" "Splunk JSON"
    log_dim "  Splunk JSON event format detected"
    return
  fi

  # CloudWatch Logs JSON: "timestamp" + "message" fields
  if printf '%s' "$first50" | grep -qE '"timestamp".*"message"'; then
    echo "cloudwatch_json" > "$work/log_fmt"
    log_value "Format" "CloudWatch JSON"
    log_dim "  CloudWatch Logs JSON format detected"
    return
  fi

  # journald JSON export: "PRIORITY" field
  if printf '%s' "$first50" | grep -qE '"PRIORITY"'; then
    echo "journald_json" > "$work/log_fmt"
    log_value "Format" "journald JSON export"
    log_dim "  systemd journald JSON export format detected"
    return
  fi

  # Raw text fallback
  echo "text" > "$work/log_fmt"
  log_value "Format" "Plain text (unstructured)"
  log_dim "  No structured format detected — treating as plain text"
}

# ─── Quick-mode: summary stats per format ────────────────────────────────────
_logs_quick() {
  local f="$1" work="$2" fmt="${3:-unknown}"

  report_check_header "Log summary (quick)"

  local total_lines
  total_lines=$(wc -l < "$f" 2>/dev/null || echo 0)
  log_value "Total lines" "$total_lines"

  # Timestamp range (best-effort across formats)
  local ts_start ts_end
  ts_start=$(_logs_ts_range "$f" "min" 2>/dev/null || echo "unknown")
  ts_end=$(_logs_ts_range "$f" "max" 2>/dev/null || echo "unknown")
  log_value "Earliest timestamp" "$ts_start"
  log_value "Latest timestamp" "$ts_end"

  case "$fmt" in
    json|apache|syslog|windows_xml)
      _logs_quick_format "$f" "$work" "$fmt" ;;
    csv)
      _logs_quick_csv "$f" "$work" "$fmt" ;;
    text|empty)
      _logs_quick_text "$f" ;;
  esac

  # Universal quick checks (apply to all formats)
  _logs_quick_universal "$f" "$work" "$fmt"
}

_logs_quick_format() {
  local f="$1" work="$2" fmt="$3"

  case "$fmt" in
    json)
      local obj_count
      obj_count=$(grep -cE '^\s*\{' "$f" 2>/dev/null || echo 0)
      log_value "JSON objects" "$obj_count"
      ;;
    apache)
      local status_2xx status_4xx status_5xx
      status_2xx=$(grep -cE '" 2[0-9]{2} ' "$f" 2>/dev/null || true)
      status_4xx=$(grep -cE '" 4[0-9]{2} ' "$f" 2>/dev/null || true)
      status_5xx=$(grep -cE '" 5[0-9]{2} ' "$f" 2>/dev/null || true)
      log_value "2xx responses" "$status_2xx"
      log_value "4xx responses" "$status_4xx"
      log_value "5xx responses" "$status_5xx"
      ;;
    syslog)
      local kernel_msgs auth_msgs
      kernel_msgs=$(grep -ciE 'kernel|udev|systemd\[' "$f" 2>/dev/null || echo 0)
      auth_msgs=$(grep -ciE 'sshd|sudo|su|authentication' "$f" 2>/dev/null || echo 0)
      log_value "Kernel/system messages" "$kernel_msgs"
      log_value "Auth-related messages" "$auth_msgs"
      ;;
    windows_xml)
      local event_count
      event_count=$(grep -cE '<Event' "$f" 2>/dev/null || echo 0)
      log_value "Event records" "$event_count"
      ;;
    es_json)
      local ec; ec=$(grep -cE '"@timestamp"' "$f" 2>/dev/null || echo 0)
      log_value "ES documents" "$ec"
      local ei; ei=$(grep -oE '"_index" *: *"[^"]+"' "$f" 2>/dev/null | sort -u | head -5 | sed 's/.*: *"//;s/"$//' | tr '\n' ', ' | sed 's/, *$//')
      [[ -n "$ei" ]] && log_value "Indices (sample)" "$ei"
      ;;
    splunk_json)
      local sc; sc=$(grep -cE '"_raw"' "$f" 2>/dev/null || echo 0)
      log_value "Splunk events" "$sc"
      ;;
    cloudwatch_json)
      local cc; cc=$(grep -cE '"message"' "$f" 2>/dev/null || echo 0)
      log_value "CloudWatch events" "$cc"
      ;;
    journald_json)
      local jc; jc=$(grep -cE '"MESSAGE"' "$f" 2>/dev/null || echo 0)
      log_value "Journald entries" "$jc"
      ;;
  esac
}

_logs_quick_csv() {
  local f="$1" work="$2" fmt="$3"

  local header
  header=$(head -n 1 "$f" 2>/dev/null || echo "")
  local col_count
  col_count=$(printf '%s' "$header" | awk -F, '{print NF}')
  log_value "Columns" "$col_count"
  log_dim "  Header: $(printf '%s' "$header" | head -c 200)"
}

_logs_quick_text() {
  local f="$1"

  local total_lines
  total_lines=$(wc -l < "$f" 2>/dev/null || echo 0)
  log_value "Total lines" "$total_lines"

  # Rough word count
  local word_count
  word_count=$(wc -w < "$f" 2>/dev/null || echo 0)
  log_value "Words" "$word_count"
}

_logs_quick_universal() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Quick security indicators"

  # Failed auth count (SSH, sudo, su, Windows logon failures)
  local failed_auth=0
  failed_auth=$(grep -ciE '(Failed password|authentication failure|Authentication failure|Failed logon|Logon failure|failed login|could not resolve|Invalid user| Access denied)' "$f" 2>/dev/null || echo 0)
  log_value "Failed auth indicators" "$failed_auth"

  if (( failed_auth > 0 )); then
    if declare -F RULE_BRUTE_FORCE_SSH >/dev/null 2>&1; then
      local unique_sources=0
      unique_sources=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$f" 2>/dev/null | sort -u | wc -l || echo 0)
      if RULE_BRUTE_FORCE_SSH "$failed_auth" "$unique_sources"; then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_INITIAL_ACCESS" \
          "Multiple authentication failures detected" \
          "$f" \
          "$failed_auth authentication failure indicators found in this log. The volume is consistent with brute-force or credential-stuffing activity." \
          "MEDIUM" \
          --evidence "Failed auth count: $failed_auth" \
          --evidence "Event format: $fmt" \
          --recommend "Identify the source IPs of failed attempts" \
          --recommend "Check for successful logons from the same sources after failures" \
          --recommend "Correlate with process creation events from the source hosts" \
          --recommend "Check if any account lockouts were triggered"
      fi
    fi
  else
    check_result_none "Authentication failure indicators"
  fi

  # Sudo usage count
  local sudo_count=0
  sudo_count=$(grep -ciE '\bsudo\b' "$f" 2>/dev/null || echo 0)
  log_value "Sudo usage indicators" "$sudo_count"

  # Suspicious command patterns
  local suspicious_cmd=0
  suspicious_cmd=$(grep -ciE '(curl.*\||wget.*\||python.*-c|perl.*-e|ruby.*-e|bash.*-c|sh.*-c|nc\s+|ncat\s+|nmap\s+|certutil|bitsadmin|wmic|powershell.*-enc|mshta|cscript|wscript)' "$f" 2>/dev/null || echo 0)
  log_value "Suspicious command indicators" "$suspicious_cmd"

  if (( suspicious_cmd > 0 )); then
    if declare -F RULE_SUSPICIOUS_CURL_WGET >/dev/null 2>&1; then
      local hit=0
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        RULE_SUSPICIOUS_CURL_WGET "$line" && hit=1 && break
      done < <(grep -iE '(curl|wget|python|perl|ruby|bash|sh|nc|ncat|nmap|certutil|bitsadmin|wmic|powershell)' "$f" 2>/dev/null | head -20)
      if (( hit )); then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_EXECUTION" \
          "Suspicious download or execution pattern in logs" \
          "$f" \
          "Log entries contain curl/wget commands fetching executables or piping to shell interpreters, or other suspicious execution patterns." \
          "HIGH" \
          --evidence "Suspicious command indicators: $suspicious_cmd" \
          --recommend "Extract full command lines for the flagged entries" \
          --recommend "Identify the user and process context for each" \
          --recommend "Correlate with network connections at the same timestamps" \
          --recommend "Check for corresponding file creation or modification events"
      fi
    fi
  else
    check_result_none "Suspicious command indicators"
  fi
}

# ─── Timestamp range (best-effort, format-aware) ────────────────────────────
_logs_ts_range() {
  local f="$1" mode="${2:-min}"

  local ts_field
  case "$(head -n 5 "$f" 2>/dev/null | grep -oE '^\s*[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}' | head -1)" in
    *" "*)
      # Syslog: "MMM DD HH:MM:SS"
      ts_field=$(grep -oE '^\s*[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null \
        | awk -v mode="$mode" '{ cmd="date -d \"" $0 "\" +%s 2>/dev/null"; cmd | getline s; close(cmd); if(s>0) print s }' \
        | sort -n | if [[ "$mode" == "min" ]]; then head -1; else tail -1; fi)
      ;;
    *)
      # Fallback: look for ISO-like timestamps
      ts_field=$(grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null \
        | head -1)
      ;;
  esac

  if [[ -n "$ts_field" ]]; then
    if [[ "$ts_field" =~ ^[0-9]+$ ]]; then
      date -d "@$ts_field" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$ts_field"
    else
      echo "$ts_field"
    fi
  else
    echo "not detected"
  fi
}

# ─── Deep-mode: per-line analysis ────────────────────────────────────────────
_logs_deep() {
  local f="$1" work="$2" fmt="${3:-unknown}"

  report_check_header "Deep log analysis"

  # ─── SSH / auth failure analysis ──────────────────────────────────────────
  _logs_deep_auth_failures "$f" "$work" "$fmt"

  # ─── Sudo abuse analysis ──────────────────────────────────────────────────
  _logs_deep_sudo "$f" "$work" "$fmt"

  # ─── Suspicious curl/wget analysis ────────────────────────────────────────
  _logs_deep_curl_wget "$f" "$work" "$fmt"

  # ─── Service tampering analysis ───────────────────────────────────────────
  _logs_deep_service_tampering "$f" "$work" "$fmt"

  # ─── Sensitive file access analysis ───────────────────────────────────────
  _logs_deep_sensitive_access "$f" "$work" "$fmt"

  # ─── IP clustering (reconnaissance) ───────────────────────────────────────
  _logs_deep_ip_cluster "$f" "$work" "$fmt"

  # ─── Command extraction ────────────────────────────────────────────────────
  _logs_deep_cmdline "$f" "$work" "$fmt"

  # ─── Feed juicy scan on the log text ──────────────────────────────────────
  if declare -F juicy_scan >/dev/null 2>&1; then
    juicy_scan "$f" "logs"
  fi

  # ─── Timeline gap / tampering detection ────────────────────────────────────
  _logs_check_timeline "$f" "$work" "$fmt"

  # ─── Windows Event XML structured parsing ──────────────────────────────────
  _logs_parse_windows_xml "$f" "$work" "$fmt"
}

# ─── Auth failure deep analysis ──────────────────────────────────────────────
_logs_deep_auth_failures() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Authentication failure analysis"

  local failure_lines failure_count=0
  failure_lines=$(grep -iE '(Failed password|authentication failure|Authentication failure|Failed logon|Logon failure|failed login|could not resolve|Invalid user| Access denied|failure.*password|auth.*fail)' "$f" 2>/dev/null || true)

  if [[ -z "$failure_lines" ]]; then
    check_result_none "Authentication failures"
    return
  fi

  failure_count=$(printf '%s\\n' "$failure_lines" | wc -l)
  log_value "Authentication failures" "$failure_count"

  # Extract source IPs from failure lines
  local fail_ips
  fail_ips=$(printf '%s\\n' "$failure_lines" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' 2>/dev/null | sort -u || true)

  if [[ -n "$fail_ips" ]]; then
    local ip_count
    ip_count=$(printf '%s\\n' "$fail_ips" | wc -l)
    log_value "Unique source IPs" "$ip_count"
    log_dim "  Source IPs with failures:"
    printf '%s\\n' "$fail_ips" | head -10 | while IFS= read -r ip; do
      [[ -n "$ip" ]] && log_dim "    $ip"
    done
    (( ip_count > 10 )) && log_dim "    ... and more"
  fi

  # Apply brute-force rule
  if declare -F RULE_BRUTE_FORCE_SSH >/dev/null 2>&1; then
    local unique_sources
    unique_sources=$(printf '%s\\n' "$fail_ips" | grep -c . 2>/dev/null || echo 0)
    if RULE_BRUTE_FORCE_SSH "$failure_count" "$unique_sources"; then
      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_INITIAL_ACCESS" \
        "SSH brute-force indicators" \
        "$f" \
        "$failure_count authentication failures detected from $unique_sources unique source IP(s). This volume is consistent with brute-force or credential-stuffing against SSH services." \
        "MEDIUM" \
        --evidence "Failed auths: $failure_count" \
        --evidence "Unique source IPs: $unique_sources" \
        --evidence "Sample failure lines:" \
        --evidence "$(printf '%s\\n' "$failure_lines" | head -10)" \
        --recommend "Block or rate-limit the source IPs" \
        --recommend "Check if any successful logons followed the failures" \
        --recommend "Review SSH key-based auth configuration" \
        --recommend "Consider fail2ban or equivalent response"
    fi
  fi
}

# ─── Sudo abuse deep analysis ────────────────────────────────────────────────
_logs_deep_sudo() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Sudo usage analysis"

  local sudo_lines
  sudo_lines=$(grep -iE '\bsudo\b' "$f" 2>/dev/null || true)

  if [[ -z "$sudo_lines" ]]; then
    check_result_none "Sudo usage"
    return
  fi

  local sudo_count
  sudo_count=$(printf '%s\\n' "$sudo_lines" | wc -l)
  log_value "Sudo entries" "$sudo_count"

  # Extract sudo user and target
  local sudo_entries
  sudo_entries=$(printf '%s\\n' "$sudo_lines" | grep -iE 'sudo.*root' 2>/dev/null | head -20 || true)

  if [[ -n "$sudo_entries" ]]; then
    log_dim "  Sudo-to-root entries (sample):"
    printf '%s\\n' "$sudo_entries" | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
    done

    # Apply sudo abuse rule
    if declare -F RULE_SUDO_ABUSE >/dev/null 2>&1; then
      local hit=0
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # Extract username (usually after "sudo:" or in the command field)
        local user
        user=$(printf '%s' "$line" | grep -oE '(?:sudo:|user=)[^ ]+' 2>/dev/null | head -1 | sed 's/sudo://;s/user=//')
        [[ -z "$user" ]] && user=$(printf '%s' "$line" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[a-zA-Z0-9_-]+$/ && $i != "sudo" && $i != "root") {print $i; exit}}')
        [[ -z "$user" ]] && user="unknown"
        RULE_SUDO_ABUSE "$user" "root" && hit=1 && break
      done <<< "$sudo_entries"

      if (( hit )); then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_PRIVILEGE_ESCALATION" \
          "Sudo to root detected" \
          "$f" \
          "Log entries show non-root users executing commands with sudo privileges targeting root. Review whether this is authorized administrative activity or unauthorized privilege escalation." \
          "MEDIUM" \
          --evidence "Sudo entries: $sudo_count" \
          --evidence "Sample sudo-to-root:" \
          --evidence "$(printf '%s\\n' "$sudo_entries" | head -5)" \
          --recommend "Identify each user who sudo'd to root" \
          --recommend "Verify each against authorized sudoers configuration" \
          --recommend "Check for sudo usage outside normal admin hours" \
          --recommend "Correlate with command output or subsequent actions"
      fi
    fi
  else
    check_result_none "Sudo-to-root entries"
  fi
}

# ─── Suspicious curl/wget deep analysis ──────────────────────────────────────
_logs_deep_curl_wget() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Suspicious download/execution patterns"

  local curl_wget_lines
  curl_wget_lines=$(grep -iE '(curl|wget)\b' "$f" 2>/dev/null || true)

  if [[ -z "$curl_wget_lines" ]]; then
    check_result_none "Curl/wget commands"
    return
  fi

  local curl_count
  curl_count=$(printf '%s\\n' "$curl_wget_lines" | wc -l)
  log_value "Curl/wget commands" "$curl_count"

  # Filter for suspicious patterns: fetching executables or piping to shell
  local suspicious_cw
  suspicious_cw=$(printf '%s\\n' "$curl_wget_lines" | while IFS= read -r line; do
    if [[ -n "$line" ]] && printf '%s' "$line" | grep -aqiE '(curl|wget)\b.*\.(exe|bin|sh|py|pl|rb|php|jsp|asp|aspx|war|dll|msi|bat|cmd|vbs|ps1)\b' || \
       printf '%s' "$line" | grep -aqiE '(curl|wget)\b.*[>|]\s*(bash|sh|sudo|python|perl|ruby|nc|exec)'; then
      printf '%s\\n' "$line"
    fi
  done)

  if [[ -n "$suspicious_cw" ]]; then
    local scw_count
    scw_count=$(printf '%s\\n' "$suspicious_cw" | wc -l)
    log_value "Suspicious curl/wget patterns" "$scw_count"

    if declare -F RULE_SUSPICIOUS_CURL_WGET >/dev/null 2>&1; then
      local hit=0
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        RULE_SUSPICIOUS_CURL_WGET "$line" && hit=1 && break
      done <<< "$suspicious_cw"

      if (( hit )); then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_EXECUTION" \
          "Suspicious download and execution pattern" \
          "$f" \
          "$scw_count log entries record curl or wget commands fetching executables or piping output directly to a shell interpreter — a common malware delivery pattern." \
          "HIGH" \
          --evidence "Suspicious patterns: $scw_count" \
          --evidence "Sample entries:" \
          --evidence "$(printf '%s\\n' "$suspicious_cw" | head -10)" \
          --recommend "Extract the full command context for each entry" \
          --recommend "Identify the user and parent process for each" \
          --recommend "Check if the downloaded file still exists on the system" \
          --recommend "Correlate with process creation and network events"
      fi
    fi

    log_dim "  Sample suspicious entries:"
    printf '%s\\n' "$suspicious_cw" | head -10 | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
    done
  else
    check_result_none "Suspicious curl/wget patterns"
  fi
}

# ─── Service tampering deep analysis ─────────────────────────────────────────
_logs_deep_service_tampering() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Service tampering analysis"

  local tamper_lines
  tamper_lines=$(grep -iE 'systemctl\s+(stop|disable|mask)\s+' "$f" 2>/dev/null || true)

  if [[ -z "$tamper_lines" ]]; then
    check_result_none "Service tampering commands"
    return
  fi

  local tamper_count
  tamper_count=$(printf '%s\\n' "$tamper_lines" | wc -l)
  log_value "Service control commands" "$tamper_count"

  # Filter for security-relevant services
  local sec_tamper
  sec_tamper=$(printf '%s\\n' "$tamper_lines" | while IFS= read -r line; do
    if [[ -n "$line" ]] && printf '%s' "$line" | grep -aqiE 'systemctl\s+(stop|disable|mask)\s+(sshd|firewalld|ufw|iptables|auditd|rsyslog|syslog|security)'; then
      printf '%s\\n' "$line"
    fi
  done)

  if [[ -n "$sec_tamper" ]]; then
    local sec_count
    sec_count=$(printf '%s\\n' "$sec_tamper" | wc -l)
    log_value "Security service tampering" "$sec_count"

    if declare -F RULE_SERVICE_TAMPERING >/dev/null 2>&1; then
      local hit=0
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        RULE_SERVICE_TAMPERING "$line" && hit=1 && break
      done <<< "$sec_tamper"

      if (( hit )); then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_PERSISTENCE" \
          "Security service tampering" \
          "$f" \
          "$sec_count commands were logged that stop, disable, or mask security-critical system services — a common defender-evasion technique." \
          "HIGH" \
          --evidence "Security service tampering events: $sec_count" \
          --evidence "Sample commands:" \
          --evidence "$(printf '%s\\n' "$sec_tamper" | head -10)" \
          --recommend "Identify who executed each command and when" \
          --recommend "Check if the services are still running" \
          --recommend "Review systemctl journal for additional context" \
          --recommend "Correlate with other tampering indicators"
      fi
    fi

    log_dim "  Security service commands:"
    printf '%s\\n' "$sec_tamper" | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
    done
  else
    check_result_none "Security service tampering"
  fi
}

# ─── Sensitive file access deep analysis ─────────────────────────────────────
_logs_deep_sensitive_access() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Sensitive file access analysis"

  local sensitive_lines
  sensitive_lines=$(grep -iE '(/etc/shadow|/etc/passwd|/etc/sudoers|/etc/group|/etc/security|SAM|SECURITY|SYSTEM|NTDS\.dit|\.env|\.aws/credentials|wp-config\.php|web\.config|database\.yml|application\.properties|settings\.py|id_rsa|id_ed25519|id_dsa|id_ecdsa|pg_hba\.conf)' "$f" 2>/dev/null || true)

  if [[ -z "$sensitive_lines" ]]; then
    check_result_none "Sensitive file access"
    return
  fi

  local sens_count
  sens_count=$(printf '%s\\n' "$sensitive_lines" | wc -l)
  log_value "Sensitive file access events" "$sens_count"

  if declare -F RULE_SENSITIVE_FILE_ACCESS >/dev/null 2>&1; then
    local hit=0
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      # Extract the file path
      local path
      path=$(printf '%s' "$line" | grep -oE '(/etc/(shadow|passwd|sudoers|group|security/[^ ]*)|/SAM|/SECURITY|/SYSTEM|NTDS\.dit|\.env|\.aws/credentials|wp-config\.php|web\.config|database\.yml|application\.properties|settings\.py|id_rsa|id_ed25519|id_dsa|id_ecdsa|pg_hba\.conf)' 2>/dev/null | head -1)
      [[ -z "$path" ]] && path=$(printf '%s' "$line" | grep -oE '\S*\.(env|aws/credentials|wp-config\.php|web\.config|database\.yml|application\.properties|settings\.py|id_rsa|id_ed25519|id_dsa|id_ecdsa|pg_hba\.conf)' 2>/dev/null | head -1)
      RULE_SENSITIVE_FILE_ACCESS "$path" && hit=1 && break
    done <<< "$sensitive_lines"

    if (( hit )); then
      finding_detailed \
        "HIGH" \
        "$CATEGORY_COLLECTION" \
        "Sensitive file access logged" \
        "$f" \
        "$sens_count log entries record access to sensitive system or credential files. This may indicate credential harvesting, reconnaissance, or data collection activity." \
        "HIGH" \
        --evidence "Sensitive access events: $sens_count" \
        --evidence "Sample entries:" \
        --evidence "$(printf '%s\\n' "$sensitive_lines" | head -10)" \
        --recommend "Identify the user and process for each access" \
        --recommend "Determine if the access was authorized" \
        --recommend "Check for subsequent data exfiltration indicators" \
        --recommend "Correlate with network connections and file transfers"
    fi
  fi

  log_dim "  Sensitive file access entries (sample):"
  printf '%s\\n' "$sensitive_lines" | head -10 | while IFS= read -r line; do
    [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
  done
}

# ─── IP clustering (reconnaissance indicator) ────────────────────────────────
_logs_deep_ip_cluster() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "IP address clustering"

  local ip_lines
  ip_lines=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$f" 2>/dev/null || true)

  if [[ -z "$ip_lines" ]]; then
    check_result_none "IP addresses found"
    return
  fi

  local unique_ips
  unique_ips=$(printf '%s\\n' "$ip_lines" | sort -u || true)
  local ip_count
  ip_count=$(printf '%s\\n' "$unique_ips" | wc -l)
  log_value "Unique IP addresses" "$ip_count"

  # Show IPs that appear more than once (potential reconnaissance/scanning)
  local repeated_ips
  repeated_ips=$(printf '%s\\n' "$ip_lines" | sort | uniq -c | sort -rn | awk '$1 > 1' | head -20 || true)

  if [[ -n "$repeated_ips" ]]; then
    local repeat_count
    repeat_count=$(printf '%s\\n' "$repeated_ips" | wc -l)
    log_value "Repeated IPs (>1 occurrence)" "$repeat_count"
    log_dim "  Top repeated IPs:"
    printf '%s\\n' "$repeated_ips" | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $line"
    done
  else
    log_dim "  No IPs appear more than once"
  fi

  # Apply juicy group context
  if declare -F juicy_scan >/dev/null 2>&1; then
    # The log_ip_cluster juicy group will catch repeated IPs automatically
    :
  fi
}

# ─── Command extraction ──────────────────────────────────────────────────────
_logs_deep_cmdline() {
  local f="$1" work="$2" fmt="$3"

  report_check_header "Command extraction"

  # Extract shell command lines (commands with pipes, redirects, common tools)
  local cmd_lines
  cmd_lines=$(grep -iE '(curl|wget|python|perl|ruby|php|bash|sh|nc|ncat|nmap|wget|certutil|bitsadmin|wmic|powershell|cmd|whoami|ipconfig|nslookup|ping|arp|netstat|tasklist|systeminfo|scp|rsync|ssh|telnet)' "$f" 2>/dev/null || true)

  if [[ -z "$cmd_lines" ]]; then
    check_result_none "Command lines extracted"
    return
  fi

  local cmd_count
  cmd_count=$(printf '%s\\n' "$cmd_lines" | wc -l)
  log_value "Command-line entries" "$cmd_count"

  log_dim "  Sample commands (first 15):"
  printf '%s\\n' "$cmd_lines" | head -15 | while IFS= read -r line; do
    [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
  done

  # Apply juicy group on command lines
  if declare -F juicy_scan >/dev/null 2>&1; then
    # Create a temp file with command lines for juicy to scan
    local cmd_tmp="$work/cmdlines.txt"
    printf '%s\\n' "$cmd_lines" > "$cmd_tmp"
    juicy_scan "$cmd_tmp" "logs"
    rm -f "$cmd_tmp"
  fi
}
# ─── Timeline gap / tampering detection ──────────────────────────────────────
_logs_check_timeline() {
  local f="$1" work="$2" fmt="${3:-unknown}"
  local threshold="${4:-3600}"
  report_check_header "Timeline gap analysis (threshold: ${threshold}s)"
  local total_lines; total_lines=$(wc -l < "$f" 2>/dev/null || echo 0)
  (( total_lines < 10 )) && { check_result_none "Timeline gaps"; return; }
  local epochs="$work/timestamps.tsv"; : > "$epochs"
  case "$fmt" in
    syslog)
      local yr; yr=$(date +%Y)
      grep -oE '^[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null |
        while read -r ts; do date -d "$yr $ts" +%s 2>/dev/null; done >> "$epochs" ;;
    apache)
      grep -oE '\[[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null |
        while read -r ts; do ts="${ts#\[}"; date -d "$ts" +%s 2>/dev/null; done >> "$epochs" ;;
    json|es_json|splunk_json|cloudwatch_json|journald_json)
      if cmd_exists jq; then
        jq -r 'def try_ts($v): if($v|test("^[0-9]{4}-")) then($v|strptime("%Y-%m-%dT%H:%M:%S%z")|mktime//empty) elif($v|test("^[0-9]{10,13}$"))then(if($v|length)==13 then($v|tonumber/1000|floor)else($v|tonumber)end) else empty end; try_ts(.timestamp)//try_ts(."@timestamp")//try_ts(.datetime)//try_ts(.time)//try_ts(."_time")//empty' "$f" 2>/dev/null >> "$epochs"
      else
        grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null |
          while read -r ts; do date -d "$ts" +%s 2>/dev/null; done >> "$epochs"
      fi ;;
    windows_xml)
      grep -oE 'TimeCreated SystemTime="[^"]+"' "$f" 2>/dev/null |
        grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' |
        while read -r ts; do date -d "$ts" +%s 2>/dev/null; done >> "$epochs" ;;
    *)
      grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}' "$f" 2>/dev/null |
        while read -r ts; do date -d "$ts" +%s 2>/dev/null; done >> "$epochs" ;;
  esac
  local ec; ec=$(grep -cE '^[0-9]+$' "$epochs" 2>/dev/null || echo 0)
  log_value "Timestamps extracted" "$ec"
  (( ec < 2 )) && { check_result_none "Timeline gaps"; return; }
  sort -n "$epochs" > "$work/sorted.tsv"
  local gaps="$work/gaps.txt"; : > "$gaps"
  local prev="" count=0 max_gap=0 max_info=""
  while read -r ep; do
    [[ -z "$ep" || ! "$ep" =~ ^[0-9]+$ ]] && continue
    if [[ -n "$prev" ]]; then
      local g=$(( ep - prev ))
      if (( g > threshold )); then
        (( count++ ))
        if (( g > max_gap )); then
          max_gap=$g
          max_info="$(date -d "@$prev" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "?") → $(date -d "@$ep" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "?") (${g}s)"
        fi
        printf '  %s → %s (%ss)\n' "$(date -d "@$prev" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "?")" "$(date -d "@$ep" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "?")" "$g" >> "$gaps"
      fi
    fi
    prev=$ep
  done < "$work/sorted.tsv"
  log_value "Timeline gaps found (>${threshold}s)" "$count"
  (( count == 0 )) && { check_result_none "Timeline gaps"; return; }
  log_dim "  Largest gap: $max_info"
  log_dim "  Up to 10 sample gaps:"
  head -10 "$gaps" | while read -r line; do [[ -n "$line" ]] && log_dim "$line"; done
  finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" "Timeline gaps detected — possible log tampering, truncation, or rotation" "$f" "$count gaps larger than ${threshold}s found in the log timeline. Gaps may indicate log clearing, truncation, rotation without archiving, clock adjustments, or system downtime. In forensic contexts, gaps coinciding with suspected activity are strong anti-forensics indicators." "MEDIUM" --evidence "Total gaps: $count" --evidence "Largest: $max_info" --evidence "$(head -10 "$gaps")" --recommend "Investigate if gaps coincide with suspicious activity periods" --recommend "Check for rotated/archived logs covering gap periods" --recommend "Verify system clock integrity at gap times" --recommend "Cross-reference gaps with other log sources"
}
