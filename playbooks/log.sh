#!/usr/bin/env bash
# MetaPEAS — Text / System Log File Analysis Playbook
# Classify, triage, and correlate plain-text and structured log files.
# Quick mode: format detection, summary stats, failed auth / sudo / suspicious cmd counts.
# Deep mode: per-line timestamp normalization, IP clustering, command extraction, rule evaluation.

source "$ROOT/playbooks/_common.sh"

# ─── Defanged IOC / domain-list recognition ─────────────────────────────────
# OSINT exports and threat-intel feeds often consist almost entirely of
# defanged domains (example[.]com, hxxp). Treat a large list as an IOC feed
# rather than an ordinary system log.
_logs_defanged_ioc_list() {
  local f="$1"
  [[ "${IOC_LIST_SEEN:-}" == "$f" ]] && return 0
  IOC_LIST_SEEN="$f"
  local n
  n=$(grep -ac '\[\.\]' "$f" 2>/dev/null || true)
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  (( n >= 50 )) || return 0
  finding_detailed "POTENTIAL" "RECONNAISSANCE" \
    "Large defanged domain / IOC list" \
    "$f" \
    "The file contains $n defanged domain indicators, consistent with an OSINT export or threat-intelligence IOC feed rather than an ordinary system log." \
    "MEDIUM" \
    --evidence "Defanged domain lines: $n" \
    --evidence "$(grep -a '\[\.\]' "$f" 2>/dev/null | head -3 | tr '\n' ' ')" \
    --recommend "Pivot on the domains against proxy, DNS, and endpoint telemetry" \
    --recommend "Refang indicators before enrichment or blocklisting"
}

playbook_log() {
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
  _logs_defanged_ioc_list "$f"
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

  # ─── Structured JSON variants (specific — must be checked before generic JSON) ──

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

  # JSON array: starts with [ or each line is a JSON object
  if printf '%s' "$first50" | grep -qE '^\s*\[' || printf '%s' "$first50" | grep -qE '^\s*\{'; then
    if printf '%s' "$first50" | jq empty 2>/dev/null; then
      echo "json" > "$work/log_fmt"
      log_value "Format" "JSON"
      log_dim "  Structured JSON log — line-by-line object or array"
      return
    fi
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

  # CSV: header line with comma-separated values (check after structured formats —
  # a JSON object line like {"key", "value"} can match the CSV pattern)
  if printf '%s' "$first50" | grep -qE '^\s*[^,]+,[^,]+'; then
    echo "csv" > "$work/log_fmt"
    log_value "Format" "CSV"
    log_dim "  Comma-separated value log"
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
    *json*|apache|syslog|windows_xml)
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
      obj_count=$(printf '0\n%s' "$(grep -cE '^\s*\{' "$f" 2>/dev/null)" | tail -1 | tr -d '[:space:]')
      [[ -z "$obj_count" || ! "$obj_count" =~ ^[0-9]+$ ]] && obj_count=0
      log_value "JSON objects" "$obj_count"
      ;;
    apache)
      local status_2xx status_4xx status_5xx
      status_2xx=$(grep -cE '" 2[0-9]{2} ' "$f" 2>/dev/null || true); [[ -z "$status_2xx" || ! "$status_2xx" =~ ^[0-9]+$ ]] && status_2xx=0
      status_4xx=$(grep -cE '" 4[0-9]{2} ' "$f" 2>/dev/null || true); [[ -z "$status_4xx" || ! "$status_4xx" =~ ^[0-9]+$ ]] && status_4xx=0
      status_5xx=$(grep -cE '" 5[0-9]{2} ' "$f" 2>/dev/null || true); [[ -z "$status_5xx" || ! "$status_5xx" =~ ^[0-9]+$ ]] && status_5xx=0
      log_value "2xx responses" "$status_2xx"
      log_value "4xx responses" "$status_4xx"
      log_value "5xx responses" "$status_5xx"
      ;;
    syslog)
      local kernel_msgs auth_msgs
      kernel_msgs=$(grep -ciE 'kernel|udev|systemd\[' "$f" 2>/dev/null || true); [[ -z "$kernel_msgs" || ! "$kernel_msgs" =~ ^[0-9]+$ ]] && kernel_msgs=0
      auth_msgs=$(grep -ciE 'sshd|sudo|su|authentication' "$f" 2>/dev/null || true); [[ -z "$auth_msgs" || ! "$auth_msgs" =~ ^[0-9]+$ ]] && auth_msgs=0
      log_value "Kernel/system messages" "$kernel_msgs"
      log_value "Auth-related messages" "$auth_msgs"
      ;;
    windows_xml)
      local event_count
      event_count=$(grep -cE '<Event' "$f" 2>/dev/null || true); [[ -z "$event_count" || ! "$event_count" =~ ^[0-9]+$ ]] && event_count=0
      log_value "Event records" "$event_count"
      ;;
    es_json)
      local ec; ec=$(grep -cE '"@timestamp"' "$f" 2>/dev/null || true); [[ -z "$ec" || ! "$ec" =~ ^[0-9]+$ ]] && ec=0
      log_value "ES documents" "$ec"
      local ei; ei=$(grep -oE '"_index" *: *"[^"]+"' "$f" 2>/dev/null | sort -u | head -5 | sed 's/.*: *"//;s/"$//' | tr '\n' ', ' | sed 's/, *$//')
      [[ -n "$ei" ]] && log_value "Indices (sample)" "$ei"
      ;;
    splunk_json)
      local sc; sc=$(grep -cE '"_raw"' "$f" 2>/dev/null || true); [[ -z "$sc" || ! "$sc" =~ ^[0-9]+$ ]] && sc=0
      log_value "Splunk events" "$sc"
      ;;
    cloudwatch_json)
      local cc; cc=$(grep -cE '"message"' "$f" 2>/dev/null || true); [[ -z "$cc" || ! "$cc" =~ ^[0-9]+$ ]] && cc=0
      log_value "CloudWatch events" "$cc"
      ;;
    journald_json)
      local jc; jc=$(grep -cE '"MESSAGE"' "$f" 2>/dev/null || true); [[ -z "$jc" || ! "$jc" =~ ^[0-9]+$ ]] && jc=0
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
  failed_auth=$(grep -ciE '(Failed password|authentication failure|Authentication failure|Failed logon|Logon failure|failed login|could not resolve|Invalid user| Access denied)' "$f" 2>/dev/null || true)
  [[ -z "$failed_auth" || ! "$failed_auth" =~ ^[0-9]+$ ]] && failed_auth=0

  if (( failed_auth > 0 )); then
    if declare -F RULE_BRUTE_FORCE_SSH >/dev/null 2>&1; then
      local unique_sources=0
      unique_sources=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$f" 2>/dev/null | sort -u | wc -l || true)
      [[ -z "$unique_sources" || ! "$unique_sources" =~ ^[0-9]+$ ]] && unique_sources=0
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
  sudo_count=$(grep -ciE '\bsudo\b' "$f" 2>/dev/null || true)
  [[ -z "$sudo_count" || ! "$sudo_count" =~ ^[0-9]+$ ]] && sudo_count=0
  log_value "Sudo usage indicators" "$sudo_count"

  # Suspicious command patterns
  local suspicious_cmd=0
  suspicious_cmd=$(grep -ciE '(curl.*\||wget.*\||python.*-c|perl.*-e|ruby.*-e|bash.*-c|sh.*-c|nc\s+|ncat\s+|nmap\s+|certutil|bitsadmin|wmic|powershell.*-enc|mshta|cscript|wscript)' "$f" 2>/dev/null || true)
  [[ -z "$suspicious_cmd" || ! "$suspicious_cmd" =~ ^[0-9]+$ ]] && suspicious_cmd=0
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

  # Web access-log attack indicators
  _logs_web_attack_indicators "$f" "$work" "$fmt"
}

# ─── Web access-log attack indicators ───────────────────────────────────────
_logs_web_attack_indicators() {
  local f="$1" work="$2" fmt="${3:-unknown}"

  case "$fmt" in
    apache|es_json|splunk_json|cloudwatch_json|json) ;;
    *) return ;;
  esac

  local web_lines="$work/web_lines"
  : > "$web_lines"

  case "$fmt" in
    apache)
      grep -E '^\s*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\s' "$f" 2>/dev/null > "$web_lines" || true
      ;;
    *)
      grep -E '"message"|"_raw"|"uri"|"request"|"user_agent"' "$f" 2>/dev/null > "$web_lines" || true
      ;;
  esac

  if [[ ! -s "$web_lines" ]]; then
    check_result_none "Web attack indicators"
    return
  fi

  report_check_header "Web attack indicators"

  local total_requests status_404 status_403 status_401 status_5xx
  local status_available=0
  total_requests=$(grep -c . "$web_lines" 2>/dev/null || true)
  [[ -z "$total_requests" || ! "$total_requests" =~ ^[0-9]+$ ]] && total_requests=0
  status_404=0
  status_403=0
  status_401=0
  status_5xx=0

  if [[ "$fmt" == "apache" ]]; then
    status_available=1
    status_404=$(grep -cE '" 404 ' "$web_lines" 2>/dev/null || true)
    status_403=$(grep -cE '" 403 ' "$web_lines" 2>/dev/null || true)
    status_401=$(grep -cE '" 401 ' "$web_lines" 2>/dev/null || true)
    status_5xx=$(grep -cE '" 5[0-9][0-9] ' "$web_lines" 2>/dev/null || true)
  elif grep -qE '"status"[[:space:]]*:' "$web_lines" 2>/dev/null; then
    status_available=1
    status_404=$(grep -cE '"status"[[:space:]]*:[[:space:]]*"?404' "$web_lines" 2>/dev/null || true)
    status_403=$(grep -cE '"status"[[:space:]]*:[[:space:]]*"?403' "$web_lines" 2>/dev/null || true)
    status_401=$(grep -cE '"status"[[:space:]]*:[[:space:]]*"?401' "$web_lines" 2>/dev/null || true)
    status_5xx=$(grep -cE '"status"[[:space:]]*:[[:space:]]*"?5[0-9][0-9]' "$web_lines" 2>/dev/null || true)
  fi

  [[ -z "$status_404" || ! "$status_404" =~ ^[0-9]+$ ]] && status_404=0
  [[ -z "$status_403" || ! "$status_403" =~ ^[0-9]+$ ]] && status_403=0
  [[ -z "$status_401" || ! "$status_401" =~ ^[0-9]+$ ]] && status_401=0
  [[ -z "$status_5xx" || ! "$status_5xx" =~ ^[0-9]+$ ]] && status_5xx=0

  if (( status_available )); then
    log_value "404 responses" "$status_404"
    log_value "403 responses" "$status_403"
    log_value "401 responses" "$status_401"
    log_value "5xx responses" "$status_5xx"
  fi
  log_value "Total web requests" "$total_requests"

  local -A web_patterns=(
    [CMD_INJECTION]=';[[:space:]]*(cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)|[$][(]|`|[|][[:space:]]*(sh|bash)|%3bcat'
    [XSS]='<script|javascript:|on(error|load|click)[[:space:]]*=|%3cscript'
    [SQLI]="'[[:space:]]*(or|and)[[:space:]]+[0-9]+[[:space:]]*=[[:space:]]*[0-9]+|union[[:space:]]+select|sleep[(]|benchmark[(]|sqlmap"
    [TRAVERSAL]='[.][.]/|%2e%2e|%2fetc%2fpasswd'
    [EXPLOIT_PATH]='/\.env|/wp-login[.]php|/wp-admin/|/phpmyadmin|/actuator/|/\.git/|/cgi-bin/'
    [SUSPICIOUS_DOWNLOAD]='\.(sh|exe|bin|jsp|php|asp|aspx|war|dll|msi|ps1)([?"]|[[:space:]]|$)'
    [SCANNER_UA]='(nikto|sqlmap|nmap|masscan|gobuster|dirb|acunetix|nessus|wpscan|hydra)'
  )
  local -A web_counts=()
  local group c sig_groups=0
  for group in CMD_INJECTION XSS SQLI TRAVERSAL EXPLOIT_PATH SUSPICIOUS_DOWNLOAD SCANNER_UA; do
    c=$(grep -ciE "${web_patterns[$group]}" "$web_lines" 2>/dev/null || true)
    [[ -z "$c" || ! "$c" =~ ^[0-9]+$ ]] && c=0
    web_counts[$group]=$c
    if (( c > 0 )); then
      sig_groups=$((sig_groups + 1))
    fi
  done

  local unique_ips=0
  unique_ips=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$web_lines" 2>/dev/null | sort -u | wc -l || true)
  [[ -z "$unique_ips" || ! "$unique_ips" =~ ^[0-9]+$ ]] && unique_ips=0

  local status_fired=0
  if declare -F RULE_WEB_STATUS_SPIKE >/dev/null 2>&1; then
    if RULE_WEB_STATUS_SPIKE "$total_requests" "$status_404" "$status_5xx" "$unique_ips"; then
      status_fired=1
    fi
  fi

  if (( sig_groups == 0 && status_fired == 0 )); then
    check_result_none "Web attack indicators"
    return
  fi

  local -a ev=()
  local samples ips

  if (( status_fired )); then
    ips=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$web_lines" 2>/dev/null | sort | uniq -c | sort -rn | head -5 | awk '{print $2}' | tr '\n' ' ' | sed 's/ *$//')
    ev=()
    ev+=(--evidence "Status spike: 404=$status_404 5xx=$status_5xx of $total_requests requests")
    [[ -n "$ips" ]] && ev+=(--evidence "Top source IPs: $ips")
    if [[ "$MODE" == "deep" ]]; then
      while IFS= read -r samples; do
        [[ -z "$samples" ]] && continue
        ev+=(--evidence "Sample: $(printf '%s' "$samples" | cut -c1-200)")
      done < <(head -5 "$web_lines")
    fi
    finding_detailed \
      "${RULE_WEB_STATUS_SPIKE_SEVERITY:-POTENTIAL}" \
      "$CATEGORY_INITIAL_ACCESS" \
      "Abnormal web error-status volume" \
      "$f" \
      "$status_404 404 responses and $status_5xx 5xx responses out of $total_requests web requests — a volume consistent with scanning, forced browsing, or application probing." \
      "${RULE_WEB_STATUS_SPIKE_CONFIDENCE:-MEDIUM}" \
      "${ev[@]}" \
      --recommend "Identify the source IP and requested paths" \
      --recommend "Correlate with scanner and injection indicators" \
      --recommend "Check for successful requests from the same source" \
      --recommend "Review upstream application logs for the same period"
  fi

  local group_lines hit_ips title assessment
  for group in CMD_INJECTION XSS SQLI SUSPICIOUS_DOWNLOAD; do
    c=${web_counts[$group]}
    if (( c == 0 )); then
      continue
    fi
    if ! declare -F RULE_WEB_INJECTION_SIGNATURE >/dev/null 2>&1; then
      continue
    fi
    RULE_WEB_INJECTION_SIGNATURE "$c" || continue

    group_lines=$(grep -iE "${web_patterns[$group]}" "$web_lines" 2>/dev/null || true)
    hit_ips=$(printf '%s\n' "$group_lines" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' 2>/dev/null | sort | uniq -c | sort -rn | head -5 | awk '{print $2}' | tr '\n' ' ' | sed 's/ *$//')
    ev=()
    ev+=(--evidence "Signature group: $group")
    ev+=(--evidence "Hits: $c")
    [[ -n "$hit_ips" ]] && ev+=(--evidence "Top source IPs: $hit_ips")
    if [[ "$MODE" == "deep" ]]; then
      while IFS= read -r samples; do
        [[ -z "$samples" ]] && continue
        ev+=(--evidence "Sample: $(printf '%s' "$samples" | cut -c1-200)")
      done < <(printf '%s\n' "$group_lines" | head -5)
    fi

    case "$group" in
      CMD_INJECTION)
        title="Potential command injection pattern in web requests"
        assessment="$c web request(s) contain shell command injection patterns — a potential indicator, not proof of execution."
        ;;
      XSS)
        title="Potential XSS pattern in web requests"
        assessment="$c web request(s) contain cross-site scripting patterns — a potential indicator, not proof of exploitation."
        ;;
      SQLI)
        title="Potential SQL injection pattern in web requests"
        assessment="$c web request(s) contain SQL injection patterns — a potential indicator, not proof of exploitation."
        ;;
      SUSPICIOUS_DOWNLOAD)
        title="Suspicious executable/script fetched over HTTP"
        assessment="$c web request(s) reference executable or script file extensions — potential malware staging or dropper retrieval."
        ;;
    esac

    if [[ "$group" == "SUSPICIOUS_DOWNLOAD" ]]; then
      finding_detailed \
        "${RULE_WEB_INJECTION_SIGNATURE_SEVERITY:-HIGH}" \
        "$CATEGORY_EXECUTION" \
        "$title" \
        "$f" \
        "$assessment" \
        "${RULE_WEB_INJECTION_SIGNATURE_CONFIDENCE:-HIGH}" \
        "${ev[@]}" \
        --recommend "Hash and inspect any downloaded artifact" \
        --recommend "Check the endpoint process tree for execution of the fetched file" \
        --recommend "Review the web server and application logs for the same request" \
        --recommend "Identify the source IP"
    else
      finding_detailed \
        "${RULE_WEB_INJECTION_SIGNATURE_SEVERITY:-HIGH}" \
        "$CATEGORY_EXECUTION" \
        "$title" \
        "$f" \
        "$assessment" \
        "${RULE_WEB_INJECTION_SIGNATURE_CONFIDENCE:-HIGH}" \
        "${ev[@]}" \
        --recommend "Review the full request and response" \
        --recommend "Validate against WAF logs" \
        --recommend "Check upstream application logs for successful execution" \
        --recommend "Identify the source IP"
    fi
  done

  for group in TRAVERSAL EXPLOIT_PATH; do
    c=${web_counts[$group]}
    if (( c == 0 )); then
      continue
    fi
    if ! declare -F RULE_WEB_EXPLOIT_PATH >/dev/null 2>&1; then
      continue
    fi
    RULE_WEB_EXPLOIT_PATH "$c" || continue

    group_lines=$(grep -iE "${web_patterns[$group]}" "$web_lines" 2>/dev/null || true)
    hit_ips=$(printf '%s\n' "$group_lines" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' 2>/dev/null | sort | uniq -c | sort -rn | head -5 | awk '{print $2}' | tr '\n' ' ' | sed 's/ *$//')
    ev=()
    ev+=(--evidence "Signature group: $group")
    ev+=(--evidence "Hits: $c")
    [[ -n "$hit_ips" ]] && ev+=(--evidence "Top source IPs: $hit_ips")
    if [[ "$MODE" == "deep" ]]; then
      while IFS= read -r samples; do
        [[ -z "$samples" ]] && continue
        ev+=(--evidence "Sample: $(printf '%s' "$samples" | cut -c1-200)")
      done < <(printf '%s\n' "$group_lines" | head -5)
    fi

    case "$group" in
      TRAVERSAL)
        title="Potential path traversal pattern in web requests"
        assessment="$c web request(s) contain directory traversal sequences — a potential indicator, not proof of file disclosure."
        ;;
      EXPLOIT_PATH)
        title="Request for known exploit path"
        assessment="$c web request(s) reference well-known exploit or sensitive paths — a potential indicator of attempted initial access."
        ;;
    esac

    finding_detailed \
      "${RULE_WEB_EXPLOIT_PATH_SEVERITY:-HIGH}" \
      "$CATEGORY_INITIAL_ACCESS" \
      "$title" \
      "$f" \
      "$assessment" \
      "${RULE_WEB_EXPLOIT_PATH_CONFIDENCE:-HIGH}" \
      "${ev[@]}" \
      --recommend "Verify whether the requested path exists or is exposed" \
      --recommend "Check the response status and body for the request" \
      --recommend "Review file changes on the host" \
      --recommend "Identify the source IP"
  done

  c=${web_counts[SCANNER_UA]}
  if (( c > 0 )) && declare -F RULE_WEB_SCAN_PATTERN >/dev/null 2>&1; then
    if RULE_WEB_SCAN_PATTERN "$c" "$sig_groups"; then
      group_lines=$(grep -iE "${web_patterns[SCANNER_UA]}" "$web_lines" 2>/dev/null || true)
      hit_ips=$(printf '%s\n' "$group_lines" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' 2>/dev/null | sort | uniq -c | sort -rn | head -5 | awk '{print $2}' | tr '\n' ' ' | sed 's/ *$//')
      ev=()
      ev+=(--evidence "Signature group: SCANNER_UA")
      ev+=(--evidence "Hits: $c")
      [[ -n "$hit_ips" ]] && ev+=(--evidence "Top source IPs: $hit_ips")
      if [[ "$MODE" == "deep" ]]; then
        while IFS= read -r samples; do
          [[ -z "$samples" ]] && continue
          ev+=(--evidence "Sample: $(printf '%s' "$samples" | cut -c1-200)")
        done < <(printf '%s\n' "$group_lines" | head -5)
      fi
      finding_detailed \
        "${RULE_WEB_SCAN_PATTERN_SEVERITY:-POTENTIAL}" \
        "$CATEGORY_RECONNAISSANCE" \
        "Web vulnerability scanner or probe user-agent" \
        "$f" \
        "$c web request(s) used a user-agent associated with vulnerability scanners or probing tools." \
        "${RULE_WEB_SCAN_PATTERN_CONFIDENCE:-MEDIUM}" \
        "${ev[@]}" \
        --recommend "Identify the source IP" \
        --recommend "Check for follow-on exploitation attempts" \
        --recommend "Consider rate-limiting the source"
    fi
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

  # ─── Web access-log attack indicators ─────────────────────────────────────
  _logs_web_attack_indicators "$f" "$work" "$fmt"

  # ─── Command extraction ────────────────────────────────────────────────────
  _logs_deep_cmdline "$f" "$work" "$fmt"

  # ─── Feed juicy scan on the log text ──────────────────────────────────────
  if declare -F juicy_scan >/dev/null 2>&1; then
    juicy_scan "$f" "logs"
  fi

  # ─── Timeline gap / tampering detection ────────────────────────────────────
  _logs_check_timeline "$f" "$work" "$fmt"

  # ─── Serious detection engine (encoded/obfuscated/fragmented content) ─────
  if declare -F sde_analyze >/dev/null 2>&1; then
    sde_analyze "$f" "logs"
  fi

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
    unique_sources=$(printf '%s\\n' "$fail_ips" | grep -c . 2>/dev/null || true)
    [[ -z "$unique_sources" || ! "$unique_sources" =~ ^[0-9]+$ ]] && unique_sources=0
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
          "$CATEGORY_PRIVILEGE_ESCAL" \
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

  # ─── Write module context for rule engine ──────────────────────────────
  _logs_write_context "$f" "$work" "$fmt"

  # ─── Timeline gap / tampering detection ────────────────────────────────
  _logs_check_timeline "$f" "$work" "$fmt"

  # ─── Windows Event XML structured parsing ──────────────────────────────
  _logs_parse_windows_xml "$f" "$work" "$fmt"

  # ─── Juicy scan (universal scan already fires via _playbook_dispatch;
  #     this is the module-specific command-line deep scan) ───────────────
  _logs_juicy "$f" "$work" "$fmt"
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
  local ec; ec=$(grep -cE '^[0-9]+$' "$epochs" 2>/dev/null || true)
 [[ -z "$ec" || ! "$ec" =~ ^[0-9]+$ ]] && ec=0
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

# ─── Write module context file for rule engine ───────────────────────────────
# Format: KEY<TAB>VALUE — the rule engine reads this and applies module-scoped rules.
_logs_write_context() {
  local f="$1" work="${2:-$TMPROOT/logs-$RANDOM}" fmt="${3:-unknown}"
  local ctx="$TMPROOT/correlation/context_log.tsv"
  local total_lines auth_fail sudo_count curl_count cmd_count sensitive_count ip_count
  total_lines=$(wc -l < "$f" 2>/dev/null || echo 0)
  : > "$ctx"
  printf 'file\t%s\n' "$f" >> "$ctx"
  printf 'format\t%s\n' "$fmt" >> "$ctx"
  printf 'total_lines\t%s\n' "$total_lines" >> "$ctx"
  auth_fail=$(grep -ciE '(failed password|authentication failure|login failure|invalid password|access denied)' "$f" 2>/dev/null || true)
  [[ -z "$auth_fail" || ! "$auth_fail" =~ ^[0-9]+$ ]] && auth_fail=0
  printf 'auth_failures\t%s\n' "$auth_fail" >> "$ctx"
  sudo_count=$(grep -ciE '(sudo.*:.*session opened|sudo.*USER=root|sudo.*COMMAND=)' "$f" 2>/dev/null || true)
  [[ -z "$sudo_count" || ! "$sudo_count" =~ ^[0-9]+$ ]] && sudo_count=0
  printf 'sudo_events\t%s\n' "$sudo_count" >> "$ctx"
  curl_count=$(grep -ciE '(curl|wget).*\.(exe|bin|sh|py|pl|rb|php|jsp|asp|war)|(curl|wget).*[>|].*(bash|sh|sudo|python|perl|ruby|nc)' "$f" 2>/dev/null || true)
  [[ -z "$curl_count" || ! "$curl_count" =~ ^[0-9]+$ ]] && curl_count=0
  printf 'suspicious_curl_wget\t%s\n' "$curl_count" >> "$ctx"
  sensitive_count=$(grep -ciE '(/etc/shadow|/etc/passwd|/etc/sudoers|/proc/self/environ|/proc/self/cmdline|SAM|SECURITY|SYSTEM|NTDS\.dit|\.env|\.aws/credentials|wp-config\.php|web\.config|id_rsa|id_ed25519|pg_hba\.conf)' "$f" 2>/dev/null || true)
  [[ -z "$sensitive_count" || ! "$sensitive_count" =~ ^[0-9]+$ ]] && sensitive_count=0
  printf 'sensitive_file_accesses\t%s\n' "$sensitive_count" >> "$ctx"
  ip_count=$(grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$f" 2>/dev/null | sort -u | wc -l || true)
  [[ -z "$ip_count" || ! "$ip_count" =~ ^[0-9]+$ ]] && ip_count=0
  printf 'unique_ips\t%s\n' "$ip_count" >> "$ctx"
}

# ─── Module-specific juicy scan (deep mode) ──────────────────────────────────
# Runs the juicy engine against the artifact filtered to the logs module's extra
# groups: log_cmdline, log_ip_cluster, log_sensitive_path. Avoids re-scanning the
# whole artifact when juicy_scan already ran via _playbook_dispatch (universal).
_logs_juicy() {
  local f="$1" work="${2:-$TMPROOT/logs-$RANDOM}" fmt="${3:-unknown}"
  if ! declare -F juicy_scan >/dev/null 2>&1; then
    return
  fi
  # Selectively invoke juicy on the log file with the logs module extras.
  # juicy_scan internally picks groups from JUICY_MODULE_EXTRA[$type]; for "log"
  # it resolves to log_cmdline + log_ip_cluster + log_sensitive_path.
  juicy_scan "$f" "log"
}

# ─── Windows Event XML structured parsing ─────────────────────────────────────
# Parses exported Windows Event Log XML and surfaces Event IDs, command lines,
# user names, source IPs, and log-clearing indicators for triage.
_logs_parse_windows_xml() {
  local f="$1" work="$2" fmt="${3:-unknown}"
  [[ "$fmt" != "windows_xml" ]] && return
  report_check_header "Windows Event XML structured parsing"

  local event_count=0
  local ids_4625=0 ids_4688=0 ids_4720=0 ids_other=0
  local cmd_lines="" user_names="" source_ips=""

  # Count total events
  event_count=$(grep -cE '<Event[ >]' "$f" 2>/dev/null || true)
  [[ -z "$event_count" || ! "$event_count" =~ ^[0-9]+$ ]] && event_count=0
  log_value "Total Event records" "$event_count"
  (( event_count == 0 )) && { check_result_none "Windows Event XML parsing"; return; }

  # Extract and classify Event IDs
  local event_ids
  event_ids=$(grep -oE '<EventID>[0-9]+</EventID>' "$f" 2>/dev/null | grep -oE '[0-9]+' || true)
  if [[ -n "$event_ids" ]]; then
    ids_4625=$(printf '%s\\n' "$event_ids" | grep -c '^4625$' 2>/dev/null || echo 0)
    ids_4688=$(printf '%s\\n' "$event_ids" | grep -c '^4688$' 2>/dev/null || echo 0)
    ids_4720=$(printf '%s\\n' "$event_ids" | grep -c '^4720$' 2>/dev/null || echo 0)
    ids_other=$(printf '%s\\n' "$event_ids" | grep -cvE '^(4625|4688|4720)$' 2>/dev/null || echo 0)
    [[ -z "$ids_4625" || ! "$ids_4625" =~ ^[0-9]+$ ]] && ids_4625=0
    [[ -z "$ids_4688" || ! "$ids_4688" =~ ^[0-9]+$ ]] && ids_4688=0
    [[ -z "$ids_4720" || ! "$ids_4720" =~ ^[0-9]+$ ]] && ids_4720=0
    [[ -z "$ids_other" || ! "$ids_other" =~ ^[0-9]+$ ]] && ids_other=0
  fi

  log_value "Event ID 4625 (logon failure)" "$ids_4625"
  log_value "Event ID 4688 (process creation)" "$ids_4688"
  log_value "Event ID 4720 (account created)" "$ids_4720"
  log_value "Other Event IDs" "$ids_other"

  # Extract command lines from 4688 events
  cmd_lines=$(grep -oE '<Data Name=.CommandLine.>[^<]+' "$f" 2>/dev/null | sed 's/<Data Name=.CommandLine.>//' || true)
  if [[ -n "$cmd_lines" ]]; then
    local cmd_count
    cmd_count=$(printf '%s\\n' "$cmd_lines" | wc -l)
    log_value "Process command lines extracted" "$cmd_count"
    log_dim "  Sample command lines (first 10):"
    printf '%s\\n' "$cmd_lines" | head -10 | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(printf '%s' "$line" | cut -c1-150)"
    done

    local suspicious_cmd=0
    suspicious_cmd=$(printf '%s\\n' "$cmd_lines" | grep -ciE '(powershell|pwsh|cmd|wmic|certutil|bitsadmin|mshta|cscript|wscript|reg|net|whoami|ipconfig|nslookup|ping|tracert|arp|netstat|tasklist|systeminfo)' 2>/dev/null || true)
    [[ -z "$suspicious_cmd" || ! "$suspicious_cmd" =~ ^[0-9]+$ ]] && suspicious_cmd=0
    if (( suspicious_cmd > 0 )); then
      log_dim "  Suspicious command indicators: $suspicious_cmd"
      finding_detailed \
        "HIGH" \
        "$CATEGORY_EXECUTION" \
        "Suspicious process creation commands in Windows Event Log" \
        "$f" \
        "$suspicious_cmd process creation events contain command lines associated with reconnaissance, living-off-the-land binaries, or encoded command execution." \
        "HIGH" \
        --evidence "Suspicious command lines: $suspicious_cmd" \
        --evidence "$(printf '%s\\n' "$cmd_lines" | grep -iE '(powershell|pwsh|cmd|wmic|certutil|bitsadmin|mshta|cscript|wscript|reg|net|whoami|ipconfig|nslookup|ping|tracert|arp|netstat|tasklist|systeminfo)' | head -5)" \
        --recommend "Extract full command lines for all 4688 events" \
        --recommend "Cross-reference with process creation timestamps and parent processes" \
        --recommend "Check for corresponding network connections or file modifications" \
        --recommend "Correlate with 4624/4625 logon events from the same source"
    fi
  else
    check_result_none "Process command lines"
  fi

  # Extract user names
  user_names=$(grep -oE '<Data Name=.TargetUserName.>[^<]+|<Data Name=.SubjectUserName.>[^<]+|<Data Name=.NewTargetUserName.>[^<]+' "$f" 2>/dev/null | sed 's/<Data Name=.TargetUserName.>//;s/<Data Name=.SubjectUserName.>//;s/<Data Name=.NewTargetUserName.>//' | sort -u || true)
  if [[ -n "$user_names" ]]; then
    local user_count
    user_count=$(printf '%s\\n' "$user_names" | wc -l)
    log_value "Unique user names extracted" "$user_count"
    log_dim "  User names (sample):"
    printf '%s\\n' "$user_names" | head -10 | while IFS= read -r user; do
      [[ -n "$user" ]] && log_dim "    $user"
    done
  else
    check_result_none "User names"
  fi

  # Extract source IPs
  source_ips=$(grep -oE '<Data Name=.IpAddress.>[^<]+' "$f" 2>/dev/null | grep -oE '\\b([0-9]{1,3}\\.){3}[0-9]{1,3}\\b' | sort -u || true)
  if [[ -n "$source_ips" ]]; then
    local ip_count
    ip_count=$(printf '%s\\n' "$source_ips" | wc -l)
    log_value "Unique source IPs" "$ip_count"
    log_dim "  Source IPs (sample):"
    printf '%s\\n' "$source_ips" | head -10 | while IFS= read -r ip; do
      [[ -n "$ip" ]] && log_dim "    $ip"
    done
  else
    check_result_none "Source IPs"
  fi

  # Anti-forensics: Event 1102 log clearing
  local log_cleared=0
  log_cleared=$(grep -cE '<EventID>1102</EventID>' "$f" 2>/dev/null || echo 0)
  [[ -z "$log_cleared" || ! "$log_cleared" =~ ^[0-9]+$ ]] && log_cleared=0
  if (( log_cleared > 0 )); then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Windows Event Log cleared detected" \
      "$f" \
      "$log_cleared Event 1102 (Log Clear) records found — the Security event log was cleared, a strong anti-forensics indicator." \
      "HIGH" \
      --evidence "Log clearing events: $log_cleared" \
      --evidence "Event ID 1102 detected" \
      --recommend "Determine who cleared the log and when" \
      --recommend "Check for event log clearance policies or scheduled tasks" \
      --recommend "Correlate with other anti-forensics activity" \
      --recommend "Preserve any remaining log artifacts immediately"
  fi
}
