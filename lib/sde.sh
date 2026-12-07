#!/usr/bin/env bash
# MetaPEAS — Serious Detection Engine
# Multi-layer detection for encoded, obfuscated, and fragmented content
# across log files and other artifacts. Catches what single-pass pattern
# matching misses: nested encoding, split payloads, behavioral anomalies.

source "$ROOT/lib/common.sh"
source "$ROOT/lib/juicy.sh"
source "$ROOT/lib/ttp.sh"

SDE_WORK=""
SDE_MATCHES=0

# Tunables
SDE_WINDOW_SIZE=5          # scatter window (lines)
SDE_MAX_DECODE_DEPTH=6     # max decode chain depth
SDE_ENTROPY_THRESHOLD=5.5  # entropy threshold for suspicious strings
SDE_MIN_FRAGMENT_LEN=8     # minimum fragment length to consider

sde_init() {
  SDE_WORK="${TMPROOT}/sde"
  mkdir -p "$SDE_WORK" 2>/dev/null
  ttp_init
}

# ─── Behavioral sequence detection (log files) ───────────────────────────────
sde_behavioral_detect() {
  local f="$1" module="$2" cache="$3"

  # Detect attack behavioral sequences in log files:
  # 1. Brute force → successful login → suspicious command
  # 2. Reconnaissance (scanning) → exploitation → data access
  # 3. Credential dumping → lateral movement → exfiltration
  # 4. Defense evasion (log clearing) → suspicious activity

  local sequences=()

  # Pattern 1: Auth failures followed by success
  local fail_count succ_after_fail
  fail_count=$(grep -ciE '(Failed password|authentication failure|Failed logon|Logon failure|failed login|Access denied|Invalid user)' "$f" 2>/dev/null || echo 0)
  succ_after_fail=$(grep -ciE '(Accepted|successful logon|login successful|authentication successful|session opened)' "$f" 2>/dev/null || echo 0)
  fail_count=${fail_count//[^0-9]/0}
  succ_after_fail=${succ_after_fail//[^0-9]/0}

  (( fail_count >= 3 && succ_after_fail >= 1 )) && {
    sequences+=("Auth brute-force → successful login (${fail_count} failures, ${succ_after_fail} successes)")
  }

  # Pattern 2: Sudo usage anomalies
  local sudo_count
  sudo_count=$(grep -ciE '(sudo|SU-amin)' "$f" 2>/dev/null || echo 0)
  sudo_count=${sudo_count//[^0-9]/0}
  (( sudo_count >= 5 )) && {
    sequences+=("Elevated sudo usage ($sudo_count sudo commands)")
  }

  # Pattern 3: Suspicious command execution
  local suspicious_cmds
  suspicious_cmds=$(grep -ciE '(curl|wget|nc|netcat|ncat|bash -i|python.*socket|perl.*socket|ruby.*socket|/dev/tcp|reverse.*shell|backdoor|webshell)' "$f" 2>/dev/null || echo 0)
  suspicious_cmds=${suspicious_cmds//[^0-9]/0}
  (( suspicious_cmds >= 1 )) && {
    sequences+=("Suspicious command execution ($suspicious_cmds occurrences)")
  }

  # Pattern 4: File access to sensitive locations
  local sensitive_access
  sensitive_access=$(grep -ciE '/(etc/shadow|etc/passwd|etc/sudoers|home/[^/]+/.ssh/id_|/root/.ssh|windows/system32|boot\.ini|SAM|SECURITY|LSASS|registry|config\.php|wp-config\.php|\.env|\.aws|credentials|id_rsa|id_dsa|pkcs12|p12|jnks|keystore)' "$f" 2>/dev/null || echo 0)
  sensitive_access=${sensitive_access//[^0-9]/0}
  (( sensitive_access >= 1 )) && {
    sequences+=("Sensitive file access ($sensitive_access occurrences)")
  }

  # Pattern 5: Network connections to suspicious destinations
  local external_conns
  external_conns=$(grep -cE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$f" 2>/dev/null || echo 0)
  external_conns=${external_conns//[^0-9]/0}
  (( external_conns >= 10 )) && {
    sequences+=("Multiple network connections ($external_conns IP references)")
  }

  # Pattern 6: Service manipulation
  local service_tamper
  service_tamper=$(grep -ciE '(systemctl stop|systemctl disable|service.*stop|service.*disable|chkconfig.*off|update-rc|init.d.*stop|iptables.*-D|firewall.*disable|auditctl.*-D|ausearch.*delete|logrotate.*remove|rm.*log|>/dev/null|2>&1)' "$f" 2>/dev/null || echo 0)
  service_tamper=${service_tamper//[^0-9]/0}
  (( service_tamper >= 1 )) && {
    sequences+=("Service/defense manipulation ($service_tamper occurrences)")
  }

  # Pattern 7: Log modification/clearing
  local log_tamper
  log_tamper=$(grep -ciE '(>/var/log/.*|truncate.*log|clear.*log|del.*log|rm.*log|logrotate.*remove|empty.*log|>.*auth.log|>.*syslog|>.*messages|>.*secure)' "$f" 2>/dev/null || echo 0)
  log_tamper=${log_tamper//[^0-9]/0}
  (( log_tamper >= 1 )) && {
    sequences+=("Log tampering/clearing ($log_tamper occurrences)")
  }

  if (( ${#sequences[@]} >= 2 )); then
    SDE_MATCHES=$((SDE_MATCHES + 1))
    local seq_text=""
    local i
    for (( i = 0; i < ${#sequences[@]}; i++ )); do
      seq_text="${seq_text}  ${sequences[$i]}\n"
    done

    finding_detailed \
      "HIGH" "$CATEGORY_EXECUTION" \
      "Multi-stage behavioral attack pattern detected in logs" \
      "$f" \
      "Analysis of $f revealed ${#sequences[@]} distinct behavioral indicators that together form a suspicious attack pattern. Individual indicators may be benign, but their co-occurrence raises the likelihood of malicious activity." \
      "HIGH" \
      --evidence "Behavioral indicators detected:" \
      --evidence "$seq_text" \
      --recommend "Investigate each behavioral indicator in context" \
      --recommend "Correlate with timestamps to establish attack timeline" \
      --recommend "Check if the sequence matches known attack patterns (MITRE ATT&CK)" \
      --recommend "Look for lateral movement, persistence, or exfiltration following initial access"
    local _seq _ttp
    for _seq in "${sequences[@]}"; do
      case "$_seq" in
        *"Auth brute-force"*)        _ttp="T1110" ;;
        *"Elevated sudo"*)           _ttp="T1078" ;;
        *"Suspicious command exec"*) _ttp="T1059.004" ;;
        *"Sensitive file access"*)   _ttp="T1552.001" ;;
        *"Multiple network conn"*)   _ttp="T1046" ;;
        *"Service/defense manip"*)   _ttp="T1562" ;;
        *"Log tampering"*)           _ttp="T1070.001" ;;
      esac
      [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null
    done
  elif (( ${#sequences[@]} == 1 )); then
    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "MEDIUM" "$CATEGORY_EXECUTION" \
      "Suspicious behavioral indicator in logs" \
      "$f" \
      "One notable behavioral indicator was detected: ${sequences[0]}. This may be benign in isolation but warrants review in the context of other findings." \
      "MEDIUM" \
      --evidence "Indicator: ${sequences[0]}" \
      --recommend "Review in context of other findings" \
      --recommend "Check timestamps and user context for the activity"
    local _seq _ttp
    _seq="${sequences[0]}"
    case "$_seq" in
      *"Auth brute-force"*)        _ttp="T1110" ;;
      *"Elevated sudo"*)           _ttp="T1078" ;;
      *"Suspicious command exec"*) _ttp="T1059.004" ;;
      *"Sensitive file access"*)   _ttp="T1552.001" ;;
      *"Multiple network conn"*)   _ttp="T1046" ;;
      *"Service/defense manip"*)   _ttp="T1562" ;;
      *"Log tampering"*)           _ttp="T1070.001" ;;
    esac
    [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null
  fi
}

# ─── Main entry point ────────────────────────────────────────────────────────
# sde_analyze <file> <module>: runs all serious detection passes on a file.
# Emits findings via finding_detailed when sensitive material is detected.
sde_analyze() {
  local f="$1" module="${2:-generic}"
  local cache

  (( SDE_SCAN )) || return 0
  [[ -f "$f" ]] || return 0

  cache=$(_juicy_cache "$f") || return 0

  # 1. Scatter detection (already in juicy, but SDE adds deeper analysis)
  sde_scatter_analysis "$f" "$module" "$cache"

  # 2. Decode-then-scan: extract suspicious strings, decode, re-scan
  sde_decode_scan "$f" "$module" "$cache"

  # 3. Encoded command detection in log lines
  sde_encoded_cmd_detect "$f" "$module" "$cache"

  # 4. Entropy-based suspicious string detection
  sde_entropy_scan "$f" "$module" "$cache"

  # 5. Fragment reassembly across multiple patterns
  sde_fragment_reassemble "$f" "$module" "$cache"

  # 6. Behavioral sequence detection (for log files)
  if [[ "$module" == "logs" || "$module" == "log" ]]; then
    sde_behavioral_detect "$f" "$module" "$cache"
  fi

  (( SDE_MATCHES > 0 )) && {
    finding_detailed \
      "HIGH" \
      "$CATEGORY_CREDENTIAL_ACCESS" \
      "Serious detection: sensitive material identified" \
      "$f" \
      "$SDE_MATCHES serious detection pass(es) flagged sensitive content that single-pass pattern matching would likely miss. This includes encoded/obfuscated material, fragmented payloads, and behavioral anomalies." \
      "HIGH" \
      --evidence "Serious detection passes triggering: $SDE_MATCHES" \
      --recommend "Manually review all flagged content" \
      --recommend "Decode and deobfuscate all flagged strings before dismissing" \
      --recommend "Correlate with other findings in the artifact and across artifacts"
  }
}

# ─── Scatter analysis with deeper context ────────────────────────────────────
sde_scatter_analysis() {
  local f="$1" module="$2" cache="$3"
  local window="${SDE_WINDOW_SIZE:-5}"
  local hits_found=0
  local hits=()

  # Use juicy's scatter detection but capture hits for deeper analysis
  if declare -F _juicy_scatter_detect >/dev/null 2>&1; then
    # Scatter detection runs within juicy_scan; we augment by checking
    # the specific patterns that scatter is good at: flags with gaps,
    # credentials split across lines, base64 chunks
    :
  fi

  # Custom scatter: look for flag/secret patterns that span lines
  local lines=()
  local n=0
  while IFS= read -r line; do
    lines+=("$line")
    n=$((n + 1))
  done < "$f"

  # Slide window looking for fragmented patterns
  local frag_flag frag_cred frag_b64
  frag_flag=$(sde_scatter_find_flag "$f" "$window")
  frag_cred=$(sde_scatter_find_credential "$f" "$window")
  frag_b64=$(sde_scatter_find_b64_chunks "$f" "$window")

  if [[ -n "$frag_flag" ]]; then
    hits_found=$((hits_found + 1))
    hits+=("Fragmented flag pattern detected across log lines")
    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "HIGH" "$CATEGORY_COLLECTION" \
      "Fragmented flag/secret pattern in logs" \
      "$f" \
      "A flag or secret pattern split across multiple log lines was detected. The content spans at least $window consecutive lines and reconstructs to a pattern matching flag/secret formats." \
      "HIGH" \
      --evidence "Reconstructed content: $frag_flag" \
      --evidence "Window size: $window lines" \
      --recommend "Reconstruct the full scattered content" \
      --recommend "Check adjacent log entries for context" \
      --recommend "Determine if the flag/secret is legitimate (CTF) or malicious (credential leak)"
  fi

  if [[ -n "$frag_cred" ]]; then
    hits_found=$((hits_found + 1))
    hits+=("Fragmented credential pattern detected")
    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
      "Fragmented credential across log lines" \
      "$f" \
      "Credential material (password, API key, token) split across multiple log lines was detected and reconstructed." \
      "HIGH" \
      --evidence "Reconstructed credential fragment: $frag_cred" \
      --recommend "Extract and rotate the exposed credential" \
      --recommend "Check for successful authentication using this credential"
  fi

  if [[ -n "$frag_b64" ]]; then
    hits_found=$((hits_found + 1))
    hits+=("Fragmented base64 payload detected")
    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "HIGH" "$CATEGORY_COLLECTION" \
      "Fragmented base64 payload across log lines" \
      "$f" \
      "Base64-encoded content split across multiple log lines was detected. When reassembled and decoded, this may contain hidden data, commands, or exfiltrated content." \
      "HIGH" \
      --evidence "Base64 fragment (reconstructed): $frag_b64" \
      --recommend "Decode the base64 payload" \
      --recommend "Analyze the decoded content for commands, data, or C2 activity"
  fi
}

# ─── Scatter: find flag patterns split across lines ──────────────────────────
sde_scatter_find_flag() {
  local f="$1" window="$2"
  local lines=()
  local n=0
  while IFS= read -r line; do
    lines+=("$line")
    n=$((n + 1))
  done < "$f"

  # Look for flag opening without closing, or closing without opening
  local open_line="" open_pos="" close_line="" close_pos=""
  local i
  for (( i = 0; i < n; i++ )); do
    if [[ "${lines[$i]}" =~ (flag|ctf|FLAG|CTF|h4g)[[:space:]]*\{ ]]; then
      open_line="${lines[$i]}"
      open_pos=$i
    fi
    if [[ "${lines[$i]}" =~ \} ]]; then
      # Check if this line has a closing brace that might belong to a flag
      if [[ -n "$open_line" && $i -gt $open_pos && $(( i - open_pos )) -le $window ]]; then
        close_line="${lines[$i]}"
        close_pos=$i
        # Reconstruct
        local reconstructed=""
        local j
        for (( j = open_pos; j <= close_pos; j++ )); do
          reconstructed="${reconstructed}${lines[$j]}"
        done
        # Clean up and check
        reconstructed=$(echo "$reconstructed" | tr -d '\n' | sed 's/[[:space:]]*//g')
        if [[ "$reconstructed" =~ (flag|ctf|FLAG|CTF|h4g)[\{].*\} ]]; then
          echo "$reconstructed"
          return 0
        fi
      fi
    fi
  done

  # Also check: opening brace on one line, content on next, closing on third
  for (( i = 0; i < n - 2 && i + window <= n; i++ )); do
    local window_content=""
    local has_open=0 has_close=0
    local j
    for (( j = i; j < i + window && j < n; j++ )); do
      window_content="${window_content}${lines[$j]}"
      [[ "${lines[$j]}" =~ [\(\{] ]] && has_open=1
      [[ "${lines[$j]}" =~ [\)\}] ]] && has_close=1
    done
    if (( has_open && has_close )); then
      local cleaned
      cleaned=$(echo "$window_content" | tr -d '\n' | tr -s '[:space:]' ' ' | sed 's/[[:space:]]*$//')
      if [[ "$cleaned" =~ (flag|ctf|FLAG|CTF|h4g)[\{].*\} ]]; then
        echo "$cleaned"
        return 0
      fi
    fi
  done

  return 1
}

# ─── Scatter: find credential patterns split across lines ────────────────────
sde_scatter_find_credential() {
  local f="$1" window="$2"
  local lines=()
  local n=0
  while IFS= read -r line; do
    lines+=("$line")
    n=$((n + 1))
  done < "$f"

  # Look for credential indicators: key= value patterns, Authorization headers,
  # Bearer tokens, api_key= etc. that might be split
  local i
  for (( i = 0; i < n - 1 && i + window <= n; i++ )); do
    local window_content=""
    local j
    for (( j = i; j < i + window && j < n; j++ )); do
      window_content="${window_content}${lines[$j]}"
    done
    local cleaned
    cleaned=$(echo "$window_content" | tr -d '\n' | tr -s '[:space:]' ' ')

    # Check for credential patterns that span the window
    if [[ "$cleaned" =~ (Authorization|Bearer|api[_-]?key|password|passwd|pwd|secret|token|ak|access[_-]?key)[[:space:]]*[:=][[:space:]]*[[:print:]] ]]; then
      echo "$cleaned"
      return 0
    fi
  done

  return 1
}

# ─── Scatter: find base64 chunks split across lines ──────────────────────────
sde_scatter_find_b64_chunks() {
  local f="$1" window="$2"
  local lines=()
  local n=0
  while IFS= read -r line; do
    lines+=("$line")
    n=$((n + 1))
  done < "$f"

  # Look for base64-looking chunks (long [A-Za-z0-9+/=] strings) that may be
  # split across lines
  local i
  for (( i = 0; i < n - 1 && i + window <= n; i++ )); do
    local window_content=""
    local b64_parts=()
    local j
    for (( j = i; j < i + window && j < n; j++ )); do
      # Extract base64-looking segments from each line
      local segments
      segments=$(echo "${lines[$j]}" | grep -oE '[A-Za-z0-9+/=]{16,}' 2>/dev/null || true)
      if [[ -n "$segments" ]]; then
        b64_parts+=("$segments")
      fi
      window_content="${window_content}${lines[$j]}"
    done

    if (( ${#b64_parts[@]} >= 2 )); then
      # Multiple base64 chunks in this window — try reassembling
      local combined=""
      for seg in "${b64_parts[@]}"; do
        combined="${combined}${seg}"
      done
      # Clean padding
      combined=$(echo "$combined" | tr -d '=' | tr -d '\n')
      # Re-add proper padding
      local pad=$(( 4 - ${#combined} % 4 ))
      [[ $pad -ne 4 ]] && combined="${combined}$(printf '%*s' $pad | tr ' ' '=')"

      if (( ${#combined} >= 16 )) && [[ "$combined" =~ ^[A-Za-z0-9+/]+=*$ ]]; then
        echo "$combined"
        return 0
      fi
    fi
  done

  return 1
}

# ─── Decode-then-scan ────────────────────────────────────────────────────────
sde_decode_scan() {
  local f="$1" module="$2" cache="$3"
  local suspicious_strings

  # Extract strings that look like they might be encoded:
  # - Long base64-looking strings (>=20 chars of [A-Za-z0-9+/=])
  # - Hex strings (>=16 chars of [0-9a-fA-F], even length)
  # - URL-encoded strings (%XX patterns)
  # - ROT13-obfuscated patterns

  suspicious_strings=$(grep -oE '[A-Za-z0-9+/=]{20,}' "$cache" 2>/dev/null | sort -u || true)
  suspicious_strings+=$(grep -oE '[0-9a-fA-F]{16,}' "$cache" 2>/dev/null | sort -u || true)
  suspicious_strings+=$(grep -oE '%[0-9a-fA-F]{2}' "$cache" 2>/dev/null | head -20 || true)

  if [[ -z "$suspicious_strings" ]]; then
    return
  fi

  # Bound the candidate set. Large artifacts contain thousands of random
  # base64/hex-looking strings; decoding and re-scanning all of them makes
  # --deep effectively unbounded. Keep the most useful bounded subset.
  local max_candidates=${SDE_MAX_DECODE_CANDIDATES:-60}
  suspicious_strings=$(printf '%s\n' "$suspicious_strings" | sort -u | head -n "$max_candidates" 2>/dev/null || true)

  local decoded_count=0
  local decode findings=()
  while IFS= read -r candidate; do
    [[ -z "$candidate" ]] && continue
    [[ ${#candidate} -lt 16 ]] && continue

    dec_run "$candidate" "$SDE_MAX_DECODE_DEPTH"
    if [[ -n "$DEC" ]]; then
      decoded_count=$((decoded_count + 1))

      # Re-scan decoded content with juicy patterns
      local decoded_hits
      decoded_hits=$(echo "$DEC" | grep -aoiPe "${JUICY_GROUP_RE[flags]:-}" 2>/dev/null | head -3 || true)
      if [[ -n "$decoded_hits" ]]; then
        findings+=("Decoded flag: $DEC (original: $candidate, chain: $DEC_STEPS)")
        SDE_MATCHES=$((SDE_MATCHES + 1))
      fi

      # Check for credentials in decoded content
      local cred_hits
      cred_hits=$(echo "$DEC" | grep -aoiPe "${JUICY_GROUP_RE[cloud_keys]:-}" 2>/dev/null | head -3 || true)
      if [[ -n "$cred_hits" ]]; then
        findings+=("Decoded credential: $DEC (original: $candidate, chain: $DEC_STEPS)")
        SDE_MATCHES=$((SDE_MATCHES + 1))
      fi

      # Check for any juicy pattern in decoded content. The highlighter regex is
      # very large, so only apply it to the first few decoded values.
      if (( ${#findings[@]} == 0 )) && (( decoded_count <= 20 )); then
        local any_hits
        any_hits=$(echo "$DEC" | grep -aoiPe "${JUICY_HL_RE:-}" 2>/dev/null | head -3 || true)
        if [[ -n "$any_hits" ]]; then
          findings+=("Decoded sensitive content: $DEC (original: $candidate, chain: $DEC_STEPS)")
          SDE_MATCHES=$((SDE_MATCHES + 1))
        fi
      fi
    fi
  done <<< "$suspicious_strings"

  if (( ${#findings[@]} > 0 )); then
    finding_detailed \
      "HIGH" "$CATEGORY_COLLECTION" \
      "Encoded content decoded — sensitive material revealed" \
      "$f" \
      "$decoded_count encoded candidate(s) were decoded and re-scanned. ${#findings[@]} revealed sensitive content (flags, credentials, or other secrets) that was hidden behind encoding layers." \
      "HIGH" \
      --evidence "Decode chain(s) that revealed content:" \
      --evidence "$(printf '%s\n' "${findings[@]}" | head -10)" \
      --recommend "Decode all flagged encoded strings fully" \
      --recommend "Analyze decoded content for commands, data, or C2 activity" \
      --recommend "Check if encoded content was exfiltrated or stored for later execution"
  fi
}

# ─── Encoded command detection ───────────────────────────────────────────────
sde_encoded_cmd_detect() {
  local f="$1" module="$2" cache="$3"

  # Detect encoded/obfuscated commands in log content:
  # 1. PowerShell -EncodedCommand, -enc, -e
  # 2. Bash base64-encoded commands (echo <b64> | base64 -d | bash)
  # 3. Python exec(base64...) patterns
  # 4. URL-encoded commands
  # 5. Hex-encoded shell commands
  # 6. Obfuscated bash (eval, $(...), backticks with encoding)

  local encoded_cmds=()
  local cmd_patterns=()

  # PowerShell encoded commands
  local ps_enc
  ps_enc=$(grep -aoiE '(powershell|powershell\.exe|pwsh)\s+.*-(en|enc|encodedcommand)\.?\s+[A-Za-z0-9+/=]{20,}' "$cache" 2>/dev/null || true)
  if [[ -n "$ps_enc" ]]; then
    encoded_cmds+=("PowerShell encoded command detected")
    cmd_patterns+=("$ps_enc")
  fi

  # Bash base64 execution patterns
  local bash_b64
  bash_b64=$(grep -aoiE '(bash|sh|python|perl|ruby)\s.*(\bEcho\b|\becho\b|printf).*\|.*\b(base64|base64\s*-d)\b' "$cache" 2>/dev/null || true)
  if [[ -n "$bash_b64" ]]; then
    encoded_cmds+=("Base64-encoded command execution detected")
    cmd_patterns+=("$bash_b64")
  fi

  # eval with encoding
  local eval_enc
  eval_enc=$(grep -aoiE 'eval\s+(base64 decoding|base64.*\|.*\|.*bash|\$\([^)]*base64)' "$cache" 2>/dev/null || true)
  if [[ -n "$eval_enc" ]]; then
    encoded_cmds+=("Eval with base64 decoding detected")
    cmd_patterns+=("$eval_enc")
  fi

  # Python exec with base64
  local py_exec
  py_exec=$(grep -aoiE 'exec\s*\(\s*base64\.b64decode\s*\(\s*["'"'"']([A-Za-z0-9+/=]{20,})["'"'"']\s*\)' "$cache" 2>/dev/null || true)
  if [[ -n "$py_exec" ]]; then
    encoded_cmds+=("Python exec(base64) detected")
    cmd_patterns+=("$py_exec")
  fi

  # URL-encoded commands (long %XX strings that decode to commands)
  local url_enc
  url_enc=$(grep -aoiE '%[0-9a-fA-F]{2}([%0-9a-fA-F]{2}){10,}' "$cache" 2>/dev/null | head -5 || true)
  if [[ -n "$url_enc" ]]; then
    # Try decoding
    local decoded_url
    decoded_url=$(url_decode "$(printf '%s' "$url_enc" | head -1)")
    if [[ -n "$decoded_url" ]] && [[ ${#decoded_url} -gt 10 ]]; then
      encoded_cmds+=("URL-encoded command sequence detected")
      cmd_patterns+=("Encoded: $url_enc → Decoded: $decoded_url")
    fi
  fi

  if (( ${#encoded_cmds[@]} > 0 )); then
    local evidence=""
    local i
    for (( i = 0; i < ${#encoded_cmds[@]}; i++ )); do
      evidence="${evidence}  ${encoded_cmds[$i]}: ${cmd_patterns[$i]}\n"
    done

    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "HIGH" "$CATEGORY_EXECUTION" \
      "Encoded/obfuscated command execution detected" \
      "$f" \
      "${#encoded_cmds[@]} encoded or obfuscated command pattern(s) found in log content. Attackers commonly encode commands to evade signature-based detection and make analysis harder." \
      "HIGH" \
      --evidence "Detected encoded command patterns:" \
      --evidence "$evidence" \
      --recommend "Decode all encoded commands and analyze their intent" \
      --recommend "Check if commands were actually executed (look for follow-on behavior)" \
      --recommend "Block the decoded command patterns at endpoint protection" \
      --recommend "Correlate with process execution logs for the same time window"
  fi
}

# ─── Entropy-based suspicious string detection ───────────────────────────────
sde_entropy_scan() {
  local f="$1" module="$2" cache="$3"
  local threshold="${SDE_ENTROPY_THRESHOLD:-5.5}"

  # Extract strings with high entropy (likely encoded/encrypted/random)
  # Strings are extracted from the cache (strings output), then entropy is
  # computed per string. High-entropy strings that also match certain patterns
  # (long, printable, no whitespace) are flagged.

  local candidates=()
  local max_candidates=${SDE_MAX_ENTROPY_CANDIDATES:-80}
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ ${#line} -lt 16 ]] && continue
    # Skip lines with lots of whitespace (likely normal text)
    local space_count
    space_count=$(printf '%s' "$line" | tr -cd '[:space:]' | wc -c)
    [[ $(( space_count * 100 / ${#line} )) -gt 30 ]] && continue
    # Skip lines that are clearly not suspicious (natural language)
    if [[ "$line" =~ ^[a-zA-Z][a-zA-Z[:space:]]+[a-zA-Z]$ ]]; then
      continue
    fi
    candidates+=("$line")
  done < <(strings -n 16 "$cache" 2>/dev/null | sort -u | head -n "$max_candidates" || true)

  if (( ${#candidates[@]} == 0 )); then
    return
  fi

  local high_entropy=()
  local ent
  for candidate in "${candidates[@]}"; do
    ent=$(_sde_entropy "$candidate")
    if (( $(echo "$ent > $threshold" | bc -l 2>/dev/null || echo 0) )); then
      high_entropy+=("$candidate (entropy: $ent)")
    fi
  done

  if (( ${#high_entropy[@]} > 0 )); then
    SDE_MATCHES=$((SDE_MATCHES + 1))
    finding_detailed \
      "MEDIUM" "$CATEGORY_COLLECTION" \
      "High-entropy strings detected — possible encoded/encrypted content" \
      "$f" \
      "${#high_entropy[@]} string(s) with entropy above ${threshold} were found. High entropy is characteristic of encoded data, encrypted content, compressed payloads, or randomly-generated tokens. Not all high-entropy strings are malicious, but they warrant investigation." \
      "MEDIUM" \
      --evidence "High-entropy strings (first 10):" \
      --evidence "$(printf '%s\n' "${high_entropy[@]}" | head -10)" \
      --recommend "Check if high-entropy strings decode to meaningful content" \
      --recommend "Correlate with other findings — high-entropy strings near suspicious activity are more concerning" \
      --recommend "Check timestamps: high-entropy strings appearing suddenly may indicate exfiltration or tool transfer"
  fi
}

_sde_entropy() {
  local s="$1"
  local len n chars i freq char count
  len=${#s}
  (( len < 2 )) && { echo "0"; return; }

  declare -A freq
  for (( i = 0; i < len; i++ )); do
    char="${s:$i:1}"
    freq["$char"]=$(( ${freq["$char"]:-0} + 1 ))
  done

  local entropy=0
  for count in "${freq[@]}"; do
    local p
    p=$(echo "scale=10; $count / $len" | bc -l 2>/dev/null || echo 0)
    (( $(echo "$p > 0" | bc -l 2>/dev/null || echo 0) )) && {
      entropy=$(echo "scale=10; $entropy - $p * l($p) / l(2)" | bc -l 2>/dev/null || echo 0)
    }
  done
  printf '%.2f' "$entropy"
}

# ─── Fragment reassembly ─────────────────────────────────────────────────────
sde_fragment_reassemble() {
  local f="$1" module="$2" cache="$3"

  # Look for patterns where a known sensitive marker appears but the full
  # content is fragmented. Examples:
  # - "AKIA" on one line, the rest of the AWS key on another
  # - "flag{" on one line, the flag content on another
  # - "-----BEGIN" on one line, the key body on subsequent lines, "-----END" elsewhere

  local fragments=()

  # Check for PEM key fragments (BEGIN/END split across lines)
  local pem_start pem_end
  pem_start=$(grep -n '-----BEGIN' "$f" 2>/dev/null | head -5 || true)
  pem_end=$(grep -n '-----END' "$f" 2>/dev/null | head -5 || true)

  if [[ -n "$pem_start" && -n "$pem_end" ]]; then
    local start_line end_line
    start_line=$(echo "$pem_start" | head -1 | cut -d: -f1)
    end_line=$(echo "$pem_end" | head -1 | cut -d: -f1)
    if [[ -n "$start_line" && -n "$end_line" && $end_line -gt $start_line ]]; then
      fragments+=("PEM key spanning lines $start_line to $end_line")
    fi
  fi

  # Check for flag/secret patterns where the marker is on one line and content
  # continues on subsequent lines (up to window size)
  local window="${SDE_WINDOW_SIZE:-5}"
  local i
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # Check for pattern markers that might be incomplete
    if [[ "$line" =~ (AKIA|ASIA|A3T|flag|ctf|flag|CTF|-----BEGIN|secret|token|api[_-]?key|password|=)[[:space:]]*$ ]]; then
      # This line ends with a marker — check next lines for continuation
      local continued=""
      local next_i
      # We can't easily get line numbers from read, so use a different approach
      :
    fi
  done < "$f"

  # For now, rely on scatter detection for fragment reassembly
  # This function is a placeholder for more sophisticated fragment analysis
  :
}



