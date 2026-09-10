#!/usr/bin/env bash
# MetaPEAS — Memory Dump Forensics Playbook
# Volatility 3-based analysis: OS identification, process enumeration,
# network connections, code injection, DLL analysis, registry, and command history.

source "$ROOT/playbooks/_common.sh"

_memory_find_vol() {
  local vol=""
  if cmd_exists vol; then vol="vol"
  elif cmd_exists volatility3; then vol="volatility3"
  elif cmd_exists volatility; then vol="volatility"
  fi
  echo "$vol"
}

_memory_run_plugin() {
  local vol="$1" f="$2" plugin="$3" label="$4" max_lines="${5:-200}"
  local output
  output=$(playbook_run "$label" "$vol" -f "$f" "$plugin" 2>&1)
  local exit_code=$?
  if (( exit_code == 0 )) && [[ -n "$output" ]] && ! printf '%s\n' "$output" | grep -qiE '(No suitable|ERROR|VolatilityError|not supported|invalid)'; then
    echo "$output"
    return 0
  fi
  return 1
}

_memory_check_profile() {
  local f="$1" vol="$2"
  report_check_header "Memory image profile identification"

  local output
  output=$(_memory_run_plugin "$vol" "$f" "windows.info" "vol windows.info" 60)
  if [[ -n "$output" ]]; then
    local os_info kernel_build
    os_info=$(printf '%s\n' "$output" | grep -iE '(Kernel|OS|System|NtBuild)' | head -n 5)
    kernel_build=$(printf '%s\n' "$output" | grep -i 'NtBuild' | head -1 | awk -F: '{print $2}' | xargs)

    [[ -n "$kernel_build" ]] && log_value "Kernel build:" "$kernel_build"

    playbook_output "windows.info" "$output" 40

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "memory" "PROFILE" "Memory image profile identified" ""
    return 0
  else
    warn "Could not identify memory image profile"
    check_result_none "Profile identification"
    return 1
  fi
}

_memory_check_processes() {
  local f="$1" vol="$2"
  report_check_header "Process enumeration"

  local pslist=""
  pslist=$(_memory_run_plugin "$vol" "$f" "windows.pslist" "vol windows.pslist" 200)
  if [[ -n "$pslist" ]]; then
    local proc_count
    proc_count=$(printf '%s\n' "$pslist" | grep -cE '^\s+[A-Za-z]' || echo 0)
    log_value "Process count:" "$proc_count"
    playbook_output "windows.pslist" "$pslist" 80
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "memory" "PROCESSES" "Enumerated $proc_count processes" ""
  else
    check_result_none "Process listing"
  fi

  local pstree=""
  pstree=$(_memory_run_plugin "$vol" "$f" "windows.pstree" "vol windows.pstree" 200)
  if [[ -n "$pstree" ]]; then
    playbook_output "windows.pstree" "$pstree" 80
  fi

  local cmdline=""
  cmdline=$(_memory_run_plugin "$vol" "$f" "windows.cmdline" "vol windows.cmdline" 200)
  if [[ -n "$cmdline" ]]; then
    playbook_output "windows.cmdline" "$cmdline" 80

    local suspicious_cmds
    suspicious_cmds=$(printf '%s\n' "$cmdline" | grep -Ei '(powershell|cmd\.exe.*-enc|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|schtasks.*\/create|net\s+user|net\s+localgroup)' | head -n 30)
    if [[ -n "$suspicious_cmds" ]]; then
      finding_detailed "POTENTIAL" "$CATEGORY_EXECUTION" \
        "Suspicious command-line arguments detected" \
        "$f" \
        "Process command lines contain patterns associated with reconnaissance, persistence, or code execution utilities." \
        "HIGH" \
        --evidence "$suspicious_cmds" \
        --recommend "Investigate the owning processes and their parent-child relationships" \
        --recommend "Correlate with network connections at the same timestamp" \
        --recommend "Check for process injection indicators"
    fi
  fi

  local orphaned_procs=""
  if [[ -n "$pstree" ]] && [[ -n "$cmdline" ]]; then
    while IFS= read -r line; do
      local pid ppid proc_name
      pid=$(printf '%s' "$line" | awk '{print $1}')
      proc_name=$(printf '%s' "$line" | awk '{print $3}')
      ppid=$(printf '%s' "$line" | awk '{print $4}')
      [[ -z "$pid" || -z "$ppid" ]] && continue
      local parent_exists
      parent_exists=$(printf '%s\n' "$pstree" | awk -v pid="$ppid" '$2 == pid {print $2}' | head -1)
      if [[ -z "$parent_exists" ]] && (( pid > 4 )); then
        orphaned_procs="${orphaned_procs}${orphaned_procs:+$'\n'}PID $pid ($proc_name) — parent $ppid not found"
      fi
    done <<< "$(printf '%s\n' "$pslist" | awk 'NR>1 && NF>=4 {print $1, $2, $3, $4}' | head -n 100)"
  fi

  if [[ -n "$orphaned_procs" ]]; then
    local orphan_count
    orphan_count=$(printf '%s\n' "$orphaned_procs" | wc -l)
    finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Orphaned processes detected" \
      "$f" \
      "Found $orphan_count process(es) whose parent is no longer in the process list. Orphaned processes may indicate process hollowing, injection, or an attacker tool left running after parent termination." \
      "MEDIUM" \
      --evidence "$orphaned_procs" \
      --recommend "Investigate orphaned processes for suspicious activity" \
      --recommend "Check for code injection indicators in orphaned processes" \
      --recommend "Correlate with network connections"
  fi
}

_memory_check_network() {
  local f="$1" vol="$2"
  report_check_header "Network connection analysis"

  local netscan=""
  netscan=$(_memory_run_plugin "$vol" "$f" "windows.netscan" "vol windows.netscan" 200)
  if [[ -z "$netscan" ]]; then
    check_result_none "Network connections"
    return
  fi

  playbook_output "windows.netscan" "$netscan" 100

  local established_conns
  established_conns=$(printf '%s\n' "$netscan" | grep -iE 'ESTABLISHED|Tcp.*4' | head -n 50)
  if [[ -n "$established_conns" ]]; then
    log_value "Established connections:" "$(printf '%s\n' "$established_conns" | wc -l)"

    while IFS= read -r line; do
      local pid
      pid=$(printf '%s' "$line" | awk '{print $NF}')
      local foreign_addr
      foreign_addr=$(printf '%s' "$line" | awk '{for(i=5;i<=NF-1;i++) printf "%s ", $i; print ""}' | xargs)
      correlate_connection_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
        "" "$foreign_addr" "" "" "TCP" "$pid"
    done <<< "$established_conns"
  fi

  local listening_conns
  listening_conns=$(printf '%s\n' "$netscan" | grep -iE 'LISTEN|Tcp.*2' | head -n 30)
  if [[ -n "$listening_conns" ]]; then
    log_value "Listening ports:" "$(printf '%s\n' "$listening_conns" | wc -l)"
  fi

  local suspicious_conns
  suspicious_conns=$(printf '%s\n' "$netscan" | grep -Ei '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -viE '(127\.0\.0\.1|0\.0\.0\.0|255\.255\.255|::1|::)' | head -n 30)
  if [[ -n "$suspicious_conns" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_NETWORK" \
      "Active network connections in memory dump" \
      "$f" \
      "Memory image contains active network connections to non-local addresses. These may represent C2 communication, data exfiltration, or legitimate network activity." \
      "MEDIUM" \
      --evidence "$suspicious_conns" \
      --recommend "Correlate connection endpoints with process IDs" \
      --recommend "Check if connections are to known-malicious IPs" \
      --recommend "Analyze associated process command lines"
  fi
}

_memory_check_malfind() {
  local f="$1" vol="$2"
  report_check_header "Code injection detection (malfind)"

  local malfind=""
  malfind=$(_memory_run_plugin "$vol" "$f" "windows.malfind" "vol windows.malfind" 200)
  if [[ -z "$malfind" ]]; then
    check_result_none "Malfind detections"
    return
  fi

  local malfind_count
  malfind_count=$(printf '%s\n' "$malfind" | grep -cE '^[A-Za-z]' || echo 0)
  log_value "Injected regions:" "$malfind_count"

  playbook_output "windows.malfind" "$malfind" 100

  local vad_regions
  vad_regions=$(printf '%s\n' "$malfind" | grep -Ei '(Vad|Protection|PAGE_EXECUTE|COMMIT|WRITE)' | head -n 30)

  if (( malfind_count > 0 )); then
    local pid_list
    pid_list=$(printf '%s\n' "$malfind" | awk 'NR>1 && NF>0 {print $1}' | sort -u | head -n 20)

    local evidence=""
    while IFS= read -r pid; do
      [[ -z "$pid" ]] && continue
      local pid_info
      pid_info=$(printf '%s\n' "$malfind" | awk -v p="$pid" '$1 == p' | head -n 5)
      evidence="${evidence}${evidence:+$'\n'}PID $pid: $(printf '%s' "$pid_info" | head -1)"
    done <<< "$pid_list"

    finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
      "Code injection detected (malfind)" \
      "$f" \
      "Volatility malfind plugin detected $malfind_count VAD region(s) with execute+write permissions and committed memory. This is a strong indicator of process injection, hollowing, or reflective DLL loading." \
      "HIGH" \
      --evidence "$evidence" \
      --evidence "Regions: $malfind_count suspicious VAD entries" \
      --recommend "Dump the suspicious memory regions for further analysis" \
      --recommend "Identify the owning processes and their network connections" \
      --recommend "Check for shellcode patterns in dumped regions" \
      --recommend "Correlate with process command lines and parent-child relationships"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "memory" "INJECTION" "Malfind detected $malfind_count injected region(s)" ""
  fi
}

_memory_check_dlls() {
  local f="$1" vol="$2"
  report_check_header "DLL and module analysis"

  local dlllist=""
  dlllist=$(_memory_run_plugin "$vol" "$f" "windows.dlllist" "vol windows.dlllist" 200)
  if [[ -n "$dlllist" ]]; then
    local dll_count
    dll_count=$(printf '%s\n' "$dlllist" | grep -cE '\.dll|\.sys|\.exe' || echo 0)
    log_value "Loaded modules:" "$dll_count"
    playbook_output "windows.dlllist" "$dlllist" 80

    local suspicious_dlls
    suspicious_dlls=$(printf '%s\n' "$dlllist" | grep -Ei '(\\TEMP\\|\\AppData\\|\\Users\\.*\\Downloads|\\Desktop\\|\\Public\\|mstools|tmp[0-9])' | head -n 20)
    if [[ -n "$suspicious_dlls" ]]; then
      finding_detailed "POTENTIAL" "$CATEGORY_PERSISTENCE" \
        "DLLs loaded from suspicious locations" \
        "$f" \
        "Found DLLs loaded from user-writable directories (Temp, AppData, Desktop, Downloads). These may indicate DLL hijacking, side-loading, or malicious persistence." \
        "HIGH" \
        --evidence "$suspicious_dlls" \
        --recommend "Extract and analyze the suspicious DLLs" \
        --recommend "Check for DLL hijacking opportunities in the loading process" \
        --recommend "Verify digital signatures of loaded modules"
    fi
  else
    check_result_none "DLL listing"
  fi

  local ldrmodules=""
  ldrmodules=$(_memory_run_plugin "$vol" "$f" "windows.ldrmodules" "vol windows.ldrmodules" 100)
  if [[ -n "$ldrmodules" ]]; then
    local hidden_modules
    hidden_modules=$(printf '%s\n' "$ldrmodules" | grep -Ei '(False.*False|InLoad.*InInit.*InMem)' | head -n 20)
    if [[ -n "$hidden_modules" ]]; then
      finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
        "Hidden DLL modules detected" \
        "$f" \
        "Found DLL modules not listed in PEB module lists (InLoad=False, InInit=False, InMem=False). Hidden modules may indicate process injection or anti-forensic techniques." \
        "MEDIUM" \
        --evidence "$hidden_modules" \
        --recommend "Extract and analyze the hidden modules" \
        --recommend "Check the owning processes for injection indicators" \
        --recommend "Correlate with malfind findings"
    fi
    playbook_output "windows.ldrmodules" "$ldrmodules" 40
  fi
}

_memory_check_persistence() {
  local f="$1" vol="$2"
  report_check_header "Registry and persistence analysis"

  local hivelist=""
  hivelist=$(_memory_run_plugin "$vol" "$f" "windows.registry.hivelist" "vol windows.registry.hivelist" 60)
  if [[ -n "$hivelist" ]]; then
    playbook_output "windows.registry.hivelist" "$hivelist" 40

    local user_hives
    user_hives=$(printf '%s\n' "$hivelist" | grep -Ei 'NTUSER\.dat|UsrClass\.dat' | head -n 10)
    if [[ -n "$user_hives" ]]; then
      log_value "User registry hives:" "$(printf '%s\n' "$user_hives" | wc -l)"
    fi
  else
    check_result_none "Registry hive listing"
  fi

  local hashdump=""
  hashdump=$(_memory_run_plugin "$vol" "$f" "windows.hashdump" "vol windows.hashdump" 50)
  if [[ -n "$hashdump" ]]; then
    local hash_count
    hash_count=$(printf '%s\n' "$hashdump" | grep -cE ':[0-9]+:' || echo 0)
    log_value "Password hashes:" "$hash_count"

    finding_detailed "HIGH" "$CATEGORY_CREDENTIAL" \
      "Password hashes extracted from memory" \
      "$f" \
      "Volatility successfully dumped $hash_count password hash(es) from the SAM database in memory. These hashes can be cracked offline to obtain plaintext passwords." \
      "HIGH" \
      --evidence "$hashdump" \
      --recommend "Secure the extracted hashes immediately" \
      --recommend "Check for weak or cracked passwords" \
      --recommend "Verify if accounts have been compromised" \
      --recommend "Reset passwords for affected accounts"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "memory" "CREDENTIAL" "Password hashes dumped from SAM" ""
  else
    check_result_none "Password hash dump"
  fi
}

_memory_check_cmdscan() {
  local f="$1" vol="$2"
  report_check_header "Command history analysis"

  local cmdscan=""
  cmdscan=$(_memory_run_plugin "$vol" "$f" "windows.cmdscan" "vol windows.cmdscan" 100)
  if [[ -n "$cmdscan" ]]; then
    playbook_output "windows.cmdscan" "$cmdscan" 60

    local recon_cmds
    recon_cmds=$(printf '%s\n' "$cmdscan" | grep -Ei '(net\s+user|net\s+localgroup|whoami|ipconfig|systeminfo|tasklist|nltest|dsquery|net\s+group|echo\s+%|set\s*$|ver$|hostname$)' | head -n 30)
    if [[ -n "$recon_cmds" ]]; then
      finding_detailed "INTERESTING" "$CATEGORY_RECONNAISSANCE" \
        "Reconnaissance commands found in command history" \
        "$f" \
        "Command history contains reconnaissance commands commonly used during lateral movement and privilege escalation." \
        "MEDIUM" \
        --evidence "$recon_cmds" \
        --recommend "Analyze the timeline of reconnaissance commands" \
        --recommend "Identify the user account that executed these commands" \
        --recommend "Correlate with network connections at the same time"
    fi
  else
    check_result_none "Command history (cmdscan)"
  fi

  local consoles=""
  consoles=$(_memory_run_plugin "$vol" "$f" "windows.consoles" "vol windows.consoles" 100)
  if [[ -n "$consoles" ]]; then
    playbook_output "windows.consoles" "$consoles" 60

    local command_history
    command_history=$(printf '%s\n' "$consoles" | grep -Ei '(\>|\#|\$|cmd|powershell)' | head -n 30)
    if [[ -n "$command_history" ]]; then
      local suspicious_history
      suspicious_history=$(printf '%s\n' "$command_history" | grep -Ei '(certutil|bitsadmin|powershell.*-enc|curl.*-o|wget.*-O|invoke-expression|iex\s*\(|downloadstring|downloadfile)' | head -n 10)
      if [[ -n "$suspicious_history" ]]; then
        finding_detailed "POTENTIAL" "$CATEGORY_EXECUTION" \
          "Suspicious commands in console history" \
          "$f" \
          "Console command history contains commands associated with file download, encoding, or remote code execution." \
          "HIGH" \
          --evidence "$suspicious_history" \
          --recommend "Investigate the source and target of these commands" \
          --recommend "Check for corresponding network activity" \
          --recommend "Identify the executing user account"
      fi
    fi
  else
    check_result_none "Console history"
  fi
}

playbook_memory() {
  local f="$1"

  section "MEMORY FORENSICS"
  info "Volatility 3-based process, network, injection, and credential analysis"

  local vol
  vol=$(_memory_find_vol)
  if [[ -z "$vol" ]]; then
    warn "Volatility 3 not found — memory analysis unavailable"
    warn "Install: pip3 install volatility3 or https://github.com/volatilityfoundation/volatility3"
    return
  fi

  log_value "Target:" "$f"
  log_value "Size:" "$(size_h "$f")"
  log_value "SHA256:" "$(sha256 "$f")"
  log_value "Volatility:" "$vol"

  _memory_check_profile "$f" "$vol"
  _memory_check_processes "$f" "$vol"
  _memory_check_network "$f" "$vol"
  _memory_check_malfind "$f" "$vol"
  _memory_check_dlls "$f" "$vol"
  _memory_check_persistence "$f" "$vol"
  _memory_check_cmdscan "$f" "$vol"
}
