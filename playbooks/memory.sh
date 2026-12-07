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
    proc_count=$(printf '%s\n' "$pslist" | grep -cE '^\s+[A-Za-z]' || true)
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
  malfind_count=$(printf '%s\n' "$malfind" | grep -cE '^[A-Za-z]' || true)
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
    dll_count=$(printf '%s\n' "$dlllist" | grep -cE '\.dll|\.sys|\.exe' || true)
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
    hash_count=$(printf '%s\n' "$hashdump" | grep -cE ':[0-9]+:' || true)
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

# ─── Process Extensions ──────────────────────────────────────────────

_memory_check_psscan() {
  local f="$1" vol="$2"
  report_check_header "Hidden process detection (Pool Scan)"
  
  local psscan=""
  psscan=$(_memory_run_plugin "$vol" "$f" "windows.psscan" "vol windows.psscan" 200)
  if [[ -n "$psscan" ]]; then
    playbook_output "windows.psscan" "$psscan" 100
    
    local psscan_pids
    psscan_pids=$(printf '%s\n' "$psscan" | grep -i "PID:" | sed 's/.*PID: *\([0-9]*\).*/\1/' | sort -n | uniq)
    
    local orphan_pids
    orphan_pids=$(printf '%s\n' "$psscan" | grep -iE "PID:|Offset:" | grep -v "Image:" | sed 's/.*PID: *\([0-9]*\).*/\1/' | sort -n | uniq)
    if [[ -n "$orphan_pids" ]]; then
      local pslist_pids
      pslist_pids=$(_memory_run_plugin "$vol" "$f" "windows.pslist" "vol windows.pslist" 100 2>/dev/null | grep -i "PID:" | sed 's/.*PID: *\([0-9]*\).*/\1/' | sort -n | uniq)
      if [[ -n "$pslist_pids" ]]; then
        local hidden_pids
        hidden_pids=$(comm -23 <(echo "$psscan_pids" | tr ' ' '\n' | sort -n) <(echo "$pslist_pids" | tr ' ' '\n' | sort -n) 2>/dev/null)
        if [[ -n "$hidden_pids" ]]; then
          finding_detailed "HIGH" "$CATEGORY_HIDDEN_DATA" \
            "Potentially hidden processes detected (psscan vs pslist mismatch)" \
            "$f" \
            "Pool scan found $(echo "$hidden_pids" | wc -l) process(es) not in the EPROCESS linked list — possible DKOM or unlinked processes." \
            "HIGH" \
            --evidence "$(echo "$hidden_pids" | tr '\n' ', ')" \
            --recommend "Investigate each PID via malfind for code injection" \
            --recommend "Check VAD info for memory-only malware" \
            --recommend "Dump process memory for offline analysis if possible" \
            --recommend "Compare with netscan for active network connections"
        fi
      fi
    fi
  else
    check_result_none "Hidden process detection (psscan)"
  fi
}

_memory_check_envars() {
  local f="$1" vol="$2"
  report_check_header "Process environment variables"
  
  local envars=""
  envars=$(_memory_run_plugin "$vol" "$f" "windows.envars" "vol windows.envars" 150)
  if [[ -n "$envars" ]]; then
    playbook_output "windows.envars" "$envars" 100
    
    local suspicious_envs
    suspicious_envs=$(printf '%s\n' "$envars" | grep -iE '(PATH=|TMP=|TEMP=|APPDATA=|LOCALAPPDATA=|HOMEPATH=|SYSTEMROOT=|windir=)' | head -n 40)
    if [[ -n "$suspicious_envs" ]]; then
      printf '%s\n' "$suspicious_envs" | while IFS= read -r line; do
        if [[ "$line" =~ (TMP|TEMP)=([^[:space:]]*) ]]; then
          local tmp_path="${BASH_REMATCH[2]}"
          if [[ "$tmp_path" == *"Temp"* ]] || [[ "$tmp_path" == *"tmp"* ]]; then
            :
          fi
        fi
      done
    fi
    
    local recon_envs
    recon_envs=$(printf '%s\n' "$envars" | grep -iE '(whoami|ipconfig|hostname|systeminfo|userprofile|admin)' | head -n 20)
    [[ -n "$recon_envs" ]] && playbook_output "Recon environment variables" "$recon_envs" 40
  else
    check_result_none "Environment variables"
  fi
}

_memory_check_privileges() {
  local f="$1" vol="$2"
  report_check_header "Process privileges"
  
  local privs=""
  privs=$(_memory_run_plugin "$vol" "$f" "windows.privileges" "vol windows.privileges" 120)
  if [[ -n "$privs" ]]; then
    playbook_output "windows.privileges" "$privs" 80
    
    local dangerous_privs
    dangerous_privs=$(printf '%s\n' "$privs" | grep -iE '(SeDebugPrivilege|SeLoadDriverPrivilege|SeTcbPrivilege|SeBackupPrivilege|SeRestorePrivilege|SeTakeOwnershipPrivilege|SeDebug|SeImpersonatePrivilege)' | head -n 50)
    if [[ -n "$dangerous_privs" ]]; then
      finding_detailed "INTERESTING" "$CATEGORY_PRIVILEGE_ESCAL" \
        "High-privilege tokens detected in memory" \
        "$f" \
        "Process(es) holding dangerous privileges detected: $(echo "$dangerous_privs" | head -n 5 | tr '\n' '; ')" \
        "MEDIUM" \
        --evidence "$(echo "$dangerous_privs" | head -n 10)" \
        --recommend "Investigate processes holding SeDebugPrivilege (process injection vector)" \
        --recommend "Check SeLoadDriverPrivilege holders (driver installation capability)" \
        --recommend "Cross-reference with malfind for injected processes"
    fi
  else
    check_result_none "Privileges"
  fi
}

_memory_check_getsids() {
  local f="$1" vol="$2"
  report_check_header "Process SID analysis"
  
  local sids=""
  sids=$(_memory_run_plugin "$vol" "$f" "windows.getsids" "vol windows.getsids" 120)
  if [[ -n "$sids" ]]; then
    playbook_output "windows.getsids" "$sids" 80
    
    local suspicious_sids
    suspicious_sids=$(printf '%s\n' "$sids" | grep -iE '(SYSTEM|Administrators|Guest|Everyone|NULL|Authenticated Users)' | head -n 30)
    if [[ -n "$suspicious_sids" ]]; then
      playbook_output "Notable SIDs" "$suspicious_sids" 40
    fi
    
    local raw_sids
    raw_sids=$(printf '%s\n' "$sids" | grep -oE 'S-1-5-[0-9]+' | sort | uniq -c | sort -rn | head -n 15)
    if [[ -n "$raw_sids" ]]; then
      playbook_output "SID frequency counts" "$raw_sids" 30
    fi
  else
    check_result_none "SID analysis"
  fi
}

_memory_check_handles() {
  local f="$1" vol="$2"
  report_check_header "Open handles analysis"
  
  local handles=""
  handles=$(_memory_run_plugin "$vol" "$f" "windows.handles" "vol windows.handles" 150)
  if [[ -n "$handles" ]]; then
    playbook_output "windows.handles" "$handles" 80
    
    local reg_handles
    reg_handles=$(printf '%s\n' "$handles" | grep -iE '(REG|registry|CurrentControlSet|Software|SYSTEM|SAM|SECURITY)' | head -n 30)
    if [[ -n "$reg_handles" ]]; then
      playbook_output "Registry key handles" "$reg_handles" 40
    fi
    
    local file_handles
    file_handles=$(printf '%s\n' "$handles" | grep -iE '(File|section|mapping|mutex|event|thread|process)' | head -n 30)
    if [[ -n "$file_handles" ]]; then
      playbook_output "Notable object handles" "$file_handles" 30
    fi
    
    local mut_handles
    mut_handles=$(printf '%s\n' "$handles" | grep -iE '(Mutex|mutant|Mutant)' | head -n 20)
    if [[ -n "$mut_handles" ]]; then
      playbook_output "Mutex handles" "$mut_handles" 30
    fi
  else
    check_result_none "Handle analysis"
  fi
}

# ─── File & Memory Objects ────────────────────────────────────────────

_memory_check_filescan() {
  local f="$1" vol="$2"
  report_check_header "File objects in memory"
  
  local filescan=""
  filescan=$(_memory_run_plugin "$vol" "$f" "windows.filescan" "vol windows.filescan" 150)
  if [[ -n "$filescan" ]]; then
    playbook_output "windows.filescan" "$filescan" 80
    
    local suspicious_files
    suspicious_files=$(printf '%s\n' "$filescan" | grep -iE '(Users/|AppData/|ProgramData/|Temp/|Downloads/|Public/|Desktop/)' | grep -ivE '(\.log$|\.tmp$|\.tld$|\.dat$)' | head -n 40)
    if [[ -n "$suspicious_files" ]]; then
      finding_detailed "INTERESTING" "$CATEGORY_FILE_SYSTEM" \
        "File objects in user-writable paths" \
        "$f" \
        "Memory contains file references in user-writable directories — potential malware, downloads, or user data." \
        "MEDIUM" \
        --evidence "$(echo "$suspicious_files" | head -n 10)" \
        --recommend "Cross-reference with malfind for injected code in these paths" \
        --recommend "Check file timestamps in disk forensics for timeline" \
        --recommend "Look for executable extensions (.exe, .dll, .bat, .ps1, .vbs) in these paths"
    fi
    
    local exe_refs
    exe_refs=$(printf '%s\n' "$filescan" | grep -iE '\.(exe|dll|bat|cmd|ps1|vbs|js|wsf|scr|hta)$' | head -n 20)
    if [[ -n "$exe_refs" ]]; then
      playbook_output "Executable file references" "$exe_refs" 40
    fi
  else
    check_result_none "File objects in memory"
  fi
}

_memory_check_vadinfo() {
  local f="$1" vol="$2"
  report_check_header "Virtual Address Descriptor (VAD) analysis"
  
  local vadinfo=""
  vadinfo=$(_memory_run_plugin "$vol" "$f" "windows.vadinfo" "vol windows.vadinfo" 150)
  if [[ -n "$vadinfo" ]]; then
    playbook_output "windows.vadinfo" "$vadinfo" 60
    
    local RWX_vads
    RWX_vads=$(printf '%s\n' "$vadinfo" | grep -iE '(PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY|RWX|EXECUTE_READWRITE)' | head -n 20)
    if [[ -n "$RWX_vads" ]]; then
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "RWX (Read-Write-Execute) memory regions detected" \
        "$f" \
        "VAD analysis found memory regions with PAGE_EXECUTE_READWRITE protection — common in process injection, shellcode, or unpackers." \
        "HIGH" \
        --evidence "$(echo "$RWX_vads" | head -n 10)" \
        --recommend "Investigate RWX regions via malfind for injected code" \
        --recommend "Cross-reference VAD ranges with process VAD bases" \
        --recommend "Dump process memory ranges for offline analysis"
    fi
    
    local private_exec
    private_exec=$(printf '%s\n' "$vadinfo" | grep -iE '(Private|VAD|BaseAddress|Protection)' | grep -i 'EXECUTE' | head -n 20)
    if [[ -n "$private_exec" ]]; then
      playbook_output "Executable private VADs" "$private_exec" 30
    fi
  else
    check_result_none "VAD analysis"
  fi
}

_memory_check_yarascan() {
  local f="$1" vol="$2"
  report_check_header "YARA scanning"
  
  local yara_rules="${METAPEAS_RULES_DIR}/malware.yar"
  if [[ ! -f "$yara_rules" ]] && [[ -n "$YARA_RULES_PATH" ]]; then
    yara_rules="$YARA_RULES_PATH"
  fi
  
  if [[ -f "$yara_rules" ]]; then
    local yarascan=""
    yarascan=$(_memory_run_plugin "$vol" "$f" "windows.yarascan" "vol windows.yarascan" 200)
    if [[ -n "$yarascan" ]]; then
      playbook_output "windows.yarascan" "$yarascan" 80
      
      local hits
      hits=$(printf '%s\n' "$yarascan" | grep -iE 'rule|match|string|offset' | head -n 40)
      if [[ -n "$hits" ]]; then
        finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
          "YARA rule matches in memory" \
          "$f" \
          "YARA scanning found $(echo "$hits" | grep -cE 'rule' || echo 0) rule match(es) in memory — possible malware or known-bad artifacts." \
          "HIGH" \
          --evidence "$(echo "$hits" | head -n 15)" \
          --recommend "Extract the matching memory regions for offline analysis" \
          --recommend "Cross-reference with malfind process list" \
          --recommend "Check process owning the matching memory region"
      fi
    else
      check_result_none "YARA scanning"
    fi
  else
    info "YARA rules not found — skipping YARA scan"
    info "Place YARA rules at: $METAPEAS_RULES_DIR/malware.yar"
    info "Or set YARA_RULES_PATH environment variable"
    check_result_none "YARA scanning (no rules available)"
  fi
}

# ─── Rootkit Detection ────────────────────────────────────────────────

_memory_check_rootkit() {
  local f="$1" vol="$2"
  report_check_header "Rootkit detection (SSDT + Callbacks + DriverIRP)"
  
  _memory_check_ssdt "$f" "$vol"
  _memory_check_callbacks "$f" "$vol"
  _memory_check_driverirp "$f" "$vol"
}

_memory_check_ssdt() {
  local f="$1" vol="$2"
  report_check_header "System Service Descriptor Table (SSDT) hooks"
  
  local ssdt=""
  ssdt=$(_memory_run_plugin "$vol" "$f" "windows.ssdt" "vol windows.ssdt" 120)
  if [[ -n "$ssdt" ]]; then
    playbook_output "windows.ssdt" "$ssdt" 80
    
    local unknown_hooks
    unknown_hooks=$(printf '%s\n' "$ssdt" | grep -iE '(UNKNOWN|HOOKED|replaced|modified|patched)' | head -n 30)
    if [[ -n "$unknown_hooks" ]]; then
      local unknown_count
      unknown_count=$(echo "$unknown_hooks" | wc -l)
      finding_detailed "HIGH" "$CATEGORY_ANTI_FORENSICS" \
        "SSDT hooks detected ($unknown_count entries)" \
        "$f" \
        "SSDT analysis found $unknown_count entries pointing to UNKNOWN modules — potential kernel rootkit, anti-virus hooking, or DKOM." \
        "HIGH" \
        --evidence "$(echo "$unknown_hooks" | head -n 10)" \
        --recommend "Identify modules responsible for SSDT hooks" \
        --recommend "Compare with known anti-virus driver signatures" \
        --recommend "Check for unbacked kernel module allocation" \
        --recommend "Analyze hook targets via volshell or kernel disassembly"
    fi
  else
    check_result_none "SSDT analysis"
  fi
}

_memory_check_callbacks() {
  local f="$1" vol="$2"
  report_check_header "Kernel callbacks"
  
  local callbacks=""
  callbacks=$(_memory_run_plugin "$vol" "$f" "windows.callbacks" "vol windows.callbacks" 120)
  if [[ -n "$callbacks" ]]; then
    playbook_output "windows.callbacks" "$callbacks" 80
    
    local suspicious_callbacks
    suspicious_callbacks=$(printf '%s\n' "$callbacks" | grep -iE '(UNKNOWN|unlinked|hidden|non-standard|not-in-module)' | head -n 30)
    if [[ -n "$suspicious_callbacks" ]]; then
      finding_detailed "HIGH" "$CATEGORY_ANTI_FORENSICS" \
        "Suspicious kernel callbacks detected" \
        "$f" \
        "Kernel callback analysis found callbacks not associated with known modules — potential rootkit or monitor." \
        "HIGH" \
        --evidence "$(echo "$suspicious_callbacks" | head -n 10)" \
        --recommend "Identify module owning each callback" \
        --recommend "Check if callbacks target process creation (PsSetCreateProcessNotifyRoutine)" \
        --recommend "Cross-reference with driver analysis for the callback module"
    fi
    
    local callback_types
    callback_types=$(printf '%s\n' "$callbacks" | grep -iE '(process|image|registry|thread|handle|object|load|unload)' | head -n 20)
    if [[ -n "$callback_types" ]]; then
      playbook_output "Callback types" "$callback_types" 30
    fi
  else
    check_result_none "Kernel callbacks"
  fi
}

_memory_check_driverirp() {
  local f="$1" vol="$2"
  report_check_header "Driver IRP hook detection"
  
  local driverirp=""
  driverirp=$(_memory_run_plugin "$vol" "$f" "windows.driverirp" "vol windows.driverirp" 120)
  if [[ -n "$driverirp" ]]; then
    playbook_output "windows.driverirp" "$driverirp" 80
    
    local hooked_irp
    hooked_irp=$(printf '%s\n' "$driverirp" | grep -iE '(HOOKED|modified|replaced|IRP_MJ_|dispatch)' | head -n 30)
    if [[ -n "$hooked_irp" ]]; then
      finding_detailed "HIGH" "$CATEGORY_ANTI_FORENSICS" \
        "IRP hook modifications detected in drivers" \
        "$f" \
        "Driver IRP analysis found modified dispatch routines — potential file system filter, rootkit, or anti-virus hooking." \
        "HIGH" \
        --evidence "$(echo "$hooked_irp" | head -n 10)" \
        --recommend "Examine the driver owning each modified IRP" \
        --recommend "Check for known anti-virus driver signatures" \
        --recommend "Analyze the IRP handler code for legitimate vs malicious intent"
    fi
  else
    check_result_none "Driver IRP analysis"
  fi
}

# ─── Driver & Module Analysis ─────────────────────────────────────────

_memory_check_drivers() {
  local f="$1" vol="$2"
  report_check_header "Driver analysis (scan + IRP)"
  
  _memory_check_driverscan "$f" "$vol"
}

_memory_check_driverscan() {
  local f="$1" vol="$2"
  report_check_header "Loaded driver scan"
  
  local driverscan=""
  driverscan=$(_memory_run_plugin "$vol" "$f" "windows.driverscan" "vol windows.driverscan" 150)
  if [[ -n "$driverscan" ]]; then
    playbook_output "windows.driverscan" "$driverscan" 80
    
    local suspicious_drv
    suspicious_drv=$(printf '%s\n' "$driverscan" | grep -iE '(non-standard|suspicious|no-service|no-associate|malware|unknown|unsigned)' | head -n 30)
    if [[ -n "$suspicious_drv" ]]; then
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "Suspicious driver characteristics" \
        "$f" \
        "Driver scan found drivers with non-standard characteristics: $(echo "$suspicious_drv" | wc -l) flag(s)." \
        "HIGH" \
        --evidence "$(echo "$suspicious_drv" | head -n 10)" \
        --recommend "Investigate each flagged driver's file path, size, and service" \
        --recommend "Check driver signature status" \
        --recommend "Cross-reference with ssdt hooks from the same driver"
    fi
    
    local unknown_paths
    unknown_paths=$(printf '%s\n' "$driverscan" | grep -iE '(Users/|AppData/|Temp/|Downloads/|ProgramData/)' | grep -iE '\.(sys|drv)$' | head -n 20)
    if [[ -n "$unknown_paths" ]]; then
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "Drivers loaded from non-system paths" \
        "$f" \
        "Drivers found in user-writable directories — potential malware drivers or unsigned kernel modules." \
        "HIGH" \
        --evidence "$(echo "$unknown_paths" | head -n 10)" \
        --recommend "Extract the driver file from memory or disk" \
        --recommend "Analyze driver binary for malicious functionality" \
        --recommend "Check for unsigned or invalid driver signatures"
    fi
  else
    check_result_none "Driver scan"
  fi
}

_memory_check_modscan() {
  local f="$1" vol="$2"
  report_check_header "Kernel module scan (hidden module detection)"
  
  local modscan=""
  modscan=$(_memory_run_plugin "$vol" "$f" "windows.modscan" "vol windows.modscan" 120)
  if [[ -n "$modscan" ]]; then
    playbook_output "windows.modscan" "$modscan" 80
    
    local suspicious_mods
    suspicious_mods=$(printf '%s\n' "$modscan" | grep -iE '(UNKNOWN|hidden|unlinked|non-standard|malware|rootkit)' | head -n 20)
    if [[ -n "$suspicious_mods" ]]; then
      finding_detailed "HIGH" "$CATEGORY_ANTI_FORENSICS" \
        "Suspicious kernel modules detected" \
        "$f" \
        "Module scan found $(echo "$suspicious_mods" | wc -l) module(s) with unusual characteristics — potential unlinked or hidden kernel modules." \
        "HIGH" \
        --evidence "$(echo "$suspicious_mods" | head -n 10)" \
        --recommend "Compare modscan with modules output to find unlinked modules" \
        --recommend "Analyze each suspicious module's base address and size" \
        --recommend "Check module name against known rootkit signatures"
    fi
  else
    check_result_none "Module scan"
  fi
}

# ─── Service & Persistence ────────────────────────────────────────────

_memory_check_services() {
  local f="$1" vol="$2"
  report_check_header "Service analysis"
  
  local svcscan=""
  svcscan=$(_memory_run_plugin "$vol" "$f" "windows.svcscan" "vol windows.svcscan" 120)
  if [[ -n "$svcscan" ]]; then
    playbook_output "windows.svcscan" "$svcscan" 80
    
    local suspicious_svc
    suspicious_svc=$(printf '%s\n' "$svcscan" | grep -iE '(auto-start|auto_start| SYSTEM| LocalSystem|SERVICE_AUTO_START|start=auto)' | head -n 40)
    if [[ -n "$suspicious_svc" ]]; then
      playbook_output "Auto-start services" "$suspicious_svc" 40
    fi
    
    local svc_paths
    svc_paths=$(printf '%s\n' "$svcscan" | grep -iE '(Users/|AppData/|Temp/|Downloads/|ProgramData/)' | grep -iE '\.(exe|sys|drv)$' | head -n 20)
    if [[ -n "$svc_paths" ]]; then
      finding_detailed "HIGH" "$CATEGORY_PERSISTENCE" \
        "Services pointing to non-standard paths" \
        "$f" \
        "Service scan found services with executable paths in user-writable directories — potential persistence mechanism." \
        "HIGH" \
        --evidence "$(echo "$svc_paths" | head -n 10)" \
        --recommend "Investigate each service's configuration and binary" \
        --recommend "Check for masquerading — service name mimicking system services" \
        --recommend "Compare service startup type with disk forensics"
    fi
  else
    check_result_none "Service analysis"
  fi
}

_memory_check_scheduled_tasks() {
  local f="$1" vol="$2"
  report_check_header "Scheduled tasks in memory"
  
  local stasks=""
  stasks=$(_memory_run_plugin "$vol" "$f" "windows.scheduled_tasks" "vol windows.scheduled_tasks" 120)
  if [[ -n "$stasks" ]]; then
    playbook_output "windows.scheduled_tasks" "$stasks" 80
    
    local suspicious_tasks
    suspicious_tasks=$(printf '%s\n' "$stasks" | grep -iE '(Users/|AppData/|Temp/|Downloads/|ProgramData/)' | grep -iE '\.(exe|bat|cmd|ps1|vbs|js)$' | head -n 20)
    if [[ -n "$suspicious_tasks" ]]; then
      finding_detailed "HIGH" "$CATEGORY_PERSISTENCE" \
        "Scheduled tasks with non-standard paths" \
        "$f" \
        "Scheduled task analysis found tasks pointing to executables in user-writable directories — potential persistence." \
        "HIGH" \
        --evidence "$(echo "$suspicious_tasks" | head -n 10)" \
        --recommend "Investigate each task's action, trigger, and principal" \
        --recommend "Check if task runs as SYSTEM or elevated" \
        --recommend "Cross-reference with task scheduler artifacts on disk"
    fi
    
    local encoded_tasks
    encoded_tasks=$(printf '%s\n' "$stasks" | grep -iE '(powershell|-enc|-EncodedCommand|FromBase64String|IEX|Invoke-Expression|certutil|bitsadmin|mshta|rundll32)' | head -n 10)
    if [[ -n "$encoded_tasks" ]]; then
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "Scheduled tasks with encoded/suspicious commands" \
        "$f" \
        "Task command line contains encoded PowerShell, LOLBin invocation, or suspicious download patterns." \
        "HIGH" \
        --evidence "$(echo "$encoded_tasks" | head -n 10)" \
        --recommend "Decode the command payloads" \
        --recommend "Investigate the task creator and last run time" \
        --recommend "Check for corresponding registry Run keys"
    fi
  else
    check_result_none "Scheduled tasks"
  fi
}

_memory_check_mutable_objects() {
  local f="$1" vol="$2"
  report_check_header "Mutex and mutant object analysis"
  
  local mutantscan=""
  mutantscan=$(_memory_run_plugin "$vol" "$f" "windows.mutantscan" "vol windows.mutantscan" 100)
  if [[ -n "$mutantscan" ]]; then
    playbook_output "windows.mutantscan" "$mutantscan" 60
    
    local notable_mutexes
    notable_mutexes=$(printf '%s\n' "$mutantscan" | grep -iE '(Global\\.|Local\\.|\\__|malware|mutex|name)' | head -n 30)
    if [[ -n "$notable_mutexes" ]]; then
      playbook_output "Notable mutex names" "$notable_mutexes" 30
    fi
  else
    check_result_none "Mutex analysis"
  fi
}

# ─── Registry Analysis ────────────────────────────────────────────────

_memory_check_registry() {
  local f="$1" vol="$2"
  report_check_header "Registry analysis from memory"
  
  _memory_check_registry_keys "$f" "$vol"
}

_memory_check_registry_keys() {
  local f="$1" vol="$2"
  report_check_header "Registry key extraction (Winlogon, Run, UserAssist)"
  
  local reg_keys=""
  reg_keys=$(_memory_run_plugin "$vol" "$f" "windows.registry.printkey" "vol windows.registry.printkey" 150)
  if [[ -n "$reg_keys" ]]; then
    playbook_output "windows.registry.printkey" "$reg_keys" 60
    
    local winlogon_keys
    winlogon_keys=$(printf '%s\n' "$reg_keys" | grep -iE '(Winlogon|Userinit|Shell|Notify|AutoAdminLogon|DefaultDomainName|DefaultUserName|DefaultPassword)' | head -n 30)
    if [[ -n "$winlogon_keys" ]]; then
      finding_detailed "HIGH" "$CATEGORY_PERSISTENCE" \
        "Winlogon registry keys in memory" \
        "$f" \
        "Memory-resident Winlogon registry keys found — potential persistence mechanism modification." \
        "HIGH" \
        --evidence "$(echo "$winlogon_keys" | head -n 15)" \
        --recommend "Check Userinit for tampered paths (should be userinit.exe,)" \
        --recommend "Check Shell for deviation from explorer.exe" \
        --recommend "Check Notify subkeys for legacy CSP/persistence" \
        --recommend "Check AutoAdminLogon + DefaultPassword for credential exposure"
    fi
    
    local run_keys
    run_keys=$(printf '%s\n' "$reg_keys" | grep -iE '(Run|RunOnce|RunServices|RunServicesOnce)' | head -n 30)
    if [[ -n "$run_keys" ]]; then
      playbook_output "Run key entries" "$run_keys" 40
    fi
  else
    check_result_none "Registry key extraction"
  fi
  
  local userassist=""
  userassist=$(_memory_run_plugin "$vol" "$f" "windows.registry.userassist" "vol windows.registry.userassist" 100)
  if [[ -n "$userassist" ]]; then
    playbook_output "windows.registry.userassist" "$userassist" 60
    
    local suspicious_ua
    suspicious_ua=$(printf '%s\n' "$userassist" | grep -iE '(powershell|cmd|msiexec|certutil|bitsadmin|mshta|wscript|cscript|regsvr32|rundll32|handle|procmon|autoruns)' | head -n 20)
    if [[ -n "$suspicious_ua" ]]; then
      finding_detailed "INTERESTING" "$CATEGORY_EXECUTION" \
        "UserAssist entries for suspicious executables" \
        "$f" \
        "UserAssist (ROT13-decoded) shows execution history for potentially suspicious executables." \
        "MEDIUM" \
        --evidence "$(echo "$suspicious_ua" | head -n 10)" \
        --recommend "Decode ROT13 paths and check against known malware" \
        --recommend "Cross-reference with Prefetch and Shellbags for execution timeline"
    fi
  else
    check_result_none "UserAssist"
  fi
  
  local shimcache_mem=""
  shimcache_mem=$(_memory_run_plugin "$vol" "$f" "windows.registry.shimcachemem" "vol windows.registry.shimcachemem" 100)
  if [[ -n "$shimcache_mem" ]]; then
    playbook_output "windows.registry.shimcachemem" "$shimcache_mem" 60
    
    local suspicious_shim
    suspicious_shim=$(printf '%s\n' "$shimcache_mem" | grep -iE '(Users/|AppData/|Temp/|Downloads/)' | head -n 20)
    if [[ -n "$suspicious_shim" ]]; then
      playbook_output "Shimcache entries from user paths" "$suspicious_shim" 30
    fi
  else
    check_result_none "Shimcache from memory"
  fi
  
  local amcache_mem=""
  amcache_mem=$(_memory_run_plugin "$vol" "$f" "windows.registry.amcache" "vol windows.registry.amcache" 100)
  if [[ -n "$amcache_mem" ]]; then
    playbook_output "windows.registry.amcache" "$amcache_mem" 60
    
    local suspicious_amc
    suspicious_amc=$(printf '%s\n' "$amcache_mem" | grep -iE '(Users/|AppData/|Temp/|Downloads/)' | head -n 20)
    if [[ -n "$suspicious_amc" ]]; then
      playbook_output "Amcache entries from user paths" "$suspicious_amc" 30
    fi
  else
    check_result_none "Amcache from memory"
  fi
}

# ─── Credential Extraction ────────────────────────────────────────────

_memory_check_credentials() {
  local f="$1" vol="$2"
  report_check_header "Credential extraction"
  
  _memory_check_cachedump "$f" "$vol"
  _memory_check_lsadump "$f" "$vol"
}

_memory_check_cachedump() {
  local f="$1" vol="$2"
  report_check_header "Cached domain credentials"
  
  local cachedump=""
  cachedump=$(_memory_run_plugin "$vol" "$f" "windows.cachedump" "vol windows.cachedump" 150)
  if [[ -n "$cachedump" ]]; then
    playbook_output "windows.cachedump" "$cachedump" 80
    
    local cached_count
    cached_count=$(printf '%s\n' "$cachedump" | grep -cE 'CACHE_|NL\$')
    if [[ -n "$cached_count" ]] && [[ "$cached_count" -gt 0 ]]; then
      finding_detailed "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
        "Cached domain credentials found in memory" \
        "$f" \
        "Cachedump found $cached_count cached domain credential(s) — possible NTLM hash material for offline cracking." \
        "HIGH" \
        --evidence "$(echo "$cachedump" | head -n 10)" \
        --recommend "Extract cached hashes for offline cracking" \
        --recommend "Cross-reference with hashdump for local account coverage" \
        --recommend "Check if cached credentials belong to administrative accounts"
    fi
  else
    check_result_none "Cached domain credentials"
  fi
}

_memory_check_lsadump() {
  local f="$1" vol="$2"
  report_check_header "LSA secrets extraction"
  
  local lsadump=""
  lsadump=$(_memory_run_plugin "$vol" "$f" "windows.lsadump" "vol windows.lsadump" 150)
  if [[ -n "$lsadump" ]]; then
    playbook_output "windows.lsadump" "$lsadump" 80
    
    local sensitive_secrets
    sensitive_secrets=$(printf '%s\n' "$lsadump" | grep -iE '(password|secret|key|credential|service|account|RDP|m常用|MySQL|SQL|Oracle|VMware|vCenter|admin)' | head -n 20)
    if [[ -n "$sensitive_secrets" ]]; then
      finding_detailed "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
        "LSA secrets with sensitive material" \
        "$f" \
        "LSA secrets extraction found references to passwords, service accounts, or credentials in memory." \
        "HIGH" \
        --evidence "$(echo "$sensitive_secrets" | head -n 10)" \
        --recommend "Extract and secure all LSA secrets immediately" \
        --recommend "Crack any recovered password hashes" \
        --recommend "Rotate credentials for affected service accounts" \
        --recommend "Investigate which process accessed the LSA secrets"
    fi
  else
    check_result_none "LSA secrets"
  fi
}

# ─── Clipboard Analysis ───────────────────────────────────────────────

_memory_check_clipboard() {
  local f="$1" vol="$2"
  report_check_header "Clipboard content analysis"
  
  local clipboard=""
  clipboard=$(_memory_run_plugin "$vol" "$f" "windows.clipboard" "vol windows.clipboard" 100)
  if [[ -n "$clipboard" ]]; then
    playbook_output "windows.clipboard" "$clipboard" 60
    
    local sensitive_clip
    sensitive_clip=$(printf '%s\n' "$clipboard" | grep -iE '(password|secret|key|token|credential|SSH|http|https|hxxp|bitcoin|eth:|0x[0-9a-fA-F]{40}|[a-zA-Z0-9_-]{32,})' | head -n 20)
    if [[ -n "$sensitive_clip" ]]; then
      finding_detailed "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
        "Sensitive content in clipboard" \
        "$f" \
        "Clipboard analysis found potentially sensitive material — passwords, keys, tokens, cryptocurrency addresses, or long alphanumeric strings." \
        "HIGH" \
        --evidence "$(echo "$sensitive_clip" | head -n 10)" \
        --recommend "Investigate which process placed this content on the clipboard" \
        --recommend "Check if clipboard content corresponds to credential harvesting" \
        --recommend "Cross-reference with process list for clipboard ownership"
    fi
  else
    check_result_none "Clipboard content (not available in this Volatility version)"
  fi
}

# ─── Timeline ─────────────────────────────────────────────────────────

_memory_check_timeliner() {
local f="$1" vol="$2"
report_check_header "Memory timeline reconstruction"
  
local timeliner=""
timeliner=$(_memory_run_plugin "$vol" "$f" "timeliner.Timeliner" "vol timeliner.Timeliner" 200)
if [[ -n "$timeliner" ]]; then
  playbook_output "timeliner.Timeliner" "$timeliner" 80
    
  local suspicious_timeline
  suspicious_timeline=$(printf '%s\n' "$timeliner" | grep -iE '(process_create|thread_create|file_create|registry_set|service_start|scheduled_task|timer|mutex|callback)' | head -n 40)
  if [[ -n "$suspicious_timeline" ]]; then
    playbook_output "Notable timeline events" "$suspicious_timeline" 40
  fi
else
  check_result_none "Timeline reconstruction"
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
    # Recovery/parser unavailable: still run the base juicy scan on raw bytes
    # so the memory module does not silently no-op.
    if (( JUICY_SCAN )) && declare -F juicy_scan >/dev/null 2>&1; then
      log_dim "  No memory plugins available — running base juicy scan on raw image"
      juicy_scan "$f" "memory"
    fi
    return
  fi

  log_value "Target:" "$f"
  log_value "Size:" "$(size_h "$f")"
  log_value "SHA256:" "$(sha256 "$f")"
  log_value "Volatility:" "$vol"

  _memory_check_profile "$f" "$vol"
  _memory_check_processes "$f" "$vol"
  _memory_check_network "$f" "$vol"
  _memory_check_dlls "$f" "$vol"

  if [[ "$MODE" == "deep" ]]; then
    info "Deep memory analysis (--deep enabled) -- running full plugin suite"
    _memory_check_psscan "$f" "$vol"
    _memory_check_malfind "$f" "$vol"
    _memory_check_envars "$f" "$vol"
    _memory_check_privileges "$f" "$vol"
    _memory_check_getsids "$f" "$vol"
    _memory_check_handles "$f" "$vol"
    _memory_check_filescan "$f" "$vol"
    _memory_check_vadinfo "$f" "$vol"
    _memory_check_yarascan "$f" "$vol"
    _memory_check_rootkit "$f" "$vol"
    _memory_check_drivers "$f" "$vol"
    _memory_check_services "$f" "$vol"
    _memory_check_scheduled_tasks "$f" "$vol"
    _memory_check_mutable_objects "$f" "$vol"
    _memory_check_registry "$f" "$vol"
    _memory_check_credentials "$f" "$vol"
    _memory_check_clipboard "$f" "$vol"
    _memory_check_cmdscan "$f" "$vol"
    _memory_check_timeliner "$f" "$vol"
  fi
}
