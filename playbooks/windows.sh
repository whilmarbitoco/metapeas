#!/usr/bin/env bash
# MetaPEAS — Windows Artifact Playbook
# Prefetch, Amcache, Shimcache, Event Logs, Registry, LNK, Jump Lists,
# Recycle Bin, Browser data, SRUM analysis from disk images via TSK.

source "$ROOT/playbooks/_common.sh"

playbook_windows() {
  local f="$1"
  local work="${2:-$TMPROOT/windows-$RANDOM}"
  mkdir -p "$work"

  playbook_header "WINDOWS ARTIFACT ANALYSIS"

  if ! playbook_require fls "Windows filesystem traversal"; then
    return
  fi

  local all_files="$work/fls_all.txt"
  playbook_run "fls-recursive" fls -r "$f" 2>/dev/null > "$all_files"

  local total_files
  total_files=$(wc -l < "$all_files" 2>/dev/null || true)
  log_value "Total filesystem entries" "$total_files"

  if (( total_files == 0 )); then
    check_result_none "Windows filesystem entries"
    return
  fi

  _windows_check_prefetch "$f" "$work" "$all_files"
  _windows_check_amcache "$f" "$work" "$all_files"
  _windows_check_shimcache "$f" "$work" "$all_files"
  _windows_check_eventlogs "$f" "$work" "$all_files"
  _windows_check_eventlogs_parse "$f" "$work" "$all_files"
  _windows_check_registry "$f" "$work" "$all_files"
  _windows_check_shellbags "$f" "$work" "$all_files"
  _windows_check_usb "$f" "$work" "$all_files"
  _windows_check_tasks "$f" "$work" "$all_files"
  _windows_check_winlogon_reg "$f" "$work" "$all_files"
  _windows_check_lnk "$f" "$work" "$all_files"
  _windows_check_jumplists "$f" "$work" "$all_files"
  _windows_check_recyclebin "$f" "$work" "$all_files"
  _windows_check_browser "$f" "$work" "$all_files"
  _windows_check_srum "$f" "$work" "$all_files"
}

# ─── Prefetch Analysis ──────────────────────────────────────────────────────
_windows_check_prefetch() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Prefetch analysis"

  local pf_entries
  pf_entries=$(grep -i '\.pf$' "$all_files" 2>/dev/null)

  if [[ -z "$pf_entries" ]]; then
    check_result_none "Prefetch files"
    return
  fi

  local pf_count
  pf_count=$(printf '%s\n' "$pf_entries" | wc -l)
  log_value "Prefetch entries" "$pf_count"

  # Build a set of downloaded/temp executables for cross-reference
  local dl_temp_exes="$work/dl_temp_exes.txt"
  : > "$dl_temp_exes"
  grep -iE '(Downloads|Temp|AppData\\Local\\Temp).*\.(exe|dll|scr|com|msi|bat|cmd|ps1)' "$all_files" 2>/dev/null \
    | sed 's/.*[\\/]//' | sort -u > "$dl_temp_exes"

  while IFS= read -r line; do
    local filename inode
    inode=$(printf '%s' "$line" | awk '{print $1}')
    filename=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  r/r  //' | sed 's/.*[\\/]//')

    # Extract executable name from Prefetch pattern: NAME-HASH.pf
    local exe_name
    exe_name=$(printf '%s' "$filename" | sed 's/-[A-F0-9]\{8\}\.pf$//i' | sed 's/\.pf$//i')

    log_dim "  [$inode] $filename"

    # Cross-reference: was this executable previously in Downloads or Temp?
    if [[ -n "$exe_name" ]] && grep -qiF "$exe_name" "$dl_temp_exes" 2>/dev/null; then
      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_EXECUTION" \
        "Prefetch for executable originating from Downloads/Temp" \
        "$f" \
        "Prefetch file $filename detected for $exe_name which also appears in user Downloads or Temp directories. This pattern is consistent with downloaded malware execution or user-initiated program install from untrusted source." \
        "MEDIUM" \
        --evidence "Prefetch file: $filename (inode $inode)" \
        --evidence "Executable name extracted: $exe_name" \
        --evidence "Executable also found in Downloads/Temp directories" \
        --recommend "Extract Prefetch file with icat for LastRun time analysis" \
        --recommend "Cross-reference with Amcache for full execution timeline" \
        --recommend "Extract and analyze the original executable from Downloads/Temp"
    fi

    # Try to extract the Prefetch file for Last Run time
    if cmd_exists icat; then
      local pf_extracted="$work/pf_${inode}.pf"
      icat "$f" "$inode" 2>/dev/null > "$pf_extracted"
      if [[ -s "$pf_extracted" ]]; then
        local pf_size
        pf_size=$(wc -c < "$pf_extracted" 2>/dev/null || true)
        log_dim "    Extracted: ${pf_size} bytes"

        # Parse LastRun timestamp from the extracted PF file
        local lastrun_ts run_count pf_created pf_modified pf_accessed
        lastrun_ts=$(_parse_prefetch_lasterun "$pf_extracted")
        run_count=$(_parse_prefetch_runcount "$pf_extracted")
        pf_created=$(stat -c '%Y' "$pf_extracted" 2>/dev/null || echo 0)
        pf_modified=$(stat -c '%y' "$pf_extracted" 2>/dev/null | cut -d'.' -f1 || echo "unknown")
        pf_accessed=$(stat -c '%x' "$pf_extracted" 2>/dev/null | cut -d'.' -f1 || echo "unknown")

        # PF file creation time = first execution (approximately, minus 10s)
        # PF file modification time = last execution (approximately, minus 10s)
        if [[ -n "$lastrun_ts" ]]; then
          log_value "LastRun (internal)" "$(normalize_timestamp epoch "$lastrun_ts")"
          correlate_event_record "$(normalize_timestamp epoch "$lastrun_ts" 2>/dev/null || echo '')" \
            "prefetch" "EXECUTE" "$exe_name (LastRun: $(normalize_timestamp epoch "$lastrun_ts"))" ""
        fi
        if [[ -n "$run_count" ]] && (( run_count > 0 )); then
          log_value "Run count (internal)" "$run_count"
        fi
        log_dim "    PF file modified: $pf_modified"
        log_dim "    PF file accessed: $pf_accessed"

        # Flag high run count (>50 executions = frequent use, possibly automated)
        if [[ -n "$run_count" ]] && (( run_count > 50 )); then
          finding_detailed \
            "INTERESTING" "$CATEGORY_EXECUTION" \
            "High execution count for $exe_name" "$f" \
            "Prefetch file for $exe_name records $run_count executions. High run counts may indicate automated/scripted execution, persistence, or frequently used legitimate software." \
            "LOW" \
            --evidence "Executable: $exe_name" \
            --evidence "Run count: $run_count" \
            --evidence "LastRun: $([[ -n "$lastrun_ts" ]] && echo "$(normalize_timestamp epoch "$lastrun_ts")" || echo "unparsed")" \
            --recommend "Correlate with other execution artifacts (Amcache, Shimcache, EVTX 4688)" \
            --recommend "Review the executable's purpose and origin"
        fi

        # Cross-reference: was this executable previously in Downloads or Temp?
        if [[ -n "$exe_name" ]] && grep -qiF "$exe_name" "$dl_temp_exes" 2>/dev/null; then
          finding_detailed \
            "POTENTIAL" \
            "$CATEGORY_EXECUTION" \
            "Prefetch for executable originating from Downloads/Temp" \
            "$f" \
            "Prefetch file $filename detected for $exe_name which also appears in user Downloads or Temp directories. This pattern is consistent with downloaded malware execution or user-initiated program install from untrusted source." \
            "MEDIUM" \
            --evidence "Prefetch file: $filename (inode $inode)" \
            --evidence "Executable name extracted: $exe_name" \
            --evidence "Executable also found in Downloads/Temp directories" \
            --evidence "LastRun: $([[ -n "$lastrun_ts" ]] && echo "$(normalize_timestamp epoch "$lastrun_ts")" || echo "unparsed")" \
            --recommend "Extract Prefetch file with icat for LastRun time analysis" \
            --recommend "Cross-reference with Amcache for full execution timeline" \
            --recommend "Extract and analyze the original executable from Downloads/Temp"
        fi
      fi
    fi
  done <<< "$pf_entries"
}

# ─── Prefetch Binary Parsers (best-effort, no external deps) ──────────────────
# PF v2 (Vista+): header starts with 8-byte sig, then version/headersize etc.
# LastRun FILETIME is at offset 0x80 in the standard PF v2 layout.
# Run count is at offset 0x98 in PF v2.
# We use dd + hex to extract these without python/struct dependencies.

_parse_prefetch_lasterun() {
  local pf="$1"
  local size
  size=$(wc -c < "$pf" 2>/dev/null || echo 0)
  (( size < 256 )) && return

  # Read 8 bytes at offset 0x80 (standard PF v2 LastRun FILETIME location)
  local lasterun_hex
  lasterun_hex=$(dd if="$pf" bs=1 skip=$(( 0x80 )) count=8 2>/dev/null | xxd -p -l 8 2>/dev/null | tr -d '\n ')
  [[ -z "$lasterun_hex" ]] && return

  # FILETIME: 64-bit little-endian, 100-ns intervals since 1601-01-01
  # Valid range: after 2000-01-01 (0x01B4DEAD66140000) and before 2100
  local low_bytes high_bytes
  low_bytes=$(printf '%s' "$lasterun_hex" | cut -c9-16 2>/dev/null || true)
  high_bytes=$(printf '%s' "$lasterun_hex" | cut -c1-8 2>/dev/null || true)

  # Swap: FILETIME is stored as two 32-bit halves (high, low) in LE
  local full_hex="${low_bytes}${high_bytes}"
  [[ ${#full_hex} -ne 16 ]] && return

  # Convert to decimal via python3 if available
  if cmd_exists python3; then
    python3 -c "
import struct, sys
try:
    ft = struct.unpack('<Q', bytes.fromhex('$full_hex'))[0]
    # Valid FILETIME: after 2000 and before 2100
    if ft > 0x01B4DEAD66140000 and ft < 0x023C429408D00000:
        print(ft)
    else:
        print('')
except Exception:
    print('')
" 2>/dev/null
  fi
}

_parse_prefetch_runcount() {
  local pf="$1"
  local size
  size=$(wc -c < "$pf" 2>/dev/null || echo 0)
  (( size < 256 )) && return

  # Run count at offset 0x98 in PF v2 (4 bytes, unsigned int)
  local runcount_hex
  runcount_hex=$(dd if="$pf" bs=1 skip=$(( 0x98 )) count=4 2>/dev/null | xxd -p -l 4 2>/dev/null | tr -d '\n ')
  [[ -z "$runcount_hex" ]] && return

  if cmd_exists python3; then
    python3 -c "
import struct, sys
try:
    rc = struct.unpack('<I', bytes.fromhex('$runcount_hex'))[0]
    print(rc)
except Exception:
    print('')
" 2>/dev/null
  fi
}

# ─── Amcache Analysis ───────────────────────────────────────────────────────
_windows_check_amcache() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Amcache analysis"

  local amcache
  amcache=$(grep -i 'Amcache\.hve' "$all_files" 2>/dev/null)

  if [[ -z "$amcache" ]]; then
    check_result_none "Amcache.hve"
    return
  fi

  log_value "Amcache" "found"

  while IFS= read -r line; do
    local inode
    inode=$(printf '%s' "$line" | awk '{print $1}')
    local path
    path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')
    log_dim "  Path: $path (inode $inode)"

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_EXECUTION" \
      "Amcache.hve registry hive present" \
      "$f" \
      "Amcache.hve found at $path. This registry hive records execution history including SHA1 hashes, install dates, and file sizes for recently executed programs. It is a critical artifact for program execution forensics." \
      "MEDIUM" \
      --evidence "Amcache.hve location: $path" \
      --evidence "Inode: $inode" \
      --recommend "Extract Amcache.hve with icat for offline parsing" \
      --recommend "Use AmcacheParser or similar tool to parse Shims/Uninstall/Programs keys" \
      --recommend "Cross-reference Amcache entries with Prefetch for execution timeline"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Amcache.hve at $path" ""

    # Extract and scan Amcache.hve for SHA1 hashes, suspicious paths, and file sizes
    if cmd_exists icat && cmd_exists strings; then
      local amcache_extracted="$work/amcache_${inode}.hve"
      icat "$f" "$inode" 2>/dev/null > "$amcache_extracted"
      if [[ -s "$amcache_extracted" ]]; then
        log_dim "  Extracted: $(wc -c < "$amcache_extracted") bytes"

        # Scan for SHA1 hashes (FileId format: "0000" + 40-char hex SHA1)
        local sha1_hashes
        sha1_hashes=$(strings -n 44 "$amcache_extracted" 2>/dev/null \
          | grep -oE '^0000[a-fA-F0-9]{40}$' | head -n 20)
        if [[ -n "$sha1_hashes" ]]; then
          local sha1_count
          sha1_count=$(printf '%s\n' "$sha1_hashes" | wc -l)
          log_value "SHA1 hashes found" "$sha1_count"
          log_dim "  Sample hashes (for VirusTotal pivoting):"
          printf '%s\n' "$sha1_hashes" | head -n 5 | while IFS= read -r h; do
            [[ -n "$h" ]] && log_dim "    $h"
          done
        fi

        # Scan for suspicious executable paths (user-writable directories)
        local suspicious_paths
        suspicious_paths=$(strings -n 8 "$amcache_extracted" 2>/dev/null \
          | grep -iE '(\\Users\\|\\ProgramData\\|\\Windows\\Temp\\|\\AppData\\)' \
          | grep -iE '\.(exe|dll|sys|bat|cmd|ps1|vbs|scr|com|hta)$' \
          | head -n 15)
        if [[ -n "$suspicious_paths" ]]; then
          local susp_count
          susp_count=$(printf '%s\n' "$suspicious_paths" | wc -l)
          log_value "Suspicious executable paths" "$susp_count"
          log_dim "  Executables in user-writable locations:"
          printf '%s\n' "$suspicious_paths" | head -n 10 | while IFS= read -r sp; do
            [[ -n "$sp" ]] && log_dim "    $sp"
          done

          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Amcache entries in user-writable directories" \
            "$f" \
            "$susp_count executable paths found in Amcache.hve located in user-writable or temporary directories (Users/AppData/ProgramData/Temp). Malware frequently executes from these locations to evade detection." \
            "HIGH" \
            --evidence "Suspicious paths: $susp_count" \
            --evidence "$(printf '%s\n' "$suspicious_paths" | head -5)" \
            --recommend "Cross-reference each path with Prefetch files for execution evidence" \
            --recommend "Extract and analyze the referenced executables" \
            --recommend "Check VirusTotal for SHA1 hashes of the executables" \
            --recommend "Correlate with Event ID 4688 for execution timestamps"
        fi

        # Scan for unsigned executables (no publisher)
        local unsigned_entries
        unsigned_entries=$(strings -n 8 "$amcache_extracted" 2>/dev/null \
          | grep -iE '\.exe$|\.dll$|\.sys$' \
          | grep -ivE '(\\Windows\\System32\\|\\Windows\\SysWOW64\\|\\Program Files\\|\\ProgramFiles\\|\\WindowsApps\\)' \
          | head -n 10)
        if [[ -n "$unsigned_entries" ]]; then
          log_dim "  Non-system executable references:"
          printf '%s\n' "$unsigned_entries" | while IFS= read -r ue; do
            [[ -n "$ue" ]] && log_dim "    $ue"
          done
        fi

        rm -f "$amcache_extracted"
      fi
    fi
  done <<< "$amcache"
}

# ─── Shimcache Analysis ─────────────────────────────────────────────────────
_windows_check_shimcache() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Shimcache (AppCompatCache) analysis"

  local shimcache
  shimcache=$(grep -iE 'AppCompatCache|SYSTEM' "$all_files" 2>/dev/null \
    | grep -i 'System32[/\\]config[/\\]SYSTEM')

  if [[ -z "$shimcache" ]]; then
    check_result_none "AppCompatCache (Shimcache)"
    return
  fi

  log_value "Shimcache source" "SYSTEM registry hive found"

  while IFS= read -r line; do
    local inode
    inode=$(printf '%s' "$line" | awk '{print $1}')
    local path
    path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')
    log_dim "  Path: $path (inode $inode)"

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_EXECUTION" \
      "SYSTEM hive with AppCompatCache (Shimcache) present" \
      "$f" \
      "SYSTEM registry hive at $path contains AppCompatCache entries. Shimcache records recently executed programs and can reveal execution history even when Prefetch or Amcache have been cleared." \
      "MEDIUM" \
      --evidence "SYSTEM hive location: $path" \
      --evidence "Inode: $inode" \
      --recommend "Extract SYSTEM hive with icat for offline analysis" \
      --recommend "Parse AppCompatCache key with AmcacheParser or registry tools" \
      --recommend "Cross-reference Shimcache entries with Prefetch and Amcache"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "SYSTEM hive with Shimcache: $path" ""
  done <<< "$shimcache"
}

# ─── Event Log Analysis ─────────────────────────────────────────────────────
_windows_check_eventlogs() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Windows Event Log analysis"

  local evtx_files
  evtx_files=$(grep -iE '\.evtx$' "$all_files" 2>/dev/null)

  if [[ -z "$evtx_files" ]]; then
    check_result_none "Event Log files (.evtx)"
    return
  fi

  local evtx_count
  evtx_count=$(printf '%s\\n' "$evtx_files" | wc -l)
  log_value "Event Log files" "$evtx_count"

  # List all found event logs
  while IFS= read -r line; do
    local inode logname
    inode=$(printf '%s' "$line" | awk '{print $1}')
    logname=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\\\/]//')
    log_dim "  [$inode] $logname"
  done <<< "$evtx_files"

  # Dispatch each .evtx file to the EVTX playbook for full analysis
  if cmd_exists playbook_evtx; then
    while IFS= read -r line; do
      local inode logname evtx_path
      inode=$(printf '%s' "$line" | awk '{print $1}')
      logname=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\\\/]//')
      evtx_path="$work/evtx_${inode}_${logname}"
      icat "$f" "$inode" 2>/dev/null > "$evtx_path"
      if [[ -s "$evtx_path" ]]; then
        log_dim "  → Dispatching: $logname (extracted $(wc -c < "$evtx_path") bytes)"
        playbook_evtx "$evtx_path" "$work/evtx_${inode}"
        rm -f "$evtx_path"
      else
        log_dim "  → Could not extract: $logname"
      fi
    done <<< "$evtx_files"
  else
    log_dim "  EVTX playbook not available — raw detection only"
  fi

  finding_detailed \
    "INTERESTING" \
    "$CATEGORY_RECONNAISSANCE" \
    "Windows Event Log files found" \
    "$f" \
    "$evtx_count Windows Event Log (.evtx) file(s) detected. Event logs record system, security, and application activity including logon events, process creation, privilege use, and policy changes." \
    "MEDIUM" \
    --evidence "Event Log count: $evtx_count" \
    --evidence "Logs found in C:\\Windows\\System32\\winevt\\Logs\\" \
    --recommend "Extract .evtx files with icat for offline analysis" \
    --recommend "Use EvtxECmd or similar tool to parse event logs" \
    --recommend "Prioritize Security, System, and PowerShell logs" \
    --recommend "Look for event IDs 4624/4625 (logon success/failure), 4688 (process create), 4672 (privilege use)"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "DISCOVERED" "Event logs: $evtx_count .evtx files" ""
}

# ─── Registry Hive Analysis ─────────────────────────────────────────────────
_windows_check_registry() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Registry hive analysis"

  # Find standard registry hives
  local reg_hives
  reg_hives=$(grep -iE '(NTUSER\.DAT|SAM$|SYSTEM$|SOFTWARE$|SECURITY$)' "$all_files" 2>/dev/null \
    | grep -iE 'System32[/\\]config[/\\]|[Uu]ser[sS]?[/\\][^/\\]+[/\\](NTUSER\.DAT)$' | head -n 50)

  if [[ -z "$reg_hives" ]]; then
    check_result_none "Registry hives"
    return
  fi

  local hive_count
  hive_count=$(printf '%s\\n' "$reg_hives" | wc -l)
  log_value "Registry hives found" "$hive_count"

  while IFS= read -r line; do
    local inode hive_name
    inode=$(printf '%s' "$line" | awk '{print $1}')
    hive_name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')
    log_dim "  [$inode] $hive_name"
  done <<< "$reg_hives"

  # Check NTUSER.DAT for Run keys (persistence indicators)
  local ntuser_files
  ntuser_files=$(printf '%s\\n' "$reg_hives" | grep -i 'NTUSER\.DAT$')

  if [[ -n "$ntuser_files" ]]; then
    while IFS= read -r line; do
      local inode
      inode=$(printf '%s' "$line" | awk '{print $1}')
      local extracted="$work/ntuser_${inode}.dat"
      icat "$f" "$inode" 2>/dev/null > "$extracted"

      if [[ -s "$extracted" ]]; then
        local run_keys
        run_keys=$(strings -n 8 "$extracted" 2>/dev/null \
          | grep -iE 'CurrentVersion\\\\Run|CurrentVersion\\\\RunOnce|CurrentVersion\\\\RunOnceEx' \
          | head -n 20)

        if [[ -n "$run_keys" ]]; then
          log_value "Run key entries" "$(printf '%s\\n' "$run_keys" | wc -l)"

          finding_detailed \
            "POTENTIAL" \
            "$CATEGORY_PERSISTENCE" \
            "Registry Run key entries detected in NTUSER.DAT" \
            "$f" \
            "CurrentVersion\\Run or RunOnce entries found in NTUSER.DAT. These keys are a common persistence mechanism used by malware and legitimate software to execute programs at user logon." \
            "HIGH" \
            --evidence "Run key entries found:" \
            --evidence "$run_keys" \
            --recommend "Extract and fully parse NTUSER.DAT with registry tools" \
            --recommend "Identify each executable referenced by Run keys" \
            --recommend "Cross-reference with Prefetch and Amcache for execution evidence" \
            --recommend "Check if referenced executables exist in suspicious locations"

          correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
            "registry" "PERSISTENCE" "Run keys in NTUSER.DAT" ""
        else
          log_dim "  No Run key entries in extracted NTUSER.DAT"
        fi

        rm -f "$extracted"
      fi
    done <<< "$ntuser_files"
  fi

  # Check SOFTWARE hive for Winlogon persistence (Userinit, Shell, Notify, AutoAdminLogon)
  local software_hive
  software_hive=$(printf '%s\n' "$reg_hives" | grep -iE 'SOFTWARE$')
  if [[ -n "$software_hive" ]]; then
    _windows_check_winlogon_reg "$f" "$work" "$software_hive"
  fi
}

# ─── Winlogon Registry Persistence Check ──────────────────────────────────────
_windows_check_winlogon_reg() {
  local f="$1" work="$2" software_hive="$3"

  report_check_header "Winlogon registry persistence check"

  # Extract the SOFTWARE hive and search for Winlogon key
  local sw_extracted="$work/software_${software_hive##*/}.dat"
  icat "$f" "$(printf '%s' "$software_hive" | awk '{print $1}')" 2>/dev/null > "$sw_extracted"

  if [[ ! -s "$sw_extracted" ]]; then
    log_dim "  Could not extract SOFTWARE hive"
    rm -f "$sw_extracted"
    return
  fi

  log_dim "  Extracted SOFTWARE hive ($(wc -c < "$sw_extracted") bytes)"

  # Winlogon key path: SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
  # Search for the Winlogon key strings in the hive
  local winlogon_strings
  winlogon_strings=$(strings -n 6 "$sw_extracted" 2>/dev/null \
    | grep -iE 'Winlogon|userinit\.exe|explorer\.exe|AutoAdminLogon|DefaultPassword' \
    | head -n 50)

  if [[ -z "$winlogon_strings" ]]; then
    check_result_none "Winlogon key in SOFTWARE hive"
    rm -f "$sw_extracted"
    return
  fi

  log_value "Winlogon key" "found in SOFTWARE hive"

  # Check for Userinit value — should be exactly "C:\Windows\system32\userinit.exe,"
  local userinit_val
  userinit_val=$(strings -n 10 "$sw_extracted" 2>/dev/null \
    | grep -iE 'userinit\.exe' | head -n 3)
  if [[ -n "$userinit_val" ]]; then
    log_dim "  Userinit value(s):"
    printf '%s\n' "$userinit_val" | while IFS= read -r uv; do
      [[ -n "$uv" ]] && log_dim "    $uv"
    done

    # Check if Userinit has been tampered with (extra path after userinit.exe,)
    if printf '%s\n' "$userinit_val" | grep -qiE 'userinit\.exe,[^,]*,'; then
      finding_detailed \
        "HIGH" \
        "$CATEGORY_PERSISTENCE" \
        "Tampered Userinit value — possible Winlogon persistence" \
        "$f" \
        "Userinit registry value contains an extra executable path after userinit.exe, — this is a classic Winlogon persistence technique (MITRE T1547.004). The appended binary runs at every interactive logon." \
        "HIGH" \
        --evidence "Userinit value: $(printf '%s\n' "$userinit_val" | head -1)" \
        --recommend "Identify the appended executable path" \
        --recommend "Extract and analyze the appended binary" \
        --recommend "Check for corresponding Prefetch/Amcache entries" \
        --recommend "Correlate with Event ID 4688 for execution evidence"
    elif printf '%s\n' "$userinit_val" | grep -qiE 'userinit\.exe$' && ! printf '%s\n' "$userinit_val" | grep -qiE 'userinit\.exe,'; then
      finding_detailed \
        "MEDIUM" \
        "$CATEGORY_PERSISTENCE" \
        "Userinit value missing trailing comma — possible tampering" \
        "$f" \
        "The Userinit value does not end with the standard trailing comma after userinit.exe. This may indicate modification." \
        "MEDIUM" \
        --evidence "Userinit value: $(printf '%s\n' "$userinit_val" | head -1)" \
        --recommend "Investigate the Userinit registry value"
    fi
  fi

  # Check for Shell value — should be exactly "explorer.exe"
  local shell_val
  shell_val=$(strings -n 8 "$sw_extracted" 2>/dev/null \
    | grep -iE 'explorer\.exe' | head -n 3)
  if [[ -n "$shell_val" ]]; then
    log_dim "  Shell value(s):"
    printf '%s\n' "$shell_val" | while IFS= read -r sv; do
      [[ -n "$sv" ]] && log_dim "    $sv"
    done

    # Check if Shell has been tampered with (extra path after explorer.exe)
    if printf '%s\n' "$shell_val" | grep -qiE 'explorer\.exe,[^,]*,'; then
      finding_detailed \
        "HIGH" \
        "$CATEGORY_PERSISTENCE" \
        "Tampered Shell value — possible Winlogon persistence" \
        "$f" \
        "Shell registry value contains an extra executable path after explorer.exe — this is a Winlogon persistence technique (MITRE T1547.004). The appended binary runs as the user shell at every logon." \
        "HIGH" \
        --evidence "Shell value: $(printf '%s\n' "$shell_val" | head -1)" \
        --recommend "Identify the appended executable path" \
        --recommend "Extract and analyze the appended binary" \
        --recommend "Check for corresponding Prefetch/Amcache entries"
    elif printf '%s\n' "$shell_val" | grep -qiE 'explorer\.exe$' && ! printf '%s\n' "$shell_val" | grep -qiE 'explorer\.exe\b.*'; then
      : # Shell looks clean
    fi
  fi

  # Check for AutoAdminLogon — if set to 1, look for DefaultPassword
  local autoadmin
  autoadmin=$(strings -n 4 "$sw_extracted" 2>/dev/null \
    | grep -iE 'AutoAdminLogon' | head -n 3)
  if [[ -n "$autoadmin" ]]; then
    log_dim "  AutoAdminLogon: $(printf '%s\n' "$autoadmin" | head -1)"
    if printf '%s\n' "$autoadmin" | grep -qiE '1|yes|true'; then
      local default_pass
      default_pass=$(strings -n 4 "$sw_extracted" 2>/dev/null \
        | grep -iE 'DefaultPassword' | head -n 3)
      if [[ -n "$default_pass" ]]; then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_INITIAL_ACCESS" \
          "AutoAdminLogon enabled with stored DefaultPassword" \
          "$f" \
          "AutoAdminLogon is set to 1 and a DefaultPassword value is present in the Winlogon key. This configures automatic logon with stored credentials — a significant security finding and potential persistence mechanism." \
          "HIGH" \
          --evidence "AutoAdminLogon: enabled" \
          --evidence "DefaultPassword: present" \
          --recommend "Disable AutoAdminLogon immediately" \
          --recommend "Remove DefaultPassword value" \
          --recommend "Investigate who configured automatic logon"
      else
        log_dim "  AutoAdminLogon enabled but no DefaultPassword found (credential may be in registry diff)"
      fi
    fi
  fi

  # Check for Notify subkeys — on modern Windows these should not exist
  local notify_keys
  notify_keys=$(strings -n 6 "$sw_extracted" 2>/dev/null \
    | grep -iE 'Winlogon.*Notify|DllName' | head -n 10)
  if [[ -n "$notify_keys" ]]; then
    log_dim "  Notify subkeys/DllName values found:"
    printf '%s\n' "$notify_keys" | while IFS= read -r nk; do
      [[ -n "$nk" ]] && log_dim "    $nk"
    done
    finding_detailed \
      "MEDIUM" \
      "$CATEGORY_PERSISTENCE" \
      "Winlogon Notify subkeys present — legacy notification package" \
      "$f" \
      "Notify subkeys or DllName values found under the Winlogon key. On modern Windows (Vista+), the Notify mechanism is deprecated and should not be present. Its presence may indicate a legacy persistence mechanism or an attempt to use Winlogon notification DLLs." \
      "MEDIUM" \
      --evidence "Notify entries detected" \
      --recommend "Identify the DLL paths referenced by Notify subkeys" \
      --recommend "Verify DLL signatures and locations" \
      --recommend "On modern systems, remove the Notify subkeys if not required"
  fi

  rm -f "$sw_extracted"
}

# ─── USBSTOR (USB Device History) Analysis ────────────────────────────────────
_windows_check_usb() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "USBSTOR (USB device history) analysis"

  # USBSTOR devices are tracked in SYSTEM hive:
  # SYSTEM\CurrentControlSet\Enum\USBSTOR
  # Also check Enum\USB for VID/PID
  local system_hive
  system_hive=$(printf '%s\n' "$all_files" | grep -iE 'System32[/\\]config[/\\]SYSTEM$')

  if [[ -z "$system_hive" ]]; then
    check_result_none "USBSTOR registry (SYSTEM hive)"
    return
  fi

  local sys_inode
  sys_inode=$(printf '%s\n' "$system_hive" | awk '{print $1}')
  local sys_extracted="$work/system_usb_${sys_inode}.dat"
  icat "$f" "$sys_inode" 2>/dev/null > "$sys_extracted"

  if [[ ! -s "$sys_extracted" ]]; then
    log_dim "  Could not extract SYSTEM hive"
    check_result_none "USBSTOR registry data"
    rm -f "$sys_extracted"
    return
  fi

  log_dim "  Extracted SYSTEM hive ($(wc -c < "$sys_extracted") bytes)"

  # Find USBSTOR key references
  local usbstor_entries
  usbstor_entries=$(strings -n 10 "$sys_extracted" 2>/dev/null \
    | grep -iE 'USBSTOR|Vid_|Pid_' | head -n 30)

  if [[ -z "$usbstor_entries" ]]; then
    check_result_none "USBSTOR entries in SYSTEM hive"
    rm -f "$sys_extracted"
    return
  fi

  local usb_count
  usb_count=$(printf '%s\n' "$usbstor_entries" | wc -l)
  log_value "USBSTOR entries found" "$usb_count"

  # Extract device identifiers: Vendor ID, Product ID, Serial Number
  local vid_entries pid_entries serial_entries
  vid_entries=$(printf '%s\n' "$usbstor_entries" | grep -iE 'Vid_[0-9A-Fa-f]{4}' | head -n 10)
  pid_entries=$(printf '%s\n' "$usbstor_entries" | grep -iE 'Pid_[0-9A-Fa-f]{4}' | head -n 10)
  serial_entries=$(printf '%s\n' "$usbstor_entries" | grep -iE '&Rev_[0-9.]+' | head -n 10)

  log_dim "  Vendor/Product IDs detected:"
  printf '%s\n' "$vid_entries" | head -n 5 | while IFS= read -r ve; do
    [[ -n "$ve" ]] && log_dim "    $ve"
  done
  printf '%s\n' "$pid_entries" | head -n 5 | while IFS= read -r pe; do
    [[ -n "$pe" ]] && log_dim "    $pe"
  done

  # Extract first/last connection timestamps from USBSTOR Properties
  local first_connect last_connect
  first_connect=$(strings -n 8 "$sys_extracted" 2>/dev/null \
    | grep -iE 'First Install|InstallDate|FirstArrival|LastArrival|LastRemoval' | head -n 10)
  if [[ -n "$first_connect" ]]; then
    log_dim "  USB connection timestamps:"
    printf '%s\n' "$first_connect" | while IFS= read -r ft; do
      [[ -n "$ft" ]] && log_dim "    $ft"
    done
  fi

  if (( usb_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "USB device history found in SYSTEM registry hive" \
      "$f" \
      "$usb_count USBSTOR-related entries detected in the SYSTEM registry hive. These entries record vendor ID, product ID, serial number, and connection timestamps for every USB storage device ever connected to this system." \
      "MEDIUM" \
      --evidence "USBSTOR entries: $usb_count" \
      --evidence "Sample VID/PID entries:" \
      --evidence "$(printf '%s\n' "$vid_entries" | head -3)" \
      --recommend "Extract SYSTEM hive with icat for full USBSTOR parsing" \
      --recommend "Parse USBSTOR keys with RegRipper usbstor plugin or USB Detective" \
      --recommend "Identify unknown/suspicious USB devices by serial number" \
      --recommend "Correlate USB connection times with other artifacts (Prefetch, LNK, Shellbags)"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "registry" "DISCOVERED" "USBSTOR entries: $usb_count" ""
  fi

  rm -f "$sys_extracted"
}

# ─── Task Scheduler (Suspicious Tasks) Analysis ───────────────────────────────
_windows_check_tasks() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Task Scheduler (suspicious tasks) analysis"

  # Task Scheduler tasks are stored as XML files at:
  # C:\Windows\System32\Tasks\
  local tasks_dir
  tasks_dir=$(printf '%s\n' "$all_files" | grep -iE 'System32[/\\]Tasks[/\\]' | head -n 50)

  if [[ -z "$tasks_dir" ]]; then
    check_result_none "Task Scheduler tasks"
    return
  fi

  local task_count
  task_count=$(printf '%s\n' "$tasks_dir" | wc -l)
  log_value "Scheduled tasks found" "$task_count"

  # Extract and scan task XML files for suspicious patterns
  if cmd_exists icat && cmd_exists strings; then
    local suspicious_tasks=0
    local task_sample=0

    while IFS= read -r line && (( task_sample < 20 )); do
      local inode task_path
      inode=$(printf '%s' "$line" | awk '{print $1}')
      task_path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')
      local task_extracted="$work/task_${inode}.xml"
      icat "$f" "$inode" 2>/dev/null > "$task_extracted"

      if [[ -s "$task_extracted" ]]; then
        log_dim "  [$task_path] (extracted $(wc -c < "$task_extracted") bytes)"

        # Scan for suspicious patterns in task XML
        local task_content
        task_content=$(cat "$task_extracted" 2>/dev/null)

        # Check for encoded PowerShell in task actions
        if printf '%s' "$task_content" | grep -aqiE 'powershell.*-enc|-EncodedCommand|-e\s|FromBase64String|IEX\s*\(|Invoke-Expression'; then
          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Scheduled task with encoded PowerShell command" \
            "$f" \
            "Scheduled task '$task_path' contains encoded PowerShell command patterns. This is a common malware persistence technique — the task launches PowerShell with an encoded payload to evade detection." \
            "HIGH" \
            --evidence "Task: $task_path" \
            --evidence "Encoded PowerShell detected in task action" \
            --recommend "Decode the Base64-encoded PowerShell command" \
            --recommend "Identify the full task action and target executable" \
            --recommend "Check Task Scheduler Event ID 4698 for task creation details" \
            --recommend "Correlate with process creation events for the task execution"
          suspicious_tasks=$((suspicious_tasks + 1))
        fi

        # Check for LOLBin usage in task actions (certutil, bitsadmin, mshta, wscript, etc.)
        if printf '%s' "$task_content" | grep -aqiE '(certutil|bitsadmin|mshta|cscript|wscript|rundll32|regsvr32)\b.*-(url|urlcache|http)'; then
          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Scheduled task using LOLBin with network download" \
            "$f" \
            "Scheduled task '$task_path' uses a Living-off-the-Land binary (certutil/bitsadmin/mshta/etc.) to download content — a common malware delivery technique." \
            "HIGH" \
            --evidence "Task: $task_path" \
            --evidence "LOLBin with network activity detected" \
            --recommend "Extract the full task action and arguments" \
            --recommend "Decode or fetch the referenced URL/content" \
            --recommend "Check for corresponding process creation events"
          suspicious_tasks=$((suspicious_tasks + 1))
        fi

        # Check for tasks executing from suspicious paths (Temp, AppData, Downloads, Public)
        if printf '%s' "$task_content" | grep -aqiE '(Temp|AppData[/\\]Local[/\\]Temp|Downloads|Users[/\\]Public|ProgramData[/\\][^/]+[/\\]Temp)'; then
          finding_detailed \
            "MEDIUM" \
            "$CATEGORY_PERSISTENCE" \
            "Scheduled task executing from user-writable path" \
            "$f" \
            "Scheduled task '$task_path' executes a binary from a user-writable or temporary directory. Legitimate Windows tasks typically run from System32 or Program Files." \
            "MEDIUM" \
            --evidence "Task: $task_path" \
            --evidence "Executes from suspicious path" \
            --recommend "Identify the executable path in the task action" \
            --recommend "Verify whether the executable is legitimate" \
            --recommend "Check for corresponding Prefetch/Amcache entries"
          suspicious_tasks=$((suspicious_tasks + 1))
        fi

        # Check for tasks running as SYSTEM or with HIGHEST privileges
        if printf '%s' "$task_content" | grep -aqiE '<RunLevel>Highest</RunLevel>|SYSTEM|S-1-5-18'; then
          log_dim "    Runs with elevated/system privileges"
        fi

        rm -f "$task_extracted"
      fi
      task_sample=$((task_sample + 1))
    done <<< "$tasks_dir"

    if (( suspicious_tasks > 0 )); then
      log_value "Suspicious task indicators" "$suspicious_tasks"
    else
      log_dim "  No suspicious patterns detected in sampled tasks"
    fi
  fi

  if (( task_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "Windows Task Scheduler tasks detected" \
      "$f" \
      "$task_count scheduled task XML file(s) found. Task Scheduler is a common persistence mechanism — attackers create tasks to execute malware at logon, boot, or on a schedule. Each task XML defines the action (what runs), trigger (when it runs), and principal (what user context)." \
      "MEDIUM" \
      --evidence "Scheduled tasks: $task_count" \
      --recommend "Extract all task XML files with icat for full analysis" \
      --recommend "Parse tasks with Autoruns or Get-ScheduledTask for suspicious patterns" \
      --recommend "Look for encoded PowerShell, LOLBin usage, and user-writable paths" \
      --recommend "Check Task Scheduler Event ID 4698 for task creation timestamps"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "Scheduled tasks: $task_count" ""
  fi
}

# ─── Shellbags Analysis ─────────────────────────────────────────────────────
_windows_check_shellbags() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Shellbags analysis"

  # Shellbags are stored in two registry hives:
  # NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU and Bags
  # UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU and Bags
  # Detect both hives and the Shell/BagMRU/Bags key paths

  local ntuser_shellbags usrclass_shellbags
  ntuser_shellbags=$(grep -iE 'NTUSER\.DAT' "$all_files" 2>/dev/null \
    | grep -iE 'Users[/\\][^/\\]+[/\\]NTUSER\.DAT$')
  usrclass_shellbags=$(grep -iE 'UsrClass\.dat' "$all_files" 2>/dev/null \
    | grep -iE 'Users[/\\][^/\\]+[/\\]AppData[/\\]Local[/\\]Microsoft[/\\]Windows[/\\]UsrClass\.dat$')

  local sb_count=0

  if [[ -n "$ntuser_shellbags" ]]; then
    sb_count=$((sb_count + $(printf '%s\n' "$ntuser_shellbags" | wc -l)))
    log_value "NTUSER.DAT (Shellbags source)" "$(printf '%s\n' "$ntuser_shellbags" | wc -l) hive(s)"
    while IFS= read -r line; do
      local inode
      inode=$(printf '%s' "$line" | awk '{print $1}')
      log_dim "  NTUSER.DAT: inode $inode — contains BagMRU/Bags keys for user Shell activity"
    done <<< "$ntuser_shellbags"
  fi

  if [[ -n "$usrclass_shellbags" ]]; then
    sb_count=$((sb_count + $(printf '%s\n' "$usrclass_shellbags" | wc -l)))
    log_value "UsrClass.dat (Shellbags source)" "$(printf '%s\n' "$usrclass_shellbags" | wc -l) hive(s)"
    while IFS= read -r line; do
      local inode
      inode=$(printf '%s' "$line" | awk '{print $1}')
      log_dim "  UsrClass.dat: inode $inode — contains BagMRU/Bags keys for Desktop/Explorer Shell activity"
    done <<< "$usrclass_shellbags"
  fi

  if (( sb_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "Shellbags registry hives found" \
      "$f" \
      "$sb_count registry hive(s) containing Shellbags data (BagMRU/Bags keys) were detected. Shellbags track user folder access history via Windows Explorer, including folders that have since been deleted, on local drives, USB devices, network shares, and ZIP archives. These are critical for reconstructing user navigation timelines." \
      "MEDIUM" \
      --evidence "Shellbags source hives: $sb_count" \
      --recommend "Extract NTUSER.DAT and UsrClass.dat with icat for offline parsing" \
      --recommend "Parse BagMRU and Bags keys with SBECmd or ShellBagsExplorer" \
      --recommend "Look for folder paths on USB drives, network shares, and deleted folders" \
      --recommend "Correlate Shellbags timestamps with Prefetch and Amcache for execution timeline"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "registry" "DISCOVERED" "Shellbags hives: $sb_count" ""
  else
    check_result_none "Shellbags registry hives"
  fi
}
  lnk_files=$(grep -iE '\.lnk$' "$all_files" 2>/dev/null)

  if [[ -z "$lnk_files" ]]; then
    check_result_none "LNK shortcut files"
    return
  fi

  local lnk_count
  lnk_count=$(printf '%s\n' "$lnk_files" | wc -l)
  log_value "LNK files found" "$lnk_count"

  # Show a sample of LNK files
  local sample
  sample=$(printf '%s\n' "$lnk_files" | head -n 15)
  while IFS= read -r line; do
    local name
    name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')
    log_dim "  $name"
  done <<< "$sample"

  if (( lnk_count > 5 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "Multiple LNK shortcut files found (user activity indicators)" \
      "$f" \
      "$lnk_count LNK files found. Windows shortcut files in the Recent folder indicate user activity, recently accessed files, and executed programs. High volume suggests active user sessions." \
      "LOW" \
      --evidence "LNK file count: $lnk_count" \
      --evidence "Sample files include recent documents and executables" \
      --recommend "Extract LNK files with icat for link target analysis" \
      --recommend "Parse LNK targets to identify accessed files and programs" \
      --recommend "Check LNK timestamps for activity timeline"

    # Extract and scan LNK files for MAC address, NetBIOS name, volume serial
    if cmd_exists icat && cmd_exists strings; then
      local lnk_sample_count=0
      while IFS= read -r line && (( lnk_sample_count < 10 )); do
        local inode lnk_name
        inode=$(printf '%s' "$line" | awk '{print $1}')
        lnk_name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')
        local lnk_extracted="$work/lnk_${inode}.lnk"
        icat "$f" "$inode" 2>/dev/null > "$lnk_extracted"
        if [[ -s "$lnk_extracted" ]]; then
          # Scan for MAC address patterns (from TrackerDataBlock)
          local mac_addrs
          mac_addrs=$(strings -n 17 "$lnk_extracted" 2>/dev/null \
            | grep -oE '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}' | head -n 3)
          if [[ -n "$mac_addrs" ]]; then
            log_dim "  [$lnk_name] MAC address(es): $mac_addrs"
          fi
          # Scan for NetBIOS/machine name (from TrackerDataBlock)
          local netbios_names
          netbios_names=$(strings -n 8 "$lnk_extracted" 2>/dev/null \
            | grep -iE '^[A-Za-z0-9_-]{1,15}$' | head -n 3)
          if [[ -n "$netbios_names" ]]; then
            log_dim "  [$lnk_name] Possible machine name(s): $netbios_names"
          fi
          # Scan for volume serial numbers
          local vol_serials
          vol_serials=$(strings -n 4 "$lnk_extracted" 2>/dev/null \
            | grep -oE '[0-9A-Fa-f]{8}' | head -n 3)
          if [[ -n "$vol_serials" ]]; then
            log_dim "  [$lnk_name] Possible volume serial(s): $vol_serials"
          fi
          rm -f "$lnk_extracted"
        fi
        lnk_sample_count=$((lnk_sample_count + 1))
      done <<< "$lnk_files"
    fi
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "DISCOVERED" "LNK files: $lnk_count" ""
}

# ─── Jump List Analysis ─────────────────────────────────────────────────────
_windows_check_jumplists() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Jump List analysis"

  local auto_dest custom_dest
  auto_dest=$(grep -i 'AutomaticDestinations' "$all_files" 2>/dev/null)
  custom_dest=$(grep -i 'CustomDestinations' "$all_files" 2>/dev/null)

  if [[ -z "$auto_dest" ]] && [[ -z "$custom_dest" ]]; then
    check_result_none "Jump List folders"
    return
  fi

  local jumplist_count=0
  if [[ -n "$auto_dest" ]]; then
    local auto_files
    auto_files=$(printf '%s\n' "$auto_dest" | wc -l)
    jumplist_count=$((jumplist_count + auto_files))
    log_value "AutomaticDestinations" "$auto_files entries"
  fi
  if [[ -n "$custom_dest" ]]; then
    local custom_files
    custom_files=$(printf '%s\n' "$custom_dest" | wc -l)
    jumplist_count=$((jumplist_count + custom_files))
    log_value "CustomDestinations" "$custom_files entries"
  fi

  finding_detailed \
    "INTERESTING" \
    "$CATEGORY_RECONNAISSANCE" \
    "Jump List artifacts detected" \
    "$f" \
    "Jump List folders (AutomaticDestinations and/or CustomDestinations) found. Jump Lists record recently and frequently accessed files and applications for each user, providing evidence of user activity and program execution." \
    "MEDIUM" \
    --evidence "Jump List entries: $jumplist_count" \
    --recommend "Extract Jump List files with icat" \
    --recommend "Parse with JumpList Explorer or libfpl" \
    --recommend "Identify recently accessed executables and documents"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "filesystem" "DISCOVERED" "Jump Lists: $jumplist_count entries" ""
}

# ─── Recycle Bin Verification ───────────────────────────────────────────────
_windows_check_recyclebin() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Recycle Bin verification"

  local recycle_entries
  recycle_entries=$(grep -i '\$Recycle\.Bin' "$all_files" 2>/dev/null)

  if [[ -z "$recycle_entries" ]]; then
    check_result_none "Recycle Bin entries"
    return
  fi

  local recycle_count
  recycle_count=$(printf '%s\n' "$recycle_entries" | wc -l)
  log_value "Recycle Bin entries" "$recycle_count"

  log_dim "  (Cross-check with NTFS playbook for \$I and \$R pair analysis)"
}

# ─── Browser Artifact Analysis ──────────────────────────────────────────────
_windows_check_browser() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Browser artifact analysis"

  # Detect Chrome, Firefox, Edge data directories
  local chrome_data firefox_data edge_data
  chrome_data=$(grep -i 'Google[/\\]Chrome[/\\]User Data' "$all_files" 2>/dev/null)
  firefox_data=$(grep -i 'Mozilla[/\\]Firefox' "$all_files" 2>/dev/null)
  edge_data=$(grep -i 'Microsoft[/\\]Edge[/\\]User Data' "$all_files" 2>/dev/null)

  local browser_found=0

  # Chrome analysis
  if [[ -n "$chrome_data" ]]; then
    browser_found=1
    local chrome_count
    chrome_count=$(printf '%s\n' "$chrome_data" | wc -l)
    log_value "Chrome artifacts" "$chrome_count"

    # Look for Chrome Downloads file
    local chrome_downloads
    chrome_downloads=$(printf '%s\n' "$chrome_data" | grep -i 'History$' | head -n 5)

    while IFS= read -r line; do
      local inode
      inode=$(printf '%s' "$line" | awk '{print $1}')
      local extracted="$work/chrome_history_${inode}.db"
      icat "$f" "$inode" 2>/dev/null > "$extracted"

      if [[ -s "$extracted" ]] && cmd_exists strings; then
        # Look for downloaded executables in Chrome History
        local dl_exes
        dl_exes=$(strings -n 8 "$extracted" 2>/dev/null \
          | grep -iE '\.(exe|dll|scr|com|msi|bat|cmd|ps1|hta|vbs)$' \
          | sort -u | head -n 20)

        if [[ -n "$dl_exes" ]]; then
          finding_detailed \
            "HIGH" \
            "$CATEGORY_EXECUTION" \
            "Downloaded executables found in Chrome browser history" \
            "$f" \
            "Chrome History database contains references to downloaded executable files. This is strong evidence of user-initiated or drive-by download of potentially malicious executables." \
            "HIGH" \
            --evidence "Downloaded executables in Chrome:" \
            --evidence "$dl_exes" \
            --recommend "Extract Chrome History with icat and parse with sqlite3" \
            --recommend "Identify download URLs and timestamps" \
            --recommend "Cross-reference downloaded executables with Prefetch and Amcache" \
            --recommend "Check if downloaded executables still exist on disk"
        fi
      fi
      rm -f "$extracted"
    done <<< "$chrome_downloads"
  fi

  # Firefox analysis
  if [[ -n "$firefox_data" ]]; then
    browser_found=1
    local ff_count
    ff_count=$(printf '%s\n' "$firefox_data" | wc -l)
    log_value "Firefox artifacts" "$ff_count"
  fi

  # Edge analysis
  if [[ -n "$edge_data" ]]; then
    browser_found=1
    local edge_count
    edge_count=$(printf '%s\n' "$edge_data" | wc -l)
    log_value "Edge artifacts" "$edge_count"
  fi

  if (( browser_found )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "Browser data artifacts detected" \
      "$f" \
      "Browser profile data found (Chrome, Firefox, and/or Edge). Browser artifacts contain history, bookmarks, downloads, cookies, and cache data that reveal user browsing activity and potential data exfiltration channels." \
      "MEDIUM" \
      --evidence "Browser data locations detected in user profiles" \
      --recommend "Extract browser databases with icat for offline analysis" \
      --recommend "Parse browsing history, downloads, and cookies" \
      --recommend "Identify unusual or suspicious URLs visited" \
      --recommend "Check cookies for active sessions and tokens"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "browser" "DISCOVERED" "Browser artifacts present" ""
  else
    check_result_none "Browser artifacts"
  fi
}

# ─── SRUM Analysis ──────────────────────────────────────────────────────────
_windows_check_srum() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "SRUM (System Resource Usage Monitor) analysis"

  local srum
  srum=$(grep -i 'SRUDB\.dat' "$all_files" 2>/dev/null)

  if [[ -z "$srum" ]]; then
    check_result_none "SRUM database"
    return
  fi

  while IFS= read -r line; do
    local inode
    inode=$(printf '%s' "$line" | awk '{print $1}')
    local path
    path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')
    log_value "SRUM" "found ($path)"

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_RECONNAISSANCE" \
      "SRUM database (SRUDB.dat) present" \
      "$f" \
      "SRUM database found at $path. SRUM records per-application resource usage including network activity, CPU time, disk I/O, and execution timestamps. It can reveal application execution history even after other artifacts are deleted." \
      "MEDIUM" \
      --evidence "SRUM location: $path" \
      --evidence "Inode: $inode" \
      --recommend "Extract SRUDB.dat with icat for offline parsing" \
      --recommend "Use SRUM Dump or similar tool to extract application usage data" \
      --recommend "Look for network usage entries to identify C2 communications" \
      --recommend "Check execution timestamps against Prefetch and Amcache"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "DISCOVERED" "SRUM database: $path" ""
  done <<< "$srum"
}

