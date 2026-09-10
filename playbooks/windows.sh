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
  total_files=$(wc -l < "$all_files" 2>/dev/null || echo "0")
  log_value "Total filesystem entries" "$total_files"

  if (( total_files == 0 )); then
    check_result_none "Windows filesystem entries"
    return
  fi

  _windows_check_prefetch "$f" "$work" "$all_files"
  _windows_check_amcache "$f" "$work" "$all_files"
  _windows_check_shimcache "$f" "$work" "$all_files"
  _windows_check_eventlogs "$f" "$work" "$all_files"
  _windows_check_registry "$f" "$work" "$all_files"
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
        "$CATEGORY_EXECUTION" \
        "POTENTIAL" \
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
        pf_size=$(wc -c < "$pf_extracted" 2>/dev/null || echo "0")
        log_dim "    Extracted: ${pf_size} bytes"
        # Record for correlation
        correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
          "prefetch" "EXECUTE" "$exe_name via $filename" ""
      fi
    fi
  done <<< "$pf_entries"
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
      "$CATEGORY_EXECUTION" \
      "INTERESTING" \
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
      "$CATEGORY_EXECUTION" \
      "INTERESTING" \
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
  evtx_count=$(printf '%s\n' "$evtx_files" | wc -l)
  log_value "Event Log files" "$evtx_count"

  # List all found event logs
  while IFS= read -r line; do
    local inode logname
    inode=$(printf '%s' "$line" | awk '{print $1}')
    logname=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')
    log_dim "  [$inode] $logname"
  done <<< "$evtx_files"

  finding_detailed \
    "$CATEGORY_RECONNAISSANCE" \
    "INTERESTING" \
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
  hive_count=$(printf '%s\n' "$reg_hives" | wc -l)
  log_value "Registry hives found" "$hive_count"

  while IFS= read -r line; do
    local inode hive_name
    inode=$(printf '%s' "$line" | awk '{print $1}')
    hive_name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')
    log_dim "  [$inode] $hive_name"
  done <<< "$reg_hives"

  # Check NTUSER.DAT for Run keys (persistence indicators)
  local ntuser_files
  ntuser_files=$(printf '%s\n' "$reg_hives" | grep -i 'NTUSER\.DAT$')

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
          log_value "Run key entries" "$(printf '%s\n' "$run_keys" | wc -l)"

          finding_detailed \
            "$CATEGORY_PERSISTENCE" \
            "POTENTIAL" \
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
}

# ─── LNK (Shortcut) Analysis ───────────────────────────────────────────────
_windows_check_lnk() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "LNK (shortcut) file analysis"

  local lnk_files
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
      "$CATEGORY_RECONNAISSANCE" \
      "INTERESTING" \
      "Multiple LNK shortcut files found (user activity indicators)" \
      "$f" \
      "$lnk_count LNK files found. Windows shortcut files in the Recent folder indicate user activity, recently accessed files, and executed programs. High volume suggests active user sessions." \
      "LOW" \
      --evidence "LNK file count: $lnk_count" \
      --evidence "Sample files include recent documents and executables" \
      --recommend "Extract LNK files with icat for link target analysis" \
      --recommend "Parse LNK targets to identify accessed files and programs" \
      --recommend "Check LNK timestamps for activity timeline"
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
    "$CATEGORY_RECONNAISSANCE" \
    "INTERESTING" \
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
            "$CATEGORY_EXECUTION" \
            "HIGH" \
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
      "$CATEGORY_RECONNAISSANCE" \
      "INTERESTING" \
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
      "$CATEGORY_RECONNAISSANCE" \
      "INTERESTING" \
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
