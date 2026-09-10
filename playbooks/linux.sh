#!/usr/bin/env bash
# MetaPEAS — Linux Filesystem Playbook
# Auth logs, cron, systemd, SSH, shell history, temp persistence,
# and rc/profile analysis from disk images via TSK.

source "$ROOT/playbooks/_common.sh"

playbook_linux() {
  local f="$1"
  local work="${2:-$TMPROOT/linux-$RANDOM}"
  mkdir -p "$work"

  playbook_header "LINUX FILESYSTEM ANALYSIS"

  if ! playbook_require fls "Linux filesystem traversal"; then
    return
  fi

  local all_files="$work/fls_all.txt"
  playbook_run "fls-recursive" fls -r "$f" 2>/dev/null > "$all_files"

  local total_files
  total_files=$(wc -l < "$all_files" 2>/dev/null || echo "0")
  log_value "Total filesystem entries" "$total_files"

  if (( total_files == 0 )); then
    check_result_none "Linux filesystem entries"
    return
  fi

  _linux_check_auth "$f" "$work" "$all_files"
  _linux_check_cron "$f" "$work" "$all_files"
  _linux_check_systemd "$f" "$work" "$all_files"
  _linux_check_ssh "$f" "$work" "$all_files"
  _linux_check_history "$f" "$work" "$all_files"
  _linux_check_modified "$f" "$work" "$all_files"
  _linux_check_persistence "$f" "$work" "$all_files"
}

# ─── Authentication Log Analysis ────────────────────────────────────────────
_linux_check_auth() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Authentication log analysis"

  local auth_logs
  auth_logs=$(grep -iE '/var/log/(auth\.log|secure|syslog|btmp|wtmp)' "$all_files" 2>/dev/null)

  if [[ -z "$auth_logs" ]]; then
    check_result_none "Authentication logs"
    return
  fi

  local auth_count
  auth_count=$(printf '%s\n' "$auth_logs" | wc -l)
  log_value "Auth log files" "$auth_count"

  # Extract and analyze each auth log
  local total_failures=0
  local total_success=0
  local total_sudo=0
  local total_su=0

  while IFS= read -r line; do
    local inode logname
    inode=$(printf '%s' "$line" | awk '{print $1}')
    logname=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')

    local extracted="$work/auth_${inode}.log"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      # Failed login attempts
      local failures
      failures=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'Failed password|authentication failure|Failed reverse mapping|Invalid user' \
        | head -n 100)
      local fail_count
      fail_count=$(printf '%s\n' "$failures" | grep -c . 2>/dev/null || echo "0")
      total_failures=$((total_failures + fail_count))

      # Successful logins after failures
      local successes
      successes=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'Accepted|session opened|LOGIN|logged in' \
        | head -n 50)
      local success_count
      success_count=$(printf '%s\n' "$successes" | grep -c . 2>/dev/null || echo "0")
      total_success=$((total_success + success_count))

      # sudo usage
      local sudo_entries
      sudo_entries=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'sudo:.*COMMAND=|sudo.*session' \
        | head -n 50)
      local sudo_count
      sudo_count=$(printf '%s\n' "$sudo_entries" | grep -c . 2>/dev/null || echo "0")
      total_sudo=$((total_sudo + sudo_count))

      # su attempts
      local su_entries
      su_entries=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'su:.*session|su\[.*\]' \
        | head -n 30)
      local su_count
      su_count=$(printf '%s\n' "$su_entries" | grep -c . 2>/dev/null || echo "0")
      total_su=$((total_su + su_count))

      log_dim "  $logname: $fail_count failures, $success_count successes, $sudo_count sudo, $su_count su"

      rm -f "$extracted"
    fi
  done <<< "$auth_logs"

  log_value "Failed login attempts" "$total_failures"
  log_value "Successful logins" "$total_success"
  log_value "Sudo commands" "$total_sudo"
  log_value "su attempts" "$total_su"

  # Brute-force detection: many failures from same source
  if (( total_failures > 20 )); then
    finding_detailed \
      "$CATEGORY_RECONNAISSANCE" \
      "POTENTIAL" \
      "High volume of failed authentication attempts (possible brute-force)" \
      "$f" \
      "$total_failures failed authentication attempts detected across auth logs. This volume of failures may indicate brute-force password guessing or credential stuffing attacks." \
      "MEDIUM" \
      --evidence "Total failed attempts: $total_failures" \
      --evidence "Successful logins after failures: $total_success" \
      --recommend "Identify source IPs with highest failure counts" \
      --recommend "Check for successful logins from attacking IPs" \
      --recommend "Implement rate limiting or account lockout if system is live" \
      --recommend "Review accounts targeted by the brute-force attempts"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "auth" "BRUTE_FORCE" "$total_failures failed attempts" ""
  fi

  if (( total_sudo > 0 )); then
    log_value "Sudo activity" "$total_sudo commands recorded"
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "auth" "PRIVILEGE" "sudo usage: $total_sudo" ""
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "auth" "ANALYZE" "Auth logs: $total_failures failures, $total_success successes" ""
}

# ─── Cron Analysis ──────────────────────────────────────────────────────────
_linux_check_cron() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Cron job analysis"

  local cron_entries
  cron_entries=$(grep -iE '/etc/cron\.(tab|daily|hourly|weekly|monthly)|/var/spool/cron/|/etc/cron\.d/' "$all_files" 2>/dev/null)

  if [[ -z "$cron_entries" ]]; then
    check_result_none "Cron entries"
    return
  fi

  local cron_count
  cron_count=$(printf '%s\n' "$cron_entries" | wc -l)
  log_value "Cron-related entries" "$cron_count"

  # Track suspicious references found across all cron files
  local all_suspicious=""

  while IFS= read -r line; do
    local inode cron_name
    inode=$(printf '%s' "$line" | awk '{print $1}')
    cron_name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

    # Only extract actual cron files (not directories)
    local basename_check
    basename_check=$(printf '%s' "$cron_name" | sed 's/.*[\\/]//')
    case "$basename_check" in
      *cron*|*crontab*|.??*) ;; # these are files we want
      *) continue ;;
    esac

    local extracted="$work/cron_${inode}.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]]; then
      # Check for suspicious executables: anything in /tmp, /dev/shm, /var/tmp, curl/wget piped to sh
      local suspicious
      suspicious=$(strings "$extracted" 2>/dev/null \
        | grep -iE '/tmp/|/dev/shm/|/var/tmp/|curl.*\|.*sh|wget.*\|.*sh|chmod \+x' \
        | head -n 10)

      if [[ -n "$suspicious" ]]; then
        all_suspicious="${all_suspicious}${suspicious}\n"
      fi

      rm -f "$extracted"
    fi
  done <<< "$cron_entries"

  if [[ -n "$all_suspicious" ]]; then
    finding_detailed \
      "$CATEGORY_PERSISTENCE" \
      "POTENTIAL" \
      "Suspicious entries in cron jobs" \
      "$f" \
      "Cron job files contain references to suspicious executables or commands (e.g., /tmp, /dev/shm, curl/wget piped to shell). This is a common persistence and initial access mechanism on Linux systems." \
      "HIGH" \
      --evidence "Suspicious cron entries:" \
      --evidence "$(printf '%b' "$all_suspicious" | head -10)" \
      --recommend "Extract all cron files with icat for full content review" \
      --recommend "Identify and analyze referenced executables" \
      --recommend "Check timestamps of cron entries against system timeline" \
      --recommend "Look for cron entries that execute downloaded scripts"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "cron" "PERSISTENCE" "Suspicious cron entries found" ""
  else
    log_dim "  No suspicious cron entries detected"
  fi
}

# ─── Systemd Service Analysis ───────────────────────────────────────────────
_linux_check_systemd() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Systemd service analysis"

  local systemd_units
  systemd_units=$(grep -iE '/etc/systemd/system/.*\.service|/usr/lib/systemd/system/.*\.service|/lib/systemd/system/.*\.service' "$all_files" 2>/dev/null)

  if [[ -z "$systemd_units" ]]; then
    check_result_none "Systemd service units"
    return
  fi

  local unit_count
  unit_count=$(printf '%s\n' "$systemd_units" | wc -l)
  log_value "Systemd service files" "$unit_count"

  # Filter for user-created or custom units (not standard distro units)
  local custom_units
  custom_units=$(printf '%s\n' "$systemd_units" \
    | grep -E '/etc/systemd/system/' | head -n 30)

  if [[ -n "$custom_units" ]]; then
    local custom_count
    custom_count=$(printf '%s\n' "$custom_units" | wc -l)
    log_value "Custom service units" "$custom_count"

    local all_exec_starts=""

    while IFS= read -r line; do
      local inode
      inode=$(printf '%s' "$line" | awk '{print $1}')
      local path
      path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

      local extracted="$work/systemd_${inode}.service"
      icat "$f" "$inode" 2>/dev/null > "$extracted"

      if [[ -s "$extracted" ]]; then
        # Check ExecStart lines
        local exec_start
        exec_start=$(strings "$extracted" 2>/dev/null \
          | grep -iE 'ExecStart|ExecStartPre|ExecStartPost' \
          | head -n 5)

        if [[ -n "$exec_start" ]]; then
          # Flag ExecStart pointing to /tmp, /dev/shm, /var/tmp, or curl/wget
          local suspicious_exec
          suspicious_exec=$(printf '%s\n' "$exec_start" \
            | grep -iE '/tmp/|/dev/shm/|/var/tmp/|curl |wget |bash -c|python.*-c|nc ')

          if [[ -n "$suspicious_exec" ]]; then
            all_exec_starts="${all_exec_starts}File: $path\n$suspicious_exec\n"
          fi
        fi

        rm -f "$extracted"
      fi
    done <<< "$custom_units"

    if [[ -n "$all_exec_starts" ]]; then
      finding_detailed \
        "$CATEGORY_PERSISTENCE" \
        "POTENTIAL" \
        "Custom systemd services with suspicious ExecStart commands" \
        "$f" \
        "Custom systemd service unit files in /etc/systemd/system/ contain ExecStart directives referencing suspicious paths (/tmp, /dev/shm) or download-and-execute patterns. These are strong persistence indicators." \
        "HIGH" \
        --evidence "Suspicious ExecStart entries:" \
        --evidence "$(printf '%b' "$all_exec_starts" | head -10)" \
        --recommend "Extract and fully review each suspicious unit file" \
        --recommend "Identify and analyze binaries referenced by ExecStart" \
        --recommend "Check unit file timestamps for creation time" \
        --recommend "Look for enabled status via Wants/Requires symlinks"
    fi
  fi
}

# ─── SSH Key Analysis ───────────────────────────────────────────────────────
_linux_check_ssh() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "SSH artifact analysis"

  # Find authorized_keys files
  local auth_keys
  auth_keys=$(grep -iE '\.ssh[/\\]authorized_keys' "$all_files" 2>/dev/null)

  # Find sshd_config
  local sshd_config
  sshd_config=$(grep -iE '/etc/ssh/sshd_config' "$all_files" 2>/dev/null)

  if [[ -n "$sshd_config" ]]; then
    local cfg_inode
    cfg_inode=$(printf '%s' "$sshd_config" | head -1 | awk '{print $1}')
    local extracted="$work/sshd_config.txt"
    icat "$f" "$cfg_inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]]; then
      # Check for dangerous settings
      local root_login_permit
      root_login_permit=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'PermitRootLogin\s+yes|PermitRootLogin\s+without-password' \
        | head -n 5)

      if [[ -n "$root_login_permit" ]]; then
        finding_detailed \
          "$CATEGORY_PERSISTENCE" \
          "POTENTIAL" \
          "SSH allows root login" \
          "$f" \
          "sshd_config permits root login. This weakens authentication controls and can facilitate lateral movement or persistence by an attacker." \
          "MEDIUM" \
          --evidence "sshd_config setting: PermitRootLogin yes" \
          --recommend "Set PermitRootLogin to 'no' or 'prohibit-password'" \
          --recommend "Implement key-based authentication with restrictions" \
          --recommend "Review all SSH configuration for other weak settings"
      fi

      rm -f "$extracted"
    fi
  fi

  if [[ -z "$auth_keys" ]]; then
    check_result_none "SSH authorized_keys"
    return
  fi

  local ak_count
  ak_count=$(printf '%s\n' "$auth_keys" | wc -l)
  log_value "authorized_keys files" "$ak_count"

  while IFS= read -r line; do
    local inode ak_path
    inode=$(printf '%s' "$line" | awk '{print $1}')
    ak_path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

    log_dim "  [$inode] $ak_path"

    local extracted="$work/ak_${inode}.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]]; then
      local key_lines
      key_lines=$(strings "$extracted" 2>/dev/null \
        | grep -iE '^(ssh-rsa|ssh-ed25519|ecdsa-sha2|sk-)' \
        | head -n 20)

      local key_count
      key_count=$(printf '%s\n' "$key_lines" | grep -c . 2>/dev/null || echo "0")

      if (( key_count > 0 )); then
        log_value "  SSH keys in file" "$key_count"

        # Check if this is for root
        if printf '%s' "$ak_path" | grep -qi 'root'; then
          finding_detailed \
            "$CATEGORY_PERSISTENCE" \
            "HIGH" \
            "SSH authorized_keys present for root account" \
            "$f" \
            "An authorized_keys file with $key_count key(s) found at $ak_path. Root SSH key-based access is a common persistence mechanism that allows passwordless root login and may indicate a backdoor." \
            "HIGH" \
            --evidence "Path: $ak_path" \
            --evidence "Key count: $key_count" \
            --evidence "$(printf '%s' "$key_lines" | head -3)" \
            --recommend "Extract and examine each public key" \
            --recommend "Verify key ownership with system administrators" \
            --recommend "Check key creation timestamps and compare with system timeline" \
            --recommend "Look for suspicious key options like command= or tunnel="
        else
          finding_detailed \
            "$CATEGORY_PERSISTENCE" \
            "INTERESTING" \
            "SSH authorized_keys file found" \
            "$f" \
            "An authorized_keys file with $key_count key(s) found at $ak_path. SSH keys provide persistent access and should be verified against known administrators." \
            "MEDIUM" \
            --evidence "Path: $ak_path" \
            --evidence "Key count: $key_count" \
            --evidence "$(printf '%s' "$key_lines" | head -3)" \
            --recommend "Verify key ownership" \
            --recommend "Check key options for suspicious configurations"
        fi
      fi

      rm -f "$extracted"
    fi
  done <<< "$auth_keys"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "ssh" "DISCOVERED" "SSH artifacts: $ak_count authorized_keys files" ""
}

# ─── Shell History Analysis ─────────────────────────────────────────────────
_linux_check_history() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Shell history analysis"

  local history_files
  history_files=$(grep -iE '\.(bash_history|zsh_history|history|python_history|mysql_history)$' "$all_files" 2>/dev/null)

  if [[ -z "$history_files" ]]; then
    check_result_none "Shell history files"
    return
  fi

  local hist_count
  hist_count=$(printf '%s\n' "$history_files" | wc -l)
  log_value "History files found" "$hist_count"

  local suspicious_cmds=""

  while IFS= read -r line; do
    local inode hist_name
    inode=$(printf '%s' "$line" | awk '{print $1}')
    hist_name=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //' | sed 's/.*[\\/]//')

    local extracted="$work/history_${inode}.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      local suspicious
      suspicious=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'wget |curl |chmod \+x|nc |ncat |/tmp/|/dev/shm/|python.*-c|perl.*-e|base64.*--decode|eval\(|iptables -F|history -c|\.\/[a-z]' \
        | head -n 20)

      if [[ -n "$suspicious" ]]; then
        suspicious_cmds="${suspicious_cmds}--- $hist_name ---\n${suspicious}\n"
      fi

      local cmd_count
      cmd_count=$(strings "$extracted" 2>/dev/null | wc -l)
      log_dim "  $hist_name: $cmd_count commands"

      rm -f "$extracted"
    fi
  done <<< "$history_files"

  if [[ -n "$suspicious_cmds" ]]; then
    finding_detailed \
      "$CATEGORY_EXECUTION" \
      "INTERESTING" \
      "Suspicious commands found in shell history" \
      "$f" \
      "Shell history files contain commands associated with reconnaissance, privilege escalation, lateral movement, or anti-forensics (e.g., wget/curl downloads, chmod +x, nc/netcat, /tmp execution, history clearing)." \
      "MEDIUM" \
      --evidence "Suspicious commands found:" \
      --evidence "$(printf '%b' "$suspicious_cmds" | head -15)" \
      --recommend "Review full shell history for context around suspicious commands" \
      --recommend "Identify files downloaded and executed" \
      --recommend "Cross-reference with filesystem and network artifacts" \
      --recommend "Check timestamps of commands against system timeline"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "history" "EXECUTE" "Suspicious commands in shell history" ""
  fi
}

# ─── Temporary Directory Analysis ───────────────────────────────────────────
_linux_check_modified() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Temporary directory and suspicious file analysis"

  # Find executables in /tmp, /dev/shm, /var/tmp
  local temp_execs
  temp_execs=$(grep -iE '/tmp/|/dev/shm/|/var/tmp/' "$all_files" 2>/dev/null \
    | grep -viE '/$' | head -n 100)

  if [[ -z "$temp_execs" ]]; then
    check_result_none "Files in temp directories"
    return
  fi

  local temp_count
  temp_count=$(printf '%s\n' "$temp_execs" | wc -l)
  log_value "Files in temp directories" "$temp_count"

  # Separate executables from other files
  local suspicious_files=""
  local exe_files=""

  while IFS= read -r line; do
    local inode path
    inode=$(printf '%s' "$line" | awk '{print $1}')
    path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')
    local basename_check
    basename_check=$(printf '%s' "$path" | sed 's/.*[\\/]//')

    # Skip directories and common temp patterns
    [[ -z "$basename_check" ]] && continue
    printf '%s' "$basename_check" | grep -qE '^\.' && continue

    # Check if likely executable by extension or name
    case "$basename_check" in
      *.sh|*.py|*.pl|*.rb|*.elf|*.bin|*.exe|*.scr|*.elf|*.run|*.AppImage|*.php)
        exe_files="${exe_files}  $path (inode $inode)\n" ;;
      *)
        # Check the inode type with istat if available
        if cmd_exists istat; then
          local type_info
          type_info=$(istat "$f" "$inode" 2>/dev/null)
          if printf '%s' "$type_info" | grep -qi 'regular file'; then
            # Could be a script without extension — check strings
            local extracted="$work/tempcheck_${inode}.bin"
            icat "$f" "$inode" 2>/dev/null > "$extracted"
            if [[ -s "$extracted" ]] && cmd_exists strings; then
              local shebang
              shebang=$(strings "$extracted" 2>/dev/null | head -1)
              if printf '%s' "$shebang" | grep -qE '^#!.*/bin/(ba)?sh|^#!.*/usr/bin/env|^#!.*/usr/bin/python'; then
                suspicious_files="${suspicious_files}  $path (inode $inode, shebang: $shebang)\n"
              fi
            fi
            rm -f "$extracted"
          fi
        fi
        ;;
    esac
  done <<< "$temp_execs"

  if [[ -n "$exe_files" ]] || [[ -n "$suspicious_files" ]]; then
    local all_evidence=""
    [[ -n "$exe_files" ]] && all_evidence="${all_evidence}Executable files:\n${exe_files}"
    [[ -n "$suspicious_files" ]] && all_evidence="${all_evidence}Suspicious scripts:\n${suspicious_files}"

    finding_detailed \
      "$CATEGORY_FILE_SYSTEM" \
      "HIGH" \
      "Executable files found in temporary directories" \
      "$f" \
      "Executable files or scripts detected in /tmp, /dev/shm, or /var/tmp. These directories are commonly used by attackers to stage payloads, as they are world-writable and often excluded from monitoring." \
      "HIGH" \
      --evidence "Files found:" \
      --evidence "$(printf '%b' "$all_evidence" | head -10)" \
      --recommend "Extract and analyze each file found in temp directories" \
      --recommend "Check file hashes against known malware databases" \
      --recommend "Determine how files were placed (cron, exploitation, manual)" \
      --recommend "Examine file timestamps for creation and modification"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "filesystem" "EXECUTE" "Executables in temp directories" ""
  fi
}

# ─── System Persistence Analysis ────────────────────────────────────────────
_linux_check_persistence() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "System persistence mechanisms"

  local persistence_files
  persistence_files=$(grep -iE '/etc/rc\.local|/etc/profile$|/etc/bash\.bashrc|/etc/ld\.so\.preload' "$all_files" 2>/dev/null)

  if [[ -z "$persistence_files" ]]; then
    check_result_none "Persistence files"
    return
  fi

  local sus_entries=""

  while IFS= read -r line; do
    local inode path
    inode=$(printf '%s' "$line" | awk '{print $1}')
    path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

    local extracted="$work/persist_${inode}.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      local content
      content=$(strings "$extracted" 2>/dev/null)

      local flagged=""
      case "$path" in
        *rc.local*)
          flagged=$(printf '%s\n' "$content" \
            | grep -viE '^\s*$|^\s*#|exit 0' \
            | head -n 10) ;;
        *profile*|*bashrc*)
          flagged=$(printf '%s\n' "$content" \
            | grep -iE '/tmp/|/dev/shm/|/var/tmp/|curl |wget |chmod |base64|nc |ncat |python.*-c|perl.*-e' \
            | head -n 10) ;;
        *ld.so.preload*)
          flagged=$(printf '%s\n' "$content" \
            | grep -viE '^\s*$' \
            | head -n 5) ;;
      esac

      if [[ -n "$flagged" ]]; then
        sus_entries="${sus_entries}--- $path ---\n${flagged}\n"
      fi

      rm -f "$extracted"
    fi
  done <<< "$persistence_files"

  if [[ -n "$sus_entries" ]]; then
    finding_detailed \
      "$CATEGORY_PERSISTENCE" \
      "POTENTIAL" \
      "Suspicious entries in system startup/profile files" \
      "$f" \
      "System startup or profile files (rc.local, profile, bashrc, ld.so.preload) contain suspicious entries that may indicate persistence. These files are executed at boot or login and are common targets for attacker persistence." \
      "HIGH" \
      --evidence "Suspicious entries found:" \
      --evidence "$(printf '%b' "$sus_entries" | head -10)" \
      --recommend "Extract and fully review each flagged file" \
      --recommend "Identify and analyze any referenced executables or scripts" \
      --recommend "Check ld.so.preload for shared library injection" \
      --recommend "Verify rc.local entries against expected system configuration"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "persistence" "PERSISTENCE" "Suspicious startup/profile entries" ""
  else
    log_dim "  No suspicious entries in persistence files"
  fi
}
