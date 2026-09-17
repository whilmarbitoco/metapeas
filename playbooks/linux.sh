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
  total_files=$(wc -l < "$all_files" 2>/dev/null || true)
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

  # ─── Package Manager Log Analysis (IMPLEMENTABLE gap) ─────────────────────
  _linux_check_package_logs "$f" "$work" "$all_files"

  # ─── wtmp/btmp Login History (IMPLEMENTABLE gap) ──────────────────────────
  _linux_check_wtmp "$f" "$work" "$all_files"

  # ─── LD_PRELOAD / PAM Persistence (IMPLEMENTABLE gap) ────────────────────
  _linux_check_ld_preload "$f" "$work" "$all_files"

  # ─── Anacron / Per-Interval Cron (IMPLEMENTABLE gap) ──────────────────────
  _linux_check_anacron "$f" "$work" "$all_files"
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
      fail_count=$(printf '%s\n' "$failures" | grep -c . 2>/dev/null || true)
      total_failures=$((total_failures + fail_count))

      # Successful logins after failures
      local successes
      successes=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'Accepted|session opened|LOGIN|logged in' \
        | head -n 50)
      local success_count
      success_count=$(printf '%s\n' "$successes" | grep -c . 2>/dev/null || true)
      total_success=$((total_success + success_count))

      # sudo usage
      local sudo_entries
      sudo_entries=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'sudo:.*COMMAND=|sudo.*session' \
        | head -n 50)
      local sudo_count
      sudo_count=$(printf '%s\n' "$sudo_entries" | grep -c . 2>/dev/null || true)
      total_sudo=$((total_sudo + sudo_count))

      # su attempts
      local su_entries
      su_entries=$(strings "$extracted" 2>/dev/null \
        | grep -iE 'su:.*session|su\[.*\]' \
        | head -n 30)
      local su_count
      su_count=$(printf '%s\n' "$su_entries" | grep -c . 2>/dev/null || true)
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
      "POTENTIAL" \
      "$CATEGORY_RECONNAISSANCE" \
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
      "POTENTIAL" \
      "$CATEGORY_PERSISTENCE" \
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
        "POTENTIAL" \
        "$CATEGORY_PERSISTENCE" \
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
          "POTENTIAL" \
          "$CATEGORY_PERSISTENCE" \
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
      key_count=$(printf '%s\n' "$key_lines" | grep -c . 2>/dev/null || true)

      if (( key_count > 0 )); then
        log_value "  SSH keys in file" "$key_count"

        # Check if this is for root
        if printf '%s' "$ak_path" | grep -qi 'root'; then
          finding_detailed \
            "HIGH" \
            "$CATEGORY_PERSISTENCE" \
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
            "INTERESTING" \
            "$CATEGORY_PERSISTENCE" \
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
      "INTERESTING" \
      "$CATEGORY_EXECUTION" \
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
      "HIGH" \
      "$CATEGORY_FILE_SYSTEM" \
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
      "POTENTIAL" \
      "$CATEGORY_PERSISTENCE" \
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


# ─── Package Manager Log Analysis ────────────────────────────────────────────
# Package manager logs (dpkg.log, yum.log, RPM DB) reveal whether suspicious
# binaries arrived via package install or were dropped independently.
_linux_check_package_logs() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Package manager log analysis"

  local pkg_logs
  pkg_logs=$(grep -iE '/var/log/(dpkg\.log|yum\.log|dnf\.log|apt\.log|history\.log)|/var/lib/rpm|/usr/lib/rpm|var/log/Package' "$all_files" 2>/dev/null)

  if [[ -z "$pkg_logs" ]]; then
    check_result_none "Package manager logs"
    return
  fi

  local pkg_count
  pkg_count=$(printf '%s\n' "$pkg_logs" | wc -l)
  log_value "Package manager log files" "$pkg_count"

  while IFS= read -r line; do
    local inode log_path
    inode=$(printf '%s' "$line" | awk '{print $1}')
    log_path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

    local extracted="$work/pkg_${inode}.log"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      local content
      content=$(strings "$extracted" 2>/dev/null)

      local pkg_suspicious
      pkg_suspicious=$(printf '%s\n' "$content" \
        | grep -iE 'curl|wget|/tmp/|/dev/shm|https?://' \
        | head -n 10)

      if [[ -n "$pkg_suspicious" ]]; then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_INSTALLATION" \
          "Package manager log references suspicious download/install patterns" \
          "$f" \
          "Package manager log ($log_path) contains entries referencing curl/wget downloads or temporary paths. This may indicate packages were installed from non-standard sources or that an attacker used package management infrastructure for persistence." \
          "LOW" \
          --evidence "Log: $log_path" \
          --evidence "$(printf '%s\n' "$pkg_suspicious" | head -5)" \
          --recommend "Review full package manager log for suspicious package installs" \
          --recommend "Cross-reference installed packages against known-good baseline" \
          --recommend "Check for tampered RPM/DPKG databases"
      else
        log_dim "  $log_path: no suspicious patterns detected"
      fi

      local line_cnt
      line_cnt=$(printf '%s\n' "$content" | grep -c . 2>/dev/null || echo 0)
      log_value "  $log_path" "$line_cnt lines"
    fi

    rm -f "$extracted"
  done <<< "$pkg_logs"
}

# ─── wtmp/btmp Login History Analysis ─────────────────────────────────────────
# wtmp (login history) and btmp (failed logins) are binary databases tracked
# by utmp/wtmp. Attackers clearing text logs may miss these.
_linux_check_wtmp() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "wtmp/btmp login history analysis"

  local wtmp_files
  wtmp_files=$(grep -iE '/var/log/(wtmp|btmp|wtmp\.[0-9]*|btmp\.[0-9]*)' "$all_files" 2>/dev/null)

  if [[ -z "$wtmp_files" ]]; then
    check_result_none "wtmp/btmp files"
    return
  fi

  local wt_count
  wt_count=$(printf '%s\n' "$wtmp_files" | wc -l)
  log_value "wtmp/btmp files found" "$wt_count"

  while IFS= read -r line; do
    local inode wt_path
    inode=$(printf '%s' "$line" | awk '{print $1}')
    wt_path=$(printf '%s' "$line" | sed 's/^[0-9]*-?[0-9]*  //')

    local extracted="$work/wtmp_${inode}.bin"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]]; then
      local file_size
      file_size=$(stat -c%s "$extracted" 2>/dev/null || echo 0)
      local est_entries=$(( file_size / 384 ))
      log_value "  $wt_path" "$(size_h "$extracted") (est. ~$est_entries entries)"

      if cmd_exists last; then
        log_dim "    last/lastb available — parse with: last -f <extracted_file>"
      elif cmd_exists strings; then
        local login_names
        login_names=$(strings "$extracted" 2>/dev/null \
          | grep -E '^(pts/|tty[0-9]+|root|login|sshd|pam_unix)' \
          | head -n 20)

        if [[ -n "$login_names" ]]; then
          log_value "    String-extracted entries" "$(printf '%s\n' "$login_names" | grep -c .)"
          playbook_output "wtmp/btmp string extracts" "$login_names" 15
        fi
      fi

      if printf '%s\n' "$wt_path" | grep -qi 'btmp'; then
        if (( est_entries > 50 )); then
          finding_detailed \
            "INTERESTING" \
            "$CATEGORY_RECONNAISSANCE" \
            "Large btmp (failed login) database detected" \
            "$f" \
            "$est_entries estimated failed login entries in btmp. A large btmp suggests extensive brute-force or password-guessing activity. btmp is often overlooked by attackers clearing auth.log." \
            "LOW" \
            --evidence "btmp size: $(size_h "$extracted")" \
            --evidence "Estimated entries: $est_entries" \
            --recommend "Parse btmp with lastb if available" \
            --recommend "Cross-reference failed login sources with auth.log"
        fi
      fi
    fi

    rm -f "$extracted"
  done <<< "$wtmp_files"
}

# ─── LD_PRELOAD / PAM Module Persistence Detection ───────────────────────────
# /etc/ld.so.preload and modified PAM modules are rootkit indicators.
_linux_check_ld_preload() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "LD_PRELOAD and PAM persistence"

  local ld_preload
  ld_preload=$(grep -iE '/etc/ld\.so\.preload' "$all_files" 2>/dev/null)

  if [[ -n "$ld_preload" ]]; then
    local inode
    inode=$(printf '%s' "$ld_preload" | head -1 | awk '{print $1}')
    local extracted="$work/ldpreload.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      local content
      content=$(strings "$extracted" 2>/dev/null | grep -v '^\s*$' | head -10)

      if [[ -n "$content" ]]; then
        finding_detailed \
          "HIGH" \
          "$CATEGORY_ROOTKIT" \
          "LD_PRELOAD shared library injection detected" \
          "$f" \
          "/etc/ld.so.preload is configured with $content. This file forces the dynamic linker to load specified shared libraries into every dynamically-linked executable — a classic rootkit technique for intercepting system calls, hiding processes, or injecting malicious code into all processes." \
          "HIGH" \
          --evidence "ld.so.preload contents:" \
          --evidence "$content" \
          --recommend "Examine each listed shared library with executable forensics playbook" \
          --recommend "Check library file timestamps against system timeline" \
          --recommend "Compare against known-good ld.so.preload (should be empty on most systems)" \
          --recommend "Check for corresponding entries in loaded module lists (lsmod/proc/modules)"
      else
        log_dim "  /etc/ld.so.preload exists but appears empty — normal on most systems"
      fi
    fi

    rm -f "$extracted"
  fi

  local pam_files
  pam_files=$(grep -iE '/etc/pam\.d/|^/lib/.*security/|/usr/lib/.*pam|openpam' "$all_files" 2>/dev/null)

  if [[ -n "$pam_files" ]]; then
    local pam_count
    pam_count=$(printf '%s\n' "$pam_files" | wc -l)
    log_value "PAM configuration/modules" "$pam_count entries"

    local unusual_pam
    unusual_pam=$(printf '%s\n' "$pam_files" \
      | grep -vE '/etc/pam\.d/(system-auth|pam\.d|login|su|sshd|passwd|cron|at|sudo|systemd-user|other|acct|chfn|chsh|chage|fingerprint|group|issue|newusers|postlogin|saacle|rhosts|smartcard|tally|unix|unconv|unix-acct|unix-group|unix-session|update)' \
      | head -n 15)

    if [[ -n "$unusual_pam" ]]; then
      log_value "  Non-standard PAM entries" "$(printf '%s\n' "$unusual_pam" | grep -c .)"
      playbook_output "Non-standard PAM paths" "$unusual_pam" 10
    fi
  fi

  check_result_none "LD_PRELOAD/PAM check"
}

# ─── Anacron / Per-Interval Cron Persistence ─────────────────────────────────
# anacron and per-interval cron directories (cron.daily/hourly/weekly/monthly)
# are separate from /etc/crontab and /etc/cron.d/ — often overlooked.
_linux_check_anacron() {
  local f="$1" work="$2" all_files="$3"

  report_check_header "Anacron and per-interval cron analysis"

  local anacron_entries
  anacron_entries=$(grep -iE '/etc/anacrontab|/etc/cron\.(daily|hourly|weekly|monthly)/|/var/spool/anacron/' "$all_files" 2>/dev/null)

  if [[ -z "$anacron_entries" ]]; then
    check_result_none "Anacron/cron intervals"
    return
  fi

  local ana_count
  ana_count=$(printf '%s\n' "$anacron_entries" | wc -l)
  log_value "Anacron/per-interval entries" "$ana_count"

  local daily hourly weekly monthly anacrontab
  daily=$(printf '%s\n' "$anacron_entries" | grep -i '/cron\.daily/' || true)
  hourly=$(printf '%s\n' "$anacron_entries" | grep -i '/cron\.hourly/' || true)
  weekly=$(printf '%s\n' "$anacron_entries" | grep -i '/cron\.weekly/' || true)
  monthly=$(printf '%s\n' "$anacron_entries" | grep -i '/cron\.monthly/' || true)
  anacrontab=$(printf '%s\n' "$anacron_entries" | grep -i 'anacrontab' || true)

  [[ -n "$daily" ]] && log_value "  cron.daily" "$(printf '%s\n' "$daily" | wc -l) entries"
  [[ -n "$hourly" ]] && log_value "  cron.hourly" "$(printf '%s\n' "$hourly" | wc -l) entries"
  [[ -n "$weekly" ]] && log_value "  cron.weekly" "$(printf '%s\n' "$weekly" | wc -l) entries"
  [[ -n "$monthly" ]] && log_value "  cron.monthly" "$(printf '%s\n' "$monthly" | wc -l) entries"
  [[ -n "$anacrontab" ]] && log_value "  anacrontab" "$(printf '%s\n' "$anacrontab" | wc -l) entries"

  if [[ -n "$anacrontab" ]]; then
    local inode
    inode=$(printf '%s' "$anacrontab" | head -1 | awk '{print $1}')
    local extracted="$work/anacrontab.txt"
    icat "$f" "$inode" 2>/dev/null > "$extracted"

    if [[ -s "$extracted" ]] && cmd_exists strings; then
      local content
      content=$(strings "$extracted" 2>/dev/null)

      local ana_suspicious
      ana_suspicious=$(printf '%s\n' "$content" \
        | grep -vE '^\s*#|^\s*$' \
        | grep -iE '/tmp/|/dev/shm|/var/tmp/|curl |wget |chmod |nc |ncat |python.*-c|perl.*-e' \
        | head -n 10)

      if [[ -n "$ana_suspicious" ]]; then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_PERSISTENCE" \
          "Suspicious entries in anacrontab" \
          "$f" \
          "Anacrontab contains commands referencing temporary paths or download-and-execute patterns. Anacron ensures jobs run even if the system was off at the scheduled time — useful for persistence that survives reboots." \
          "MEDIUM" \
          --evidence "$(printf '%s\n' "$ana_suspicious" | head -5)" \
          --recommend "Extract and analyze each anacrontab command target" \
          --recommend "Check timestamps of anacrontab and referenced scripts" \
          --recommend "Verify against expected system anacron configuration"
      fi

      rm -f "$extracted"
    fi
  fi

  for dir_pattern in daily hourly weekly monthly; do
    local dir_entries
    dir_entries=$(printf '%s\n' "$anacron_entries" | grep -i "/cron\.${dir_pattern}/" || true)
    if [[ -n "$dir_entries" ]]; then
      local sample_inode
      sample_inode=$(printf '%s\n' "$dir_entries" | head -1 | awk '{print $1}')
      if [[ -n "$sample_inode" ]]; then
        local extracted="$work/cron_${dir_pattern}.txt"
        icat "$f" "$sample_inode" 2>/dev/null > "$extracted"

        if [[ -s "$extracted" ]] && cmd_exists strings; then
          local content
          content=$(strings "$extracted" 2>/dev/null)
          local suspicious
          suspicious=$(printf '%s\n' "$content" \
            | grep -iE '/tmp/|/dev/shm|/var/tmp/|curl |wget |chmod \+x|nc |ncat |bash -c|python.*-c|perl.*-e|base64' \
            | head -n 5)

          if [[ -n "$suspicious" ]]; then
            finding_detailed \
              "POTENTIAL" \
              "$CATEGORY_PERSISTENCE" \
              "Suspicious script in cron.$dir_pattern directory" \
              "$f" \
              "A script in /etc/cron.$dir_pattern contains suspicious commands (temporary path execution, download-and-execute, or obfuscation). Per-interval cron directories run scripts at their interval and are common persistence locations." \
              "MEDIUM" \
              --evidence "Directory: /etc/cron.$dir_pattern" \
              --evidence "$(printf '%s\n' "$suspicious" | head -3)" \
              --recommend "Extract and analyze all scripts in /etc/cron.$dir_pattern" \
              --recommend "Check script timestamps against system compromise timeline" \
              --recommend "Look for scripts with no legitimate system purpose"
          fi

          rm -f "$extracted"
        fi
      fi
    fi
  done

  check_result_none "Anacron/per-interval cron check"
}
