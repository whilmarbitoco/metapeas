#!/usr/bin/env bash
# MetaPEAS — Executable Triage Playbook
# File type identification, hashing, PE analysis, import detection,
# string extraction, signature verification, packing detection, and resource analysis.

source "$ROOT/playbooks/_common.sh"

_exec_check_type() {
  local f="$1"
  report_check_header "File type identification"

  if cmd_exists file; then
    local file_output
    file_output=$(playbook_run "file" file -b "$f" 2>&1)
    if [[ -n "$file_output" ]]; then
      log_value "File type:" "$file_output"

      local arch=""
      if printf '%s\n' "$file_output" | grep -qi 'ELF'; then
        arch=$(printf '%s\n' "$file_output" | grep -oE '(32-bit|64-bit|x86-64|i386|ARM|aarch64)' | head -1)
      elif printf '%s\n' "$file_output" | grep -qiE 'PE32|PE32\+|Windows'; then
        if printf '%s\n' "$file_output" | grep -q 'PE32+'; then
          arch="64-bit (PE32+)"
        elif printf '%s\n' "$file_output" | grep -q 'PE32'; then
          arch="32-bit (PE32)"
        elif printf '%s\n' "$file_output" | grep -q 'PE (console)'; then
          arch="32-bit (PE)"
        fi
      fi
      [[ -n "$arch" ]] && log_value "Architecture:" "$arch"

      correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
        "executable" "IDENTIFIED" "File type: $file_output" ""
    fi
  fi
}

_exec_check_hashes() {
  local f="$1"
  report_check_header "File hashes"

  local sha md
  sha=$(sha256 "$f")
  md=$(md5_hash "$f")

  if [[ "$sha" != "unknown" ]]; then
    log_value "SHA256:" "$sha"
  fi
  if [[ "$md" != "unknown" ]]; then
    log_value "MD5:" "$md"
  fi

  correlate_file_record "$f" "$sha" "" ""
}

_exec_check_pe() {
  local f="$1"
  report_check_header "PE section analysis"

  if ! cmd_exists objdump; then
    warn "objdump not available — PE section analysis skipped"
    return
  fi

  local pe_info
  pe_info=$(playbook_run "objdump -h" objdump -h "$f" 2>&1)

  if printf '%s\n' "$pe_info" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE sections"
    return
  fi

  local sections
  sections=$(printf '%s\n' "$pe_info" | grep -E '^\s+[0-9]' | awk '{
    name=$2; size=$3; vma=$4; offset=$6; chars=$8
    printf "%s\t%s\t%s\t%s\n", name, size, vma, offset
  }')

  if [[ -z "$sections" ]]; then
    check_result_none "PE sections"
    return
  fi

  local high_entropy_sections=""

  while IFS=$'\t' read -r name size_hex vma_hex offset_hex; do
    [[ -z "$name" ]] && continue
    local hex_size=$((16#${size_hex}))
    local hex_offset=$((16#${offset_hex}))

    if (( hex_size > 0 )); then
      local ent
      ent=$(section_entropy "$f" "$hex_offset" "$hex_size")
      log_dim "    Section $name: size=$hex_size bytes, entropy=$ent"

      if (( $(echo "$ent > 7.0" | bc -l 2>/dev/null || echo 0) )); then
        high_entropy_sections="${high_entropy_sections}${high_entropy_sections:+$'\n'}Section $name: entropy=$ent (size: $hex_size bytes)"
      fi
    fi
  done <<< "$sections"

  if [[ -n "$high_entropy_sections" ]]; then
    finding_detailed "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "PE sections with high entropy — possible packing or encryption" \
      "$f" \
      "One or more PE sections have entropy above 7.0, indicating they may be packed, encrypted, or contain compressed data. This is a common anti-forensic technique." \
      "MEDIUM" \
      --evidence "$high_entropy_sections" \
      --recommend "Attempt unpacking with known tools (UPX, etc.)" \
      --recommend "Run the executable in a sandboxed environment" \
      --recommend "Check for known packer signatures in strings"
  else
    check_result_none "High-entropy sections"
  fi

  playbook_output "objdump -h" "$pe_info" 40
}

_exec_check_imports() {
  local f="$1"
  report_check_header "Import analysis"

  if ! cmd_exists objdump; then
    warn "objdump not available — import analysis skipped"
    return
  fi

  local imports
  imports=$(playbook_run "objdump -x" objdump -x "$f" 2>/dev/null | grep -iE '(DLL Name|Import)' | head -n 100)
  if [[ -z "$imports" ]]; then
    check_result_none "Imports"
    return
  fi

  local all_imports
  all_imports=$(objdump -x "$f" 2>/dev/null | grep -Ei '^\s+[0-9a-f]+\s+[0-9a-f]+\s+[A-Za-z_]' | awk '{print $3}' | sort -u)

  local import_count
  import_count=$(printf '%s\n' "$all_imports" | grep -c . || echo 0)
  log_value "Unique imports:" "$import_count"

  local injection_apis=""
  injection_apis=$(printf '%s\n' "$all_imports" | grep -Ei '(VirtualAlloc|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThread|QueueUserAPC|SetWindowsHookEx|NtMapViewOfSection|MapViewOfFile|VirtualProtectEx)' | head -n 20)
  if [[ -n "$injection_apis" ]]; then
    local api_count
    api_count=$(printf '%s\n' "$injection_apis" | wc -l)
    finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
      "Process injection capability imports detected" \
      "$f" \
      "Executable imports $api_count API(s) commonly used for process injection, memory manipulation, or hooking. These APIs are hallmarks of reflective DLL injection, process hollowing, or code injection techniques." \
      "HIGH" \
      --evidence "$injection_apis" \
      --recommend "Analyze how these APIs are called in the code" \
      --recommend "Run in a sandboxed environment to observe behavior" \
      --recommend "Check for parent process injection indicators"
  fi

  local download_apis=""
  download_apis=$(printf '%s\n' "$all_imports" | grep -Ei '(URLDownloadToFile|InternetOpenA|InternetOpenW|InternetConnect|HttpOpenRequest|HttpSendRequest|WinHttpOpen|WinHttpConnect|InternetReadFile|URLOpenStream)' | head -n 20)
  if [[ -n "$download_apis" ]]; then
    local api_count
    api_count=$(printf '%s\n' "$download_apis" | wc -l)
    finding_detailed "POTENTIAL" "$CATEGORY_NETWORK" \
      "Network download capability imports detected" \
      "$f" \
      "Executable imports $api_count API(s) for network communication and file download. This indicates the binary has network capabilities that may be used for C2, payload delivery, or data exfiltration." \
      "MEDIUM" \
      --evidence "$download_apis" \
      --recommend "Monitor network connections made by this executable" \
      --recommend "Check for hardcoded URLs in strings" \
      --recommend "Analyze download targets and payloads"
  fi

  local persistence_apis=""
  persistence_apis=$(printf '%s\n' "$all_imports" | grep -iE '(CreateServiceA|CreateServiceW|RegSetValueEx|RegCreateKeyEx|RegSetValue|SchTasks|schtasks)' | head -n 20)
  if [[ -n "$persistence_apis" ]]; then
    local api_count
    api_count=$(printf '%s\n' "$persistence_apis" | wc -l)
    finding_detailed "POTENTIAL" "$CATEGORY_PERSISTENCE" \
      "Persistence capability imports detected" \
      "$f" \
      "Executable imports $api_count API(s) for service creation or registry modification, indicating persistence capability." \
      "MEDIUM" \
      --evidence "$persistence_apis" \
      --recommend "Check if the executable creates services or modifies registry run keys" \
      --recommend "Monitor for persistence mechanism installation"
  fi

  local crypto_apis=""
  crypto_apis=$(printf '%s\n' "$all_imports" | grep -iE '(CryptEncrypt|CryptDecrypt|CryptAcquireContext|CryptGenKey|CryptImportKey|BCryptEncrypt|AES)' | head -n 10)
  if [[ -n "$crypto_apis" ]]; then
    local api_count
    api_count=$(printf '%s\n' "$crypto_apis" | wc -l)
    finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Cryptographic capability imports detected" \
      "$f" \
      "Executable imports $api_count cryptographic API(s). This may indicate encryption of exfiltrated data, ransomware capability, or anti-analysis techniques." \
      "MEDIUM" \
      --evidence "$crypto_apis" \
      --recommend "Analyze how cryptographic APIs are used in the code" \
      --recommend "Check for indicators of data encryption" \
      --recommend "Look for hardcoded keys or key exchange patterns"
  fi

  playbook_output "Imports" "$imports" 40
}

_exec_check_strings() {
  local f="$1"
  report_check_header "Deep string analysis"

  if ! cmd_exists strings; then
    warn "strings not available — string analysis skipped"
    return
  fi

  local all_strings
  all_strings=$(strings -n 8 "$f" 2>/dev/null)

  local domains=""
  domains=$(printf '%s\n' "$all_strings" | grep -Eoi '[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+\.(com|net|org|io|info|xyz|top|cc|ru|cn|de|uk)' | sort -u | head -n 30)
  if [[ -n "$domains" ]]; then
    log_value "Domains found:" "$(printf '%s\n' "$domains" | wc -l)"
    playbook_output "Domains" "$domains" 20
  fi

  local ips=""
  ips=$(printf '%s\n' "$all_strings" | grep -Eo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | grep -vE '(0\.0\.0\.0|255\.255\.255\.255|127\.[0-9]+\.[0-9]+\.[0-9]+)' | sort -u | head -n 20)
  if [[ -n "$ips" ]]; then
    log_value "IP addresses:" "$(printf '%s\n' "$ips" | wc -l)"
    playbook_output "IP addresses" "$ips" 20
  fi

  local urls=""
  urls=$(printf '%s\n' "$all_strings" | grep -Eoi 'https?://[^"'\'' <>]+' | sort -u | head -n 20)
  if [[ -n "$urls" ]]; then
    log_value "URLs:" "$(printf '%s\n' "$urls" | wc -l)"
    playbook_output "URLs" "$urls" 20
  fi

  local reg_keys=""
  reg_keys=$(printf '%s\n' "$all_strings" | grep -Ei '(HKLM\\|HKCU\\|HKEY_LOCAL_MACHINE\\|HKEY_CURRENT_USER\\|Software\\Microsoft\\Windows\\CurrentVersion\\)' | sort -u | head -n 20)
  if [[ -n "$reg_keys" ]]; then
    log_value "Registry keys:" "$(printf '%s\n' "$reg_keys" | wc -l)"
    playbook_output "Registry keys" "$reg_keys" 20
  fi

  local file_paths=""
  file_paths=$(printf '%s\n' "$all_strings" | grep -Ei '(C:\\Windows|C:\\Program Files|\\System32\\|\\SysWOW64\\|%TEMP%|%APPDATA%|%LOCALAPPDATA%)' | sort -u | head -n 20)
  if [[ -n "$file_paths" ]]; then
    log_value "File paths:" "$(printf '%s\n' "$file_paths" | wc -l)"
  fi

  local mutex_names=""
  mutex_names=$(printf '%s\n' "$all_strings" | grep -Ei '(Mutex|mutex|Global\\\\|Local\\\\)' | head -n 10)
  if [[ -n "$mutex_names" ]]; then
    log_value "Mutex names:" "$(printf '%s\n' "$mutex_names" | wc -l)"
    playbook_output "Mutex names" "$mutex_names" 10
  fi

  local pdb_paths=""
  pdb_paths=$(printf '%s\n' "$all_strings" | grep -Ei '\.pdb$' | head -n 10)
  if [[ -n "$pdb_paths" ]]; then
    log_value "PDB paths:" "$(printf '%s\n' "$pdb_paths" | wc -l)"
    playbook_output "PDB paths" "$pdb_paths" 10

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "executable" "PDB" "PDB build path found in executable" ""
  fi

  local network_indicators=0
  [[ -n "$domains" ]] && network_indicators=$((network_indicators + 1))
  [[ -n "$ips" ]] && network_indicators=$((network_indicators + 1))
  [[ -n "$urls" ]] && network_indicators=$((network_indicators + 1))

  if (( network_indicators > 0 )); then
    finding_detailed "INTERESTING" "$CATEGORY_NETWORK" \
      "Network indicators found in executable strings" \
      "$f" \
      "Executable contains network-related strings: $([ -n "$domains" ] && printf '%s' "domains,") $([ -n "$ips" ] && printf '%s' "IPs,") $([ -n "$urls" ] && printf '%s' "URLs"). These may indicate C2 infrastructure, download targets, or exfiltration endpoints." \
      "MEDIUM" \
      --evidence "$( [[ -n "$domains" ]] && printf '%s\n' "Domains: $(printf '%s' "$domains" | tr '\n' ', ')"; [[ -n "$ips" ]] && printf '%s\n' "IPs: $(printf '%s' "$ips" | tr '\n' ', ')"; [[ -n "$urls" ]] && printf '%s\n' "URLs: $(printf '%s' "$urls" | tr '\n' ', ')" | head -n 10)" \
      --recommend "Check indicators against threat intelligence feeds" \
      --recommend "Monitor network traffic for connections to these endpoints" \
      --recommend "Investigate if indicators are hardcoded or dynamically generated"
  fi

  local ctf_strings=""
  ctf_strings=$(printf '%s\n' "$all_strings" | grep -Ei '(flag\{|ctf\{|HTB\{|THM\{)' | head -n 10)
  if [[ -n "$ctf_strings" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "CTF flag patterns found in executable" \
      "$f" \
      "Executable strings contain patterns matching CTF flags." \
      "HIGH" \
      --evidence "$ctf_strings" \
      --recommend "Extract the full flag value" \
      --recommend "Check surrounding strings for context"
  fi
}

_exec_check_signature() {
  local f="$1"
  report_check_header "Digital signature verification"

  local is_signed=0
  local sig_info=""

  if cmd_exists osslsigncode; then
    sig_info=$(playbook_run "osslsigncode verify" osslsigncode verify "$f" 2>&1)
    if printf '%s\n' "$sig_info" | grep -qiE '(Signature verified|Signature.*valid)'; then
      is_signed=1
      log_value "Signature:" "Valid"
    else
      log_value "Signature:" "Not signed or invalid"
    fi
  elif cmd_exists sigcheck; then
    sig_info=$(sigcheck "$f" 2>&1)
    if printf '%s\n' "$sig_info" | grep -qiE 'Signed'; then
      is_signed=1
      log_value "Signature:" "Signed"
    else
      log_value "Signature:" "Not signed"
    fi
  elif cmd_exists file; then
    local magic
    magic=$(file "$f" 2>/dev/null)
    if printf '%s\n' "$magic" | grep -qi 'PE32'; then
      local sig_offset
      sig_offset=$(strings -t d "$f" 2>/dev/null | grep -E 'Embedded Signature' | head -1 | awk '{print $1}')
      if [[ -n "$sig_offset" ]]; then
        is_signed=1
        log_value "Signature:" "PE signature marker found"
      else
        log_value "Signature:" "Not signed (no marker found)"
      fi
    fi
  fi

  if (( is_signed == 0 )); then
    local fsize
    fsize=$(size_bytes "$f")
    local suspicious_location=0
    case "$f" in
      /tmp/*|/var/tmp/*|~/Downloads/*|~/Desktop/*) suspicious_location=1 ;;
    esac

    if (( suspicious_location )); then
      finding_detailed "POTENTIAL" "$CATEGORY_INITIAL_ACCESS" \
        "Unsigned executable in suspicious location" \
        "$f" \
        "Executable is not digitally signed and located in a user-writable directory. Unsigned executables in unusual locations are commonly associated with malware or unauthorized tools." \
        "MEDIUM" \
        --evidence "File location: $f" \
        --evidence "File size: $(size_h "$f")" \
        --recommend "Verify the source of this executable" \
        --recommend "Check the file hash against threat intelligence" \
        --recommend "Analyze in a sandboxed environment"
    fi
  fi

  if [[ -n "$sig_info" ]]; then
    playbook_output "Signature verification" "$sig_info" 20
  fi
}

_exec_check_packing() {
  local f="$1"
  report_check_header "Packing detection"

  local packing_score=0
  local packing_evidence=""

  local overall_entropy
  overall_entropy=$(entropy_calc "$f" 65536)
  log_value "Overall entropy:" "$overall_entropy"

  if (( $(echo "$overall_entropy > 7.5" | bc -l 2>/dev/null || echo 0) )); then
    packing_score=$((packing_score + 3))
    packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}Very high entropy: $overall_entropy (packed/encrypted likely)"
  elif (( $(echo "$overall_entropy > 7.0" | bc -l 2>/dev/null || echo 0) )); then
    packing_score=$((packing_score + 2))
    packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}High entropy: $overall_entropy (possible packing)"
  fi

  local import_count=0
  if cmd_exists objdump; then
    import_count=$(objdump -x "$f" 2>/dev/null | grep -cE '^\s+[0-9a-f]+\s+[0-9a-f]+\s+[A-Za-z_]' || echo 0)
    log_value "Import count:" "$import_count"

    if (( import_count < 10 )); then
      packing_score=$((packing_score + 2))
      packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}Low import count: $import_count (< 10 — possibly packed)"
    fi
  fi

  if cmd_exists strings; then
    local packer_sigs
    packer_sigs=$(strings -n 4 "$f" 2>/dev/null | grep -Ei '(UPX[01234!]|UPX!|ASPack|PECompact|Themida|VMProtect|Armadillo|Obsidium|PEtite|MPRESS|FSG!|MEW|Telock|Enigma Protector)' | head -n 10)
    if [[ -n "$packer_sigs" ]]; then
      packing_score=$((packing_score + 4))
      packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}Packer signatures found: $(printf '%s' "$packer_sigs" | head -3)"

      local packer_name
      packer_name=$(printf '%s' "$packer_sigs" | head -1 | tr -d '\r')
      log_value "Packer signature:" "$packer_name"
    fi
  fi

  if (( packing_score >= 3 )); then
    finding_detailed "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "Executable appears to be packed or protected" \
      "$f" \
      "Packing analysis score: $packing_score/9. Multiple indicators suggest the executable is packed or protected with an obfuscation tool. This is commonly used to evade antivirus detection and hinder reverse engineering." \
      "MEDIUM" \
      --evidence "$packing_evidence" \
      --recommend "Attempt unpacking with the identified packer's unpacker" \
      --recommend "Run in a sandboxed environment to capture unpacked code" \
      --recommend "Use a debugger to dump the unpacked executable at runtime" \
      --recommend "Check for UPX-compatible packing (upx -d)"
  elif (( packing_score > 0 )); then
    log_value "Packing indicators:" "$packing_score/9 (low confidence)"
  else
    check_result_none "Packing indicators"
  fi
}

_exec_check_resources() {
  local f="$1"
  report_check_header "PE resource analysis"

  if ! cmd_exists objdump; then
    return
  fi

  local resources
  resources=$(playbook_run "objdump -x" objdump -x "$f" 2>/dev/null | grep -Ei '(Resource|\.rsrc|VERSION|Icon|Manifest|RT_|RCDATA)' | head -n 30)

  if [[ -z "$resources" ]]; then
    check_result_none "PE resources"
    return
  fi

  playbook_output "PE resources" "$resources" 30

  if cmd_exists strings; then
    local version_strings
    version_strings=$(strings "$f" 2>/dev/null | grep -Ei '(FileVersion|ProductVersion|CompanyName|OriginalFilename|InternalName)' | head -n 10)
    if [[ -n "$version_strings" ]]; then
      log_value "Version info:" "Found"
      playbook_output "Version information" "$version_strings" 10
    fi

    local embedded_exe
    embedded_exe=$(strings -t d "$f" 2>/dev/null | grep -B1 'This program cannot be run in DOS mode' | head -n 5)
    if [[ -n "$embedded_exe" ]]; then
      finding_detailed "POTENTIAL" "$CATEGORY_HIDDEN_DATA" \
        "Embedded executable detected in PE resources" \
        "$f" \
        "PE resource section contains what appears to be an embedded executable (DOS stub found within resources). This may indicate a dropper, loader, or nested payload." \
        "HIGH" \
        --evidence "$embedded_exe" \
        --recommend "Extract the embedded executable from the resource section" \
        --recommend "Analyze the embedded executable separately" \
        --recommend "Check if the executable drops the embedded file at runtime"
    fi

    local manifest
    manifest=$(strings "$f" 2>/dev/null | grep -Ei '(requestedExecutionLevel|requireAdministrator|asInvoker|highestAvailable)' | head -n 5)
    if [[ -n "$manifest" ]]; then
      log_value "Execution level:" "$(printf '%s' "$manifest" | head -1 | xargs)"
      if printf '%s' "$manifest" | grep -qi 'requireAdministrator'; then
        finding_detailed "INTERESTING" "$CATEGORY_PRIVILEGE_ESCAL" \
          "Executable requests administrator privileges" \
          "$f" \
          "PE manifest requests administrator execution level (requireAdministrator). This may indicate the executable requires elevated privileges for persistence or system modification." \
          "LOW" \
          --evidence "$manifest" \
          --recommend "Verify if administrator privileges are necessary for the application" \
          --recommend "Check what system modifications require elevation"
      fi
    fi
  fi
}

playbook_executable() {
  local f="$1"

  section "EXECUTABLE TRIAGE"
  info "Static metadata, PE analysis, imports, strings, and packing detection"
  log_value "Target:" "$f"
  log_value "Size:" "$(size_h "$f")"
  log_value "SHA256:" "$(sha256 "$f")"

  _exec_check_type "$f"
  _exec_check_hashes "$f"
  _exec_check_pe "$f"
  _exec_check_imports "$f"
  _exec_check_strings "$f"
  _exec_check_signature "$f"
  _exec_check_packing "$f"
  _exec_check_resources "$f"
}
