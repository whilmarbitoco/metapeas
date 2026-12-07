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

      if (( $(echo "$ent > 7.0" | bc -l 2>/dev/null || true) )); then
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
  import_count=$(printf '%s\n' "$all_imports" | grep -c . || true)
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

  if (( $(echo "$overall_entropy > 7.5" | bc -l 2>/dev/null || true) )); then
    packing_score=$((packing_score + 3))
    packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}Very high entropy: $overall_entropy (packed/encrypted likely)"
  elif (( $(echo "$overall_entropy > 7.0" | bc -l 2>/dev/null || true) )); then
    packing_score=$((packing_score + 2))
    packing_evidence="${packing_evidence}${packing_evidence:+$'\n'}High entropy: $overall_entropy (possible packing)"
  fi

  local import_count=0
  if cmd_exists objdump; then
    import_count=$(objdump -x "$f" 2>/dev/null | grep -cE '^\s+[0-9a-f]+\s+[0-9a-f]+\s+[A-Za-z_]' || true)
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


# ─── PE compile timestamp analysis ──────────────────────────────────────────
# PE headers carry a link-time timestamp (Unix epoch). Far-future or zero
# timestamps are standard triage indicators.
_exec_check_pe_timestamp() {
  local f="$1"
  report_check_header "PE compile timestamp"

  if ! cmd_exists objdump; then
    warn "objdump not available — PE timestamp check skipped"
    return
  fi

  local pe_x
  pe_x=$(objdump -x "$f" 2>/dev/null)

  if printf '%s\n' "$pe_x" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE timestamp"
    return
  fi

  # Extract linker timestamp from objdump -x output
  local ts_hex
  ts_hex=$(printf '%s\n' "$pe_x" | grep -i 'date' | grep -oE '0x[0-9a-fA-F]+' | head -1)
  if [[ -z "$ts_hex" ]]; then
    # Try the COFF header timestamp line
    ts_hex=$(printf '%s\n' "$pe_x" | grep -iE 'timestamp.*[0-9]{8,}' | grep -oE '0x[0-9a-fA-F]+' | head -1)
  fi
  [[ -z "$ts_hex" ]] && { check_result_none "PE timestamp"; return; }

  local epoch=$(( 16#${ts_hex#0x} ))
  local ts_human
  ts_human=$(date -d "@$epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "epoch $epoch")

  log_value "Compile timestamp:" "$ts_human (epoch $epoch)"

  local now_epoch
  now_epoch=$(date +%s 2>/dev/null || echo 0)
  local future_threshold=$(( (now_epoch / 86400 + 365*10) * 86400 ))  # 10 years ahead

  if (( epoch == 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "PE timestamp is zero (epoch 0 = 1970-01-01)" \
      "$f" \
      "The PE file header carries a compile timestamp of 0 (January 1, 1970). Zero timestamps are a common malware indicator - compilers normally set this to the actual build time. Manual override, packing, or deliberate obfuscation may also zero it." \
      "MEDIUM" \
      --evidence "Timestamp: epoch 0 (1970-01-01)" \
      --recommend "Investigate if the binary was recompiled or packed" \
      --recommend "Compare against known-good version timestamps"
  elif (( epoch > future_threshold )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "PE timestamp far in the future - possible manipulation" \
      "$f" \
      "The PE compile timestamp is $ts_human, far in the future. This is anomalous and may indicate timestamp manipulation, packing, or a deliberately misleading build date." \
      "MEDIUM" \
      --evidence "Timestamp: $ts_human (epoch $epoch)" \
      --recommend "Verify against known-good version of this binary"
  elif (( epoch < 100000000 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "PE timestamp predates 1973 - anomalous for PE format" \
      "$f" \
      "The PE compile timestamp is $ts_human, which predates 1973 - before the widespread adoption of PE format (early 1990s). This is anomalous." \
      "LOW" \
      --evidence "Timestamp: $ts_human (epoch $epoch)" \
      --recommend "Verify against known-good version"
  else
    check_result_none "PE timestamp anomalies"
  fi
}

# ─── PE section name anomaly detection ──────────────────────────────────────
# Non-standard section names (.text→.xyz, random names) are packing indicators.
_exec_check_pe_section_names() {
  local f="$1"
  report_check_header "PE section name analysis"

  if ! cmd_exists objdump; then
    warn "objdump not available — PE section name check skipped"
    return
  fi

  local pe_h
  pe_h=$(objdump -h "$f" 2>/dev/null)

  if printf '%s\n' "$pe_h" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE section names"
    return
  fi

  # Known normal PE section name prefixes
  local normal_prefixes="\.text|\.data|\.rdata|\.rsrc|\.reloc|\.idata|\.edata|\.pdata|\.xdata|\.bss|\.tls|\.rsf|\.corm|\.sdata|\.fardata|\.got |XDA|\.dyn"

  local sections
  sections=$(printf '%s\n' "$pe_h" | grep -E '^\s+[0-9]' | awk '{print $2}')

  if [[ -z "$sections" ]]; then
    check_result_none "PE section names"
    return
  fi

  local anomalous="" anomalous_count=0 normal=0
  while IFS= read -r sname; do
    [[ -z "$sname" ]] && continue
    if printf '%s\n' "$sname" | grep -Eq "$normal_prefixes"; then
      (( normal++ ))
    else
      (( anomalous_count++ ))
      local ssize
      ssize=$(printf '%s\n' "$pe_h" | grep -w "$sname" | awk '{print $3}' | head -1)
      anomalous="${anomalous}${anomalous:+$'\\n'}${sname} (size: ${ssize:-unknown})"
    fi
  done <<< "$sections"

  if (( anomalous_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Non-standard PE section names detected" \
      "$f" \
      "Found $anomalous_count section(s) with non-standard names out of $((normal + anomalous_count)) total sections. Unusual section names (random strings, single chars, names not matching known section conventions) are common packing/obfuscation indicators. Normal sections: $normal." \
      "MEDIUM" \
      --evidence "Non-standard sections:" \
      --evidence "$anomalous" \
      --evidence "Normal sections: $normal" \
      --recommend "Check section characteristics (rwx flags, alignment) for anomalies" \
      --recommend "Cross-reference with entropy analysis" \
      --recommend "Look for packer signatures in strings"
  else
    log_value "Sections:" "$normal all with standard names"
    check_result_none "PE section name anomalies"
  fi
}

# ─── PE entry point analysis ────────────────────────────────────────────────
# OEP should be in .text section. OEP in .data/.rsrc/.bss = packing/stub.
_exec_check_pe_entry_point() {
  local f="$1"
  report_check_header "PE entry point analysis"

  if ! cmd_exists objdump; then
    warn "objdump not available — PE entry point check skipped"
    return
  fi

  local pe_x
  pe_x=$(objdump -x "$f" 2>/dev/null)

  if printf '%s\n' "$pe_x" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE entry point"
    return
  fi

  local oep_hex
  oep_hex=$(printf '%s\n' "$pe_x" | grep -i 'entry point' | awk '{print $NF}' | head -1)
  [[ -z "$oep_hex" || ! "$oep_hex" =~ ^0x ]] && { check_result_none "PE entry point"; return; }

  local oep=$(( 16#${oep_hex#0x} ))
  log_value "Entry point:" "0x$oep_hex (decimal: $oep)"

  # Find which section the OEP falls in
  local oep_section=""
  local pe_h
  pe_h=$(objdump -h "$f" 2>/dev/null)

  while IFS=$'\t' read -r sname size vma offset; do
    [[ -z "$sname" ]] && continue
    local s_vma=$(( 16#${vma#0x} ))
    local s_size=$(( 16#${size#0x} ))
    local s_end=$(( s_vma + s_size ))
    if (( oep >= s_vma && oep < s_end )); then
      oep_section="$sname"
      break
    fi
  done < <(printf '%s\n' "$pe_h" | grep -E '^\s+[0-9]' | awk '{printf "%s\t%s\t%s\t%s\n", $2, $3, $4, $6}')

  if [[ -n "$oep_section" ]]; then
    log_value "OEP section:" "$oep_section"

    local exec_sections="\.text|\.code|\.rtext|\.init|\.fini|\.plt|\.wtext"
    if printf '%s\n' "$oep_section" | grep -Eq "$exec_sections"; then
      log_dim "  OEP in executable section ($oep_section) - normal"
      check_result_none "PE entry point"
    else
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_ANTI_FORENSICS" \
        "PE entry point in non-executable section - possible packer/stub" \
        "$f" \
        "The PE entry point (0x$oep_hex) falls in section '$oep_section', which is not a typical executable section. Normal PE executables have OEP in .text. OEP in .data/.rsrc/.bss/.rdata suggests a packer stub, self-modifying code, or a loader that unpacks to a different location at runtime." \
        "MEDIUM" \
        --evidence "OEP: 0x$oep_hex in section '$oep_section'" \
        --recommend "Run in sandbox to catch unpacked OEP" \
        --recommend "Dump process memory at runtime for unpacked code" \
        --recommend "Check for known packer signatures"
    fi
  else
    log_dim "  Could not map OEP to a section"
    check_result_none "PE entry point"
  fi
}

# ─── PE overlay data detection ──────────────────────────────────────────────
# Data after the last section end is "overlay" — common in installers, droppers,
# and appended payloads.
_exec_check_pe_overlay() {
  local f="$1"
  report_check_header "PE overlay detection"

  # objdump can parse arbitrary raw files; only PE images start with MZ.
  local first2
  first2=$(_first_hex "$f" 2 2>/dev/null || true)
  [[ "$first2" != "4d5a" ]] && { check_result_none "PE overlay"; return; }

  if ! cmd_exists objdump; then
    warn "objdump not available — PE overlay check skipped"
    return
  fi

  local pe_h
  pe_h=$(objdump -h "$f" 2>/dev/null)

  if printf '%s\n' "$pe_h" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE overlay"
    return
  fi

  local file_size
  file_size=$(stat -c%s "$f" 2>/dev/null || echo 0)
  [[ "$file_size" -eq 0 ]] && { check_result_none "PE overlay"; return; }

  # Find last section's end on disk (offset + size)
  local last_disk_end=0
  while IFS=$'\t' read -r sname size vma offset; do
    [[ -z "$sname" ]] && continue
    local s_offset=$(( 16#${offset#0x} ))
    local s_size=$(( 16#${size#0x} ))
    local s_end=$(( s_offset + s_size ))
    (( s_end > last_disk_end )) && last_disk_end=$s_end
  done < <(printf '%s\n' "$pe_h" | grep -E '^\s+[0-9]' | awk '{printf "%s\t%s\t%s\t%s\n", $2, $3, $4, $6}')

  local overlay_size=$(( file_size - last_disk_end ))
  log_value "Last section disk end:" "$last_disk_end bytes"
  log_value "File size:" "$file_size bytes"
  log_value "Overlay (appended data):" "$overlay_size bytes"

  if (( overlay_size > 0 )); then
    local overlay_pct=$(( overlay_size * 100 / file_size ))
    log_value "Overlay percentage:" "${overlay_pct}% of file"

    if (( overlay_pct > 30 )); then
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_HIDDEN_DATA" \
        "Significant PE overlay data detected - possible appended payload" \
        "$f" \
        "$overlay_size bytes ($overlay_pct% of file) of data exist after the last PE section ends. This is commonly seen in installers, self-extracting archives, droppers with appended payloads, or malware that appends data to a legitimate binary." \
        "MEDIUM" \
        --evidence "Overlay size: $overlay_size bytes ($overlay_pct% of file)" \
        --evidence "Last section ends at: $last_disk_end bytes" \
        --recommend "Extract overlay data and analyze separately" \
        --recommend "Check overlay for executable/malicious content via strings" \
        --recommend "Compare file size against known-good version"
    elif (( overlay_size > 256 )); then
      log_dim "  Small overlay ($overlay_size bytes) - may be certificate table or padding"
      check_result_none "PE overlay"
    else
      check_result_none "PE overlay"
    fi
  else
    check_result_none "PE overlay"
  fi
}

# ─── TLS callback detection ──────────────────────────────────────────────────
# TLS callbacks execute before the entry point — used for anti-analysis.
_exec_check_pe_tls() {
  local f="$1"
  report_check_header "PE TLS callback detection"

  if ! cmd_exists objdump; then
    warn "objdump not available — PE TLS check skipped"
    return
  fi

  local pe_x
  pe_x=$(objdump -x "$f" 2>/dev/null)

  if printf '%s\n' "$pe_x" | grep -qiE '(not a valid|file format not recognized|file truncated)'; then
    check_result_none "PE TLS"
    return
  fi

  # Check for TLS directory in the optional header
  local tls_present
  tls_present=$(printf '%s\n' "$pe_x" | grep -ic 'TLS')

  if (( tls_present > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "PE has TLS (Thread Local Storage) directory - callbacks execute before entry point" \
      "$f" \
      "The PE optional header contains a TLS directory. TLS callbacks execute before the main entry point and are commonly used for anti-debugging, anti-analysis, and early initialization by packers and malware. Each callback runs in sequence before OEP." \
      "MEDIUM" \
      --evidence "TLS directory present in PE optional header ($tls_present reference(s))" \
      --recommend "Extract and analyze TLS callback functions" \
      --recommend "Set breakpoints on TLS callbacks in debugger" \
      --recommend "Check callback code for anti-debug or unpacking logic"
  else
    check_result_none "PE TLS callbacks"
  fi
}

# ─── ELF structural analysis ────────────────────────────────────────────────
# ELF executables get deeper analysis: program headers, dynamic section,
# symbol table, and architecture details.
_exec_check_elf() {
  local f="$1"
  report_check_header "ELF structural analysis"

  if ! cmd_exists readelf; then
    warn "readelf not available — ELF analysis skipped"
    return
  fi

  local elf_h
  elf_h=$(readelf -h "$f" 2>/dev/null)

  if printf '%s\n' "$elf_h" | grep -qiE '(not an ELF|invalid)'; then
    check_result_none "ELF analysis"
    return
  fi

  # Basic ELF identification
  local elf_class elf_data elf_type elf_machine
  elf_class=$(printf '%s\n' "$elf_h" | grep -i 'Class:' | awk '{print $2}')
  elf_data=$(printf '%s\n' "$elf_h" | grep -i 'Data:' | awk '{print $2}')
  elf_type=$(printf '%s\n' "$elf_h" | grep -i 'Type:' | awk '{print $2}')
  elf_machine=$(printf '%s\n' "$elf_h" | grep -i 'Machine:' | awk '{print $2}')

  log_value "ELF class:" "${elf_class:-unknown} bit"
  log_value "Data encoding:" "${elf_data:-unknown}"
  log_value "Type:" "${elf_type:-unknown}"
  log_value "Machine:" "${elf_machine:-unknown}"

  # Program headers
  local ph
  ph=$(readelf -l "$f" 2>/dev/null | grep -E 'LOAD|GNU_STACK|GNU_RELRO|GNU_NOLOAD' | head -n 20)
  if [[ -n "$ph" ]]; then
    local load_count
    load_count=$(printf '%s\n' "$ph" | grep -c 'LOAD' || true)
    log_value "LOAD segments:" "$load_count"

    # Check GNU_STACK for executable stack (NX bypass)
    if printf '%s\n' "$ph" | grep -q 'GNU_STACK'; then
      if printf '%s\n' "$ph" | grep 'GNU_STACK' | grep -q 'E'; then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_ANTI_FORENSICS" \
          "ELF has executable stack (GNU_STACK with E flag)" \
          "$f" \
          "The ELF program header marks the stack as executable (GNU_STACK with E/executable flag). This disables NX protection and allows stack-based shellcode execution - a common indicator of exploits or malware." \
          "MEDIUM" \
          --evidence "GNU_STACK flags include executable (E)" \
          --recommend "Investigate why stack execution is required" \
          --recommend "Check for shellcode or JIT spray patterns"
      else
        log_dim "  Stack is non-executable (NX enabled) - normal"
      fi
    fi

    # Check GNU_RELRO (Full RELRO = GOT protection)
    if printf '%s\n' "$ph" | grep -q 'GNU_RELRO'; then
      log_dim "  Full RELRO present - GOT protection enabled"
    else
      log_dim "  No RELRO - GOT not protected"
    fi
  fi

  # Dynamic section
  local dyn
  dyn=$(readelf -d "$f" 2>/dev/null | head -n 50)
  if [[ -n "$dyn" ]]; then
    local needed_libs
    needed_libs=$(printf '%s\n' "$dyn" | grep -i 'NEEDED' | awk '{print $NF}' | sort -u)
    if [[ -n "$needed_libs" ]]; then
      local lib_count
      lib_count=$(printf '%s\n' "$needed_libs" | grep -c . || true)
      log_value "Shared libraries:" "$lib_count unique"
      playbook_output "Dynamic dependencies (NEEDED)" "$needed_libs" 15
    fi

    # Check for unusual library count
    local lib_count
    lib_count=$(printf '%s\n' "$needed_libs" | grep -c . || true)
    if (( lib_count > 10 )); then
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_ANTI_FORENSICS" \
        "ELF links to many shared libraries - possible bundling or complexity" \
        "$f" \
        "This ELF binary links against $lib_count shared libraries, which is a relatively high count. Many libraries may indicate a complex application or bundling of functionality - worth examining for unusual dependencies." \
        "LOW" \
        --evidence "Library count: $lib_count" \
        --recommend "Review library list for unexpected or suspicious dependencies"
    fi
  fi

  # Symbol table
  local sym_count
  sym_count=$(readelf -s "$f" 2>/dev/null | grep -cE '^[ ]+[0-9]+:' || true)
  if [[ -n "$sym_count" ]] && [[ "$sym_count" != "0" ]]; then
    log_value "Symbols:" "$sym_count entries"
    if (( sym_count < 10 )); then
      log_dim "  Very few symbols - binary may be stripped or statically linked"
    fi
  else
    log_dim "  No symbol table - binary is likely stripped"
  fi

  check_result_none "ELF structural analysis"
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
  _exec_check_pe_timestamp "$f"
  _exec_check_pe_section_names "$f"
  _exec_check_pe_entry_point "$f"
  _exec_check_pe_overlay "$f"
  _exec_check_pe_tls "$f"
  _exec_check_imports "$f"
  _exec_check_strings "$f"
  _exec_check_signature "$f"
  _exec_check_packing "$f"
  _exec_check_resources "$f"
  _exec_check_elf "$f"
}
