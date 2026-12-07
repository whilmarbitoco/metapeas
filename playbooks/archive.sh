#!/usr/bin/env bash
# MetaPEAS — Archive Forensics Playbook
# Integrity, content analysis, suspicious entry detection, path traversal,
# timestamp anomalies, encryption detection, and recursive extraction.

source "$ROOT/playbooks/_common.sh"
source "$ROOT/lib/recurse.sh"

_archive_check_integrity() {
  local f="$1"
  report_check_header "Archive integrity check"

  local format=""
  case "${f,,}" in
    *.zip|*.jar|*.apk) format="zip" ;;
    *.7z)               format="7z" ;;
    *.rar)              format="rar" ;;
    *.tar|*.tgz|*.tar.gz|*.tar.bz2|*.tar.xz) format="tar" ;;
    *.gz)               format="gzip" ;;
  esac

  # ─── Zip bomb pre-scan (before running expensive integrity test) ──────────
  if [[ "$format" == "zip" ]] && cmd_exists unzip; then
    local uncompressed compressed ratio
    uncompressed=$(unzip -l "$f" 2>/dev/null | tail -1 | awk '{print $1}')
    compressed=$(stat -c%s "$f" 2>/dev/null || echo 0)
    if [[ "$uncompressed" =~ ^[0-9]+$ ]] && [[ "$compressed" =~ ^[0-9]+$ ]] && (( compressed > 0 )); then
      ratio=$(( uncompressed / compressed ))
      if (( ratio > 1000 )) || (( uncompressed > 10737418240 )); then
        # >1000:1 ratio or >10GB uncompressed — likely zip bomb, skip integrity test
        finding_detailed \
          "HIGH" \
          "$CATEGORY_IMPACT" \
          "Zip bomb suspected — skipping integrity test" \
          "$f" \
          "Archive has extreme compression ratio (${ratio}:1) or very large uncompressed size ($(( uncompressed / 1073741824 ))GB). Running unzip -t would require decompressing a potentially enormous amount of data. Integrity test skipped to prevent resource exhaustion." \
          "HIGH" \
          --evidence "Compression ratio: ${ratio}:1" \
          --evidence "Uncompressed size: $uncompressed bytes" \
          --evidence "Compressed size: $compressed bytes" \
          --recommend "Do NOT extract or test without isolation and resource limits" \
          --recommend "Use a sandboxed environment for analysis" \
          --recommend "Manually inspect archive structure"
        return 0
      fi
    fi
  fi

  # ─── Encryption detection (before running integrity test on encrypted archives) ──
  local encrypted=0
  case "$format" in
    zip)
      if cmd_exists unzip; then
        local enc_check
        enc_check=$(unzip -l "$f" 2>/dev/null | grep -c '^\s*[0-9].*\*\*$' || true)
        if [[ "$enc_check" -gt 0 ]]; then
          encrypted=1
        fi
      fi ;;
    7z)
      if cmd_exists 7z; then
        local enc_check
        enc_check=$(7z l "$f" 2>/dev/null | grep -ci 'Encrypted' || true)
        if [[ "$enc_check" -gt 0 ]]; then
          encrypted=1
        fi
      fi ;;
    rar)
      if cmd_exists unrar; then
        local enc_check
        enc_check=$(unrar l "$f" 2>/dev/null | grep -ciE 'encrypted|password' || true)
        if [[ "$enc_check" -gt 0 ]]; then
          encrypted=1
        fi
      fi ;;
  esac

  if (( encrypted )); then
    log_value "Encryption" "detected — integrity test skipped"
    check_result_none "Integrity test"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Encrypted archive detected — integrity test skipped" \
      "$f" \
      "Archive is encrypted. Running integrity test tools (unzip -t, 7z t, unrar t) on encrypted archives may prompt for passwords on stdin, blocking the process indefinitely. Integrity test skipped; encryption is reported here instead." \
      "MEDIUM" \
      --evidence "Archive is encrypted — cannot test integrity without password" \
      --recommend "Obtain password if legitimate access is required" \
      --recommend "Test integrity on a decrypted copy if available" \
      --recommend "Verify encryption is expected for this archive"
    return 0
  fi

  case "$format" in
    zip)
      if cmd_exists unzip; then
        local output exit_code
        output=$(playbook_run "unzip -t" unzip -t "$f" 2>&1)
        exit_code=$?
        if (( exit_code != 0 )); then
          finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
            "Archive integrity test failed" \
            "$f" \
            "The archive failed integrity verification (unzip -t). This may indicate corruption, incomplete transfer, or deliberate tampering." \
            "MEDIUM" \
            --evidence "unzip -t returned exit code $exit_code" \
            --evidence "$(printf '%s' "$output" | tail -n 5)" \
            --recommend "Attempt extraction with error tolerance" \
            --recommend "Verify the file size against expected value" \
            --recommend "Check acquisition provenance if available"
        else
          check_result_none "Integrity errors"
        fi
        playbook_output "unzip -t" "$output" 20
      else
        warn "unzip not available — cannot test ZIP integrity"
      fi
      ;;
    7z)
      if cmd_exists 7z; then
        local output exit_code
        output=$(playbook_run "7z t" 7z t "$f" 2>&1)
        exit_code=$?
        if (( exit_code != 0 )); then
          finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
            "Archive integrity test failed" \
            "$f" \
            "The archive failed integrity verification (7z t). This may indicate corruption, archive bomb, or deliberate tampering." \
            "MEDIUM" \
            --evidence "7z t returned exit code $exit_code" \
            --evidence "$(printf '%s' "$output" | tail -n 5)" \
            --recommend "Attempt extraction with error tolerance" \
            --recommend "Check archive size against expected value" \
            --recommend "Verify acquisition provenance"
        else
          check_result_none "Integrity errors"
        fi
        playbook_output "7z t" "$output" 20
      else
        warn "7z not available — cannot test 7z integrity"
      fi
      ;;
    rar)
      if cmd_exists unrar; then
        local output exit_code
        output=$(playbook_run "unrar t" unrar t "$f" 2>&1)
        exit_code=$?
        if (( exit_code != 0 )); then
          finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
            "Archive integrity test failed" \
            "$f" \
            "The archive failed integrity verification (unrar t). This may indicate corruption or deliberate tampering." \
            "MEDIUM" \
            --evidence "unrar t returned exit code $exit_code" \
            --evidence "$(printf '%s' "$output" | tail -n 5)" \
            --recommend "Attempt extraction with error tolerance" \
            --recommend "Verify acquisition provenance"
        else
          check_result_none "Integrity errors"
        fi
        playbook_output "unrar t" "$output" 20
      else
        warn "unrar not available — cannot test RAR integrity"
      fi
      ;;
    tar|gzip)
      check_result_none "Integrity test"
      log_dim "  No programmatic integrity test available for $format archives"
      ;;
  esac
}

_archive_check_contents() {
  local f="$1"
  report_check_header "Archive contents analysis"

  case "${f,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        local listing exit_code
        listing=$(playbook_run "unzip -l" unzip -l "$f" 2>&1)
        exit_code=$?

        if (( exit_code == 0 )); then
          local total_files total_uncompressed
          total_files=$(printf '%s\n' "$listing" | grep -cE '^\s+[0-9]' || true)
          total_uncompressed=$(printf '%s\n' "$listing" | tail -1 | awk '{print $1}')
          local archive_size
          archive_size=$(size_bytes "$f")

          log_value "Total entries:" "$total_files"
          log_value "Uncompressed size:" "$(numfmt --to=iec "$total_uncompressed" 2>/dev/null || echo "$total_uncompressed bytes")"
          log_value "Compressed size:" "$(size_h "$f")"

          if (( archive_size > 0 && total_uncompressed > 0 )); then
            local ratio=$(( total_uncompressed / archive_size ))
            log_value "Compression ratio:" "${ratio}:1"
            if (( ratio > 100 )); then
              finding_detailed "HIGH" "$CATEGORY_IMPACT" \
                "Extreme compression ratio — possible zip bomb" \
                "$f" \
                "The archive has a compression ratio exceeding 100:1. This is a strong indicator of a zip bomb designed to exhaust resources on extraction." \
                "HIGH" \
                --evidence "Compression ratio: ${ratio}:1 (uncompressed: $total_uncompressed bytes, compressed: $archive_size bytes)" \
                --evidence "Threshold for zip bomb suspicion: 100:1" \
                --recommend "Do NOT extract without isolation and resource limits" \
                --recommend "Use a sandboxed environment for analysis" \
                --recommend "Manually inspect archive structure"
            elif (( ratio > 50 )); then
              finding_detailed "INTERESTING" "$CATEGORY_IMPACT" \
                "High compression ratio" \
                "$f" \
                "The archive has a high compression ratio that may warrant inspection for potential decompression bombs." \
                "LOW" \
                --evidence "Compression ratio: ${ratio}:1" \
                --recommend "Monitor resource usage during extraction" \
                --recommend "Set extraction size limits"
            fi
          fi

          playbook_output "unzip -l" "$listing" 60
        fi
      fi
      ;;
    *.7z)
      if cmd_exists 7z; then
        local listing exit_code
        listing=$(playbook_run "7z l" 7z l "$f" 2>&1)
        exit_code=$?

        if (( exit_code == 0 )); then
          local summary_line
          summary_line=$(printf '%s\n' "$listing" | grep -E '^\s+[0-9]+\s+files?' | tail -1)
          local total_files
          total_files=$(printf '%s' "$summary_line" | awk '{print $1}')
          local total_uncompressed
          total_uncompressed=$(printf '%s\n' "$listing" | grep -oP '^\s+\d+\s+\d+\s+\K\d+' | tail -1)
          local total_compressed
          total_compressed=$(printf '%s\n' "$listing" | grep -oP '^\s+\d+\s+\K\d+' | tail -1)
          local archive_size
          archive_size=$(size_bytes "$f")

          log_value "Total files:" "${total_files:-0}"
          [[ -n "$total_uncompressed" ]] && log_value "Uncompressed size:" "$(numfmt --to=iec "$total_uncompressed" 2>/dev/null || echo "$total_uncompressed bytes")"
          [[ -n "$total_compressed" ]] && log_value "Compressed size (in archive):" "$(numfmt --to=iec "$total_compressed" 2>/dev/null || echo "$total_compressed bytes")"
          log_value "Archive file size:" "$(size_h "$f")"

          if [[ -n "$total_uncompressed" ]] && (( archive_size > 0 && total_uncompressed > 0 )); then
            local ratio=$(( total_uncompressed / archive_size ))
            log_value "Compression ratio:" "${ratio}:1"
            if (( ratio > 100 )); then
              finding_detailed "HIGH" "$CATEGORY_IMPACT" \
                "Extreme compression ratio — possible zip bomb" \
                "$f" \
                "The archive has a compression ratio exceeding 100:1, consistent with a zip bomb." \
                "HIGH" \
                --evidence "Compression ratio: ${ratio}:1" \
                --recommend "Do NOT extract without isolation" \
                --recommend "Manually inspect archive structure"
            fi
          fi

          playbook_output "7z l" "$listing" 60
        fi
      fi
      ;;
  esac
}

_archive_check_suspicious() {
  local f="$1"
  report_check_header "Suspicious entry detection"

  local entries=""
  case "${f,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        entries=$(playbook_run "unzip -Z1" unzip -Z1 "$f" 2>/dev/null)
      fi
      ;;
    *.7z)
      if cmd_exists 7z; then
        entries=$(playbook_run "7z l" 7z l "$f" 2>/dev/null | awk 'NR>13 && NF>4 {for(i=6;i<=NF;i++) printf "%s ", $i; print ""}')
      fi
      ;;
  esac

  [[ -z "$entries" ]] && { check_result_none "Suspicious entries"; return; }

  local exe_matches=""
  local script_matches=""
  local nested_archive_matches=""
  local lnk_url_matches=""

  exe_matches=$(printf '%s\n' "$entries" | grep -Ei '\.(exe|dll|scr|com|msi|cpl|pif|vbs|wsf|wsh|psm1|psd1)$' | head -n 30)
  script_matches=$(printf '%s\n' "$entries" | grep -Ei '\.(ps1|bat|cmd|vbs|vbe|js|jse|hta|wsf|wsh|sh|bash|py|rb|pl|php|cgi)$' | head -n 30)
  nested_archive_matches=$(printf '%s\n' "$entries" | grep -Ei '\.(zip|7z|rar|tar|gz|bz2|xz|cab|iso)$' | head -n 30)
  lnk_url_matches=$(printf '%s\n' "$entries" | grep -Ei '\.(lnk|url|shortcut|appref-ms)$' | head -n 20)

  local total_suspicious=0
  local suspicious_detail=""

  if [[ -n "$exe_matches" ]]; then
    local count
    count=$(printf '%s\n' "$exe_matches" | wc -l)
    total_suspicious=$((total_suspicious + count))
    suspicious_detail="${suspicious_detail}Executables ($count):$(printf '\n%s' "$exe_matches")"
    finding_detailed "POTENTIAL" "$CATEGORY_INITIAL_ACCESS" \
      "Executable files found in archive" \
      "$f" \
      "Archive contains $count executable file(s) that could be used for initial access or code execution." \
      "HIGH" \
      --evidence "$exe_matches" \
      --recommend "Analyze executables in an isolated sandbox" \
      --recommend "Check file hashes against threat intelligence" \
      --recommend "Verify origin and legitimacy of executables"
  fi

  if [[ -n "$script_matches" ]]; then
    local count
    count=$(printf '%s\n' "$script_matches" | wc -l)
    total_suspicious=$((total_suspicious + count))
    suspicious_detail="${suspicious_detail}${suspicious_detail:+$'\n'}Scripts ($count):$(printf '\n%s' "$script_matches")"
    finding_detailed "POTENTIAL" "$CATEGORY_EXECUTION" \
      "Script files found in archive" \
      "$f" \
      "Archive contains $count script file(s). Scripts are commonly used for execution, persistence, and obfuscation." \
      "HIGH" \
      --evidence "$script_matches" \
      --recommend "Review script contents for malicious logic" \
      --recommend "Check for obfuscation techniques" \
      --recommend "Correlate with other indicators"
  fi

  if [[ -n "$nested_archive_matches" ]]; then
    local count
    count=$(printf '%s\n' "$nested_archive_matches" | wc -l)
    total_suspicious=$((total_suspicious + count))
    suspicious_detail="${suspicious_detail}${suspicious_detail:+$'\n'}Nested archives ($count):$(printf '\n%s' "$nested_archive_matches")"
    finding_detailed "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "Nested archives detected" \
      "$f" \
      "Archive contains $count nested archive(s). This may indicate data hiding, nested payloads, or zip bomb structures." \
      "MEDIUM" \
      --evidence "$nested_archive_matches" \
      --recommend "Extract and recursively analyze nested archives" \
      --recommend "Check nested archive compression ratios for zip bomb indicators"
  fi

  if [[ -n "$lnk_url_matches" ]]; then
    local count
    count=$(printf '%s\n' "$lnk_url_matches" | wc -l)
    total_suspicious=$((total_suspicious + count))
    suspicious_detail="${suspicious_detail}${suspicious_detail:+$'\n'}LNK/URL files ($count):$(printf '\s' "$lnk_url_matches")"
    finding_detailed "POTENTIAL" "$CATEGORY_INITIAL_ACCESS" \
      "LNK/URL shortcut files in archive" \
      "$f" \
      "Archive contains $count LNK/URL shortcut file(s). These can be used for phishing, redirection, or payload delivery." \
      "HIGH" \
      --evidence "$lnk_url_matches" \
      --recommend "Inspect shortcut targets for malicious URLs or paths" \
      --recommend "Check for obfuscated target paths" \
      --recommend "Analyze any referenced network locations"
  fi

  if (( total_suspicious == 0 )); then
    check_result_none "Suspicious entries"
  else
    log_value "Total suspicious entries:" "$total_suspicious"
  fi
}

_archive_check_paths() {
  local f="$1"
  report_check_header "Path anomaly analysis"

  local entries=""
  case "${f,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        entries=$(unzip -Z1 "$f" 2>/dev/null)
      fi
      ;;
    *.7z)
      if cmd_exists 7z; then
        entries=$(7z l -slt "$f" 2>/dev/null | grep '^Path = ' | sed 's/^Path = //')
      fi
      ;;
    *.rar)
      if cmd_exists unrar; then
        entries=$(unrar l "$f" 2>/dev/null | awk 'NR>4 && NF>2 {print $NF}')
      fi
      ;;
  esac

  [[ -z "$entries" ]] && { check_result_none "Path anomalies"; return; }

  local traversal_entries=""
  local absolute_entries=""
  local double_ext_entries=""
  local empty_name_entries=""

  traversal_entries=$(printf '%s\n' "$entries" | grep -E '(\.\.\/|\.\.\\|^\.\.|/\.+/)' | head -n 20)
  absolute_entries=$(printf '%s\n' "$entries" | grep -E '^(/[a-zA-Z]|\.\.:[/\\])' | head -n 20)
  double_ext_entries=$(printf '%s\n' "$entries" | grep -Ei '\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png|gif|csv|rtf)\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|com|msi)$' | head -n 20)
  empty_name_entries=$(printf '%s\n' "$entries" | grep -E '(^[/\\]?[[:space:]]*\.[[:space:]]*$|^[/\\]?[[:space:]]+$|^$)' | head -n 10)

  if [[ -n "$traversal_entries" ]]; then
    finding_detailed "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "Path traversal sequences in archive" \
      "$f" \
      "Archive entries contain path traversal sequences (../ or ..\\). This indicates a malicious archive designed to write files outside the intended extraction directory." \
      "HIGH" \
      --evidence "$traversal_entries" \
      --recommend "Extract to an isolated, sandboxed directory" \
      --recommend "Verify no files were written outside the extraction path" \
      --recommend "Analyze traversal target paths for system file overwrite attempts"
  fi

  if [[ -n "$absolute_entries" ]]; then
    finding_detailed "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "Absolute paths in archive entries" \
      "$f" \
      "Archive contains entries with absolute paths. This may indicate an attempt to write to system-protected locations." \
      "MEDIUM" \
      --evidence "$absolute_entries" \
      --recommend "Extract to an isolated directory" \
      --recommend "Verify target paths are within expected bounds"
  fi

  if [[ -n "$double_ext_entries" ]]; then
    finding_detailed "POTENTIAL" "$CATEGORY_INITIAL_ACCESS" \
      "Double extension filenames in archive" \
      "$f" \
      "Archive contains entries with double extensions (e.g., document.pdf.exe). This is a common social engineering technique to disguise executable files." \
      "HIGH" \
      --evidence "$double_ext_entries" \
      --recommend "Inspect files with double extensions carefully" \
      --recommend "Check the actual file type regardless of the extension" \
      --recommend "Verify these files were not opened by a user"
  fi

  if [[ -n "$empty_name_entries" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
      "Empty or malformed filenames in archive" \
      "$f" \
      "Archive contains entries with empty or whitespace-only filenames, which may indicate corruption or an attempt to exploit extraction logic." \
      "LOW" \
      --evidence "$empty_name_entries" \
      --recommend "Manually inspect archive structure" \
      --recommend "Check for extraction tool vulnerabilities"
  fi

  local anomaly_count=0
  [[ -n "$traversal_entries" ]] && anomaly_count=$((anomaly_count + 1))
  [[ -n "$absolute_entries" ]] && anomaly_count=$((anomaly_count + 1))
  [[ -n "$double_ext_entries" ]] && anomaly_count=$((anomaly_count + 1))
  [[ -n "$empty_name_entries" ]] && anomaly_count=$((anomaly_count + 1))

  if (( anomaly_count == 0 )); then
    check_result_none "Path anomalies"
  else
    log_value "Path anomalies found:" "$anomaly_count"
  fi
}

_archive_check_timestamps() {
  local f="$1"
  report_check_header "Timestamp analysis"

  local listing=""
  case "${f,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        listing=$(unzip -l "$f" 2>/dev/null)
      fi
      ;;
    *.7z)
      if cmd_exists 7z; then
        listing=$(7z l "$f" 2>/dev/null)
      fi
      ;;
  esac

  [[ -z "$listing" ]] && { check_result_none "Timestamp anomalies"; return; }

  local far_future=""
  local far_past=""
  local zeroed=""

  far_future=$(printf '%s\n' "$listing" | grep -E '(203[8-9]|20[4-9][0-9]|2[1-9][0-9]{2})-' | head -n 10)
  far_past=$(printf '%s\n' "$listing" | grep -E '(19[0-7][0-9]|1[0-7][0-9]{2})-' | grep -vE '^(19[89][0-9]|197[0-9])-' | head -n 10)
  zeroed=$(printf '%s\n' "$listing" | grep -E '(1980-01-01|1999-12-31|2000-01-01|0000-00-00|0000-01-01)' | head -n 10)

  local ts_anomaly=0

  if [[ -n "$far_future" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Archive entries with far-future timestamps" \
      "$f" \
      "Some archive entries have timestamps set far into the future (2038+). This may indicate timestamp manipulation or archive creation tool anomalies." \
      "LOW" \
      --evidence "$far_future" \
      --recommend "Compare timestamps against known-good values" \
      --recommend "Check for timestamp manipulation indicators"
    ts_anomaly=1
  fi

  if [[ -n "$far_past" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Archive entries with very old timestamps" \
      "$f" \
      "Some archive entries have timestamps set before 1980. This is anomalous for ZIP archives which support dates from 1980-01-01." \
      "LOW" \
      --evidence "$far_past" \
      --recommend "Investigate if these timestamps are genuine or manipulated"
    ts_anomaly=1
  fi

  if [[ -n "$zeroed" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_ANTI_FORENSICS" \
      "Archive entries with zeroed/default timestamps" \
      "$f" \
      "Some archive entries have zeroed or default timestamps (e.g., 1980-01-01). This may indicate timestamp stripping or automated archive creation." \
      "LOW" \
      --evidence "$zeroed" \
      --recommend "Check if these entries are expected (e.g., system-generated)"
    ts_anomaly=1
  fi

  if (( ts_anomaly == 0 )); then
    check_result_none "Timestamp anomalies"
  fi
}

_archive_check_encryption() {
  local f="$1"
  report_check_header "Encryption detection"

  local encrypted_entries=""

  case "${f,,}" in
    *.7z)
      if cmd_exists 7z; then
        local listing
        listing=$(7z l "$f" 2>/dev/null)
        if printf '%s\n' "$listing" | grep -qi 'Encrypted = +'; then
          encrypted_entries=$(printf '%s\n' "$listing" | grep -Ei '(Encrypted|password)' | head -n 20)
        fi
        local header
        header=$(printf '%s\n' "$listing" | grep -Ei 'Encrypted' | head -n 5)
        [[ -n "$header" ]] && encrypted_entries="${encrypted_entries}${encrypted_entries:+$'\n'}${header}"
      fi
      ;;
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        local listing
        listing=$(unzip -l "$f" 2>/dev/null)
        encrypted_entries=$(printf '%s\n' "$listing" | grep -E '^\s+[0-9]+\s+[0-9]+\s+[0-9]+.*\*\*\*' | head -n 20)
      fi
      ;;
    *.rar)
      if cmd_exists unrar; then
        local listing
        listing=$(unrar l "$f" 2>/dev/null)
        encrypted_entries=$(printf '%s\n' "$listing" | grep -iE 'encrypted|password' | head -n 20)
      fi
      ;;
  esac

  if [[ -n "$encrypted_entries" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "Encrypted entries detected in archive" \
      "$f" \
      "Archive contains encrypted entries. Encrypted content may be used to hide malicious payloads or sensitive data from forensic analysis." \
      "MEDIUM" \
      --evidence "$encrypted_entries" \
      --recommend "Attempt decryption with known passwords if available" \
      --recommend "Check if encryption is expected for the archive type" \
      --recommend "Analyze non-encrypted contents for context clues about passwords"
  else
    check_result_none "Encrypted entries"
  fi
}

# ─── Polyglot detection: file valid as multiple formats ─────────────────────
_archive_check_polyglot() {
  local f="$1"
  report_check_header "Polyglot detection"

  local ext="${f##*.}"
  ext="${ext,,}"
  local file_size
  file_size=$(stat -c%s "$f" 2>/dev/null || echo 0)
  [[ "$file_size" -lt 16 ]] && { check_result_none "Polyglot detection"; return; }

  # Magic byte signatures for common formats (hex, case-insensitive scan)
  # ZIP:  PK\x03\x04 / PK\x05\x06 / PK\x07\x08 (50 4B 03 04 / 05 06 / 07 08)
  # RAR:  Rar!\x1a\x07 (52 61 72 21 1A 07)
  # 7z:   37 7A BC AF 27 1C
  # GIF:  GIF8 (47 49 46 38)
  # PNG:  \x89 PNG \r\n \x1a \n (89 50 4E 47 0D 0A 1A 0A)
  # PDF:  %PDF (25 50 44 46)
  # BMP:  BM (42 4D)
  # JPEG: \xFF\xD8\xFF (FF D8 FF)
  # ELF:  \x7F ELF (7F 45 4C 46)
  # PE/MZ: MZ (4D 5A)
  local polyglot_found=""

  # Scan first 4KB + tail 512 bytes for magic bytes
  local scan_offsets
  mapfile -t scan_offsets < <(seq 0 512 4096)
  local tail_off=$(( file_size > 512 ? file_size - 512 : 0 ))
  scan_offsets+=($tail_off)

  local off bytes m
  for off in "${scan_offsets[@]}"; do
    (( off >= file_size )) && continue
    bytes=$(xxd -p -l 8 -s "$off" "$f" 2>/dev/null | tr -d ' \n')
    [[ -z "$bytes" ]] && continue
    # Case-insensitive magic match
    local upper="${bytes^^}"
    case "$upper" in
      504B0304|504B0506|504B0708)
        [[ "$ext" == "zip" || "$ext" == "jar" || "$ext" == "apk" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:ZIP(PK)"
        ;;
      526172211A07*)
        [[ "$ext" == "rar" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:RAR"
        ;;
      377ABCAF271C*)
        [[ "$ext" == "7z" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:7Z"
        ;;
      47494638*)
        [[ "$ext" == "gif" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:GIF8"
        ;;
      89504E470D0A1A0A*)
        [[ "$ext" == "png" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:PNG"
        ;;
      25504446*)
        [[ "$ext" == "pdf" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:%PDF"
        ;;
      424D*)
        [[ "$ext" == "bmp" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:BMP"
        ;;
      FFD8FF*)
        [[ "$ext" == "jpg" || "$ext" == "jpeg" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:JPEG"
        ;;
      7F454C46*)
        [[ "$ext" == "elf" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:ELF"
        ;;
      4D5A*)
        [[ "$ext" == "exe" || "$ext" == "dll" || "$ext" == "sys" ]] && continue
        polyglot_found="${polyglot_found}${polyglot_found:+ }${off}:MZ/PE"
        ;;
    esac
  done

  if [[ -n "$polyglot_found" ]]; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Polyglot file detected — valid as multiple formats" \
      "$f" \
      "Magic bytes for a format different from the file extension were found at offsets within the file. The file may be a polyglot — valid as multiple formats simultaneously (e.g., GIF+JAR = GIFAR, MIME multipart embeds). Polyglots can bypass format-based filters and hide payloads in less-scrutinized format layers." \
      "MEDIUM" \
      --evidence "Polyglot indicators (offset:format):" \
      --evidence "$polyglot_found" \
      --recommend "Analyze each detected format independently" \
      --recommend "Extract content per format layer" \
      --recommend "Beware of malformed/incomplete secondary-format structures — may be decoys"
  else
    check_result_none "Polyglot detection"
  fi
}

# ─── Identical timestamps: mass-created archive signal ──────────────────────
_archive_check_identical_timestamps() {
  local f="$1"
  report_check_header "Identical timestamps analysis"
  local listing=""
  case "${f,,}" in
    *.zip|*.jar|*.apk) cmd_exists unzip && listing=$(unzip -l "$f" 2>/dev/null) ;;
    *.7z) cmd_exists 7z && listing=$(7z l "$f" 2>/dev/null) ;;
    *.rar) cmd_exists unrar && listing=$(unrar l "$f" 2>/dev/null) ;;
  esac
  [[ -z "$listing" ]] && { check_result_none "Identical timestamps"; return; }
  local dates
  dates=$(printf '%s\n' "$listing" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | sort -u)
  local date_count
  date_count=$(printf '%s\n' "$dates" | grep -c . || true)
  if [[ "$date_count" -eq 1 ]] && [[ -n "$dates" ]]; then
    local unique_date entry_count
    unique_date=$(printf '%s\n' "$dates" | head -1)
    entry_count=$(printf '%s\n' "$listing" | grep -cE '^\s' || true)
    finding_detailed       "INTERESTING"       "$CATEGORY_ANTI_FORENSICS"       "All archive entries share identical timestamp"       "$f"       "All $entry_count entries share the same timestamp ($unique_date). This suggests batch creation — common in automated download tools, malware dropper packaging, or mass-creation farms."       "LOW"       --evidence "All entries timestamped: $unique_date"       --evidence "Entry count: $entry_count"       --recommend "Compare against known acquisition/creation time"
  else
    log_value "Unique timestamps:" "$date_count distinct dates"
    check_result_none "Identical timestamps"
  fi
}

# ─── Archive depth / recursion tracking ─────────────────────────────────────
_archive_check_depth() {
  local f="$1"
  report_check_header "Archive nesting depth"
  if (( RECURSE )); then
    local max_depth="${RECURSE_DEPTH:-0}"
    log_value "Max nesting depth:" "$max_depth"
    if (( max_depth > 3 )); then
      finding_detailed         "INTERESTING"         "$CATEGORY_IMPACT"         "Deeply nested archive structure"         "$f"         "Archive recursion depth $max_depth. Deep nesting is characteristic of archive bombs, obfuscation chains, and multi-stage delivery."         "MEDIUM"         --evidence "Nesting depth: $max_depth"         --recommend "Review each layer individually"         --recommend "Check compression ratios at each depth"         --recommend "Verify cumulative expanded size against resources"
    elif (( max_depth > 1 )); then
      log_dim "  Moderate nesting (depth $max_depth)"
    else
      check_result_none "Archive nesting depth"
    fi
  else
    log_dim "  Recursion disabled — depth unavailable"
    check_result_none "Archive nesting depth"
  fi
}

playbook_archive() {
  local f="$1"
  local work="$TMPROOT/archive-$RANDOM"
  mkdir -p "$work"

  section "ARCHIVE FORENSICS"
  info "Integrity, contents, suspicious entries, and recursive extraction"
  log_value "Target:" "$f"
  log_value "Size:" "$(size_h "$f")"
  log_value "SHA256:" "$(sha256 "$f")"

  _archive_check_integrity "$f"
  _archive_check_polyglot "$f"
  _archive_check_contents "$f"
  _archive_check_suspicious "$f"
  _archive_check_paths "$f"
  _archive_check_timestamps "$f"
  _archive_check_identical_timestamps "$f"
  _archive_check_encryption "$f"
  _archive_check_depth "$f"

  if (( RECURSE )); then
    local extract_dir="$work/extracted"
    info "Extracting and recursing into archive contents..."
    # Recursive enumeration lives in lib/recurse.sh; it prunes embedded .git
    # trees. Report the skipped path count here so archive runs surface it.
    extract_and_recurse "$f" "$extract_dir" 0
    _recurse_report_git_prune "$extract_dir"
  else
    log_dim "  Recursion disabled — skipping extraction"
  fi
}
