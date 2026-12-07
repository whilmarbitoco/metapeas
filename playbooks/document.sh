#!/usr/bin/env bash
# MetaPEAS — Document Forensics Playbook
# Metadata extraction, PDF analysis, Office macro detection,
# active content detection, text analysis, and structural checks.

source "$ROOT/playbooks/_common.sh"

_document_check_metadata() {
  local f="$1"
  report_check_header "Document metadata extraction"

  if ! cmd_exists exiftool; then
    warn "exiftool not available — limited metadata extraction"
    return
  fi

  local metadata
  metadata=$(playbook_run "exiftool" exiftool -a -G1 "$f" 2>&1)

  if [[ -n "$metadata" ]]; then
    local author creator created modified template software
    author=$(printf '%s\n' "$metadata" | grep -iE '(Author|Creator)' | head -n 3)
    created=$(printf '%s\n' "$metadata" | grep -iE '(Create Date|Created)' | head -n 3)
    modified=$(printf '%s\n' "$metadata" | grep -iE '(Modify Date|Modified|Last Modified)' | head -n 3)
    template=$(printf '%s\n' "$metadata" | grep -iE '(Template|Internal.*template)' | head -n 3)
    software=$(printf '%s\n' "$metadata" | grep -iE '(Software|Producer|Creator Tool)' | head -n 3)

    [[ -n "$author" ]] && log_value "Author/Creator:" "$(printf '%s' "$author" | head -1 | sed 's/^[^:]*: *//')"
    [[ -n "$created" ]] && log_value "Created:" "$(printf '%s' "$created" | head -1 | sed 's/^[^:]*: *//')"
    [[ -n "$modified" ]] && log_value "Modified:" "$(printf '%s' "$modified" | head -1 | sed 's/^[^:]*: *//')"
    [[ -n "$template" ]] && log_value "Template:" "$(printf '%s' "$template" | head -1 | sed 's/^[^:]*: *//')"
    [[ -n "$software" ]] && log_value "Software:" "$(printf '%s' "$software" | head -1 | sed 's/^[^:]*: *//')"

    local custom_props
    custom_props=$(printf '%s\n' "$metadata" | grep -iE '(UserDefined|Custom|XMP:|Comment)' | head -n 10)
    if [[ -n "$custom_props" ]]; then
      log_value "Custom properties:" "$(printf '%s\n' "$custom_props" | wc -l) entries"
      playbook_output "Custom properties" "$custom_props" 10
    fi

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "document" "METADATA" "Document metadata extracted from $(basename "$f")" ""

    playbook_output "exiftool" "$metadata" 50
  else
    check_result_none "Metadata extraction"
  fi
}

_document_check_pdf() {
  local f="$1"
  [[ "${f,,}" == *.pdf ]] && [[ "$(file_magic "$f")" == "PDF" || "${f,,}" == *.pdf ]] || return 0

  report_check_header "PDF-specific analysis"

  local has_active_content=0

  if cmd_exists pdfinfo; then
    local pdfmeta
    pdfmeta=$(playbook_run "pdfinfo" pdfinfo "$f" 2>&1)
    if [[ -n "$pdfmeta" ]]; then
      log_value "PDF version:" "$(printf '%s\n' "$pdfmeta" | grep -i 'PDF version' | head -1 | awk -F: '{print $2}' | xargs)"
      log_value "Pages:" "$(printf '%s\n' "$pdfmeta" | grep -i 'Pages' | head -1 | awk -F: '{print $2}' | xargs)"
      log_value "Page size:" "$(printf '%s\n' "$pdfmeta" | grep -i 'Page size' | head -1 | awk -F: '{print $2}' | xargs)"
      playbook_output "pdfinfo" "$pdfmeta" 30
    fi
  fi

  if cmd_exists pdftotext; then
    local txt="$TMPROOT/pdf-text-$RANDOM.txt"
    pdftotext "$f" "$txt" 2>/dev/null || true
    if [[ -s "$txt" ]]; then
      local word_count
      word_count=$(wc -w < "$txt" 2>/dev/null || true)
      log_value "Extracted text:" "$word_count words"
      _document_analyze_text_content "$txt" "$f"
    fi
    rm -f "$txt"
  fi

  local raw_content=""
  if cmd_exists strings; then
    raw_content=$(strings -n 4 "$f" 2>/dev/null)
  elif cmd_exists xxd; then
    raw_content=$(xxd -p "$f" 2>/dev/null | tr -d ' \n' | sed 's/\([0-9a-f]\{2\}\)/\\x\1/g' | xargs -0 printf 2>/dev/null | strings -n 4 2>/dev/null)
  fi

  if [[ -n "$raw_content" ]]; then
    local js_indicators=""
    js_indicators=$(printf '%s\n' "$raw_content" | grep -Ei '(/JavaScript|/JS[ \t\n]|/OpenAction|/AA[ \t\n]|/Launch|/URI)' | head -n 20)
    if [[ -n "$js_indicators" ]]; then
      has_active_content=1
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "PDF contains JavaScript or auto-open actions" \
        "$f" \
        "PDF contains active content including JavaScript actions or auto-open triggers. These are commonly used in malicious PDFs to execute code when opened." \
        "HIGH" \
        --evidence "$js_indicators" \
        --recommend "Open only in an isolated sandbox environment" \
        --recommend "Extract and analyze JavaScript content" \
        --recommend "Check for obfuscated JavaScript"
    fi

    local embedded_files=""
    embedded_files=$(printf '%s\n' "$raw_content" | grep -Ei '/EmbeddedFile|/EmbeddedFiles' | head -n 10)
    if [[ -n "$embedded_files" ]]; then
      has_active_content=1
      finding_detailed "POTENTIAL" "$CATEGORY_HIDDEN_DATA" \
        "PDF contains embedded files" \
        "$f" \
        "PDF contains embedded file objects. Embedded files may contain malicious executables, scripts, or hidden data." \
        "HIGH" \
        --evidence "$embedded_files" \
        --recommend "Extract embedded files using pdfid or similar tools" \
        --recommend "Analyze extracted files separately" \
        --recommend "Check embedded file types and sizes"
    fi

    local external_refs=""
    external_refs=$(printf '%s\n' "$raw_content" | grep -Ei '(/URI|/Launch|/SubmitForm|/ImportData)' | head -n 20)
    if [[ -n "$external_refs" ]]; then
      has_active_content=1
      finding_detailed "POTENTIAL" "$CATEGORY_NETWORK" \
        "PDF contains external URI or form submission references" \
        "$f" \
        "PDF contains references to external URIs, launch actions, or form submissions. These can be used for data exfiltration or phishing." \
        "MEDIUM" \
        --evidence "$external_refs" \
        --recommend "Inspect URI targets for suspicious destinations" \
        --recommend "Disable external reference loading in PDF viewers" \
        --recommend "Check if form submissions were triggered"
    fi

    local xfa_forms=""
    xfa_forms=$(printf '%s\n' "$raw_content" | grep -Ei '(/XFA|xfa:template|xfa:dataset)' | head -n 10)
    if [[ -n "$xfa_forms" ]]; then
      has_active_content=1
      finding_detailed "INTERESTING" "$CATEGORY_EXECUTION" \
        "PDF contains XFA forms" \
        "$f" \
        "PDF contains XFA (XML Forms Architecture) forms. XFA forms can contain executable logic and are sometimes used to deliver malicious content." \
        "MEDIUM" \
        --evidence "$xfa_forms" \
        --recommend "Inspect XFA form logic for embedded scripts" \
        --recommend "Extract and analyze XFA XML content" \
        --recommend "Use a viewer that limits XFA execution"
    fi

    local pdf_launch
    pdf_launch=$(printf '%s\n' "$raw_content" | grep -Ei '/Launch' | head -n 5)
    if [[ -n "$pdf_launch" ]]; then
      has_active_content=1
      finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
        "PDF contains launch action" \
        "$f" \
        "PDF contains a /Launch action that can execute external programs when the document is opened." \
        "HIGH" \
        --evidence "$pdf_launch" \
        --recommend "Do not open this PDF without sandboxing" \
        --recommend "Identify the target of the launch action" \
        --recommend "Check if the launched program exists on the system"
    fi
  fi

  if (( has_active_content == 0 )); then
    check_result_none "Active PDF content"
  fi
}

_document_check_office() {
  local f="$1"
  local is_ooxml=0
  case "${f,,}" in
    *.docx|*.xlsx|*.pptx|*.docm|*.xlsm|*.pptm) is_ooxml=1 ;;
  esac

  (( is_ooxml == 0 )) && return 0
  report_check_header "Office document analysis (OOXML)"

  if ! cmd_exists unzip; then
    warn "unzip not available — cannot analyze OOXML structure"
    return
  fi

  local listing
  listing=$(playbook_run "unzip -Z1" unzip -Z1 "$f" 2>/dev/null)

  if [[ -z "$listing" ]]; then
    check_result_none "OOXML structure"
    return
  fi

  local has_macros=0 has_ole=0 has_external_rels=0

  local vba_check
  vba_check=$(printf '%s\n' "$listing" | grep -Ei 'vbaProject|vbaData' | head -n 10)
  if [[ -n "$vba_check" ]]; then
    has_macros=1
    finding_detailed "HIGH" "$CATEGORY_EXECUTION" \
      "VBA macros detected in Office document" \
      "$f" \
      "Office document contains VBA macro project. Macros are commonly used for malicious code execution, persistence, and evasion." \
      "HIGH" \
      --evidence "$vba_check" \
      --recommend "Extract and decompile VBA macros for analysis" \
      --recommend "Check for auto-execution triggers (AutoOpen, AutoOpen, Document_Open)" \
      --recommend "Analyze macro obfuscation techniques" \
      --recommend "Correlate with threat intelligence"
  fi

  local ole_check
  ole_check=$(printf '%s\n' "$listing" | grep -Ei 'embeddings/|oleObject|oleObject1|Package' | head -n 10)
  if [[ -n "$ole_check" ]]; then
    has_ole=1
    finding_detailed "POTENTIAL" "$CATEGORY_HIDDEN_DATA" \
      "OLE objects or embedded packages in Office document" \
      "$f" \
      "Office document contains embedded OLE objects or packages. These can contain executable payloads or legacy active content." \
      "HIGH" \
      --evidence "$ole_check" \
      --recommend "Extract embedded OLE objects for analysis" \
      --recommend "Check object types and file extensions" \
      --recommend "Analyze in a sandboxed environment"
  fi

  local rels_file=""
  local external_rels=""
  if printf '%s\n' "$listing" | grep -qi 'document.xml.rels\|workbook.xml.rels\|presentation.xml.rels'; then
    rels_file=$(mktemp "$TMPROOT/rels-XXXXXX.xml")
    unzip -o -j "$f" $(printf '%s\n' "$listing" | grep -Ei '\.rels$' | head -1) -d "$(dirname "$rels_file")" 2>/dev/null
    if [[ -s "$rels_file" ]]; then
      external_rels=$(grep -Ei '(Target="http|Target="\\\\|TargetMode="External")' "$rels_file" 2>/dev/null | head -n 20)
    fi
    rm -f "$rels_file"
  fi

  if [[ -n "$external_rels" ]]; then
    has_external_rels=1
    finding_detailed "POTENTIAL" "$CATEGORY_NETWORK" \
      "External relationships in Office document" \
      "$f" \
      "Office document contains external relationships pointing to remote URLs or UNC paths. This may indicate data exfiltration or remote template injection." \
      "HIGH" \
      --evidence "$external_rels" \
      --recommend "Inspect all external relationship targets" \
      --recommend "Check for remote template loading" \
      --recommend "Verify if UNC paths point to SMB shares"
  fi

  local dde_check=""
  if cmd_exists strings; then
    dde_check=$(strings -n 4 "$f" 2>/dev/null | grep -Ei '(\|DDE\||DDEAUTO|\\\\d )' | head -n 10)
  fi
  if [[ -n "$dde_check" ]]; then
    finding_detailed "POTENTIAL" "$CATEGORY_EXECUTION" \
      "DDE field detected in Office document" \
      "$f" \
      "Document contains DDE (Dynamic Data Exchange) fields. DDE can be used for command execution without macros." \
      "HIGH" \
      --evidence "$dde_check" \
      --recommend "Extract and analyze DDE field content" \
      --recommend "Check for obfuscated DDE commands" \
      --recommend "Disable DDE in Office applications"
  fi

  local total_suspicious=$((has_macros + has_ole + has_external_rels))
  if (( total_suspicious == 0 )); then
    local office_macros office_ole
    office_macros=$(printf '%s\n' "$listing" | grep -ciE 'vba|macro|activeM' || true)
    office_ole=$(printf '%s\n' "$listing" | grep -ciE 'embed|object|ole' || true)
    if (( office_macros == 0 && office_ole == 0 )); then
      check_result_none "Active Office content"
    fi
  fi

  playbook_output "OOXML contents" "$listing" 50
}

_document_analyze_text_content() {
  local txt="$1" f="$2"

  local ctf_patterns=""
  ctf_patterns=$(grep -Ei '(flag\{|ctf\{|HTB\{|THM\{|NSEC\{)' "$txt" 2>/dev/null | head -n 10)
  if [[ -n "$ctf_patterns" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "CTF flag patterns found in document text" \
      "$f" \
      "Document text contains patterns consistent with CTF flags, suggesting hidden challenge content." \
      "HIGH" \
      --evidence "$ctf_patterns" \
      --recommend "Extract the full flag value" \
      --recommend "Check surrounding text for additional context"
  fi

  local sensitive_patterns=""
  sensitive_patterns=$(grep -Ei '(password|passwd|pwd\s*=|secret\s*=|api[_-]?key\s*=|token\s*=|credential|private[_-]?key)' "$txt" 2>/dev/null | head -n 15)
  if [[ -n "$sensitive_patterns" ]]; then
    finding_detailed "INTERESTING" "$CATEGORY_CREDENTIAL" \
      "Sensitive terms found in document text" \
      "$f" \
      "Document text contains terms commonly associated with credentials, secrets, or sensitive data." \
      "MEDIUM" \
      --evidence "$sensitive_patterns" \
      --recommend "Verify if these are actual credentials or benign text" \
      --recommend "Check for further embedded data" \
      --recommend "Correlate with other findings"
  fi

  local email_urls=""
  email_urls=$(grep -Eoi '([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|https?://[^ >"]+)' "$txt" 2>/dev/null | sort -u | head -n 20)
  if [[ -n "$email_urls" ]]; then
    log_value "Email addresses/URLs:" "$(printf '%s\n' "$email_urls" | wc -l) unique"
    playbook_output "Network indicators in text" "$email_urls" 20
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "document" "NETWORK_INDICATORS" "Emails/URLs found in document text" ""
  fi
}

_document_check_structure() {
  local f="$1"
  report_check_header "Document structural analysis"

  local fsize
  fsize=$(size_bytes "$f")

  if (( fsize == 0 )); then
    finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
      "Empty document file" \
      "$f" \
      "Document file is empty (0 bytes). This may indicate corruption, failed download, or a deliberately empty decoy." \
      "LOW" \
      --evidence "File size: 0 bytes" \
      --recommend "Verify the file was not corrupted during acquisition" \
      --recommend "Check if a larger version of the file exists"
    return
  fi

  case "${f,,}" in
    *.docx|*.xlsx|*.pptx|*.docm|*.xlsm|*.pptm)
      if cmd_exists unzip; then
        local content_files
        content_files=$(unzip -Z1 "$f" 2>/dev/null | grep -cE '\.(xml|rels)$' || true)
        log_value "OOXML content files:" "$content_files"

        if (( content_files < 2 )); then
          finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
            "Minimal OOXML structure" \
            "$f" \
            "Office document has unusually few XML content files, suggesting it may be corrupted, minimal, or not a genuine Office document." \
            "LOW" \
            --evidence "Content XML files found: $content_files (expected: 4+)" \
            --recommend "Verify the file is a genuine Office document" \
            --recommend "Check for corruption"
        fi
      fi
      ;;
    *.pdf)
      if cmd_exists strings; then
        local page_count
        page_count=$(strings "$f" 2>/dev/null | grep -c '/Type /Page[^s]' || true)
        log_value "PDF page objects:" "$page_count"

        if (( fsize < 200 && page_count > 0 )); then
          finding_detailed "INTERESTING" "$CATEGORY_CORRUPTION" \
            "Very small PDF with page objects" \
            "$f" \
            "PDF file is suspiciously small ($fsize bytes) despite containing page objects. This may indicate a stub or malformed document." \
            "LOW" \
            --evidence "File size: $fsize bytes with $page_count page object(s)" \
            --recommend "Verify the file is a complete PDF document"
        fi
      fi
      ;;
  esac

  local embedded_count=0
  if cmd_exists strings; then
    embedded_count=$(strings "$f" 2>/dev/null | grep -ciE '(embedded|attachment|package|object)' || true)
  fi
  if (( embedded_count > 5 )); then
    log_value "Embedded object references:" "$embedded_count"
    finding_detailed "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "Multiple embedded object references in document" \
      "$f" \
      "Document contains $embedded_count references to embedded objects, attachments, or packages, suggesting complex content that warrants inspection." \
      "MEDIUM" \
      --evidence "Embedded object references: $embedded_count" \
      --recommend "Extract and analyze all embedded objects" \
      --recommend "Check object types and sizes"
  fi
}

# ─── VBA macro content scanning ─────────────────────────────────────────────
# Detects VBA macros by extracting vbaProject.bin from OOXML and scanning its
# strings for suspicious keywords (AutoOpen, Shell, URLDownloadToFile, encoded
# commands, PowerShell, WScript) — beyond mere presence to content triage.
_document_check_vba_content() {
  local f="$1"
  report_check_header "VBA macro content scan"

  local is_ooxml=0
  case "${f,,}" in
    *.docx|*.xlsx|*.pptx|*.docm|*.xlsm|*.pptm) is_ooxml=1 ;;
  esac
  (( is_ooxml == 0 )) && { check_result_none "VBA macro content"; return; }

  cmd_exists unzip || { check_result_none "VBA macro content"; return; }

  # Locate vbaProject.bin in the archive
  local vba_path
  vba_path=$(unzip -Z1 "$f" 2>/dev/null | grep -i 'vbaProject\.bin$' | head -1)
  [[ -z "$vba_path" ]] && { check_result_none "VBA macro content"; return; }

  # Extract and scan
  local vba_bin="$TMPROOT/vba-bin-$RANDOM.bin"
  unzip -o -j "$f" "$vba_path" -d "$(dirname "$vba_bin")" 2>/dev/null
  [[ ! -s "$vba_bin" ]] && { rm -f "$vba_bin"; check_result_none "VBA macro content"; return; }

  local vba_str
  vba_str=$(strings -n 4 "$vba_bin" 2>/dev/null)
  rm -f "$vba_bin"
  [[ -z "$vba_str" ]] && { check_result_none "VBA macro content"; return; }

  # Keyword categories
  local auto_exec exec_kw encoded cmdlets suspicious=""
  local cat=0

  auto_exec=$(printf '%s\n' "$vba_str" | grep -Ei '(AutoOpen|AutoClose|Document_Open|Document_Close|Workbook_Open|AutoExec|AutoExit)' | head -n 5)
  [[ -n "$auto_exec" ]] && { suspicious="${suspicious}${suspicious:+\\n}Auto-exec triggers:\\n$auto_exec"; cat=$((cat+1)); }

  exec_kw=$(printf '%s\n' "$vba_str" | grep -Ei '(Shell|Run|Exec|WScript\.Shell|CreateObject|ActiveXObject|GetObject)' | head -n 5)
  [[ -n "$exec_kw" ]] && { suspicious="${suspicious}${suspicious:+\\n}Execution functions:\\n$exec_kw"; cat=$((cat+1)); }

  encoded=$(printf '%s\n' "$vba_str" | grep -Ei '(Chr\(|chr\(|Hex\(|base64|decode|URLDownloadToFile|DownloadString|Net\.WebClient|MSXML2|XMLHTTP|WinHttp)' | head -n 5)
  [[ -n "$encoded" ]] && { suspicious="${suspicious}${suspicious:+\\n}Encoded download:\\n$encoded"; cat=$((cat+1)); }

  cmdlets=$(printf '%s\n' "$vba_str" | grep -Ei '(powershell|cmd\.exe|mshta|regsvr32|rundll32|wscript\.exe|cscript\.exe|\.bat|\.ps1|\.vbs)' | head -n 5)
  [[ -n "$cmdlets" ]] && { suspicious="${suspicious}${suspicious:+\\n}Command targets:\\n$cmdlets"; cat=$((cat+1)); }

  if (( cat > 0 )); then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_EXECUTION" \
      "VBA macros contain suspicious code patterns" \
      "$f" \
      "$cat category(ies) of suspicious patterns in VBA project — beyond macro presence to content-level risk. Auto-execution triggers, shell/execution functions, encoded downloads, or command targets indicate potentially malicious macro logic." \
      "HIGH" \
      --evidence "Suspicious VBA patterns ($cat categories):" \
      --evidence "$suspicious" \
      --recommend "Decompile VBA with olevba/oletools for full source" \
      --recommend "Analyze for C2, payload staging, or persistence" \
      --recommend "Check against threat intelligence"
  else
    log_dim "  VBA project present, no high-signal suspicious keywords"
    check_result_none "VBA macro content"
  fi
}

# ─── DDE detection via XML parsing ──────────────────────────────────────────
# DDE can be embedded in Office settings.xml (Word) or document.xml as DDE objects
# or DDEAUTO fields. XML-level detection via unzip + grep is more reliable than
# strings-based scanning.
_document_check_dde_xml() {
  local f="$1"
  report_check_header "DDE detection via XML"

  local is_office=0
  case "${f,,}" in
    *.docx|*.docm|*.xlsx|*.xlsm|*.xlsb|*.pptx|*.pptm) is_office=1 ;;
  esac
  (( is_office == 0 )) && { check_result_none "DDE XML"; return; }

  cmd_exists unzip || { check_result_none "DDE XML"; return; }

  # Scan settings.xml for DDE fields (Word documents)
  local settings_xml="$TMPROOT/set-$RANDOM.xml"
  local s_path
  s_path=$(unzip -Z1 "$f" 2>/dev/null | grep -i 'settings\.xml$' | head -1)
  if [[ -n "$s_path" ]]; then
    unzip -o -j "$f" "$s_path" -d "$(dirname "$settings_xml")" 2>/dev/null
    if [[ -s "$settings_xml" ]]; then
      local dde_in_settings
      dde_in_settings=$(grep -oiE '(DDEAUTO|DDE|\\\\|d |fldSimple[^>]*DDE)' "$settings_xml" 2>/dev/null | head -n 10)
      [[ -n "$dde_in_settings" ]] && {
        finding_detailed \
          "HIGH" \
          "$CATEGORY_EXECUTION" \
          "DDE field detected in Office document XML" \
          "$f" \
          "DDE (Dynamic Data Exchange) fields found in settings.xml. DDE executes commands without macros — a known malware vector." \
          "HIGH" \
          --evidence "DDE references in settings.xml:" \
          --evidence "$dde_in_settings" \
          --recommend "Extract and analyze DDE instruction string" \
          --recommend "Check for obfuscated DDE (hex-encoded, concatenated)" \
          --recommend "Disable DDE in Office"
      }
      rm -f "$settings_xml"
    fi
  fi

  # Scan document.xml.rels for external DDE-linked relationships
  local rels_xml="$TMPROOT/rels-$RANDOM.xml"
  local r_path
  r_path=$(unzip -Z1 "$f" 2>/dev/null | grep -i '\\.rels$' | head -1)
  if [[ -n "$r_path" ]]; then
    unzip -o -j "$f" "$r_path" -d "$(dirname "$rels_xml")" 2>/dev/null
    if [[ -s "$rels_xml" ]]; then
      local dde_in_rels
      dde_in_rels=$(grep -oiE '(DDE|DDEAUTO|dde)' "$rels_xml" 2>/dev/null | head -n 10)
      [[ -n "$dde_in_rels" ]] && {
        finding_detailed \
          "HIGH" \
          "$CATEGORY_EXECUTION" \
          "DDE references in Office relationships XML" \
          "$f" \
          "DDE-related references in .rels — DDE-linked content detected." \
          "HIGH" \
          --evidence "DDE in .rels:" \
          --evidence "$dde_in_rels" \
          --recommend "Inspect linked DDE content"
      }
      rm -f "$rels_xml"
    fi
  fi

  check_result_none "DDE XML"
}

# ─── Embedded object type identification ────────────────────────────────────
# Extracts embedded objects from OOXML and identifies types via magic-byte
# inspection (xxd/strings) — beyond presence to actual type.
_document_check_embedded_types() {
  local f="$1"
  report_check_header "Embedded object type identification"

  local is_office=0
  case "${f,,}" in
    *.docx|*.xlsx|*.pptx|*.docm|*.xlsm|*.pptm) is_office=1 ;;
  esac
  (( is_office == 0 )) && { check_result_none "Embedded types"; return; }

  cmd_exists unzip || { check_result_none "Embedded types"; return; }

  local listing
  listing=$(unzip -Z1 "$f" 2>/dev/null)
  [[ -z "$listing" ]] && { check_result_none "Embedded types"; return; }

  # Find embedded object paths
  local emb_paths=""
  emb_paths=$(printf '%s\n' "$listing" | grep -iE 'word/embeddings/|xl/embeddings/|ppt/embeddings/|ppt/objects/|oleObject|Package/' | head -n 30)
  [[ -z "$emb_paths" ]] && { check_result_none "Embedded types"; return; }

  local extracted=0 typed=0 type_details=""

  while IFS= read -r ep; do
    [[ -z "$ep" ]] && continue
    local eb="$TMPROOT/eobj-$RANDOM.bin"
    if unzip -o -j "$f" "$ep" -d "$(dirname "$eb")" 2>/dev/null && [[ -s "$eb" ]]; then
      local magic
      magic=$(xxd -p -l 8 "$eb" 2>/dev/null | tr -d ' \n')
      rm -f "$eb"
      (( extracted++ ))

      local otype="unknown"
      case "$magic" in
        504B0304|504B0506|504B0708) otype="ZIP archive" ;;
        526172211A07*) otype="RAR archive" ;;
        377ABCAF271C*) otype="7z archive" ;;
        25504446*) otype="PDF document" ;;
        47494638*) otype="GIF image" ;;
        89504E470D0A1A0A*) otype="PNG image" ;;
        FFD8FF*) otype="JPEG image" ;;
        424D*) otype="BMP image" ;;
        4D5A*) otype="PE executable (MZ)" ;;
        7F454C46*) otype="ELF executable" ;;
        494433*) otype="MP3 audio (ID3)" ;;
        4F474753*) otype="OGG container" ;;
      esac

      # Strings fallback for unknown magic
      if [[ "$otype" == "unknown" ]]; then
        local es
        es=$(strings -n 4 "$eb" 2>/dev/null)
        if [[ "$es" == *"PK"* ]] || [[ "$es" == *"Rar!"* ]]; then
          otype="archive (strings)"
        elif printf '%s' "$es" | grep -qiE 'stream|endstream|obj|endobj|/Type'; then
          otype="PDF-like (strings)"
        elif [[ "$es" == *"MZ"* ]]; then
          otype="PE-like (strings)"
        fi
      fi

      (( typed++ ))
      type_details="${type_details}${type_details:+ }Embedded: $ep → $otype"
    fi
  done <<< "$emb_paths"

  if (( typed > 0 )); then
    log_value "Embedded objects:" "$extracted extracted, $typed typed"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Embedded objects with identified types" \
      "$f" \
      "$typed embedded object(s) typed — executables, archives, or scripts are high-risk; images/PDFs may carry secondary payloads." \
      "MEDIUM" \
      --evidence "Typed embedded objects:" \
      --evidence "$type_details" \
      --recommend "Extract each for independent analysis" \
      --recommend "Check executable/archive types against threat intel" \
      --recommend "Scan archives for nested payloads"
  else
    log_dim "  Embedded paths listed, none extractable/typed"
    check_result_none "Embedded types"
  fi
}

# ─── Scan extracted OOXML parts (deep mode) ──────────────────────────────────
# Challenge flags and credentials are often placed in docProps/core.xml or
# word/document.xml rather than the raw ZIP container bytes. A bounded set of
# XML/rels parts is extracted and passed through the juicy engine.
_document_juicy_extracted() {
  local f="$1"
  [[ "$MODE" == "deep" ]] || return 0
  declare -F juicy_scan >/dev/null 2>&1 || return 0
  cmd_exists unzip || return 0
  case "$(basename "$f" | tr '[:upper:]' '[:lower:]')" in
    *.docx|*.xlsx|*.pptx|*.docm|*.xlsm|*.pptm) ;;
    *) return 0 ;;
  esac

  local work="$TMPROOT/doc-juice-$RANDOM"
  mkdir -p "$work"
  local listing part base scanned=0
  listing=$(unzip -Z1 "$f" 2>/dev/null | grep -E '\.(xml|rels)$' | head -n 30 || true)
  [[ -n "$listing" ]] || return 0
  while IFS= read -r part; do
    [[ -n "$part" ]] || continue
    base="${part##*/}"
    unzip -o -j "$f" "$part" -d "$work" >/dev/null 2>&1 || continue
    [[ -f "$work/$base" ]] || continue
    juicy_scan "$work/$base" "document" >/dev/null 2>&1 || true
    scanned=$((scanned + 1))
  done <<< "$listing"
  (( scanned > 0 )) && log_value "Office XML parts scanned" "$scanned"
}

playbook_document() {
  local f="$1"

  section "DOCUMENT FORENSICS"
  info "Metadata, active content, and embedded object triage"
  log_value "Target:" "$f"
  log_value "Size:" "$(size_h "$f")"
  log_value "SHA256:" "$(sha256 "$f")"
  log_value "File type:" "$(file_magic "$f")"

  _document_check_metadata "$f"
  _document_check_pdf "$f"
  _document_check_office "$f"
  _document_check_vba_content "$f"
  _document_check_dde_xml "$f"
  _document_check_embedded_types "$f"
  _document_check_structure "$f"
  _document_juicy_extracted "$f"
}
