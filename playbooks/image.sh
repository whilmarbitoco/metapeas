#!/usr/bin/env bash
# MetaPEAS — Image Forensics Playbook
# Metadata, structure integrity, embedded data, PNG chunk analysis, steganography.

source "$ROOT/playbooks/_common.sh"

playbook_image() {
  local f="$1"
  local work="$TMPROOT/img-$RANDOM"
  mkdir -p "$work"

  playbook_header "IMAGE FORENSICS"

  # ─── Metadata ─────────────────────────────────────────────────────────────
  _image_check_metadata "$f" "$work"

  # ─── Structure Integrity ──────────────────────────────────────────────────
  _image_check_structure "$f" "$work"

  # ─── Strings ──────────────────────────────────────────────────────────────
  _image_check_strings "$f" "$work"

  # ─── Embedded Data (binwalk) ──────────────────────────────────────────────
  _image_check_binwalk "$f" "$work"

  # ─── PNG Chunk Analysis ───────────────────────────────────────────────────
  _image_check_png_chunks "$f" "$work"

  # ─── Steganography Checks ─────────────────────────────────────────────────
  _image_check_stego "$f" "$work"
}

# ─── Metadata ──────────────────────────────────────────────────────────────
_image_check_metadata() {
  local f="$1" work="$2"

  report_check_header "Image metadata"

  if ! playbook_require exiftool "Full image metadata extraction"; then
    return
  fi

  local meta
  meta=$(playbook_run "exiftool" exiftool "$f" 2>/dev/null)
  playbook_output "EXIF/IPTC/XMP metadata" "$meta" 100

  # Highlight key values
  local camera make model software gps lat lon
  camera=$(printf '%s\n' "$meta" | grep -i 'Camera Model Name' | head -1 | awk -F': ' '{print $2}')
  make=$(printf '%s\n' "$meta" | grep -i 'Make' | head -1 | awk -F': ' '{print $2}')
  model=$(printf '%s\n' "$meta" | grep -i 'Model ' | head -1 | awk -F': ' '{print $2}')
  software=$(printf '%s\n' "$meta" | grep -i '^Software' | head -1 | awk -F': ' '{print $2}')
  gps=$(printf '%s\n' "$meta" | grep -i 'GPS Latitude' | head -1 | awk -F': ' '{print $2}')
  lat=$(printf '%s\n' "$meta" | grep -i '^Latitude' | head -1 | awk -F': ' '{print $2}')
  lon=$(printf '%s\n' "$meta" | grep -i '^Longitude' | head -1 | awk -F': ' '{print $2}')

  [[ -n "$camera" ]] && log_value "Camera model" "$camera"
  [[ -n "$make" ]]   && log_value "Make" "$make"
  [[ -n "$model" ]]  && log_value "Model" "$model"
  [[ -n "$software" ]] && log_value "Software" "$software"
  [[ -n "$gps" ]]    && log_value "GPS" "$gps"
  [[ -n "$lat" ]]    && log_value "Latitude" "$lat"
  [[ -n "$lon" ]]    && log_value "Longitude" "$lon"

  # Flag GPS data presence
  if [[ -n "$gps" ]] || [[ -n "$lat" ]] || [[ -n "$lon" ]]; then
    log_dim "  GPS coordinates present in metadata — may reveal location"
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "file" "ANALYZE" "Image metadata extracted for $(basename "$f")" ""
}

# ─── Structure Integrity ───────────────────────────────────────────────────
_image_check_structure() {
  local f="$1" work="$2"

  report_check_header "Image structure validation"

  local magic
  magic=$(file_magic "$f")
  local size
  size=$(size_bytes "$f")

  log_value "File type" "$magic"

  case "$magic" in
    PNG)
      _image_check_png_structure "$f" "$work"
      ;;
    JPEG)
      _image_check_jpeg_structure "$f" "$work"
      ;;
    *)
      check_result_none "Structure markers (unsupported format)"
      ;;
  esac
}

# ─── PNG Structure ─────────────────────────────────────────────────────────
_image_check_png_structure() {
  local f="$1" work="$2"

  # Locate IEND marker (last 12 bytes of PNG: length+type+CRC = 4+4+4)
  local iend_offset
  iend_offset=$(xxd -p "$f" 2>/dev/null | tr -d '\n' | grep -ob '49454e44ae426082' | head -1 | cut -d: -f1)

  if [[ -z "$iend_offset" ]]; then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_CORRUPTION" \
      "PNG missing IEND terminator" \
      "$f" \
      "The PNG file does not contain a valid IEND chunk terminator. The file may be truncated or maliciously modified." \
      "HIGH" \
      --evidence "IEND marker (49 45 4E 44 AE 42 60 82) not found" \
      --recommend "Attempt recovery with pngcheck or manual fix" \
      --recommend "Check for trailing data after expected file end"
    return
  fi

  # IEND nibble offset → byte offset: xxd -p gives raw hex; convert nibbles to bytes
  local iend_byte=$(( iend_offset / 2 ))
  log_value "IEND chunk offset" "$iend_byte"

  # Data appended after IEND? (IEND chunk = 4-byte length + 4-byte type + 4-byte CRC)
  local expected_end=$(( iend_byte + 8 ))
  if (( expected_end < size )); then
    local appended=$(( size - expected_end ))
    log_value "Data after IEND" "$appended bytes"

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Data appended after PNG terminator" \
      "$f" \
      "$appended byte(s) of data exist after the IEND terminator. Data appended to a valid PNG is ignored by most viewers and is a common steganography hiding technique." \
      "MEDIUM" \
      --evidence "IEND at offset $iend_byte, file size $size bytes" \
      --evidence "Appended data: $appended bytes" \
      --recommend "Extract bytes after IEND offset" \
      --recommend "Run file/strings analysis on appended data" \
      --recommend "Recursively analyze any identified artifacts"
  else
    log_dim "  PNG structure valid: no data after IEND"
  fi
}

# ─── JPEG Structure ────────────────────────────────────────────────────────
_image_check_jpeg_structure() {
  local f="$1" work="$2"

  # FFD9 is the EOI (End of Image) marker for JPEG
  local eoi_hex
  eoi_hex=$(xxd -p "$f" 2>/dev/null | tr -d '\n')
  local last_ffd9
  last_ffd9=$(printf '%s' "$eoi_hex" | grep -ob 'ffd9' | tail -1 | cut -d: -f1)

  if [[ -z "$last_ffd9" ]]; then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_CORRUPTION" \
      "JPEG missing EOI marker" \
      "$f" \
      "The JPEG file does not contain an End of Image (FFD9) marker. The file may be truncated or corrupted." \
      "HIGH" \
      --evidence "EOI marker (FF D9) not found in file" \
      --recommend "Attempt recovery or re-download of the original file" \
      --recommend "Check if trailing data obscures the EOI marker"
    return
  fi

  # The grep -ob gives the line-of-bytes; but xxd -p output is wrapped. Use raw lookup instead
  local eoi_byte
  eoi_byte=$(( last_ffd9 / 2 + 2 ))
  log_value "EOI marker offset" "$eoi_byte"

  if (( eoi_byte < size )); then
    local appended=$(( size - eoi_byte ))
    log_value "Data after EOI" "$appended bytes"

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Data appended after JPEG EOI marker" \
      "$f" \
      "$appended byte(s) of data exist after the JPEG End of Image marker. Viewers ignore this trailing data, making it a common location for hidden payloads." \
      "MEDIUM" \
      --evidence "EOI at offset $eoi_byte, file size $size bytes" \
      --evidence "Appended data: $appended bytes" \
      --recommend "Extract bytes after EOI marker" \
      --recommend "Check appended data with file and strings" \
      --recommend "Run binwalk on the appended region"
  else
    log_dim "  JPEG structure valid: no data after EOI"
  fi
}

# ─── Strings ───────────────────────────────────────────────────────────────
_image_check_strings() {
  local f="$1" work="$2"

  report_check_header "Printable strings"

  local matches
  matches=$(analyze_file_strings "$f" 'flag\{|ctf\{|password|secret|token|credential|key=|api_key|sk-|AKIA' 25)

  if [[ -n "$matches" ]]; then
    log_value "Interesting strings" "$(printf '%s\n' "$matches" | wc -l)"

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Interesting strings in image" \
      "$f" \
      "Printable strings in the image match patterns associated with flags, credentials, secrets, or API keys. These may indicate embedded challenge content or hidden data." \
      "MEDIUM" \
      --evidence "$matches" \
      --recommend "Inspect matching strings with surrounding context" \
      --recommend "Check metadata and embedded data for related content" \
      --recommend "Run steganography checks on the image"
  else
    check_result_none "Flag/secret patterns"
  fi
}

# ─── Embedded Data (binwalk) ───────────────────────────────────────────────
_image_check_binwalk() {
  local f="$1" work="$2"

  report_check_header "Embedded data detection"

  if ! playbook_require binwalk "Signature analysis for embedded data"; then
    return
  fi

  local binwalk_out="$work/binwalk.txt"
  binwalk "$f" 2>/dev/null | tee "$binwalk_out" | head -80

  # Detect embedded archives/executables or appended data.
  # NOTE: bare "data" and "Zlib" are excluded — the IDAT payload of any normal
  # PNG is zlib data, so matching those produces constant false positives.
  local suspicious
  suspicious=$(grep -Eiq 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable' "$binwalk_out" && echo yes || echo no)

  # binwalk exit with no results vs actual findings
  local embedded_entries
  embedded_entries=$(grep -cE '^\s*DECIMAL|^\s*[0-9]+\s+0x' "$binwalk_out" 2>/dev/null)

  if [[ "$suspicious" == "yes" ]] && (( embedded_entries > 1 )); then
    local evidence
    evidence=$(grep -Ei 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable' "$binwalk_out" | head -15)

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Embedded archive or executable detected in image" \
      "$f" \
      "Binary signature analysis detected embedded archives or executables inside the image. This may indicate steganographic embedding of tools, payloads, or exfiltrated data." \
      "MEDIUM" \
      --evidence "$evidence" \
      --recommend "Extract embedded data with binwalk -e or dd at reported offsets" \
      --recommend "Recursively analyze extracted artifacts" \
      --recommend "Check file hashes against known threat intelligence"
  else
    check_result_none "Embedded archives/executables"
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "file" "SCAN" "binwalk: $embedded_entries signatures in $(basename "$f")" ""
}

# ─── PNG Chunk Analysis ────────────────────────────────────────────────────
_image_check_png_chunks() {
  local f="$1" work="$2"

  [[ "${f,,}" == *.png ]] || return
  [[ "$(file_magic "$f")" == "PNG" ]] || return

  report_check_header "PNG chunk analysis"

  if ! playbook_require xxd "PNG chunk parsing"; then
    return
  fi

  local chunks="$work/png_chunks.tsv"
  : > "$chunks"

  # Parse PNG chunks: each chunk = 4-byte length + 4-byte type + data + 4-byte CRC
  # Flatten xxd to a single hex string via command substitution (avoids the
  # trailing-newline EOF trap that breaks `while read` on a \n-less stream).
  local hexdump
  hexdump=$(xxd -p "$f" | tr -d '\n')

  # hexdump is a flat hex string: 2 hex chars per byte. The 8-byte PNG
  # signature occupies hex indices 0-15, so the first chunk length field
  # starts at hex index 16 (byte offset 8).
  local offset=16 total=${#hexdump} len_hex
  while (( offset + 16 <= total )); do
    # Length (big-endian, 4 bytes = 8 hex chars)
    len_hex="${hexdump:offset:8}"
    local type_hex len
    type_hex="${hexdump:offset+8:8}"
    len=$((16#$len_hex))
    # A chunk must fit in the remaining buffer; otherwise the bytes at
    # offset are trailing/embedded data, not a well-formed chunk.
    if (( len > 0 && offset + 24 + len * 2 > total )); then
      break
    fi
    local type_str
    type_str=$(printf '%s' "$type_hex" | xxd -r -p 2>/dev/null)
    printf '%d\t%s\t%d\n' "$(( offset / 2 ))" "$type_str" "$len"
    # Advance past length(8 hex) + type(8 hex) + data(2*len hex) + crc(8 hex)
    offset=$(( offset + 24 + len * 2 ))
  done > "$chunks"

  local chunk_count
  chunk_count=$(wc -l < "$chunks" 2>/dev/null)
  (( chunk_count == 0 )) && { check_result_none "PNG chunks"; return; }

  log_value "PNG chunks" "$chunk_count"

  local chunk_sample
  chunk_sample=$(head -20 "$chunks")
  playbook_output "PNG chunk list" "$chunk_sample" 20

  # Identify unusual chunks (not part of the standard set)
  local unusual
  unusual=$(awk -F'\t' '{
    type = $2
    if (type != "IHDR" && type != "PLTE" && type != "IDAT" &&
        type != "IEND" && type != "tEXt" && type != "zTXt" &&
        type != "iTXt" && type != "tIME" && type != "pHYs" &&
        type != "sRGB" && type != "gAMA" && type != "cHRM" &&
        type != "bKGD" && type != "hIST" && type != "tRNS" &&
        type != "sBIT" && type != "sPLT" && type != "iCCP" &&
        type != "eXIf" && type != "acTL" && type != "fcTL" && type != "fdAT") {
      print $0
    }
  }' "$chunks" | head -10)

  local unusual_count
  unusual_count=$(printf '%s\n' "$unusual" | grep -c '.')

  if (( unusual_count > 0 )); then
    log_value "Unusual chunks" "$unusual_count"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Non-standard PNG chunks present" \
      "$f" \
      "The PNG contains chunk types outside the standard set (IHDR/IDAT/IEND and common ancillary chunks). Non-standard chunks are sometimes used to hide data in challenge files." \
      "MEDIUM" \
      --evidence "$unusual" \
      --recommend "Dump the payload of each non-standard chunk" \
      --recommend "Check unusual chunk data with file and strings" \
      --recommend "Compare chunk structure against known stego tools"
  else
    check_result_none "Unusual PNG chunks"
  fi
}

# ─── Steganography Checks ──────────────────────────────────────────────────
_image_check_stego() {
  local f="$1" work="$2"

  report_check_header "Steganography checks"

  local magic
  magic=$(file_magic "$f")
  local ext="${f,,}"

  # ── PNG: zsteg ────────────────────────────────────────────────────────────
  if [[ "$magic" == "PNG" ]] || [[ "$ext" == *.png ]]; then
    if playbook_require zsteg "PNG LSB steganography analysis"; then
      local zsteg_out
      zsteg_out=$(playbook_run "zsteg" timeout 30 zsteg -a "$f" 2>/dev/null)
      playbook_output "zsteg analysis" "$zsteg_out" 60

      # zsteg returns findings when it detects non-zero LSB data; collect only
      # meaningful evidence lines (skip the always-present imagedata trailer)
      if [[ -n "$zsteg_out" ]] && ! printf '%s' "$zsteg_out" | grep -qi 'no data found\|none'; then
        local lsb_evidence
        lsb_evidence=$(printf '%s\n' "$zsteg_out" | tr -d '\r' \
          | grep -iE 'entropy|text:  *"|extradata:' \
          | grep -v 'extradata:imagedata' | head -15)

        if [[ -z "$lsb_evidence" ]]; then
          check_result_none "LSB steganographic payloads"
          return 0
        fi

        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_HIDDEN_DATA" \
          "Possible LSB steganographic data in PNG" \
          "$f" \
          "zsteg detected non-zero data in the low-order bit planes of the image. This may indicate LSB steganography embedding or natural image noise." \
          "MEDIUM" \
          --evidence "$lsb_evidence" \
          --recommend "Attempt extraction of detected bit planes" \
          --recommend "Cross-check with zsteg -E for each suspicious plane" \
          --recommend "Verify against a known-clean image if available"
      else
        check_result_none "LSB steganographic payloads"
      fi
    fi
  fi

  # ── JPEG: steghide ────────────────────────────────────────────────────────
  if [[ "$magic" == "JPEG" ]] || [[ "$ext" =~ \.(jpg|jpeg)$ ]]; then
    if playbook_require steghide "JPEG steganography analysis"; then
      local steg_dir="$work/steghide"
      mkdir -p "$steg_dir"

      # Attempt extraction with empty password (standard CTF approach)
      local steg_out steg_exit tmp_out
      tmp_out="$steg_dir/extracted"
      steg_out=$(timeout 30 steghide extract -sf "$f" -xf "$tmp_out" -p "" 2>&1)
      steg_exit=$?

      if [[ $steg_exit -eq 0 ]] && [[ -f "$tmp_out" ]]; then
        log_value "steghide extraction" "successful"

        finding_detailed \
          "HIGH" \
          "$CATEGORY_HIDDEN_DATA" \
          "Steganographic payload extracted from JPEG" \
          "$f" \
          "steghide successfully extracted an embedded file using an empty passphrase. This confirms hidden data was carved into the JPEG." \
          "HIGH" \
          --evidence "Extracted with empty password from $(basename "$f")" \
          --evidence "Extracted size: $(size_h "$tmp_out")" \
          --recommend "Inspect the extracted file contents" \
          --recommend "Analyze the extracted artifact with the appropriate playbook" \
          --recommend "Check steghide info for additional embedded files"

        analyze_one "$tmp_out"
      else
        check_result_none "steghide embedded data (empty password)"
      fi
    fi

    # ── stegseek brute-force availability ─────────────────────────────────
    if playbook_require stegseek "JPEG stegseek brute-force"; then
      local ss_out
      ss_out=$(playbook_run "stegseek" stegseek --version 2>&1)
      log_dim "  stegseek available — brute-force extraction possible with: stegseek $f /path/to/wordlist"
    fi
  fi
}