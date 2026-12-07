#!/usr/bin/env bash
# MetaPEAS — Image Forensics Playbook
# Metadata, structure integrity, embedded data, PNG chunk analysis, steganography.

source "$ROOT/playbooks/_common.sh"

# ─── Polyglot Detection ──────────────────────────────────────────
# A polyglot file is valid as multiple formats (e.g. PNG+ZIP, JPEG+RAR).
# Check magic bytes against all known format signatures.
_image_check_polyglot() {
  local f="$1" work="$2"

  report_check_header "Polyglot detection"

  if ! cmd_exists xxd; then
    warn "xxd not available — polyglot check skipped"
    return
  fi

  local header
  header=$(xxd -l 32 -p "$f" 2>/dev/null | tr -d '\n')
  [[ -n "$header" ]] || { check_result_none "polyglot scan"; return; }

  local detected=()
  # PNG: 89504e470d0a1a0a
  [[ "${header:0:16}" == "89504e470d0a1a0a" ]] && detected+=("PNG")
  # JPEG: ffd8ffe0 or ffd8ffe1
  [[ "${header:0:8}" == "ffd8ffe0" || "${header:0:8}" == "ffd8ffe1" ]] && detected+=("JPEG")
  # ZIP: 504b0304
  [[ "${header:0:8}" == "504b0304" ]] && detected+=("ZIP")
  # RAR: 526172211a0700
  [[ "${header:0:14}" == "526172211a0700" ]] && detected+=("RAR")
  # GZIP: 1f8b08
  [[ "${header:0:6}" == "1f8b08" ]] && detected+=("GZIP")
  # PDF: 25504446
  [[ "${header:0:8}" == "25504446" ]] && detected+=("PDF")
  # ELF: 7f454c46
  [[ "${header:0:8}" == "7f454c46" ]] && detected+=("ELF")
  # ZIP (local file header variant)
  [[ "${header:0:8}" == "504b0304" ]] && detected+=("ZIP")
  # 7z: 377abcdb0000
  [[ "${header:0:10}" == "377abcdb0000" ]] && detected+=("7Z")
  # CAB: 4d534346
  [[ "${header:0:8}" == "4d534346" ]] && detected+=("CAB")
  # BZIP2: 425a68
  [[ "${header:0:6}" == "425a68" ]] && detected+=("BZIP2")
  # XZ: fd377a585a00
  [[ "${header:0:10}" == "fd377a585a00" ]] && detected+=("XZ")

  local unique=()
  local d
  for d in "${detected[@]}"; do
    local found=0
    local u
    for u in "${unique[@]}"; do
      [[ "$u" == "$d" ]] && { found=1; break; }
    done
    (( found == 0 )) && unique+=("$d")
  done

  if (( ${#unique[@]} > 1 )); then
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Polyglot file detected — valid as multiple formats" \
      "$f" \
      "File magic bytes match ${#unique[@]} formats: ${unique[*]}. Polyglot files combine multiple file formats in one artifact — a common CTF trick." \
      "HIGH" \
      --evidence "Formats: ${unique[*]}" \
      --evidence "Header: $header" \
      --recommend "Extract each layer separately — the inner format may contain hidden data" \
      --recommend "Run binwalk to identify embedded archives" \
      --recommend "Analyze extracted artifacts recursively"
  else
    check_result_none "polyglot signatures"
  fi
}

playbook_image() {
  local f="$1"
  local work="$TMPROOT/img-$RANDOM"
  mkdir -p "$work"

  playbook_header "IMAGE FORENSICS"

  # ─── Metadata ─────────────────────────────────────────────────────
  _image_check_metadata "$f" "$work"

  # ─── Structure Integrity ──────────────────────────────────────────
  _image_check_structure "$f" "$work"

  # ─── JPEG EXIF Thumbnail Analysis ─────────────────────────────────
  _image_check_jpeg_thumbnail "$f" "$work"

  # ─── GIF Frame Analysis ──────────────────────────────────────────
  _image_check_gif_frames "$f" "$work"

  # ─── Embedded Data (binwalk) ──────────────────────────────────────
  _image_check_binwalk "$f" "$work"

  # ─── PNG Chunk Analysis ───────────────────────────────────────────
  _image_check_png_chunks "$f" "$work"

  # ─── Steganography Checks ─────────────────────────────────────────
  _image_check_stego "$f" "$work"

  # ─── Polyglot Detection ───────────────────────────────────────────
  _image_check_polyglot "$f" "$work"
}

# ─── JPEG EXIF Thumbnail Analysis ──────────────────────────────────────────
# JPEG EXIF thumbnail (embedded preview image) can contain hidden data or
# differ from the main image — evidence of editing/steganography.
_image_check_jpeg_thumbnail() {
  local f="$1" work="$2"

  [[ "${f,,}" != *.jpg && "${f,,}" != *.jpeg ]] && return
  [[ "$(file_magic "$f")" != "JPEG" ]] && return
  [[ "$MODE" == "quick" ]] && return

  report_check_header "JPEG EXIF thumbnail analysis"

  if ! cmd_exists xxd; then
    warn "xxd not available — JPEG thumbnail check skipped"
    return
  fi

  # EXIF orientation: JPEG files start with SOI (FF D8), then usually
  # APP1 (FF E1) segment containing "Exif\0\0" followed by TIFF header.
  # Thumbnails are stored in IFD0 ExifOffset IFD as a SubIFD thumbnail entry.
  #
  # We do a lightweight detection: find all APP1 segments, check if any
  # contain "Exif" marker, and report thumbnail presence heuristics:
  # - Small JPEG-like data inside the EXIF blob (thumbnail is a mini JPEG)
  # - Exif IFD entries referencing thumbnail offsets

  local hexdump
  hexdump=$(xxd -p "$f" | tr -d '\n')

  # Find APP1 marker (FF E1) occurrences — EXIF lives in APP1
  local app1_offsets=()
  local pos=0
  while true; do
    local idx
    idx=$(printf '%s' "$hexdump" | grep -ob 'ffe1' | head -1 | cut -d: -f1)
    [[ -z "$idx" ]] && break
    app1_offsets+=($(( idx / 2 )))
    # Move past this APP1: skip 2 bytes (FF E1) + 2 bytes length + data
    local app1_len_hex="${hexdump:idx+4:4}"
    local app1_len=$(( 16#${app1_len_hex} ))
    local skip=$(( 4 + app1_len ))
    local remaining=$(( ${#hexdump} - idx - skip ))
    [[ $remaining -le 0 ]] && break
    hexdump="${hexdump:idx+skip}"
    pos=$(( pos + idx + skip ))
  done

  local app1_count=${#app1_offsets[@]}
  log_value "APP1/EXIF segments" "$app1_count"

  if (( app1_count == 0 )); then
    check_result_none "JPEG EXIF thumbnail"
    return
  fi

  # Check if APP1 segments contain Exif identifier
  local hex_full
  hex_full=$(xxd -p "$f" | tr -d '\n')
  local exif_marker_count
  exif_marker_count=$(printf '%s' "$hex_full" | grep -ob '457869660000' | wc -l)  # "Exif\0\0"
  log_value "EXIF identifier found" "$exif_marker_count time(s)"

  # Look for embedded JPEG thumbnail inside EXIF: a thumbnail in EXIF is
  # often stored as a compressed JPEG (starts with FF D8 FF) within the
  # EXIF blob data region. Flag if we see FF D8 FF inside or right after
  # the EXIF segment region.
  local thumb_candidates=()
  local search_hex="$hex_full"
  local s_pos=0
  while true; do
    local thumb_idx
    thumb_idx=$(printf '%s' "$search_hex" | grep -ob 'ffd8ff' | head -1 | cut -d: -f1)
    [[ -z "$thumb_idx" ]] && break
    thumb_candidates+=($(( s_pos + thumb_idx / 2 )))
    local skip=$(( (thumb_idx / 2) + 2 ))
    search_hex="${search_hex:skip}"
    s_pos=$(( s_pos + skip ))
  done

  # Filter: a JPEG thumbnail inside EXIF is typically between
  # the EXIF start and 100KB into the file. Flag candidates in that range.
  local thumb_in_exif=0
  for off in "${thumb_candidates[@]}"; do
    if (( off > 100 && off < 102400 )); then
      (( thumb_in_exif++ ))
    fi
  done

  if (( thumb_in_exif > 0 )); then
    log_value "Potential embedded thumbnail(s)" "$thumb_in_exif (offset within EXIF region)"

    local thumb_evidence=""
    for off in "${thumb_candidates[@]}"; do
      (( off > 100 && off < 102400 )) || continue
      thumb_evidence+="  Candidate at offset $off bytes"$'\n'
    done

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Potential EXIF thumbnail or embedded JPEG in metadata" \
      "$f" \
      "$thumb_in_exif JPEG-like signature(s) found within the EXIF metadata region (typically offsets 100-102400). EXIF thumbnails are miniature JPEG previews, but they can also be used to hide data. A thumbnail that differs from the main image or contains appended data is suspicious." \
      "LOW" \
      --evidence "$thumb_evidence" \
      --recommend "Extract the candidate region with dd and analyze with the image forensics playbook" \
      --recommend "Compare thumbnail dimensions/content against main image" \
      --recommend "Check if EXIF thumbnail has appended data (data after its EOI marker)"
  else
    log_dim "  No clear EXIF thumbnail signature detected in metadata region"
    check_result_none "JPEG EXIF thumbnail"
  fi

  # Flag file modification time vs image capture time if both available
  # (basic consistency check — detailed requires exiftool Metapeas already
  #  extracts metadata via _image_check_metadata which uses exiftool)
  if [[ -n "$(command -v stat 2>/dev/null)" ]]; then
    local file_mtime
    file_mtime=$(stat -c '%Y' "$f" 2>/dev/null || echo 0)
    if (( file_mtime > 0 )); then
      local file_mtime_human
      file_mtime_human=$(date -d "@$file_mtime" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "epoch $file_mtime")
      log_value "File modified" "$file_mtime_human"
    fi
  fi
}


# ─── GIF Frame Analysis ─────────────────────────────────────────────────
_image_check_gif_frames() {
  local f="$1" work="$2"

  [[ "${f,,}" != *.gif ]] && return
  [[ "$(file_magic "$f")" != "GIF" ]] && return
  [[ "$MODE" == "quick" ]] && return

  report_check_header "GIF frame analysis"

  if ! cmd_exists xxd; then
    warn "xxd not available — GIF frame analysis skipped"
    return
  fi

  # GIF87a/GIF89a signature: 6 bytes "GIF87a" or "GIF89a"
  local header
  header=$(head -c 6 "$f" 2>/dev/null)
  local header_hex
  header_hex=$(xxd -p "$f" 2>/dev/null | head -1 | tr -d '\n')

  local gcf lc
  gcf=$(printf '%s' "$header_hex" | cut -c1-2)
  lc=$(printf '%s' "$header_hex" | cut -c5-6)
  local gct_size=$(( 2#${lc} ))  # global color table size flag (1 bit)
  # GCT size = 2^(1+size) entries; size is bits 0-2 of the packed byte
  
  local gct_flag=$(( lc & 0x80 ))
  local gct_size_bits=$(( lc & 0x07 ))
  local gct_entries=0
  if (( gct_flag != 0 )); then
    gct_entries=$(( 1 << (gct_size_bits + 1) ))
  fi

  log_value "GIF version" "$(printf '%s' "$header" | head -c 6)"
  log_value "Global color table" "$([ $gct_flag -ne 0 ] && echo "present ($gct_entries entries)" || echo "not present")"

  # Parse GIF blocks: after the 13-byte logical screen descriptor, the file
  # consists of blocks: Image Descriptor (0x2C), Extension blocks (0x21),
  # and Trailer (0x3B).
  #
  # Image descriptors start with 0x2C followed by a 10-byte sub-block:
  #   left position (2 bytes), top position (2 bytes), width (2 bytes),
  #   height (2 bytes), packed byte (1 byte), local color table size (1 byte)
  #
  # Extension introducer: 0x21 followed by extension type:
  #   0xF9 = Graphic Control Extension (disposal method, transparency, delay)
  #   0xFE = Comment Extension
  #   0x01 = Plain Text Extension
  #   0xFF = Application Extension (Netscape loop counter etc.)
  #
  # Trailer: 0x3B ends the GIF.

  local hex_full
  hex_full=$(xxd -p "$f" | tr -d '\n')

  local frame_count=0
  local ext_count=0
  local comment_count=0
  local app_ext_count=0
  local gce_count=0
  local max_frame_delay=0
  local min_frame_delay=999999
  local last_frame_offset=0
  local img_offsets=()

  local pos=12  # Start after GIF87a/GIF89a + 13-byte LSD
  local total=${#hex_full}

  while (( pos + 2 < total )); do
    local byte_hex="${hex_full:pos*2:2}"
    local byte_val=$(( 16#${byte_hex} ))

    case $byte_val in
      0x2C)  # Image Descriptor
        (( frame_count++ ))
        img_offsets+=($pos)
        # Parse image descriptor fields
        local img_left img_top img_w img_h img_packed
        img_left=$(( 16#${hex_full:pos*2+2:4} ))
        img_top=$(( 16#${hex_full:pos*2+6:4} ))
        img_w=$(( 16#${hex_full:pos*2+10:4} ))
        img_h=$(( 16#${hex_full:pos*2+14:4} ))
        img_packed=$(( 16#${hex_full:pos*2+18:2} ))
        log_arrow "Frame $frame_count at offset $pos: ${img_w}x${img_h}px at ($img_left,$img_top)"
        last_frame_offset=$pos
        # Skip image data: block terminator + LZW minimal code size + data sub-blocks
        pos=$(( pos + 19 ))  # 10-byte descriptor + 1-byte LZW min code size
        # Skip sub-blocks: read block size byte, skip that many bytes, repeat until 0
        while (( pos + 2 < total )); do
          local block_size=$(( 16#${hex_full:pos*2:2} ))
          (( block_size == 0 )) && { pos=$(( pos + 2 )); break; }
          pos=$(( pos + 2 + block_size * 2 ))
        done
        ;;
      0x21)  # Extension
        (( ext_count++ ))
        local ext_type=$(( 16#${hex_full:pos*2+4:2} ))
        case $ext_type in
          0xF9)  # Graphic Control Extension
            (( gce_count++ ))
            # GCE: 2 bytes size(0x04) + 1 byte packed + 2 bytes delay + 1 byte trans color
            local gce_delay=$(( 16#${hex_full:pos*2+8:4} ))
            log_arrow "  GCE (frame delay): ${gce_delay}ms"
            (( gce_delay > max_frame_delay )) && max_frame_delay=$gce_delay
            (( gce_delay < min_frame_delay )) && min_frame_delay=$gce_delay
            # Skip GCE: 2+1+2+1 = 6 bytes + block terminator
            pos=$(( pos + 2 + 2 + 6 + 2 ))
            ;;
          0xFE)  # Comment Extension
            (( comment_count++ ))
            log_arrow "  Comment extension at offset $pos"
            comment_hex=$(printf '%s' "$hex_full" | cut -c$((pos*2+6))-$((pos*2+6+100)) 2>/dev/null)
            log_arrow "  Comment extension at offset $pos"
            # Check if comment contains suspicious data (non-printable, base64)
            local comment_clean
            comment_clean=$(printf '%s' "$comment_hex" | xxd -r -p 2>/dev/null | strings 2>/dev/null | head -3)
            if [[ -n "$comment_clean" ]]; then
              log_arrow "    Content: $(printf '%s' "$comment_clean" | head -1)"
            fi
            # Skip comment sub-blocks
            pos=$(( pos + 4 ))
            while (( pos + 2 < total )); do
              local block_size=$(( 16#${hex_full:pos*2:2} ))
              (( block_size == 0 )) && { pos=$(( pos + 2 )); break; }
              pos=$(( pos + 2 + block_size * 2 ))
            done
            ;;
          0xFF)  # Application Extension
            (( app_ext_count++ ))
            local app_id
            app_id=$(printf '%s' "$hex_full" | cut -c$((pos*2+6))-$((pos*2+13)) 2>/dev/null)
            log_arrow "  App extension at offset $pos (ID: $app_id)"
            # Skip app extension sub-blocks
            pos=$(( pos + 10 ))
            while (( pos + 2 < total )); do
              local block_size=$(( 16#${hex_full:pos*2:2} ))
              (( block_size == 0 )) && { pos=$(( pos + 2 )); break; }
              pos=$(( pos + 2 + block_size * 2 ))
            done
            ;;
          *)
            # Skip unknown extension
            pos=$(( pos + 4 ))
            while (( pos + 2 < total )); do
              local block_size=$(( 16#${hex_full:pos*2:2} ))
              (( block_size == 0 )) && { pos=$(( pos + 2 )); break; }
              pos=$(( pos + 2 + block_size * 2 ))
            done
            ;;
        esac
        ;;
      0x3B)  # Trailer — end of GIF
        break
        ;;
      *)
        # Unknown byte — skip ahead
        (( pos++ ))
        ;;
    esac
  done

  log_value "Total frames" "$frame_count"
  log_value "Extensions" "$ext_count (GCE: $gce_count, comments: $comment_count, app: $app_ext_count)"

  if (( frame_count > 1 )); then
    if (( min_frame_delay > 0 && max_frame_delay > 0 )); then
      log_value "Frame delay range" "${min_frame_delay}-${max_frame_delay}ms"
    fi

    # Single-frame GIFs are often normal; multi-frame GIFs with no delay
    # (or uniform delay) could be normal animation, but extremely high
    # frame counts or very short delays in a forensic context are worth noting.
    if (( frame_count > 10 )); then
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_CHALLENGE_ARTIFACT" \
        "Multi-frame GIF with high frame count" \
        "$f" \
        "$frame_count frames detected in a single GIF. High frame count GIFs are unusual in normal usage and can be used to hide data across frames or as animation-based steganography carriers. Each frame is a potential hidden-data container." \
        "LOW" \
        --evidence "Frame count: $frame_count" \
        --evidence "Dimensions: varies per frame" \
        --recommend "Extract each frame with dd at frame offsets and analyze individually" \
        --recommend "Check if frames differ only in LSB data (steganography across frames)" \
        --recommend "Verify if GIF contains a Netscape Application Extension (loop counter) for animation"
    fi
  fi

  # Check for hidden data in comment extensions or application extensions
  if (( comment_count > 0 || app_ext_count > 0 )); then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "GIF contains extension blocks (comments/app data) beyond image data" \
      "$f" \
      "$(( comment_count + app_ext_count )) extension block(s) (comments/app data) found. These blocks are not rendered as image content and can carry hidden data, metadata, or steganographic payloads. CTF challenges frequently hide data in GIF comment or application extension blocks." \
      "LOW" \
      --evidence "Comment extensions: $comment_count" \
      --evidence "Application extensions: $app_ext_count" \
      --recommend "Dump extension block contents with xxd/strings" \
      --recommend "Check for base64-encoded data or CTF flags in extension text"
  fi

  check_result_none "GIF frame analysis"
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

  # ── Notable / non-standard metadata fields ────────────────────────────────
  # Surface fields that routinely carry hidden values (License, UserComment,
  # ImageDescription, Copyright, Artist, ...) even in quick mode, and flag any
  # whose value looks like an encoded (base64) payload.
  local notable
  notable=$(printf '%s\n' "$meta" \
    | grep -aiE 'License|UserComment|ImageDescription|^Description|Copyrights?|^Artist|OwnerName|By-line|XPTitle|XPComment|^Note|^Warning|^Comment|^Software' \
    | grep -aviE 'File Name|Directory|File Size' \
    | head -8 || true)

  if [[ -n "$notable" ]]; then
    log_value "Notable metadata fields" "$(printf '%s\n' "$notable" | grep -c .)"
    local nf
    while IFS= read -r nf; do
      [[ -n "$nf" ]] && log_arrow "$(_evidence_highlight_line "$nf")"
    done <<< "$notable"

    # Flag fields whose value is a long base64-style string (encoded payload)
    local enc_of
    enc_of=$(printf '%s\n' "$notable" | grep -aoP '(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])' | head -1 || true)
    if [[ -n "$enc_of" ]]; then
      local field_line field_name
      field_line=$(printf '%s\n' "$notable" | grep -aF "$enc_of" | head -1)
      field_name=$(printf '%s' "$field_line" | awk -F': ' '{print $1}' | awk '{print $NF}')
      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_HIDDEN_DATA" \
        "Encoded data in image metadata field" \
        "$f" \
        "A metadata field (${field_name:-unknown}) contains a long base64-style value. Encoded content in EXIF/IPTC/XMP fields is a classic flag-hiding technique and often pairs with an encoded artifact name." \
        "MEDIUM" \
        --evidence "$field_line" \
        --evidence "Encoded token: ${enc_of}" \
        --recommend "Base64-decode the field value and check for CTF flags or credentials" \
        --recommend "Inspect all metadata fields for similar encoded values"
    fi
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

# ─── Embedded Data (binwalk) ───────────────────────────────────────────────
_image_check_binwalk() {
  local f="$1" work="$2"

  report_check_header "Embedded data detection"

  # Fast native signature scan (instant) — always runs.
  local fast_hits
  fast_hits=$(fast_embedded_scan "$f")

  # Deep mode: the slower binwalk scan, bounded, for zlib/deflate & exotic magics.
  local binwalk_out="$work/binwalk.txt"
  local binwalk_hits="" embedded_entries=0
  if playbook_require binwalk "Signature analysis for embedded data"; then
    binwalk_hits=$(bounded_binwalk "$f" "$binwalk_out")
  fi

  local suspicious="no" evidence=""
  if [[ -n "$fast_hits" ]]; then
    suspicious="yes"
    evidence=$fast_hits
  elif [[ -n "$binwalk_hits" ]]; then
    embedded_entries=$(printf '%s\n' "$binwalk_hits" | grep -cE '^\s*[0-9]+\s+0x' 2>/dev/null)
    suspicious=$(printf '%s\n' "$binwalk_hits" | grep -Eiq 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable' && echo yes || echo no)
    if [[ "$suspicious" == "yes" ]]; then
      evidence=$(printf '%s\n' "$binwalk_hits" | grep -Ei 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable' | head -15)
    fi
  fi

  if [[ "$suspicious" == "yes" ]] && [[ -n "$evidence" ]]; then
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
    "file" "SCAN" "embedded-signature scan: $(printf '%s\n' "$fast_hits" | grep -c .) hits in $(basename "$f")" ""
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
  if ([[ "$magic" == "PNG" ]] || [[ "$ext" == *.png ]]); then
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
  if ([[ "$magic" == "JPEG" ]] || [[ "$ext" =~ \.(jpg|jpeg)$ ]]); then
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