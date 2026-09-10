#!/usr/bin/env bash
# MetaPEAS — Audio Forensics Playbook
# Container analysis, metadata, hidden data, format-specific checks.

source "$ROOT/playbooks/_common.sh"

playbook_audio() {
  local f="$1"
  local work="$TMPROOT/audio-$RANDOM"
  mkdir -p "$work"

  playbook_header "AUDIO FORENSICS"

  # ─── Container / Codec ────────────────────────────────────────────────────
  _audio_check_container "$f" "$work"

  # ─── Metadata ─────────────────────────────────────────────────────────────
  _audio_check_metadata "$f" "$work"

  # ─── Strings ──────────────────────────────────────────────────────────────
  _audio_check_strings "$f" "$work"

  # ─── Embedded Data ────────────────────────────────────────────────────────
  _audio_check_embedded "$f" "$work"

  # ─── Format-Specific Checks ───────────────────────────────────────────────
  _audio_check_format_specific "$f" "$work"
}

# ─── Container / Codec ─────────────────────────────────────────────────────
_audio_check_container() {
  local f="$1" work="$2"

  report_check_header "Audio container analysis"

  if ! playbook_require ffprobe "Audio codec and stream inspection"; then
    return
  fi

  local probe
  probe=$(playbook_run "ffprobe" ffprobe -hide_banner -show_format -show_streams "$f" 2>&1)
  playbook_output "Container probe" "$probe" 100

  # Extract key stream values
  local codec sample_rate channels duration bitrate
  codec=$(printf '%s\n' "$probe" | grep -i 'codec_name' | head -1 | awk -F'=' '{print $2}')
  sample_rate=$(printf '%s\n' "$probe" | grep -i 'sample_rate' | head -1 | awk -F'=' '{print $2}')
  channels=$(printf '%s\n' "$probe" | grep -i 'channels=' | head -1 | awk -F'=' '{print $2}')
  duration=$(printf '%s\n' "$probe" | grep -i '^duration=' | head -1 | awk -F'=' '{print $2}')
  bitrate=$(printf '%s\n' "$probe" | grep -i '^bit_rate=' | head -1 | awk -F'=' '{print $2}')

  [[ -n "$codec" ]]      && log_value "Codec" "$codec"
  [[ -n "$sample_rate" ]] && log_value "Sample rate" "$sample_rate Hz"
  [[ -n "$channels" ]]    && log_value "Channels" "$channels"
  [[ -n "$duration" ]]    && log_value "Duration" "$duration s"
  [[ -n "$bitrate" ]]     && log_value "Bitrate" "$bitrate bps"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "file" "ANALYZE" "Audio: ${codec:-?} codec, ${duration:-?}s duration" ""
}

# ─── Metadata ──────────────────────────────────────────────────────────────
_audio_check_metadata() {
  local f="$1" work="$2"

  report_check_header "Audio metadata"

  if ! playbook_require exiftool "Audio tag metadata extraction"; then
    return
  fi

  local meta
  meta=$(playbook_run "exiftool" exiftool "$f" 2>/dev/null)
  playbook_output "Audio metadata" "$meta" 80

  # Highlight key values
  local title artist album encoding_date software
  title=$(printf '%s\n' "$meta" | grep -i '^Title' | head -1 | awk -F': ' '{print $2}')
  artist=$(printf '%s\n' "$meta" | grep -i '^Artist' | head -1 | awk -F': ' '{print $2}')
  album=$(printf '%s\n' "$meta" | grep -i '^Album' | head -1 | awk -F': ' '{print $2}')
  encoding_date=$(printf '%s\n' "$meta" | grep -i 'Encoded date\|Date/Time' | head -1 | awk -F': ' '{print $2}')
  software=$(printf '%s\n' "$meta" | grep -i 'Encoder\|Software\|Encoding Software' | head -1 | awk -F': ' '{print $2}')

  [[ -n "$title" ]]         && log_value "Title" "$title"
  [[ -n "$artist" ]]        && log_value "Artist" "$artist"
  [[ -n "$album" ]]         && log_value "Album" "$album"
  [[ -n "$encoding_date" ]] && log_value "Encoded date" "$encoding_date"
  [[ -n "$software" ]]      && log_value "Encoding software" "$software"

  # Flag unusual metadata tags
  local unusual_tags
  unusual_tags=$(printf '%s\n' "$meta" | grep -Ei 'comment|user data|private|hidden|author' | head -10)
  if [[ -n "$unusual_tags" ]]; then
    log_dim "  Notable tags present:"
    printf '%s\n' "$unusual_tags" | while IFS= read -r line; do
      log_dim "    $line"
    done
  fi
}

# ─── Strings ───────────────────────────────────────────────────────────────
_audio_check_strings() {
  local f="$1" work="$2"

  report_check_header "Printable strings"

  local matches
  matches=$(analyze_file_strings "$f" 'flag\{|ctf\{|password|secret|token|credential|key=|sstv|morse|dtmf|hidden|slow-scan|radio' 25)

  if [[ -n "$matches" ]]; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Interesting strings in audio file" \
      "$f" \
      "Printable strings in the audio file match patterns associated with CTF flags, secrets, or audio-specific hidden content (SSTV, morse, DTMF). This may indicate embedded challenge data." \
      "MEDIUM" \
      --evidence "$matches" \
      --recommend "Inspect matching strings in context" \
      --recommend "Generate a spectrogram to visualize hidden signals" \
      --recommend "Check for SSTV/morse/DTMF patterns in the audio spectrum"
  else
    check_result_none "Flag/secret patterns"
  fi
}

# ─── Embedded Data ─────────────────────────────────────────────────────────
_audio_check_embedded() {
  local f="$1" work="$2"

  report_check_header "Embedded data detection"

  local magic
  magic=$(file_magic "$f")

  # Check for appended data after the audio stream end
  _audio_check_appended "$f" "$work" "$magic"

  # binwalk signature scan
  if playbook_require binwalk "Signature analysis for embedded data"; then
    local binwalk_out
    binwalk_out=$(binwalk "$f" 2>/dev/null)

    local suspicious
    # NOTE: bare "data"/"ARCHIVE" are too generic (e.g. "RIFF audio data" or
    # WAV data chunks) and would cause constant false positives.
    suspicious=$(printf '%s\n' "$binwalk_out" | grep -Eiq 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable|PERL|JSON' && echo yes || echo no)

    if [[ "$suspicious" == "yes" ]]; then
      local evidence
      evidence=$(printf '%s\n' "$binwalk_out" | grep -Ei 'ZIP|RAR|7-zip|gzip|bzip2|xz|Mach-O|ELF|PE32|DOS executable|Microsoft executable|PERL|JSON' | head -15)

      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_HIDDEN_DATA" \
        "Embedded archive or executable detected in audio" \
        "$f" \
        "Signature analysis detected embedded archives or executables within the audio file. This may indicate hidden payloads bundled with the audio stream." \
        "MEDIUM" \
        --evidence "$evidence" \
        --recommend "Extract embedded data at reported offsets" \
        --recommend "Recursively analyze extracted artifacts" \
        --recommend "Verify audio stream still decodes correctly"
    else
      check_result_none "Embedded archives/executables"
    fi

    playbook_output "binwalk signature scan" "$binwalk_out" 40
  fi
}

# ─── Appended Data Detection ───────────────────────────────────────────────
_audio_check_appended() {
  local f="$1" work="$2" magic="$3"

  if ! playbook_require ffprobe "Audio stream end detection"; then
    return
  fi

  # Determine the logical end of the audio stream from the container
  local container_end
  container_end=$(ffprobe -v error -show_format -of default=nw=1 "$f" 2>/dev/null \
    | grep '^size=' | head -1 | awk -F'=' '{print $2}')

  local file_size
  file_size=$(size_bytes "$f")

  # WAV/RIFF: RIFF chunk size in header tells the declared audio data length
  if [[ "$magic" == "WAV" ]] || [[ "${f,,}" == *.wav ]]; then
    _audio_check_wav_appended "$f" "$work" "$file_size"
    return
  fi

  # For other formats use container size vs file size
  if [[ -n "$container_end" ]] && (( file_size > 0 )) && (( container_end > 0 )); then
    if (( file_size > container_end )); then
      local appended=$(( file_size - container_end ))
      log_value "Data after audio stream" "$appended bytes"

      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_HIDDEN_DATA" \
        "Data appended after audio stream" \
        "$f" \
        "$appended byte(s) of data exist beyond the declared audio container size. Players ignore this trailing data, making it a common hiding spot." \
        "MEDIUM" \
        --evidence "Container size: $container_end bytes, file size: $file_size bytes" \
        --evidence "Appended data: $appended bytes" \
        --recommend "Extract bytes beyond the container end offset" \
        --recommend "Check appended data with file and strings" \
        --recommend "Recursively analyze any identified artifacts"
    else
      log_dim "  No appended data detected after audio stream"
    fi
  fi
}

# ─── WAV RIFF Chunk Integrity ──────────────────────────────────────────────
_audio_check_wav_appended() {
  local f="$1" work="$2" file_size="$3"

  # RIFF header: bytes 0-3 = 'RIFF', bytes 4-7 = chunk size (includes everything after byte 8)
  local riff_size_hex riff_size
  riff_size_hex=$(xxd -p -l 8 -s 4 "$f" 2>/dev/null | tr -d '\n')
  # Little-endian 4-byte value at offset 4
  local b0 b1 b2 b3
  b0=$(printf '%s' "$riff_size_hex" | cut -c1-2)
  b1=$(printf '%s' "$riff_size_hex" | cut -c3-4)
  b2=$(printf '%s' "$riff_size_hex" | cut -c5-6)
  b3=$(printf '%s' "$riff_size_hex" | cut -c7-8)
  riff_size=$(( 16#$b3$b2$b1$b0 ))

  local declared_end=$(( riff_size + 8 ))

  if (( declared_end > 0 )) && (( file_size > declared_end )); then
    local appended=$(( file_size - declared_end ))
    log_value "Data after RIFF chunk" "$appended bytes"

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Data appended after WAV RIFF chunk" \
      "$f" \
      "$appended byte(s) of data exist past the declared RIFF chunk size. The WAV RIFF structure declares the audio length, so trailing bytes are typically ignored by players." \
      "MEDIUM" \
      --evidence "RIFF chunk ends at $declared_end, file size $file_size bytes" \
      --evidence "Appended data: $appended bytes" \
      --recommend "Extract data beyond the RIFF chunk boundary" \
      --recommend "Check the extracted data for embedded files" \
      --recommend "Recursively analyze identified artifacts"
  else
    log_dim "  RIFF chunk structure valid: no appended data"
  fi
}

# ─── Format-Specific Checks ────────────────────────────────────────────────
_audio_check_format_specific() {
  local f="$1" work="$2"

  local ext="${f,,}"

  case "$ext" in
    *.wav)
      _audio_check_wav "$f" "$work"
      ;;
    *.mp3)
      _audio_check_mp3 "$f" "$work"
      ;;
  esac
}

# ─── WAV Checks ────────────────────────────────────────────────────────────
_audio_check_wav() {
  local f="$1" work="$2"

  report_check_header "WAV RIFF integrity"

  local riff_marker fmt_marker data_marker
  riff_marker=$(xxd -p -l 4 "$f" 2>/dev/null)
  fmt_marker=$(xxd -p -s 8 -l 8 "$f" 2>/dev/null)
  data_marker=$(xxd -p -s 12 -l 4 "$f" 2>/dev/null)

  # Verify RIFF header
  if [[ "$riff_marker" != "52494646" ]]; then
    finding_detailed \
      "HIGH" \
      "$CATEGORY_CORRUPTION" \
      "Invalid WAV RIFF header" \
      "$f" \
      "The file does not begin with the expected 'RIFF' magic bytes (52 49 46 46). The WAV container structure is invalid." \
      "HIGH" \
      --evidence "Header bytes: $riff_marker (expected 52494646)" \
      --recommend "Verify file integrity and re-download if needed" \
      --recommend "Check if file is a different format mislabeled as WAV"
    return
  fi

  log_dim "  RIFF header valid"

  # Check for complete RIFF chunk structure
  if [[ "$fmt_marker" == "57415645666d7420" ]]; then
    log_dim "  WAVE fmt chunk present"
  else
    log_dim "  WAVE fmt chunk: header indicates $(printf '%s' "$fmt_marker" | head -c 8 | xxd -r -p 2>/dev/null) — checking structure"
  fi

  # Check for data chunk
  if grep -q '64617461' <(xxd -p "$f" 2>/dev/null | tr -d '\n'); then
    log_dim "  'data' chunk present"
  else
    log_dim "  No 'data' chunk marker found — possibly malformed or non-audio WAV"
  fi

  # Check for trailing ID3 or text tags commonly appended
  local trailing
  trailing=$(xxd -p -s $(( $(size_bytes "$f") - 32 )) "$f" 2>/dev/null | tr -d '\n' | grep -o '544147\|494433\|666c6167' | head -1)
  if [[ -n "$trailing" ]]; then
    log_value "Trailing marker" "$trailing"
  fi
}

# ─── MP3 ID3 Checks ────────────────────────────────────────────────────────
_audio_check_mp3() {
  local f="$1" work="$2"

  report_check_header "MP3 ID3 tags"

  local id3_head
  id3_head=$(xxd -p -l 3 "$f" 2>/dev/null)

  if [[ "$id3_head" == "494433" ]]; then
    log_dim "  ID3 header present"

    # ID3v2 size is synchsafe (7 bits per byte) at bytes 6-9
    local size_bytes_hex
    size_bytes_hex=$(xxd -p -l 4 -s 6 "$f" 2>/dev/null | tr -d '\n')

    # Parse synchsafe size: each byte contributes 7 bits
    local s0 s1 s2 s3
    s0=$(( 16#$(printf '%s' "$size_bytes_hex" | cut -c1-2) ))
    s1=$(( 16#$(printf '%s' "$size_bytes_hex" | cut -c3-4) ))
    s2=$(( 16#$(printf '%s' "$size_bytes_hex" | cut -c5-6) ))
    s3=$(( 16#$(printf '%s' "$size_bytes_hex" | cut -c7-8) ))
    local tag_size
    tag_size=$(( (s0 << 21) | (s1 << 14) | (s2 << 7) | s3 ))

    log_value "ID3 tag size" "$tag_size bytes"

    # Extract text frames for inspection
    if playbook_require exiftool "ID3 frame metadata"; then
      local id3_frames
      id3_frames=$(playbook_run "exiftool-id3" exiftool -a -u -g1 "$f" 2>/dev/null)
      playbook_output "ID3 frame metadata" "$id3_frames" 60
    fi

    # Check for embedded APIC lyrics or user-text frames that could hide data
    local suspicious_frames
    suspicious_frames=$(exiftool -a -u -g1 "$f" 2>/dev/null | grep -Ei 'USLT|COMM|TXXX-|User Defined|Lyrics|Comment' | head -10)
    if [[ -n "$suspicious_frames" ]]; then
      log_dim "  Notable ID3 frames:"
      printf '%s\n' "$suspicious_frames" | while IFS= read -r line; do
        log_dim "    $line"
      done
    fi
  else
    log_dim "  No ID3v2 header; checking for ID3v1 (last 128 bytes)..."
    local id3v1
    id3v1=$(xxd -p -s $(( $(size_bytes "$f") - 128 )) -l 3 "$f" 2>/dev/null)
    if [[ "$id3v1" == "544147" ]]; then
      log_dim "  ID3v1 tag present (last 128 bytes)"
    else
      check_result_none "ID3 tags"
    fi
  fi
}