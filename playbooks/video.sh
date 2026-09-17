#!/usr/bin/env bash
# MetaPEAS — Video Forensics Playbook
# Container, streams, keyframes, appended data detection.

source "$ROOT/playbooks/_common.sh"

playbook_video() {
  local f="$1"
  local work="$TMPROOT/video-$RANDOM"
  mkdir -p "$work"

  playbook_header "VIDEO FORENSICS"

  # ─── Container ────────────────────────────────────────────────────────────
  _video_check_container "$f" "$work"

  # ─── Metadata ─────────────────────────────────────────────────────────────
  _video_check_metadata "$f" "$work"

  # ─── Stream Enumeration ───────────────────────────────────────────────────
  _video_check_streams "$f" "$work"

  # ─── Keyframe Extraction ──────────────────────────────────────────────────
  _video_check_frames "$f" "$work"

  # ─── Appended Data ────────────────────────────────────────────────────────
  _video_check_appended "$f" "$work"
}

# ─── Container ─────────────────────────────────────────────────────────────
_video_check_container() {
  local f="$1" work="$2"

  report_check_header "Video container analysis"

  if ! playbook_require ffprobe "Video format and stream inspection"; then
    return
  fi

  local fmt
  fmt=$(playbook_run "ffprobe-format" ffprobe -v quiet -print_format json \
    -show_format "$f" 2>/dev/null)

  local format_name format_long duration bitrate size
  format_name=$(printf '%s' "$fmt" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("format",{}).get("format_name",""))
except: print("")' 2>/dev/null)
  format_long=$(printf '%s' "$fmt" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("format",{}).get("format_long_name",""))
except: print("")' 2>/dev/null)
  duration=$(printf '%s' "$fmt" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("format",{}).get("duration",""))
except: print("")' 2>/dev/null)
  bitrate=$(printf '%s' "$fmt" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("format",{}).get("bit_rate",""))
except: print("")' 2>/dev/null)
  size=$(printf '%s' "$fmt" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d.get("format",{}).get("size",""))
except: print("")' 2>/dev/null)

  [[ -n "$format_name" ]] && log_value "Format" "$format_name"
  [[ -n "$format_long" ]] && log_value "Format (full)" "$format_long"
  [[ -n "$duration" ]]    && log_value "Duration" "$duration s"
  [[ -n "$bitrate" ]]     && log_value "Bitrate" "$bitrate bps"
  [[ -n "$size" ]]        && log_value "Stream size" "$size bytes"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "file" "ANALYZE" "Video: ${format_name:-?}, ${duration:-?}s duration" ""
}

# ─── Metadata ──────────────────────────────────────────────────────────────
_video_check_metadata() {
  local f="$1" work="$2"

  report_check_header "Video metadata"

  if ! playbook_require exiftool "Video metadata extraction"; then
    return
  fi

  local meta
  meta=$(playbook_run "exiftool" exiftool "$f" 2>/dev/null)
  playbook_output "Video metadata" "$meta" 80

  # Highlight key values
  local title creation_date software make model
  title=$(printf '%s\n' "$meta" | grep -i '^Title' | head -1 | awk -F': ' '{print $2}')
  creation_date=$(printf '%s\n' "$meta" | grep -i 'Creation Date\|Encoded Date\|Date/Time Original' | head -1 | awk -F': ' '{print $2}')
  software=$(printf '%s\n' "$meta" | grep -i 'Encoding Software\|Software\|Encoder' | head -1 | awk -F': ' '{print $2}')
  make=$(printf '%s\n' "$meta" | grep -i 'Make' | head -1 | awk -F': ' '{print $2}')
  model=$(printf '%s\n' "$meta" | grep -i 'Camera Model Name\|Model' | head -1 | awk -F': ' '{print $2}')

  [[ -n "$title" ]]         && log_value "Title" "$title"
  [[ -n "$creation_date" ]] && log_value "Creation date" "$creation_date"
  [[ -n "$software" ]]      && log_value "Encoding software" "$software"
  [[ -n "$make" ]]          && log_value "Device make" "$make"
  [[ -n "$model" ]]         && log_value "Device model" "$model"

  # Flag GPS metadata
  local gps
  gps=$(printf '%s\n' "$meta" | grep -i 'GPS' | head -5)
  if [[ -n "$gps" ]]; then
    log_dim "  GPS metadata present:"
    printf '%s\n' "$gps" | while IFS= read -r line; do
      log_dim "    $line"
    done
  fi
}

# ─── Stream Enumeration ────────────────────────────────────────────────────
_video_check_streams() {
  local f="$1" work="$2"

  report_check_header "Stream enumeration"

  if ! playbook_require ffprobe "Stream enumeration"; then
    return
  fi

  local streams
  streams=$(playbook_run "ffprobe-streams" ffprobe -v quiet -print_format json \
    -show_streams "$f" 2>/dev/null)

  local stream_count
  stream_count=$(printf '%s' "$streams" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print(len(d.get("streams",[])))
except: print("0")' 2>/dev/null)

  log_value "Total streams" "$stream_count"

  # Enumerate stream types
  local stream_summary
  stream_summary=$(printf '%s' "$streams" | python3 -c '
import json, sys
try:
  d = json.load(sys.stdin)
  for s in d.get("streams", []):
    st = s.get("codec_type", "?")
    codec = s.get("codec_name", "?")
    idx = s.get("index", "?")
    lang = s.get("tags", {}).get("language", "")
    print(f"{idx}\t{st}\t{codec}\t{lang}")
except Exception as e:
  print(f"error: {e}")' 2>/dev/null)

  playbook_output "Stream table" "$stream_summary" 40

  # ── Subtitle streams ──────────────────────────────────────────────────────
  local subs
  subs=$(printf '%s' "$stream_summary" | awk -F'\t' '$2 == "subtitle"')

  if [[ -n "$subs" ]]; then
    local sub_count
    sub_count=$(printf '%s\n' "$subs" | grep -c '.')
    log_value "Subtitle streams" "$sub_count"

    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Subtitle stream detected in video" \
      "$f" \
      "$sub_count subtitle stream(s) found. Subtitles may contain hidden messages, ciphered text, or timestamps referencing embedded content." \
      "MEDIUM" \
      --evidence "$subs" \
      --recommend "Extract and analyze subtitle content" \
      --recommend "Check subtitle timestamps against video events" \
      --recommend "Look for steganographic content in subtitle formatting"

    # Extract and analyze subtitle content
    local sub_dir="$work/subs"
    mkdir -p "$sub_dir"
    local subn=0
    while IFS=$'\t' read -r sidx stype scodec slang; do
      [[ -z "$sidx" ]] && continue
      local subfile="$sub_dir/sub_${sidx}.${scodec}"
      if ffprobe -v error -select_streams "s:$sidx" -show_entries \
        stream_tags=title:stream_tags=language -of default=nw=1 "$f" 2>/dev/null > "$subfile.info"; then
        :
      fi
    done <<< "$subs"

    # Extract subtitle with ffmpeg and run strings on it
    local sub_index
    sub_index=$(printf '%s' "$stream_summary" | awk -F'\t' '$2 == "subtitle" {print $1}' | head -1)
    if [[ -n "$sub_index" ]] && cmd_exists ffmpeg; then
      local subext
      subext=$(printf '%s' "$stream_summary" | awk -F'\t' '$2 == "subtitle" {print $3}' | head -1)
      case "$subext" in
        subrip) subext="srt" ;;
        mov_text) subext="srt" ;;
        ass) subext="ass" ;;
        webvtt) subext="vtt" ;;
      esac
      local extracted_sub="$work/subs/extracted_$sub_index.$subext"
      if ffmpeg -v error -y -i "$f" -map "0:s:$sub_index" "$extracted_sub" >/dev/null 2>&1; then
        if [[ -s "$extracted_sub" ]]; then
          log_value "Extracted subtitle" "$(basename "$extracted_sub")"
          local sub_contents
          sub_contents=$(strings -n 4 "$extracted_sub" 2>/dev/null | grep -Ei 'flag|ctf|password|secret|hidden|key=|base64|rot13' | head -10)
          if [[ -n "$sub_contents" ]]; then
            finding_detailed \
              "POTENTIAL" \
              "$CATEGORY_HIDDEN_DATA" \
              "Hidden indicators in subtitle content" \
              "$extracted_sub" \
              "The extracted subtitle stream contains strings associated with flags, secrets, or encoded content." \
              "MEDIUM" \
              --evidence "$sub_contents" \
              --recommend "Review the full subtitle text for ciphertext" \
              --recommend "Check subtitle formatting for hidden whitespace/zero-width characters" \
              --recommend "Analyze subtitle timing patterns"
          fi
          # ── Subtitle covert-channel analysis: zero-width chars, entropy ───
          _video_check_subtitle_covert "$work" "$f" "$extracted_sub" "$sub_count"
          analyze_one "$extracted_sub"
        fi
      fi
    fi

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "file" "DISCOVERED" "Subtitle streams: $sub_count" ""
  else
    check_result_none "Subtitle streams"
  fi

  # ── Attachment streams ────────────────────────────────────────────────────
  local attachments
  attachments=$(printf '%s' "$stream_summary" | awk -F'\t' '$2 == "attachment"')

  if [[ -n "$attachments" ]]; then
    local attach_count
    attach_count=$(printf '%s\n' "$attachments" | grep -c '.')
    log_value "Attachment streams" "$attach_count"

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Attachment stream detected in video" \
      "$f" \
      "$attach_count attachment stream(s) found in container. Attachments can embed arbitrary files (fonts, scripts, data) that are often overlooked." \
      "MEDIUM" \
      --evidence "$attachments" \
      --recommend "Extract attachment streams and analyze contents" \
      --recommend "Check attachment files for executables or archives" \
      --recommend "Verify attachment provenance against container metadata"

    # Extract and recurse
    local attach_dir="$work/attachments"
    mkdir -p "$attach_dir"
    local ain=0
    while IFS=$'\t' read -r aidx atype acodec alang; do
      [[ -z "$aidx" ]] && continue
      local att_file="$attach_dir/attachment_${aidx}"
      if cmd_exists ffmpeg; then
        if ffmpeg -v error -y -i "$f" -map "0:t:$aidx" -c copy "$att_file" >/dev/null 2>&1; then
          if [[ -s "$att_file" ]]; then
            log_value "Extracted attachment" "$(basename "$att_file") ($(size_h "$att_file"))"
            analyze_one "$att_file"
          fi
        fi
      fi
    done <<< "$attachments"

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "file" "EXTRACT" "Attachment streams: $attach_count extracted" ""
  fi
}

# ─── Keyframe Extraction ───────────────────────────────────────────────────
_video_check_frames() {
  local f="$1" work="$2"

  report_check_header "Keyframe extraction"

  if ! playbook_require ffmpeg "Keyframe extraction"; then
    return
  fi

  local frames_dir="$work/frames"
  mkdir -p "$frames_dir"

  # Extract keyframes (I-frames)
  playbook_run "ffmpeg-keyframes" \
    timeout 90 ffmpeg -v error -skip_frame nokey -i "$f" \
    -vsync 0 -frame_pts true -f image2 "$frames_dir/keyframe_%04d.png" 2>/dev/null \
    >/dev/null

  local frame_count
  frame_count=$(find "$frames_dir" -type f 2>/dev/null | wc -l)

  if (( frame_count == 0 )); then
    # Try JPEG output if PNG unsupported for the codec
    playbook_run "ffmpeg-keyframes-jpg" \
      timeout 90 ffmpeg -v error -skip_frame nokey -i "$f" \
      -vsync 0 -frame_pts true -f image2 "$frames_dir/keyframe_%04d.jpg" 2>/dev/null \
      >/dev/null
    frame_count=$(find "$frames_dir" -type f 2>/dev/null | wc -l)
  fi

  if (( frame_count == 0 )); then
    check_result_none "Extractable keyframes"
    return
  fi

  log_value "Keyframes extracted" "$frame_count"

  # ── Keyframe interval analysis: GOP spacing anomalies ──────────────────────
  # Detects anomalous GOP spacing (frame insertion/modification) by computing
  # inter-keyframe intervals from ffprobe show_frames timestamps and flagging
  # outliers via simple IQR gating.
  if cmd_exists ffprobe; then
    _video_check_keyframe_intervals "$f" "$work" "$frames_dir" "$frame_count"
  fi

  # Check frames for anomalies
  local frame_sample
  frame_sample=$(find "$frames_dir" -type f -printf '%f (%s bytes)\n' 2>/dev/null | head -15)
  playbook_output "Extracted keyframes" "$frame_sample" 15

  # ── Keyframe interval analysis: GOP spacing anomalies ──────────────────────
  # ffprobe can report each frame's PTS; I-frames extracted via the ffmpeg step
  # above already give us a physical sample, but the *timing* between keyframes
  # is what catches frame insertion/modification. Pull frame timestamps via
  # ffprobe show_frames and compute inter-keyframe intervals.
  if cmd_exists ffprobe; then
    _video_check_keyframe_intervals "$f" "$work" "$frames_dir" "$frame_count"
  fi

  # Scan keyframes for hidden data patterns
  local anomaly_frames=""
  local flags_frames=""

  while IFS= read -r -d '' kf; do
    if strings -n 8 "$kf" 2>/dev/null | grep -Eiq 'flag\{|ctf\{|secret|password|token'; then
      flags_frames="${flags_frames}${flags_frames:+$'\n'}  $(basename "$kf"): $(strings -n 8 "$kf" 2>/dev/null | grep -Ei 'flag\{|ctf\{|secret|password|token' | head -2)"
    fi
  done < <(find "$frames_dir" -type f -print0 2>/dev/null | head -100)

  if [[ -n "$flags_frames" ]]; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_HIDDEN_DATA" \
      "Hidden indicators in video keyframes" \
      "$f" \
      "One or more keyframes contain strings matching flag/secret patterns. Hidden messages may be placed in specific frames of the video." \
      "MEDIUM" \
      --evidence "$flags_frames" \
      --recommend "Extract and view the flagged keyframes" \
      --recommend "Check surrounding frames for additional content" \
      --recommend "Analyze frames individually with image playbook"
  fi

  # Recursively analyze a sample of frames (deep mode only). Frames run at
  # quick-equivalence to avoid nesting full binwalk/zsteg passes per frame.
  local saved_mode="$MODE"
  if [[ "$saved_mode" != "quick" ]]; then
    MODE="quick"
    local max_analyze=5
    local analyzed=0
    while IFS= read -r -d '' kf; do
      (( analyzed >= max_analyze )) && break
      analyze_one "$kf"
      (( analyzed++ ))
    done < <(find "$frames_dir" -type f -print0 2>/dev/null | sort -z)
    MODE="$saved_mode"
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "file" "EXTRACT" "Keyframes: $frame_count extracted" ""
}

# ─── Appended Data ─────────────────────────────────────────────────────────
_video_check_appended() {
  local f="$1" work="$2"

  report_check_header "Appended data check"

  local file_size
  file_size=$(size_bytes "$f")

  # ffprobe reports format.size as the full on-disk size, so it can never
  # reveal trailing data. For ISO-BMFF (MP4/MOV) containers, walk the
  # top-level atoms instead: every valid box ends somewhere, and bytes beyond
  # the last box end are appended data.
  local ftype
  ftype=$(file -b "$f" 2>/dev/null)
  local container_size=""

  case "$ftype" in
    *"ISO Media"*|*MP4*|*QuickTime*)
      # ISO-BMFF box walk: each top-level box is size(4BE)+type(4).
      container_size=$(python3 -c '
import struct, sys
data = open(sys.argv[1], "rb").read()
flen = len(data)
pos, last = 0, 0
while pos + 8 <= flen:
    size = struct.unpack(">I", data[pos:pos+4])[0]
    if size == 1:
        if pos + 16 > flen: break
        size = struct.unpack(">Q", data[pos+8:pos+16])[0]
    elif size == 0:
        size = flen - pos
    if size < 8 or pos + size > flen:
        break
    last = pos + size
    pos += size
print(max(0, flen - last))
' "$f" 2>/dev/null)
      ;;
    *Matroska*|*WebM*)
      # Matroska uses unknown-length elements, so no reliable container end.
      # Instead, scan the tail for classic appended payload signatures.
      container_size=$(python3 -c '
import sys
data = open(sys.argv[1], "rb").read()
tail = data[-65536:]
best = -1
for sig in (b"PK\x03\x04", b"\x1f\x8b\x08", b"MZ", b"Rar!", b"7z\xbc\xaf\x27\x1c", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"):
    i = tail.rfind(sig)
    if i >= 0:
        best = max(best, tail.index(sig))
print(0 if best < 0 else max(0, len(data) - (len(data) - len(tail) + best)))
' "$f" 2>/dev/null)
      ;;
  esac

  if [[ -n "$container_size" ]] && (( container_size >= 0 )); then
    local appended="$container_size"
    local expected_end=$(( file_size - appended ))

    if (( appended <= 0 )); then
      log_dim "  No appended data detected (container size matches file size)"
      check_result_none "Appended data"
      return 0
    fi

    log_value "Container end" "$expected_end bytes"
    log_value "Appended data" "$appended bytes"

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_HIDDEN_DATA" \
      "Data appended after video stream" \
      "$f" \
      "$appended byte(s) of data exist beyond the declared container size. Media players ignore trailing data, making it a common location for hidden payloads or exfiltration artifacts." \
      "MEDIUM" \
      --evidence "Container end: $expected_end, file size: $file_size" \
      --evidence "Appended data: $appended bytes" \
      --recommend "Extract bytes beyond the container end offset" \
      --recommend "Check appended data with file, strings, and binwalk" \
      --recommend "Recursively analyze identified artifacts"

    # Extract the appended region for inspection
    if cmd_exists dd; then
      local appended_file="$work/appended_data.bin"
      dd if="$f" bs=1 skip="$expected_end" of="$appended_file" 2>/dev/null
      if [[ -s "$appended_file" ]]; then
        local magic_hint
        magic_hint=$(file -b "$appended_file" 2>/dev/null)
        log_value "Appended data type" "$magic_hint"

        local appended_strings
        appended_strings=$(strings -n 8 "$appended_file" 2>/dev/null | head -10)
        [[ -n "$appended_strings" ]] && log_dim "  Strings:"
        if [[ -n "$appended_strings" ]]; then
          printf '%s\n' "$appended_strings" | while IFS= read -r line; do
            log_dim "    $line"
          done
        fi

        # Verify with xxd marker check
        local tail_hex
        tail_hex=$(xxd -l 16 "$appended_file" 2>/dev/null | head -2)
        log_dim "  First bytes: ${tail_hex:0:60}"

        # Recursively analyze if it looks like a known type
        if [[ "$magic_hint" != "data" ]] && [[ -n "$magic_hint" ]]; then
          analyze_one "$appended_file"
        fi
      fi
    fi

    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "file" "DISCOVERED" "Appended data: $appended bytes after video stream" ""
  else
    log_dim "  No appended data detected (container size matches file size)"
    check_result_none "Appended data"
  fi
}

# ─── Keyframe Interval Analysis ──────────────────────────────────────────────
_video_check_keyframe_intervals() {
  local f="$1" work="$2" frames_dir="$3" frame_count="$4"
  report_check_header "Keyframe interval analysis"
  local pts_file="$work/frame_pts.tsv"
  : > "$pts_file"
  ffprobe -v error -show_entries frame=pict_type,pts_time -of csv=p=0 "$f" 2>/dev/null \
    | awk -F',' '{ if ($2 != "\"\"") print $2 }' > "$pts_file" 2>/dev/null || true
  local npts=$(wc -l < "$pts_file" 2>/dev/null)
  if (( npts < 3 )); then
    log_dim "  Could not extract frame timestamps (need >= 3 frames)"
    return
  fi
  local ipts_file="$work/iframe_pts.tsv"
  : > "$ipts_file"
  ffprobe -v error -show_entries frame=pict_type -of csv=p=0 "$f" 2>/dev/null \
    | paste -d$'\t' "$pts_file" - 2>/dev/null \
    | awk -F'\t' '$2=="I" { print $1 }' > "$ipts_file" 2>/dev/null || true
  local ipts_n=$(wc -l < "$ipts_file" 2>/dev/null)
  local interval_file="$work/intervals.tsv"
  : > "$interval_file"
  if (( ipts_n >= 2 )); then
    awk 'NR>1 { print $1 - prev } { prev=$1 }' "$ipts_file" > "$interval_file"
  else
    awk 'NR>1 { print $1 - prev } { prev=$1 }' "$pts_file" > "$interval_file"
  fi
  local intervals_n=$(wc -l < "$interval_file" 2>/dev/null)
  if (( intervals_n < 2 )); then
    log_dim "  Not enough interval data to analyze"
    return
  fi
  local stats
  stats=$(awk '
    { v[NR]=$1+0; s+=$1; n++ }
    END {
      if (n < 2) { print "0\t0\t0\t0\t0\t0"; exit }
      asort(v)
      med = (n%2) ? v[int((n+1)/2)] : (v[n/2]+v[n/2+1])/2
      qi = int((n+1)/4); if (qi<1) qi=1
      q3i = int(3*(n+1)/4); if (q3i>n) q3i=n
      q1 = v[qi]; q3 = v[q3i]; iqr = q3 - q1
      mean = s/n
      print mean "\t" med "\t" q1 "\t" q3 "\t" iqr "\t" n
    }' "$interval_file")
  local mean=$(printf '%s' "$stats" | cut -f1)
  local med=$(printf '%s' "$stats" | cut -f2)
  local q1=$(printf '%s' "$stats" | cut -f3)
  local q3=$(printf '%s' "$stats" | cut -f4)
  local iqr=$(printf '%s' "$stats" | cut -f5)
  log_value "Frames analyzed" "$npts"
  log_value "I-frames" "${ipts_n:-?}"
  log_value "Mean inter-keyframe interval" "${mean:-?} s"
  log_value "Median inter-keyframe interval" "${med:-?} s"
  log_dim "  Q1=$q1  Q3=$q3  IQR=$iqr"
  local outliers
  outliers=$(awk -v iqr="$iqr" -v q1="$q1" -v q3="$q3" '
    BEGIN { lower = q1 - 1.5*iqr; upper = q3 + 1.5*iqr }
    { if ($1 < lower || $1 > upper) print $0 }
  ' "$interval_file" 2>/dev/null)
  local outlier_count=$(printf '%s\n' "$outliers" | grep -c '.' 2>/dev/null || echo 0)
  if (( outlier_count > 0 )) && (( iqr > 0 )); then
    log_value "Anomalous keyframe intervals" "$outlier_count"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Anomalous keyframe interval detected — possible frame insertion/modification" \
      "$f" \
      "$outlier_count inter-keyframe interval(s) fall outside the population norm (>1.5×IQR from Q3 or below Q1). Unusual GOP spacing can indicate frames inserted or removed after encoding, a sign of tampering or selective frame replacement." \
      "MEDIUM" \
      --evidence "Interval distribution: mean=${mean:-?}s, median=${med:-?}s, IQR=${iqr}s" \
      --evidence "Outlier intervals (s): $(printf '%s\n' "$outliers" | head -10 | tr '\n' ' ')" \
      --recommend "Review the frames at anomalous interval positions" \
      --recommend "Compare against known encoding GOP settings for the container" \
      --recommend "Extract full frame timeline via ffprobe show_frames for detailed review" \
      --recommend "Cross-reference with appended data check — modified videos often carry payloads after container end"
  else
    log_dim "  No anomalous intervals detected (GOP spacing within normal range)"
  fi
}

# ─── Subtitle covert-channel analysis ────────────────────────────────────────
_video_check_subtitle_covert() {
  local work="$1" f="$2" sub_file="$3" sub_count="$4"
  [[ -f "$sub_file" ]] || return
  [[ ! -s "$sub_file" ]] && return
  report_check_header "Subtitle covert-channel check"
  # ── Zero-width character detection ─────────────────────────────────────────
  local zw_hits
  zw_hits=$(grep -aP '[\x{200B}\x{200C}\x{200D}\x{FEFF}\x{2060}\x{AD}]' "$sub_file" 2>/dev/null | wc -l)
  if (( zw_hits > 0 )); then
    log_value "Zero-width characters in subtitle" "$zw_hits"
    finding_detailed \
      "HIGH" \
      "$CATEGORY_HIDDEN_DATA" \
      "Zero-width Unicode characters detected in subtitle stream" \
      "$f" \
      "$zw_hits zero-width character(s) (U+200B/ZWSP, U+200C/ZWNJ, U+200D/ZWJ, U+FEFF/BOM, U+2060, U+00AD) found in the subtitle — a common covert-channel technique for hiding data in plain-text subtitles that renders invisibly." \
      "HIGH" \
      --evidence "Zero-width char count: $zw_hits" \
      --recommend "Examine the subtitle file byte-by-byte for hidden character sequences" \
      --recommend "Decode zero-width sequences as potential binary/ASCII data" \
      --recommend "Check if the covert channel encodes a message or payload"
  else
    log_dim "  No zero-width characters detected"
  fi
  # ── High-entropy subtitle content ──────────────────────────────────────────
  local text_only
  text_only=$(sed 's/<[^>]*>//g; s/{[^}]*}//g' "$sub_file" 2>/dev/null \
    | grep -v '^\s*$' | head -200)
  if [[ -n "$text_only" ]]; then
    local ent
    ent=$(printf '%s' "$text_only" | _entropy_awk 2>/dev/null)
    if [[ -n "$ent" ]] && awk -v e="$ent" 'BEGIN { if (e+0 > 5.0) exit 0; else exit 1 }'; then
      log_value "Subtitle text entropy" "$ent"
      finding_detailed \
        "POTENTIAL" \
        "$CATEGORY_HIDDEN_DATA" \
        "High-entropy content in subtitle text" \
        "$f" \
        "Extracted subtitle text has entropy of ${ent}s (>5.0 bits/char threshold) — higher than typical natural-language subtitles, suggesting encoded, encrypted, or random content embedded in the subtitle stream." \
        "MEDIUM" \
        --evidence "Entropy: ${ent} bits/char" \
        --recommend "Review the high-entropy subtitle lines for encoded payloads" \
        --recommend "Check for base64, hex, or other encoding patterns in the text"
    else
      log_dim "  Subtitle text entropy: ${ent:-?} bits/char (normal)"
    fi
  fi
  log_dim "  Subtitle covert-channel check complete"
}