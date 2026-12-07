#!/usr/bin/env bash
# MetaPEAS — Recursive Analysis Engine
# Extracts artifacts, checks integrity, detects zip bombs, tracks provenance, and recurses.

# ─── Archive Integrity Check ────────────────────────────────────────────────
check_archive_integrity() {
  local archive="$1"
  [[ -f "$archive" ]] || return 0  # nothing to test; graceful for missing file
  local format=""
  case "${archive,,}" in
    *.zip|*.jar|*.apk) format="zip" ;;
    *.7z)               format="7z" ;;
    *.rar)              format="rar" ;;
    *.tar|*.tgz|*.tar.gz|*.tar.bz2|*.tar.xz) format="tar" ;;
    *.gz)               format="gzip" ;;
    *.bz2)              format="bzip2" ;;
    *.xz)               format="xz" ;;
  esac

  case "$format" in
    zip)
      if cmd_exists unzip; then
        unzip -t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    7z)
      if cmd_exists 7z; then
        7z t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    rar)
      if cmd_exists unrar; then
        unrar t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    tar)
      if cmd_exists tar; then
        tar -tf "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    gzip)
      if cmd_exists gzip; then
        gzip -t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    bzip2)
      if cmd_exists bzip2; then
        bzip2 -t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
    xz)
      if cmd_exists xz; then
        xz -t "$archive" >/dev/null 2>&1
        return $?
      fi ;;
  esac
  return 0  # assume OK if we can't test
}

# ─── Zip Bomb Detection ────────────────────────────────────────────────────
check_zip_bomb() {
  local archive="$1"
  local max_ratio="${2:-100}"    # compressed:uncompressed ratio
  local max_uncompressed="${3:-1073741824}"  # 1GB default

  local compressed_size uncompressed_size

  case "${archive,,}" in
    *.zip)
      if cmd_exists unzip; then
        local info
        info=$(unzip -l "$archive" 2>/dev/null | tail -1)
        uncompressed_size=$(printf '%s' "$info" | awk '{print $1}')
        compressed_size=$(size_bytes "$archive")
        if (( uncompressed_size > 0 && compressed_size > 0 )); then
          local ratio=$(( uncompressed_size / compressed_size ))
          if (( ratio > max_ratio )); then
            echo "BOMB:${ratio}:${uncompressed_size}"
            return 1
          fi
          if (( uncompressed_size > max_uncompressed )); then
            echo "OVERSIZED:${uncompressed_size}"
            return 1
          fi
        fi
      fi
      ;;
    *.7z)
      if cmd_exists 7z; then
        local listing
        listing=$(7z l "$archive" 2>/dev/null | tail -2 | head -1)
        uncompressed_size=$(printf '%s' "$listing" | awk '{print $4}')
        compressed_size=$(size_bytes "$archive")
        if (( uncompressed_size > 0 && compressed_size > 0 )); then
          local ratio=$(( uncompressed_size / compressed_size ))
          if (( ratio > max_ratio )); then
            echo "BOMB:${ratio}:${uncompressed_size}"
            return 1
          fi
          if (( uncompressed_size > max_uncompressed )); then
            echo "OVERSIZED:${uncompressed_size}"
            return 1
          fi
        fi
      fi
      ;;
  esac
  return 0
}

# ─── Path Traversal Check ──────────────────────────────────────────────────
check_path_traversal() {
  local archive="$1"
  local entries=""

  case "${archive,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        entries=$(unzip -Z1 "$archive" 2>/dev/null)
      fi ;;
    *.7z)
      if cmd_exists 7z; then
        entries=$(7z l -slt "$archive" 2>/dev/null | grep '^Path = ' | sed 's/^Path = //')
      fi ;;
  esac

  if [[ -n "$entries" ]]; then
    local traversals
    traversals=$(printf '%s\n' "$entries" | grep -E '(\.\./|\.\.\\|^\.\.|/\.+/)' | head -n 20)
    local abs_paths
    abs_paths=$(printf '%s\n' "$entries" | grep -E '^(/[a-zA-Z]|\.\.:[/\\])' | head -n 20)
    local suspicious=""
    [[ -n "$traversals" ]] && suspicious="${traversals}"
    [[ -n "$abs_paths" ]] && suspicious="${suspicious}${suspicious:+$'\n'}${abs_paths}"
    echo "$suspicious"
  fi
}

# ─── Filename Anomaly Check ────────────────────────────────────────────────
check_filename_anomalies() {
  local archive="$1"
  local entries=""

  case "${archive,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        entries=$(unzip -Z1 "$archive" 2>/dev/null)
      fi ;;
  esac

  if [[ -n "$entries" ]]; then
    local anomalies=""

    # Double extensions (e.g., document.pdf.exe)
    local double_ext
    double_ext=$(printf '%s\n' "$entries" | grep -Ei '\.[a-z]{2,4}\.[a-z]{2,4}$' | \
      grep -Ei '\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png)\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|com)' | head -n 20)
    [[ -n "$double_ext" ]] && anomalies="DOUBLE_EXT:${double_ext}"

    # Empty filenames or whitespace-only
    local empty_names
    empty_names=$(printf '%s\n' "$entries" | grep -E '(^[/\\]?[[:space:]]*\.[[:space:]]*$|^[/\\]?[[:space:]]+$)' | head -n 10)
    [[ -n "$empty_names" ]] && anomalies="${anomalies}${anomalies:+$'\n'}EMPTY_NAME:${empty_names}"

    echo "$anomalies"
  fi
}

# ─── Main Extraction and Recursion ─────────────────────────────────────────
extract_and_recurse() {
  local archive="$1" out="$2" depth="${3:-0}"

  (( RECURSE )) || return 0
  (( depth >= MAX_DEPTH )) && { warn "Recursion limit reached (depth $MAX_DEPTH) for $(basename "$archive")"; return 0; }

  mkdir -p "$out"

  # Integrity check
  if ! check_archive_integrity "$archive"; then
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_CORRUPTION" \
      "Archive integrity check failed" \
      "$archive" \
      "The archive failed integrity verification. This may indicate corruption, incomplete transfer, or deliberate tampering." \
      "MEDIUM" \
      --evidence "Integrity test returned non-zero exit" \
      --recommend "Attempt extraction with error tolerance" \
      --recommend "Check file size against expected value" \
      --recommend "Verify acquisition records if available"
  fi

  # Zip bomb detection
  local bomb_result
  bomb_result=$(check_zip_bomb "$archive" 2>/dev/null)
  if [[ "$bomb_result" == BOMB:* ]] || [[ "$bomb_result" == OVERSIZED:* ]]; then
    local bomb_type bomb_detail
    IFS=':' read -r bomb_type _ bomb_detail <<< "$bomb_result"
    finding_detailed \
      "HIGH" \
      "$CATEGORY_IMPACT" \
      "Potential zip bomb detected" \
      "$archive" \
      "Archive exhibits extreme compression ratio consistent with a zip bomb. Extraction skipped to prevent resource exhaustion." \
      "HIGH" \
      --evidence "Type: ${bomb_type}" \
      --evidence "Detail: ${bomb_detail}" \
      --evidence "Compression ratio exceeds safety threshold" \
      --recommend "Do NOT extract without isolation and size limits" \
      --recommend "Use a sandboxed environment for analysis" \
      --recommend "Manually inspect archive structure"
    return 1
  fi

  # Path traversal check
  local traversals
  traversals=$(check_path_traversal "$archive")
  if [[ -n "$traversals" ]]; then
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Path traversal indicators in archive" \
      "$archive" \
      "Archive contains entries with path traversal sequences. This may indicate a malicious archive designed to write files outside the intended extraction directory." \
      "MEDIUM" \
      --evidence "Suspicious paths found:" \
      --evidence "$traversals" \
      --recommend "Extract to an isolated, sandboxed directory" \
      --recommend "Verify no files were written outside extraction path" \
      --recommend "Analyze traversal target paths"
  fi

  # Filename anomaly check
  local anomalies
  anomalies=$(check_filename_anomalies "$archive")
  if [[ -n "$anomalies" ]]; then
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_INITIAL_ACCESS" \
      "Suspicious filenames in archive" \
      "$archive" \
      "Archive contains files with suspicious naming patterns that may indicate social engineering or anti-forensic techniques." \
      "MEDIUM" \
      --evidence "$anomalies" \
      --recommend "Inspect flagged filenames carefully" \
      --recommend "Check for double extensions used for user deception" \
      --recommend "Analyze suspicious files in isolation"
  fi

  # Extract
  local before after
  before=$(find "$out" -type f 2>/dev/null | wc -l)

  case "${archive,,}" in
    *.zip|*.jar|*.apk)
      if cmd_exists unzip; then
        unzip -qq -o "$archive" -d "$out" 2>/dev/null || true
      else
        warn "unzip not available for extraction: $(basename "$archive")"
        return 0
      fi ;;
    *.7z)
      if cmd_exists 7z; then
        7z x -y -o"$out" "$archive" >/dev/null 2>&1 || true
      else
        warn "7z not available for extraction: $(basename "$archive")"
        return 0
      fi ;;
    *.tar|*.tgz|*.tar.gz|*.tar.bz2|*.tar.xz)
      if cmd_exists tar; then
        tar -xf "$archive" -C "$out" 2>/dev/null || true
      else
        warn "tar not available for extraction: $(basename "$archive")"
        return 0
      fi ;;
    *.gz)
      if cmd_exists gunzip; then
        gunzip -c "$archive" > "$out/$(basename "$archive" .gz)" 2>/dev/null || true
      fi ;;
    *.bz2)
      if cmd_exists bunzip2; then
        bunzip2 -c "$archive" > "$out/$(basename "$archive" .bz2)" 2>/dev/null || true
      fi ;;
    *.xz)
      if cmd_exists xz; then
        xz -dc "$archive" > "$out/$(basename "$archive" .xz)" 2>/dev/null || true
      fi ;;
    *.zst|*.zstd)
      if cmd_exists zstd; then
        zstd -dc "$archive" > "$out/$(basename "$archive" .zst)" 2>/dev/null || true
      fi ;;
    *.lzma)
      if cmd_exists lzma; then
        lzma -dc "$archive" > "$out/$(basename "$archive" .lzma)" 2>/dev/null || true
      fi ;;
    *.rar)
      if cmd_exists unrar; then
        unrar x -o+ "$archive" "$out" >/dev/null 2>&1 || true
      else
        warn "unrar not available for extraction: $(basename "$archive")"
        return 0
      fi ;;
  esac

  # Magic-based fallback: content is a known compression format even when the
  # filename hides it (nested/obfuscated layers, or archives renamed on purpose).
  if (( $(find "$out" -type f 2>/dev/null | wc -l) == before )); then
    case "$(file_magic "$archive" 2>/dev/null)" in
      GZIP)
        cmd_exists gunzip && gunzip -c "$archive" > "$out/$(basename "$archive").gzout" 2>/dev/null || true ;;
      XZ)
        cmd_exists xz && xz -dc "$archive" > "$out/$(basename "$archive").xzout" 2>/dev/null || true ;;
      LZMA)
        cmd_exists lzma && lzma -dc "$archive" > "$out/$(basename "$archive").lzmaout" 2>/dev/null || true ;;
      BZ2)
        cmd_exists bunzip2 && bunzip2 -c "$archive" > "$out/$(basename "$archive").bz2out" 2>/dev/null || true ;;
    esac
  fi

  after=$(find "$out" -type f 2>/dev/null | wc -l)
  local extracted=$((after - before))

  if (( extracted > 0 )); then
    info "Extracted $extracted artifact(s) from $(basename "$archive")"

    local next_depth=$((depth + 1))
    local budget_skipped=0

    # Process extracted files. Embedded .git trees are pruned: they are
    # repository internals, not recursive payloads, and analyzing thousands of
    # loose objects dwarfs the rest of the scan. The dedicated --git playbook
    # remains the way to inspect them.
    while IFS= read -r -d '' f; do
      local bytes
      bytes=$(size_bytes "$f")
      if (( bytes > MAX_SIZE_MB * 1024 * 1024 )); then
        warn "Skipping oversized recursive artifact: $(basename "$f") ($(size_h "$f"))"
        continue
      fi

      # Never re-process a byte-identical leftover of the parent archive
      # (e.g. a decompressor that failed but left the source in place).
      if [[ "$(basename "$f")" == "$(basename "$archive")" ]] && cmp -s "$f" "$archive"; then
        warn "Skipping byte-identical archive copy: $(basename "$f")"
        continue
      fi

      if (( ARTIFACTS >= MAX_FILES )); then
        budget_skipped=$((budget_skipped + 1))
        continue
      fi

      # Track extraction provenance
      _record_extraction_provenance "$archive" "$f"

      # Set depth for this recursive call
      CURRENT_DEPTH="$next_depth"
      analyze_one "$f"
      CURRENT_DEPTH="$depth"
    done < <(find "$out" \( -type d -name .git -prune \) -o -type f -print0 2>/dev/null)

    if (( budget_skipped > 0 )); then
      warn "File-count budget exhausted: $budget_skipped artifact(s) skipped (max-files=$MAX_FILES)"
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_IMPACT" \
        "File-count budget exhausted" \
        "$archive" \
        "Recursive analysis reached the configured max-files limit. Remaining extracted artifacts were not analyzed, so coverage for this archive is incomplete." \
        "MEDIUM" \
        --evidence "Artifacts skipped: $budget_skipped" \
        --evidence "Max files: $MAX_FILES" \
        --recommend "Increase --max-files or analyze the extracted files individually"
    fi

    _persist_extracted "$out" "archive-$(basename "$archive" | sed 's/[^A-Za-z0-9._-]/_/g')"
  fi
}

# ─── Embedded .git Prune Reporting ─────────────────────────────────────────
# Print the count of paths under embedded .git trees when any were skipped.
# The recursive walk itself prunes them; this surfaces the cost avoidance.
_recurse_report_git_prune() {
  local root="$1" count
  [[ -d "$root" ]] || return 0
  count=$(find "$root" -path '*/.git/*' -type f 2>/dev/null | wc -l | tr -d ' ')
  if [[ "$count" =~ ^[0-9]+$ ]] && (( count > 0 )); then
    info "Pruned embedded .git tree(s): $count paths skipped (use --git to analyze)"
  fi
  return 0
}

# ─── Extraction Provenance Tracking ────────────────────────────────────────
_record_extraction_provenance() {
  local source_archive="$1" extracted_file="$2"
  local provenance_file="$TMPROOT/correlation/extraction_provenance.tsv"

  local archive_hash
  archive_hash=$(sha256 "$source_archive")
  local file_hash
  file_hash=$(sha256 "$extracted_file")

  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "$archive_hash" \
    "$source_archive" \
    "$file_hash" \
    "$extracted_file" \
    >> "$provenance_file"

  # Record for correlation engine
  correlate_file_record "$extracted_file" "$file_hash" "" ""
}

# ─── Recursive Extraction for Any Supported Archive ────────────────────────
extract_any() {
  local archive="$1" out="$2"
  mkdir -p "$out"
  case "${archive,,}" in
    *.zip|*.jar|*.apk)
      cmd_exists unzip && unzip -qq -o "$archive" -d "$out" 2>/dev/null ;;
    *.7z)
      cmd_exists 7z && 7z x -y -o"$out" "$archive" >/dev/null 2>&1 ;;
    *.tar|*.tgz|*.tar.gz|*.tar.bz2|*.tar.xz)
      cmd_exists tar && tar -xf "$archive" -C "$out" 2>/dev/null ;;
    *.rar)
      cmd_exists unrar && unrar x -o+ "$archive" "$out" >/dev/null 2>&1 ;;
  esac
}

