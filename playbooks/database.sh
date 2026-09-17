#!/usr/bin/env bash
# MetaPEAS — Database (SQLite) Forensics Playbook
# Header validation, schema structure, sensitive-content discovery, WAL state.

source "$ROOT/playbooks/_common.sh"

playbook_database() {
  local f="$1"
  local work="$TMPROOT/db-$RANDOM"
  mkdir -p "$work"

  playbook_header "DATABASE FORENSICS"

  _db_check_header "$f" "$work"
  _db_check_schema "$f" "$work"
  _db_check_sensitive "$f" "$work"
  _db_check_sidecars "$f" "$work"
}

# ─── Format & Integrity ────────────────────────────────────────────────────
# Full SQLite file-header read (first 100 bytes). Reports every standard header
# field so a senior examiner gets the structural metadata at a glance — not just
# magic + page size. Only a proper forensic parser (Belkasoft X, sqlite-forensic)
# can walk freelist leaf pages, parse WAL frame headers, or roll back journal
# transactions; this playbook reports the header-level indicators and recommends
# the right tool rather than faking deep forensics in bash.
_db_check_header() {
  local f="$1" work="$2"

  report_check_header "Database header and integrity"

  local magic
  magic=$(file_magic "$f")

  if [[ "$magic" == "SQLite" ]] || head -c 15 "$f" 2>/dev/null | grep -q 'SQLite format 3'; then
    log_value "Format" "SQLite 3"

    # ── Page size (offset 16, 2 bytes big-endian; value 1 → 65536) ──
    local page_size
    page_size=$(od -An -tu2 -j 16 -N 2 "$f" 2>/dev/null | tr -d ' ')
    if [[ -n "$page_size" ]]; then
      [[ "$page_size" == "1" ]] && page_size=65536
      log_value "Page size" "$page_size"
    fi

    # ── File format versions (offset 18/19, 1 byte each) ──
    local write_ver read_ver
    write_ver=$(od -An -tu1 -j 18 -N 1 "$f" 2>/dev/null | tr -d ' ')
    read_ver=$(od -An -tu1 -j 19 -N 1 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$write_ver" ]] && log_value "File format write version" "$write_ver"
    [[ -n "$read_ver" ]] && log_value "File format read version" "$read_ver"

    # ── Reserved bytes per page (offset 20, 1 byte) ──
    # Non-zero → space at end of every page reserved (SQLCipher sets this);
    # a structural indicator that grep-based "cipher" heuristic can miss.
    local reserved
    reserved=$(od -An -tu1 -j 20 -N 1 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$reserved" ]] && {
      log_value "Reserved bytes per page" "$reserved"
      if (( reserved > 0 )); then
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_HIDDEN_DATA" \
          "Non-zero reserved bytes per page" \
          "$f" \
          "Each page reserves $reserved bytes at the end that are not part of the usable payload. This is the structural signature of an encrypted/database-engine build (e.g. SQLCipher) and is more reliable than a text grep for 'cipher' in the header." \
          "MEDIUM" \
          --evidence "Reserved bytes: $reserved per page" \
          --recommend "Treat as potentially encrypted until proven otherwise" \
          --recommend "Obtain the encryption key/passphrase to read contents"
      fi
    }

    # ── Maximum / minimum embedded payload fraction (offset 21/22, 1 byte) ──
    local max_payload min_payload
    max_payload=$(od -An -tu1 -j 21 -N 1 "$f" 2>/dev/null | tr -d ' ')
    min_payload=$(od -An -tu1 -j 22 -N 1 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$max_payload" ]] && log_value "Max embedded payload fraction" "$max_payload"
    [[ -n "$min_payload" ]] && log_value "Min embedded payload fraction" "$min_payload"

    # ── Leaf payload fraction (offset 23, 1 byte) ──
    local leaf_payload
    leaf_payload=$(od -An -tu1 -j 23 -N 1 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$leaf_payload" ]] && log_value "Leaf payload fraction" "$leaf_payload"

    # ── File change counter (offset 24, 4 bytes big-endian) ──
    local fcc
    fcc=$(od -An -tu4 -j 24 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$fcc" ]] && log_value "File change counter" "$fcc"

    # ── Database size in pages (offset 28, 4 bytes big-endian) ──
    # Compared against actual file size below; mismatch = trailing unallocated
    # or truncation/corruption — both are forensic signals.
    local db_pages
    db_pages=$(od -An -tu4 -j 28 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$db_pages" ]] && log_value "DB size in pages (header)" "$db_pages"

    # ── First freelist trunk page (offset 32, 4 bytes) ──
    # Zero → no freelist. Non-zero → freelist exists; the trunk page holds
    # leaf page numbers that contain deleted content invisible to normal SQLite
    # queries. Walking the freelist requires a forensic parser — we report the
    # header indicator and recommend the right tool.
    local fl_trunk
    fl_trunk=$(od -An -tu4 -j 32 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$fl_trunk" ]] && log_value "First freelist trunk page" "$fl_trunk"

    # ── Total freelist pages (offset 36, 4 bytes) ──
    local fl_count
    fl_count=$(od -An -tu4 -j 36 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$fl_count" ]] && log_value "Total freelist pages" "$fl_count"

    if [[ -n "$fl_trunk" ]] && [[ -n "$fl_count" ]] && (( fl_trunk != 0 || fl_count != 0 )); then
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_DATA_REMNANTS" \
        "Freelist active — deleted pages may contain recoverable data" \
        "$f" \
        "The database header reports $fl_count freelist page(s) starting at trunk page $fl_trunk. Freelist pages are not zeroed when records are deleted; they hold the old content until reused. A normal SQLite session cannot see them — only a forensic parser can walk the freelist leaf pages and recover deleted rows, dropped-table remnants, and unallocated fragments." \
        "MEDIUM" \
        --evidence "Freelist trunk page: $fl_trunk / total pages: $fl_count" \
        --recommend "Use a SQLite forensic parser (Belkasoft X, sqlite-forensic / sqlite4n6) to walk the freelist and recover deleted content" \
        --recommend "Do not let the database application vacuum or checkpoint before acquisition — freelist pages are zeroed on reuse"
    fi

    # ── Schema cookie (offset 40, 4 bytes) ──
    # Increments every time the schema is altered (table dropped/created/altered).
    # A changed cookie vs a known-good baseline = schema modification evidence.
    # Single-acquisition context: we report the value; the forensic significance
    # is in comparison across acquisitions or against a known baseline.
    local schema_cookie
    schema_cookie=$(od -An -tu4 -j 40 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$schema_cookie" ]] && log_value "Schema cookie" "$schema_cookie"

    # ── Schema format number (offset 44, 4 bytes) ──
    local schema_format
    schema_format=$(od -An -tu4 -j 44 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$schema_format" ]] && log_value "Schema format" "$schema_format"

    # ── Default page cache size (offset 48, 4 bytes) ──
    local cache_size
    cache_size=$(od -An -tu4 -j 48 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$cache_size" ]] && log_value "Default cache size" "$cache_size"

    # ── Largest root b-tree page (offset 52, 4 bytes) ──
    local largest_root
    largest_root=$(od -An -tu4 -j 52 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$largest_root" ]] && log_value "Largest root b-tree page" "$largest_root"

    # ── Text encoding (offset 56, 4 bytes) ──
    # 1=UTF-8, 2=UTF-16le, 3=UTF-16be. Determines how string content is stored.
    local encoding
    encoding=$(od -An -tu4 -j 56 -N 4 "$f" 2>/dev/null | tr -d ' ')
    local enc_name="unknown"
    case "$encoding" in
      1) enc_name="UTF-8" ;;
      2) enc_name="UTF-16le" ;;
      3) enc_name="UTF-16be" ;;
    esac
    [[ -n "$encoding" ]] && log_value "Text encoding" "$enc_name ($encoding)"

    # ── User version (offset 60, 4 bytes) ──
    # Application-defined schema version. Context for interpreting the DB, not
    # a forensic indicator by itself.
    local user_ver
    user_ver=$(od -An -tu4 -j 60 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$user_ver" ]] && log_value "User version" "$user_ver"

    # ── Incremental vacuum mode (offset 64, 4 bytes) ──
    local incr_vac
    incr_vac=$(od -An -tu4 -j 64 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$incr_vac" ]] && log_value "Incremental vacuum" "$incr_vac"

    # ── Application ID (offset 68, 4 bytes) ──
    local app_id
    app_id=$(od -An -tu4 -j 68 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$app_id" ]] && log_value "Application ID" "$app_id"

    # ── Version-valid-for number (offset 92, 4 bytes) ──
    local vvf
    vvf=$(od -An -tu4 -j 92 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$vvf" ]] && log_value "Version-valid-for" "$vvf"

    # ── SQLite version number (offset 96, 4 bytes) ──
    local sqlite_ver
    sqlite_ver=$(od -An -tu4 -j 96 -N 4 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$sqlite_ver" ]] && log_value "SQLite version number" "$sqlite_ver"

    # ── Encryption heuristic: text grep in header for SQLCipher/cipher ──
    # Secondary indicator; the reserved-bytes field above is the structural one.
    local enc="plaintext"
    head -c 100 "$f" 2>/dev/null | grep -qi 'SQLCipher\|cipher' && enc="encrypted (SQLCipher-like)"
    if [[ "$enc" != "plaintext" ]]; then
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_HIDDEN_DATA" \
        "Encrypted database detected (header heuristic)" \
        "$f" \
        "The database header text contains a SQLCipher/cipher hint. Combined with non-zero reserved bytes (above, if present), this strongly suggests the database is encrypted. Plaintext schema scraping and string extraction will not recover contents." \
        "MEDIUM" \
        --evidence "Header hint: $enc" \
        --recommend "Obtain the encryption key/passphrase" \
        --recommend "Use the database application to export the schema"
    fi

    # ── Page count integrity: header DB pages vs actual file size ──
    if [[ -n "$db_pages" ]] && [[ -n "$page_size" ]] && (( page_size > 0 )); then
      local expected_bytes actual_bytes pages_in_file
      expected_bytes=$(( db_pages * page_size ))
      actual_bytes=$(stat -c%s "$f" 2>/dev/null || echo 0)
      pages_in_file=$(( actual_bytes / page_size ))
      if (( actual_bytes == expected_bytes )); then
        log_value "Page count integrity" "OK (file matches header: $actual_bytes bytes / $pages_in_file pages)"
      elif (( actual_bytes > expected_bytes )); then
        local excess=$(( actual_bytes - expected_bytes ))
        finding_detailed \
          "INTERESTING" \
          "$CATEGORY_DATA_REMNANTS" \
          "File larger than header page count — trailing unallocated space" \
          "$f" \
          "The header says the database is $db_pages pages ($expected_bytes bytes) but the file is $actual_bytes bytes ($pages_in_file pages). The $excess extra bytes at the end are unallocated or appended — they may hold freelist pages not reflected in the header, appended data, or file slack." \
          "LOW" \
          --evidence "Header: $db_pages pages ($expected_bytes B) / Actual: $pages_in_file pages ($actual_bytes B) / Excess: $excess B" \
          --recommend "Carve the trailing region for SQLite page signatures (0x0D00 at page boundaries) to identify stray freelist/unallocated pages" \
          --recommend "Compare against a known-good copy if available to determine whether this is expected or anomalous"
      else
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_ANTI_FORENSICS" \
          "File smaller than header page count — possible truncation or corruption" \
          "$f" \
          "The header claims $db_pages pages ($expected_bytes bytes) but the file is only $actual_bytes bytes. This indicates truncation, corruption, or deliberate header manipulation. The database may be partially recoverable with sqlite3 .recover or a forensic parser, but page-level structures beyond the actual file length are absent." \
          "MEDIUM" \
          --evidence "Header: $db_pages pages ($expected_bytes B) / Actual: $pages_in_file pages ($actual_bytes B) / Missing: $(( expected_bytes - actual_bytes )) B" \
          --recommend "Attempt recovery with sqlite3 .recover or a forensic SQLite parser" \
          --recommend "Check whether the file was deliberately truncated as an anti-forensic measure"
      fi
    fi

    check_result_none "Header anomalies"
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
      "database" "SCAN" "sqlite header validated for $(basename "$f")" ""
    return
  fi

  # Recognized SQLite but header mangled/absent → anti-forensics signal
  if file "$f" 2>/dev/null | grep -Eqi 'SQLite|database'; then
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_ANTI_FORENSICS" \
      "Malformed or obfuscated database header" \
      "$f" \
      "The file is identified as a database but lacks a well-formed SQLite header, which may indicate deliberate corruption or anti-forensic scrubbing." \
      "MEDIUM" \
      --evidence "magic: $magic" \
      --recommend "Attempt recovery with sqlite3 .recover or forensic DB tools"
  else
    check_result_none "Database signature"
  fi
}

# ─── Sidecar Detection ──────────────────────────────────────────────────────
# SQLite can store write-ahead logs (WAL) and rollback journals as sidecar files
# alongside the main database. These hold pages that the main file does not yet
# reflect — uncommitted writes, deleted-record remnants, and the last transaction's
# before-images. They must be acquired alongside the DB before the application
# checkpoints or deletes them. This check detects their presence; parsing their
# frame/transaction structures requires a forensic parser (beyond bash scope).
_db_check_sidecars() {
  local f="$1" work="$2"

  report_check_header "WAL / journal sidecar detection"

  local base="${f%.*}"
  local wal="${base}-wal"
  local journal="${base}-journal"
  local shm="${base}-shm"

  local found=0

  if [[ -f "$wal" ]]; then
    local wal_size
    wal_size=$(stat -c%s "$wal" 2>/dev/null || echo 0)
    found=$(( found + 1 ))
    log_value "WAL file" "$wal ($wal_size bytes)"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_DATA_REMNANTS" \
      "Write-Ahead Log (WAL) sidecar present" \
      "$wal" \
      "A -wal file exists alongside the database. The WAL holds new/modified pages before they are checkpointed into the main database, plus deleted records that have not yet been folded back. This is the most valuable SQLite forensic sidecar — it can contain records, edits, and deletions that do not yet exist in the main .db file." \
      "HIGH" \
      --evidence "WAL: $wal ($wal_size bytes)" \
      --recommend "Acquire the -wal file together with the .db — never analyze the DB alone when a WAL exists" \
      --recommend "Copy both files before the application terminates or runs PRAGMA wal_checkpoint — checkpointing folds the WAL into the DB and discards the residue" \
      --recommend "Use a SQLite forensic parser that reads WAL frame headers (e.g. Belkasoft X, sqlite-forensic) — WAL frames have no wall-clock timestamps, only commit sequence numbers, so ordering must be reconstructed from the frame sequence"
  fi

  if [[ -f "$journal" ]]; then
    local jnl_size
    jnl_size=$(stat -c%s "$journal" 2>/dev/null || echo 0)
    found=$(( found + 1 ))
    log_value "Rollback journal file" "$journal ($jnl_size bytes)"
    finding_detailed \
      "INTERESTING" \
      "$CATEGORY_DATA_REMNANTS" \
      "Rollback journal sidecar present" \
      "$journal" \
      "A -journal file exists alongside the database. The rollback journal holds the *before*-image of pages modified in the last transaction — the temporal inverse of the WAL. It can recover deletes and edits from the most recent transaction even after they have been applied to the main file." \
      "HIGH" \
      --evidence "Journal: $journal ($jnl_size bytes)" \
      --recommend "Acquire the -journal file together with the .db" \
      --recommend "The journal reflects the last transaction only — it does not accumulate history like the WAL. For older transactions, the freelist and unallocated space are the recovery targets" \
      --recommend "Use a SQLite forensic parser that parses journal headers and page images (e.g. Belkasoft X, sqlite-forensic) — journal page images can be compared against the current main-file pages to identify what changed"
  fi

  if [[ -f "$shm" ]]; then
    local shm_size
    shm_size=$(stat -c%s "$shm" 2>/dev/null || echo 0)
    found=$(( found + 1 ))
    log_value "Shared memory (WAL index) file" "$shm ($shm_size bytes)"
    finding_detailed \
      "INFO" \
      "$CATEGORY_METADATA" \
      "Shared memory (WAL index) sidecar present" \
      "$shm" \
      "A -shm file exists alongside the database. This is the WAL index used for concurrent WAL access. It has low direct forensic value but confirms the database was operating in WAL mode at some point." \
      "LOW" \
      --evidence "SHM: $shm ($shm_size bytes)"
  fi

  if (( found == 0 )); then
    check_result_none "Sidecar files (WAL / journal / SHM)"
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "database" "SCAN" "sidecar check for $(basename "$f"): $found sidecar(s) found" ""
}

# ─── Schema Enumeration ────────────────────────────────────────────────────
_db_check_schema() {
  local f="$1" work="$2"

  report_check_header "Schema enumeration"

  local schema
  schema=$(strings -n 5 "$f" 2>/dev/null | grep -E '^CREATE |^CREATE TABLE|^CREATE INDEX' | head -60)

  if [[ -z "$schema" ]]; then
    check_result_none "Recoverable schema"
    return
  fi

  local table_list
  table_list=$(printf '%s\n' "$schema" | grep -iE 'CREATE TABLE' | sed -E 's/CREATE TABLE (IF NOT EXISTS )?[`\"\\[\\]]?([^ `\"\\[\\]]+).*/\\2/' | head -40)

  local table_count
  table_count=$(printf '%s\n' "$table_list" | grep -c . || true)

  log_value "Tables recovered" "$table_count"
  playbook_output "Schema DDL" "$schema" 40

  # Count deleted-table remnants (freelist/unallocated pages hold old DDL)
  local freelist_hits
  freelist_hits=$(printf '%s\n' "$schema" | grep -ciE 'CREATE TABLE ' || true)

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "database" "SCAN" "schema: $table_count tables, $freelist_hits DDL strings" ""
}

# ─── Sensitive Content Discovery ───────────────────────────────────────────
# Runs strings ONCE into a temp file, then greps that output for both the
# sensitive-keyword presence check and the CREATE TABLE hits — eliminating the
# double-scan that the previous version did.
_db_check_sensitive() {
  local f="$1" work="$2"

  report_check_header "Sensitive table discovery"

  local strings_file="$work/strings.txt"
  strings -n 5 "$f" 2>/dev/null > "$strings_file" || true

  local sensitive
  if grep -Eiq 'CREDENTIAL|PASSWORD|PASSWD|TOKEN|API_KEY|SECRET|WALLET|PRIVATE|AUTH_KEY|SESSION' "$strings_file" 2>/dev/null; then
    sensitive="yes"
  else
    sensitive="no"
  fi

  if [[ "$sensitive" == "yes" ]]; then
    local hits
    hits=$(grep -Ei 'CREATE TABLE.*(CREDENTIAL|PASSWORD|TOKEN|API_KEY|SECRET|WALLET)' "$strings_file" 2>/dev/null | head -15)

    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_DATA_EXFIL" \
      "Sensitive credential tables in database" \
      "$f" \
      "The schema names credential, token, or secret storage tables. Such data is high-value for theft or reuse during an incident." \
      "HIGH" \
      --evidence "${hits:-sensitive schema objects present}" \
      --recommend "Dump the named tables with a SQLite browser" \
      --recommend "Correlate any recovered credentials with logins/network activity" \
      --recommend "Hunt for copies of this database outside the host"
  else
    check_result_none "Credential tables"
  fi
}
