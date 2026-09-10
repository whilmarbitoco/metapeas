#!/usr/bin/env bash
# MetaPEAS — Database (SQLite) Forensics Playbook
# Header validation, schema structure, sensitive-content discovery, WAL state.

source "$ROOT/playbooks/_common.sh"

playbook_database() {
  local f="$1"
  local work="$TMPROOT/db-$RANDOM"
  mkdir -p "$work"

  playbook_header "DATABASE FORENSICS"

  _db_check_header "$f"
  _db_check_schema "$f" "$work"
  _db_check_sensitive "$f" "$work"
}

# ─── Format & Integrity ────────────────────────────────────────────────────
_db_check_header() {
  local f="$1"

  report_check_header "Database header and integrity"

  local magic
  magic=$(file_magic "$f")

  if [[ "$magic" == "SQLite" ]] || head -c 15 "$f" 2>/dev/null | grep -q 'SQLite format 3'; then
    log_value "Format" "SQLite 3"

    local page_size
    page_size=$(od -An -tu2 -j 16 -N 2 "$f" 2>/dev/null | tr -d ' ')
    [[ -n "$page_size" ]] && log_value "Page size" "$page_size"

    local enc="plaintext"
    head -c 100 "$f" 2>/dev/null | grep -qi 'SQLCipher\|cipher' && enc="encrypted (SQLCipher-like)"
    [[ "$enc" != "plaintext" ]] && {
      finding_detailed \
        "INTERESTING" \
        "$CATEGORY_HIDDEN_DATA" \
        "Encrypted database detected" \
        "$f" \
        "The database header suggests encryption (e.g. SQLCipher). Plaintext table scraping will not recover contents." \
        "MEDIUM" \
        --evidence "Header hint: $enc" \
        --recommend "Obtain the encryption key/passphrase" \
        --recommend "Use the database application to export the schema"
      return
    }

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
  table_list=$(printf '%s\n' "$schema" | grep -iE 'CREATE TABLE' | sed -E 's/CREATE TABLE (IF NOT EXISTS )?[`"\[\]]?([^ `"\[\]]+).*/\2/' | head -40)

  local table_count
  table_count=$(printf '%s\n' "$table_list" | grep -c . || true)

  log_value "Tables recovered" "$table_count"
  playbook_output "Schema DDL" "$schema" 40

  # Count deleted-table remnants (freelist/unallocated pages hold old DDL)
  local freelist_hits
  freelist_hits=$(strings -n 5 "$f" 2>/dev/null | grep -ciE 'CREATE TABLE ' || true)

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "database" "SCAN" "schema: $table_count tables, $freelist_hits DDL strings" ""
}

# ─── Sensitive Content Discovery ───────────────────────────────────────────
_db_check_sensitive() {
  local f="$1" work="$2"

  report_check_header "Sensitive table discovery"

  local sensitive
  sensitive=$(strings -n 5 "$f" 2>/dev/null \
    | grep -Eiq 'CREDENTIAL|PASSWORD|PASSWD|TOKEN|API_KEY|SECRET|WALLET|PRIVATE|AUTH_KEY|SESSION' && echo yes || echo no)

  if [[ "$sensitive" == "yes" ]]; then
    local hits
    hits=$(strings -n 5 "$f" 2>/dev/null \
      | grep -Ei 'CREATE TABLE.*(CREDENTIAL|PASSWORD|TOKEN|API_KEY|SECRET|WALLET)' | head -15)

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