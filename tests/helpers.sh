#!/usr/bin/env bash
# MetaPEAS Test Helpers — Shared functions for test scripts

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$TESTS_DIR/.." && pwd)"

# ─── Colors for test output ────────────────────────────────────────────────
T_RED=$'\033[31m'
T_GREEN=$'\033[32m'
T_YELLOW=$'\033[33m'
T_RESET=$'\033[0m'

# ─── Assertion Helpers ──────────────────────────────────────────────────────

assert_exit_code() {
  local expected="$1" actual="$2" test_name="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (expected exit %s, got %s)\n' "$T_RED" "$T_RESET" "$test_name" "$expected" "$actual"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" test_name="$3"
  if printf '%s' "$haystack" | grep -qF "$needle"; then
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (output does not contain: %s)\n' "$T_RED" "$T_RESET" "$test_name" "$needle"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" test_name="$3"
  if printf '%s' "$haystack" | grep -qF "$needle"; then
    printf '  %sFAIL%s  %s (output unexpectedly contains: %s)\n' "$T_RED" "$T_RESET" "$test_name" "$needle"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  else
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  fi
}

assert_file_exists() {
  local filepath="$1" test_name="$3"
  if [[ -f "$filepath" ]]; then
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (file not found: %s)\n' "$T_RED" "$T_RESET" "$test_name" "$filepath"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_not_empty() {
  local filepath="$1" test_name="$2"
  if [[ -s "$filepath" ]]; then
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (file is empty: %s)\n' "$T_RED" "$T_RESET" "$test_name" "$filepath"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_json_valid() {
  local filepath="$1" test_name="$2"
  if python3 -m json.tool "$filepath" >/dev/null 2>&1; then
    printf '  %sPASS%s  %s\n' "$T_GREEN" "$T_RESET" "$test_name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (invalid JSON: %s)\n' "$T_RED" "$T_RESET" "$test_name" "$filepath"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# ─── Skip Helpers ───────────────────────────────────────────────────────────

skip_if_no_tool() {
  local tool="$1" test_name="$2"
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf '  SKIP  %s (requires %s)\n' "$test_name" "$tool"
    SKIP_COUNT=$((SKIP_COUNT + 1))
    return 1
  fi
  return 0
}

# ─── Fixture Helpers ────────────────────────────────────────────────────────

create_test_png() {
  local out="$1"
  printf '\x89PNG\r\n\x1a\n' > "$out"
  printf '\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde' >> "$out"
  printf '\x00\x00\x00\x0cIDATx' >> "$out"
  printf '\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N' >> "$out"
  printf '\x00\x00\x00\x00IEND\xaeB`\x82' >> "$out"
}

create_test_jpeg() {
  local out="$1"
  printf '\xff\xd8\xff\xe0' > "$out"
  printf '\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00' >> "$out"
  printf '\xff\xd9' >> "$out"
}

create_test_pdf() {
  local out="$1"
  printf '%%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>endobj\nxref\n0 4\ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n0\n%%%%EOF' > "$out"
}

create_test_zip() {
  local out="$1"
  local content="${2:-hello world}"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "
import zipfile, sys, io
with zipfile.ZipFile('$out', 'w') as z:
    z.writestr('test.txt', '$content')
" 2>/dev/null
  elif command -v zip >/dev/null 2>&1; then
    local tmpdir
    tmpdir=$(mktemp -d)
    echo "$content" > "$tmpdir/test.txt"
    (cd "$tmpdir" && zip -q "$out" test.txt) 2>/dev/null
    rm -rf "$tmpdir"
  fi
}

create_test_elf() {
  local out="$1"
  printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00>\x00' > "$out"
  printf '\x01\x00\x00\x00\x78\x00\x40\x00\x00\x00\x00\x00' >> "$out"
  printf '\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >> "$out"
  printf '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >> "$out"
  printf '\x00\x00\x00\x00' >> "$out"
}

create_test_wav() {
  local out="$1"
  printf 'RIFF' > "$out"
  printf '\x24\x08\x00\x00' >> "$out"
  printf 'WAVE' >> "$out"
  printf 'fmt ' >> "$out"
  printf '\x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00' >> "$out"
  printf '\x02\x00\x10\x00' >> "$out"
  printf 'data' >> "$out"
  printf '\x00\x08\x00\x00' >> "$out"
  dd if=/dev/urandom bs=2048 count=1 2>/dev/null >> "$out"
}

# ─── Test Summary ───────────────────────────────────────────────────────────

create_test_pcap() {
  local out="$1"
  if command -v text2pcap >/dev/null 2>&1; then
    local payload
    payload=$(mktemp)
    printf 'GET / HTTP/1.1\r\nHost: example.com\r\npassword=secret123\r\n\r\n' > "$payload"
    text2pcap -q -F pcap -T 52341,80 "$payload" "$out" >/dev/null 2>&1
    rm -f "$payload"
    return 0
  fi
  printf '\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00' > "$out"
  printf '\xff\xff\x00\x00\x01\x00\x00\x00' >> "$out"
  printf '\x00\x00\x00\x00\x00\x00\x00\x00\x2a\x00\x00\x00\x2a\x00\x00\x00' >> "$out"
  printf '\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00\x45\x00' >> "$out"
  printf '\x00\x1c\x00\x01\x00\x00\x40\x06\x00\x00\xc0\xa8\x01\x01\xc0\xa8' >> "$out"
  printf '\x01\x02\xcc\x65\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00\x50\x02' >> "$out"
  printf '\x20\x00\x00\x00\x00\x00' >> "$out"
}

create_test_ext4() {
  local out="$1"
  local rootdir
  rootdir=$(mktemp -d)
  mkdir -p "$rootdir/etc"
  printf 'root:x:0:0:root:/root:/bin/bash\n' > "$rootdir/etc/passwd"
  truncate -s 16M "$out"
  if command -v mke2fs >/dev/null 2>&1; then
    mke2fs -q -F -d "$rootdir" -t ext4 "$out" >/dev/null 2>&1
    rc=$?
  else
    rc=1
  fi
  rm -rf "$rootdir"
  return "$rc"
}

create_test_ntfs() {
  local out="$1"
  truncate -s 12M "$out"
  if command -v mkntfs >/dev/null 2>&1; then
    mkntfs -F -q -L TESTVOL "$out" >/dev/null 2>&1
  fi
}

create_test_mp4() {
  local out="$1"
  if command -v ffmpeg >/dev/null 2>&1; then
    ffmpeg -hide_banner -loglevel error -f lavfi \
      -i 'testsrc=duration=1:size=160x120:rate=5' \
      -c:v libx264 -preset veryfast -pix_fmt yuv420p -y "$out" >/dev/null 2>&1
  fi
}

create_test_zip() {
  local out="$1" entry="$2" content="$3"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$out" "$entry" "$content" <<'PY'
import sys, zipfile
out, entry, content = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED) as z:
    z.writestr(entry, content)
PY
  fi
}

create_test_sqlite() {
  local out="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$out" <<'PY'
import sqlite3, sys
out = sys.argv[1]
conn = sqlite3.connect(out)
c = conn.cursor()
c.execute('CREATE TABLE users (id INTEGER, username TEXT, passwd_hash TEXT)')
c.execute('CREATE TABLE api_tokens (account TEXT, token TEXT)')
c.execute('CREATE TABLE visits (id INTEGER, url TEXT)')
conn.commit()
conn.close()
PY
  fi
}

create_test_docx() {
  local out="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$out" <<'PY'
import sys, zipfile
out = sys.argv[1]
parts = {
  '[Content_Types].xml':
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '</Types>',
  '_rels/.rels':
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    '</Relationships>',
  'word/document.xml':
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    '<w:body><w:p><w:r><w:t>secret key = sk-abc123def456</w:t></w:r></w:p></w:body></w:document>',
}
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for name, data in parts.items():
        z.writestr(name, data)
PY
  fi
}

# ─── Test Summary ───────────────────────────────────────────────────────────

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

test_suite_start() {
  local suite_name="$1"
  PASS_COUNT=0
  FAIL_COUNT=0
  SKIP_COUNT=0
  printf '\n%s=== %s ===%s\n' "$T_YELLOW" "$suite_name" "$T_RESET"
}

test_suite_end() {
  local total=$((PASS_COUNT + FAIL_COUNT + SKIP_COUNT))
  printf '\n  Results: %s%d passed%s, %s%d failed%s, %d skipped (total: %d)\n' \
    "$T_GREEN" "$PASS_COUNT" "$T_RESET" \
    "$T_RED" "$FAIL_COUNT" "$T_RESET" \
    "$SKIP_COUNT" "$total"
  (( FAIL_COUNT > 0 )) && return 1
  return 0
}
