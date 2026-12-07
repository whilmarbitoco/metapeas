#!/usr/bin/env bash
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/tests/helpers.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

test_suite_start "MetaPEAS Smoke Tests"

# ─── Test 1: Basic PNG identification ───────────────────────────────────────
create_test_png "$TMP/test.png"
output=$("$ROOT/metapeas" --no-color "$TMP/test.png" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "PNG runs without error"
assert_contains "$output" "image" "PNG identified as image type"

# ─── Test 2: Basic text file (unknown type) ────────────────────────────────
printf 'hello\nflag{smoke_test}\n' > "$TMP/test.txt"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.txt" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Text file runs without error"

# ─── Test 3: JSON output mode ──────────────────────────────────────────────
output=$("$ROOT/metapeas" --no-color --json --output "$TMP/json_out" "$TMP/test.png" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "JSON mode runs without error"
assert_file_exists "$TMP/json_out/report.json" "JSON report file created"
assert_json_valid "$TMP/json_out/report.json" "JSON report is valid"

# ─── Test 4: Banner is printed ─────────────────────────────────────────────
output=$("$ROOT/metapeas" --no-color "$TMP/test.png" 2>&1)
assert_contains "$output" "MetaPEAS" "Banner contains MetaPEAS"
assert_contains "$output" "Whilmar Bitoco" "Banner contains developer name"

# ─── Test 5: Version flag ──────────────────────────────────────────────────
output=$("$ROOT/metapeas" --version 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "--version runs without error"
assert_contains "$output" "0.3.0" "Version reports 0.3.0"

# ─── Test 6: Help flag ─────────────────────────────────────────────────────
output=$("$ROOT/metapeas" --help 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "--help runs without error"
assert_contains "$output" "Usage" "Help output contains Usage"

# ─── Test 7: JPEG identification ───────────────────────────────────────────
create_test_jpeg "$TMP/test.jpg"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.jpg" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "JPEG runs without error"

# ─── Test 8: PDF identification ────────────────────────────────────────────
create_test_pdf "$TMP/test.pdf"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.pdf" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "PDF runs without error"

# ─── Test 9: ELF identification ────────────────────────────────────────────
create_test_elf "$TMP/test.elf"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.elf" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "ELF runs without error"

# ─── Test 10: ZIP identification ───────────────────────────────────────────
create_test_zip "$TMP/test.zip" "secret_data"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.zip" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "ZIP runs without error"

# ─── Test 11: WAV identification ───────────────────────────────────────────
create_test_wav "$TMP/test.wav"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.wav" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "WAV runs without error"

# ─── Test 12: --no-color works ─────────────────────────────────────────────
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.png" 2>&1)
assert_not_contains "$output" $'\033[31m' "No ANSI color codes with --no-color"

# ─── Test 13: Multiple targets ─────────────────────────────────────────────
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/test.png" "$TMP/test.pdf" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Multiple targets runs without error"

# ─── Test 14: Directory scan ────────────────────────────────────────────────
mkdir -p "$TMP/evidence"
cp "$TMP/test.png" "$TMP/evidence/"
cp "$TMP/test.pdf" "$TMP/evidence/"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/evidence/" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Directory scan runs without error"

# ─── Test 15: Nonexistent target ───────────────────────────────────────────
set +e
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/nonexistent.dd" 2>&1)
exit_code=$?
set -e
assert_exit_code 1 $exit_code "Nonexistent target exits with error"

# ─── Test 16: Deep multi-type directory scan ────────────────────────────────
mkdir -p "$TMP/alltypes"
create_test_pcap "$TMP/alltypes/cluster.pcap"
create_test_ext4 "$TMP/alltypes/fs-ext4.dd"
create_test_ntfs "$TMP/alltypes/fs-ntfs.dd"
create_test_mp4 "$TMP/alltypes/video.mp4"
create_test_docx "$TMP/alltypes/sample.docx"
create_test_sqlite "$TMP/alltypes/stats.db"
output=$("$ROOT/metapeas" --deep --no-color "$TMP/alltypes" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Deep directory scan runs without error"
assert_contains "$output" "pcap" "PCAP identified as pcap type"
assert_contains "$output" "ext4" "Ext4 image identified"
assert_contains "$output" "NTFS" "NTFS volume identified"
assert_contains "$output" "video" "MP4 identified as video type"
assert_contains "$output" "document" "DOCX identified as document type"
assert_contains "$output" "database" "SQLite DB identified as database type"

# ─── Test 17: Juicy string/flag/credential pattern scan ─────────────────────
mkdir -p "$TMP/juicy"
printf 'picoCTF{juice_pico_test}\nflag{pico}\nH4G{juice_hag_test}\n' > "$TMP/juicy/flag.txt"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n' > "$TMP/juicy/id_rsa"
printf 'AWS_ACCESS_KEY_ID=AKIAJUICETESTINGKEYA\npassword=hunter2secret\n' > "$TMP/juicy/creds.txt"
create_test_zip "$TMP/juicy/secrets.zip" "notes.txt" "$(printf 'user:pass\nflag{nested_recursive_flag}')"
output=$("$ROOT/metapeas" --no-color "$TMP/juicy" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Juicy scan directory runs without error"
assert_contains "$output" "Juicy strings: CTF flag" "CTF flag pattern (picoCTF/H4G) detected in strings"
assert_contains "$output" "Flag artifact filename" "flag.txt filename flagged"
assert_contains "$output" "SSH/PGP private key" "SSH private key material detected"
assert_contains "$output" "SSH identity artifact" "id_rsa filename flagged"
assert_contains "$output" "flag{nested_recursive_flag}" "Recursive flag detected inside zip"
assert_contains "$output" "Cloud/API key" "AWS AKIA key detected"

# ─── Test 18: --no-juice disables pattern scan ──────────────────────────────
output=$("$ROOT/metapeas" --no-color --no-juice "$TMP/juicy" 2>&1)
assert_not_contains "$output" "Juicy strings: CTF flag" "--no-juice disables CTF flag scan"
assert_not_contains "$output" "JUICY STRINGS FOUND" "--no-juice suppresses recap section"

# ─── Test 19: Sneak-peek evidence (Matched:/Context: + grep-style highlight + recap) ──
mkdir -p "$TMP/juicyh"
printf 'export PASSWORD=hunter2secret APP=tool picoCTF{sneak_peek_flag}\n' > "$TMP/juicyh/ctx.txt"
output=$(FORCE_COLOR=1 "$ROOT/metapeas" "$TMP/juicyh" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Sneak-peek run without error"
assert_contains "$output" "Matched: " "Evidence shows Matched: token"
assert_contains "$output" "Context: 1:export " "Evidence shows Context: line (grep-style peek)"
assert_contains "$output" $'\033[31m' "HIGH-signal token (flag) highlighted red"
assert_contains "$output" $'\033[33m' "lower-signal token (password) highlighted yellow"
assert_contains "$output" "JUICY STRINGS FOUND" "Recap section rendered"
assert_contains "$output" "picoCTF{sneak_peek_flag}" "Recap contains surfaced flag"

# ─── Test 20: Sneak-peek is color-clean under --no-color ────────────────────
output=$("$ROOT/metapeas" --no-color "$TMP/juicyh" 2>&1)
assert_not_contains "$output" $'\033[' "No ANSI color codes anywhere with --no-color"
assert_contains "$output" "Context: 1:export PASSWORD=hunter2secret APP=tool picoCTF{sneak_peek_flag}" "Context peek still visible without colors"

# ─── Test 21: Base64-encoded flag detection (EXIF License case) ─────────────
mkdir -p "$TMP/b64"
printf "License                         : cGljb0NURnt0aGVfbTN0YWRhdGFfMXNfbW9kaWZpZWR9\n" > "$TMP/b64/license.txt"
output=$("$ROOT/metapeas" --no-color "$TMP/b64" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Base64 flag run without error"
assert_contains "$output" "Base64-encoded CTF flag" "Base64-encoded flag detected"
assert_contains "$output" "picoCTF{the_m3tadata_1s_modified}" "Decoded flag value surfaced"
assert_contains "$output" "Encoded: cGljb0NURnt0aGVfbTN0YWRhdGFfMXNfbW9kaWZpZWR9" "Encoded token shown as evidence"
assert_contains "$output" "→ $TMP/b64/license.txt
     → picoCTF{the_m3tadata_1s_modified}" "Recap shows path first, then arrow + content"

# ─── Test 52: MAC timeline + timestomping on planted ext4 image ─────────────
if command -v mke2fs >/dev/null 2>&1 && command -v debugfs >/dev/null 2>&1; then
  mkdir -p "$TMP/mac/root" "$TMP/mac/cleanroot"
  printf 'planted_flag_content\n' > "$TMP/mac/root/flag.txt"
  printf 'root:x:0:0:root:/root:/bin/bash\n' > "$TMP/mac/root/passwd"
  truncate -s 16M "$TMP/mac/fs.dd"
  mke2fs -q -F -d "$TMP/mac/root" -t ext4 "$TMP/mac/fs.dd" >/dev/null 2>&1
  debugfs -w -R 'set_inode_field /flag.txt ctime 1600000000' "$TMP/mac/fs.dd" >/dev/null 2>&1

  # Clean control image (no timestomp planted)
  printf 'other\n' > "$TMP/mac/cleanroot/other.txt"
  truncate -s 16M "$TMP/mac/clean.dd"
  mke2fs -q -F -d "$TMP/mac/cleanroot" -t ext4 "$TMP/mac/clean.dd" >/dev/null 2>&1
  clean_out=$("$ROOT/metapeas" --no-color --quiet "$TMP/mac/clean.dd" 2>&1)
  assert_not_contains "$clean_out" "Timestomped modification time" "Clean ext4 does not trigger timestomping"

  output=$("$ROOT/metapeas" --no-color --output "$TMP/mac/out" "$TMP/mac/fs.dd" 2>&1)
  exit_code=$?
  assert_exit_code 0 $exit_code "Timestomped ext4 runs without error"
  assert_contains "$output" "MAC timeline" "MAC timeline section rendered"
  assert_contains "$output" "Timestamp anomaly analysis" "Timestamp anomaly section rendered"
  assert_contains "$output" "Timestomped modification time" "mtime > ctime timestomp detected (HIGH)"
  assert_contains "$output" "Full MACTIME timeline" "mactime dump path reported"
  assert_file_exists "$TMP/mac/out/extracted/mactime.txt" "Full mactime timeline file persisted"

  out2=$("$ROOT/metapeas" --no-color --quiet --mactime "$TMP/mac/fs.dd" 2>&1)
  assert_exit_code 0 $? "--mactime flag accepted for disk images"
else
  printf '  %sSKIP%s  mke2fs/debugfs not available (mac test)\n' "$T_YELLOW" "$T_RESET"
  SKIP_COUNT=$((SKIP_COUNT + 1))
fi

# ─── Test 53: HTTP POST credential extraction ───────────────────────────────
mkdir -p "$TMP/pcap"
create_test_pcap_http_post "$TMP/pcap/http_post.pcap"
output=$("$ROOT/metapeas" --no-color "$TMP/pcap/http_post.pcap" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "HTTP POST pcap runs without error"
assert_contains "$output" "HTTP requests" "HTTP transaction identified"
assert_contains "$output" "Credentials submitted in POST body" "POST body credentials flagged"
assert_contains "$output" "flag{hunter2_post}" "Plaintext flag in POST body surfaced"

# ─── Test 54: DNS label + TXT exfiltration decode ───────────────────────────
create_test_pcap_dns_exfil "$TMP/pcap/dns_exfil.pcap"
output=$("$ROOT/metapeas" --no-color "$TMP/pcap/dns_exfil.pcap" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "DNS exfil pcap runs without error"
assert_contains "$output" "DNS query label decodes to sensitive material" "DNS label exfiltration flagged"
assert_contains "$output" "Decode chain: b64" "DNS label decode chain reported"
assert_contains "$output" "DNS TXT record decodes to sensitive material" "DNS TXT exfiltration flagged"
assert_contains "$output" "Encoded CTF flag revealed by decode" "Juicy decode pass fires on DNS label"
assert_contains "$output" "flag{label_exfilx}" "DNS label plaintext surfaced"
assert_contains "$output" "flag{txt_exfil}" "DNS TXT plaintext surfaced"

# ─── Test 55: SMTP AUTH LOGIN cleartext credentials ─────────────────────────
create_test_pcap_smtp_auth "$TMP/pcap/smtp.pcap"
output=$("$ROOT/metapeas" --no-color "$TMP/pcap/smtp.pcap" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "SMTP pcap runs without error"
assert_contains "$output" "SMTP AUTH LOGIN credentials in cleartext" "SMTP AUTH LOGIN credentials flagged"
assert_contains "$output" "alice" "SMTP username recovered"
assert_contains "$output" "hunter2smtp" "SMTP password recovered"

# ─── Test 56: SYN scan via burst_top population gating ──────────────────────
create_test_pcap_synscan "$TMP/pcap/synscan.pcap"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/pcap/synscan.pcap" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "SYN scan pcap runs without error"
assert_contains "$output" "SYN scan reconnaissance" "SYN scanner flagged by burst_top"
assert_contains "$output" "10.0.0.5" "Scanning source identified"

# ─── Test 57: Periodic beacon via periodic reducer ──────────────────────────
create_test_pcap_beacon "$TMP/pcap/beacon.pcap"
output=$("$ROOT/metapeas" --no-color --quiet "$TMP/pcap/beacon.pcap" 2>&1)
exit_code=$?
assert_exit_code 0 $exit_code "Beacon pcap runs without error"
assert_contains "$output" "Periodic network beaconing detected" "Beaconing flagged by periodic reducer"

test_suite_end
