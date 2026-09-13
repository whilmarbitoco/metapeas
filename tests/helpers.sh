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
  local filepath="$1" test_name="$2"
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
  if _scapy_available; then
    create_test_pcap_http_get "$out"
    return 0
  fi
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

# ─── PCAP Forensics Fixtures (scapy) ────────────────────────────────────────

_scapy_available() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import scapy.all' >/dev/null 2>&1
}

# Real HTTP GET pcap (handshake + request) — the smoke-test default fixture.
create_test_pcap_http_get() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
def h(src, dst, sp, dp, flags, load=b"", seq=1000, ack=1000):
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src=src, dst=dst)/TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack)
    return p / load if load else p
req = b"GET / HTTP/1.1\r\nHost: example.com\r\npassword=secret123\r\n\r\n"
p0 = h("192.168.1.10", "192.168.1.1", 52341, 80, "S");                    p0.time = base
p1 = h("192.168.1.1", "192.168.1.10", 80, 52341, "SA", seq=2000, ack=1001); p1.time = base + 1
p2 = h("192.168.1.10", "192.168.1.1", 52341, 80, "A", seq=1001, ack=2001);  p2.time = base + 2
p3 = h("192.168.1.10", "192.168.1.1", 52341, 80, "PA", load=req, seq=1001, ack=2001); p3.time = base + 3
pkts = [p0, p1, p2, p3]
wrpcap(out, pkts)
PY
}

# HTTP POST with credential pairs + base64-encoded flag in the body.
create_test_pcap_http_post() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys, base64
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
body = ("user=admin&pass=flag{hunter2_post}&token="
        + base64.b64encode(b"flag{post_b64}").decode())
req = ("POST /login HTTP/1.1\r\nHost: intranet.example\r\n"
       "User-Agent: Python-requests/2.31\r\n"
       "Content-Type: application/x-www-form-urlencoded\r\n"
       "Content-Length: %d\r\n\r\n%s" % (len(body), body)).encode()
def h(src, dst, sp, dp, flags, load=b"", seq=1000, ack=1000):
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src=src, dst=dst)/TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack)
    return p / load if load else p
p0 = h("192.168.1.10", "192.168.1.1", 52345, 80, "S");                   p0.time = base
p1 = h("192.168.1.1", "192.168.1.10", 80, 52345, "SA", seq=3000, ack=1001); p1.time = base + 1
p2 = h("192.168.1.10", "192.168.1.1", 52345, 80, "A", seq=1001, ack=3001);  p2.time = base + 2
p3 = h("192.168.1.10", "192.168.1.1", 52345, 80, "PA", load=req, seq=1001, ack=3001); p3.time = base + 3
wrpcap(out, [p0, p1, p2, p3])
PY
}

# DNS exfiltration: b64-encoded flag hiding in a query label + TXT answer.
create_test_pcap_dns_exfil() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys, base64
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
label = base64.b64encode(b"flag{label_exfilx}").decode()
qname = label + ".exfil.test"
q = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src="10.0.0.7", dst="8.8.8.8")/UDP(sport=12345, dport=53)/DNS(
    id=0x1234, qd=DNSQR(qname=qname, qtype="TXT"))
q.time = base
txt = base64.b64encode(b"flag{txt_exfil}").decode()
r = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src="8.8.8.8", dst="10.0.0.7")/UDP(sport=53, dport=12345)/DNS(
    id=0x1234, qr=1, qd=DNSQR(qname=qname, qtype="TXT"),
    an=DNSRR(rrname=qname, type="TXT", rdata=txt))
r.time = base + 1
wrpcap(out, [q, r])
PY
}

# SMTP AUTH LOGIN with base64 username/password payloads after a 334 exchange.
create_test_pcap_smtp_auth() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys, base64
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
client, server, sp = "192.168.1.20", "192.168.1.30", 34567
def tcp_pkt(src, dst, dp, load, flags="PA"):
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src=src, dst=dst)/TCP(sport=sp, dport=dp, flags=flags, seq=1000, ack=1000)/Raw(load=load)
    return p
pkts = []
rows = [
    (client, b"EHLO relay.local\r\n"),
    (client, b"AUTH LOGIN\r\n"),
    (server, b"334 VXNlcm5hbWU6\r\n"),
    (client, base64.b64encode(b"alice") + b"\r\n"),
    (server, b"334 UGFzc3dvcmQ6\r\n"),
    (client, base64.b64encode(b"hunter2smtp") + b"\r\n"),
]
for i, (src, load) in enumerate(rows):
    p = tcp_pkt(src, server, 25, load)
    p.time = base + i
    pkts.append(p)
wrpcap(out, pkts)
PY
}

# SYN scan reconnaissance: one attacker sweeping many dst:port targets with
# background hosts doing a few connections each (population baseline).
create_test_pcap_synscan() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
pkts = []
t = base
def syn(src, dst, dport, sp):
    global t
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src=src, dst=dst)/TCP(sport=sp, dport=dport, flags="S")
    p.time = t
    t += 0.4
    return p
# attacker: 30 probes to distinct targets/ports
for i in range(30):
    pkts.append(syn("10.0.0.5", "192.168.%d.%d" % ((i % 6) + 1, (i % 3) + 10),
                    1 + ((i * 37) % 1000), 40000 + i))
# background: 4 hosts, 2-3 connects each
for j in range(4):
    for k in range(2 + (j % 2)):
        pkts.append(syn("10.0.0.%d" % (j + 20), "192.168.0.1",
                        22 if k == 0 else 80, 3000 + j * 100 + k))
wrpcap(out, pkts)
PY
}

# Periodic beaconing: host connects to the same dst:port every 30s.
create_test_pcap_beacon() {
  local out="$1"
  python3 - "$out" <<'PY'
import sys
from scapy.all import *
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)
conf.verb = 0
out = sys.argv[1]
base = 1700000000
pkts = []
for i in range(8):
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src="10.0.0.9", dst="203.0.113.77")/TCP(sport=41000 + i, dport=4444, flags="S")
    p.time = base + i * 30
    pkts.append(p)
# background chit-chat (few connects, must not fire)
for i in range(3):
    p = Ether(dst="46:77:88:99:aa:bb", src="02:11:22:33:44:55")/IP(src="10.0.0.11", dst="10.0.0.1")/TCP(sport=50000 + i, dport=80, flags="S")
    p.time = base + i * 5
    pkts.append(p)
wrpcap(out, pkts)
PY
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
