#!/usr/bin/env bash
# MetaPEAS — stdlib Python pcap fallback parser tests.
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Python PCAP Fallback Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

skip_if_no_tool python3 "python pcap fallback tests" || {
  test_suite_end
  exit 0
}

PCAP="$TMP/p4.pcap"
SLL2_PCAP="$TMP/sll2.pcap"
python3 - "$PCAP" "$SLL2_PCAP" <<'PY'
import base64
import struct
import sys

out = sys.argv[1]
sll2_out = sys.argv[2]

label = base64.b64encode(b"RAIJIN{dns_ok_1}").decode("ascii").rstrip("=")
assert "+" not in label and "/" not in label
qname = label + ".example.com"

def ipv4(src, dst, proto, payload):
    src_b = bytes(int(part) for part in src.split("."))
    dst_b = bytes(int(part) for part in dst.split("."))
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, 0x1234, 0, 64, proto, 0, src_b, dst_b,
    )
    return header + payload

def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

def tcp(sport, dport, payload):
    return struct.pack(
        "!HHIIBBHHH", sport, dport, 1000, 1000, 0x50, 0x18, 65535, 0, 0
    ) + payload

def ethernet(ip_packet):
    return b"\x46\x77\x88\x99\xaa\xbb" + b"\x02\x11\x22\x33\x44\x55" \
        + b"\x08\x00" + ip_packet

def sll2(ip_packet):
    # Linux cooked v2: 20-byte header, protocol BE uint16 at offset 0.
    return struct.pack("!H", 0x0800) + b"\x00\x00" + struct.pack("!I", 0) \
        + struct.pack("!H", 1) + b"\x00\x00" + b"\x00" * 8 + ip_packet

def dns_question(name):
    msg = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        encoded = part.encode("ascii")
        msg += bytes([len(encoded)]) + encoded
    msg += b"\x00"
    msg += struct.pack("!HH", 1, 1)
    return msg

def pcap_record(packet, ts):
    return struct.pack("<IIII", ts, 0, len(packet), len(packet)) + packet

def build_pcap(packets, linktype=1):
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for index, packet in enumerate(packets):
        data += pcap_record(packet, 1700000000 + index)
    return data

dns_packet = ethernet(
    ipv4("10.0.0.5", "8.8.8.8", 17, udp(5353, 53, dns_question(qname)))
)

body = "user=alice&password=hunter2&x=RAIJIN{http_ok_1}".encode("ascii")
request = (
    "POST /login HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Length: %d\r\n"
    "\r\n" % len(body)
).encode("ascii") + body
http_packet = ethernet(
    ipv4("10.0.0.5", "10.0.0.9", 6, tcp(5000, 80, request))
)

sll2_dns_packet = sll2(
    ipv4("10.0.0.5", "8.8.8.8", 17, udp(5353, 53, dns_question(qname)))
)

with open(out, "wb") as handle:
    handle.write(build_pcap([dns_packet, http_packet]))
with open(sll2_out, "wb") as handle:
    handle.write(build_pcap([sll2_dns_packet], linktype=276))
PY

assert_file_exists "$PCAP" "generated fixture pcap"
assert_file_not_empty "$PCAP" "fixture pcap is non-empty"
assert_file_exists "$SLL2_PCAP" "generated SLL2 fixture pcap"
assert_file_not_empty "$SLL2_PCAP" "SLL2 fixture pcap is non-empty"

# ─── Direct module JSONL contract ───────────────────────────────────────────
module_out=$(python3 "$ROOT_DIR/metapeas_core/pcapscan.py" "$PCAP")
rc=$?
assert_exit_code 0 "$rc" "pcapscan.py exits 0 on a readable pcap"

printf '%s\n' "$module_out" > "$TMP/pcap.jsonl"

check=$(python3 - "$TMP/pcap.jsonl" <<'PY' 2>/dev/null || echo bad
import json
import sys

exfil = False
summary = False
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        if record.get("summary"):
            summary = True
        if (
            record.get("kind") == "dns_exfil_flag"
            and "RAIJIN{dns_ok_1}" in record.get("value", "")
        ):
            exfil = True
print("ok" if exfil and summary else "bad")
PY
)
assert_contains "$check" "ok" \
  "pcapscan.py emits a dns_exfil_flag record and summary"

assert_contains "$module_out" "RAIJIN{dns_ok_1}" \
  "module JSONL recovers the DNS flag"
assert_contains "$module_out" "RAIJIN{http_ok_1}" \
  "module JSONL finds the HTTP payload flag"

# ─── Linux cooked capture v2 (linktype 276) support ─────────────────────────
sll2_out=$(python3 "$ROOT_DIR/metapeas_core/pcapscan.py" "$SLL2_PCAP")
rc=$?
assert_exit_code 0 "$rc" "pcapscan.py exits 0 on an SLL2 pcap"
assert_contains "$sll2_out" "RAIJIN{dns_ok_1}" \
  "module JSONL recovers the DNS flag from an SLL2 packet"

# ─── CLI (fallback when tshark is absent; token-based otherwise) ────────────
out=$(cd "$ROOT_DIR" && "$ROOT_DIR/metapeas" --no-color \
  --config "$ROOT_DIR/metapeas.conf" "$PCAP" 2>&1)

assert_contains "$out" "RAIJIN{dns_ok_1}" \
  "CLI surfaces the DNS exfiltration flag"
assert_contains "$out" "RAIJIN{http_ok_1}" \
  "CLI surfaces the HTTP payload flag"
assert_contains "$out" "alice" \
  "CLI surfaces the POST credential username"

out=$(cd "$ROOT_DIR" && "$ROOT_DIR/metapeas" --no-color \
  --config "$ROOT_DIR/metapeas.conf" "$SLL2_PCAP" 2>&1)
assert_contains "$out" "RAIJIN{dns_ok_1}" \
  "CLI surfaces the DNS exfiltration flag from an SLL2 packet"

test_suite_end
