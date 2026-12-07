#!/usr/bin/env python3
"""Stdlib-only classic pcap analysis fallback for MetaPEAS.

Parses classic libpcap files (Ethernet, raw-IP, and Linux cooked v1/v2 link
types), extracts DNS questions, decodes candidate DNS-label exfiltration, parses cleartext HTTP
requests/credentials, and scans TCP/UDP payloads for brace-flags. Emits one
JSONL record per hit plus a final summary record.

Usage:
    python3 metapeas_core/pcapscan.py <file.pcap>

Exit status is 0 for any readable pcap (including unsupported formats) and
non-zero only when the input file cannot be read.
"""

import base64
import binascii
import json
import re
import struct
import sys

MAX_DNS_QUERIES = 50
MAX_DNS_EXFIL = 50
MAX_HTTP_REQUESTS = 50
MAX_HTTP_CREDS = 20
MAX_FLAGS = 50
MAX_PACKET_BYTES = 64 * 1024 * 1024
MAX_VALUE_LEN = 500

FLAG_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9_]{2,20})\{[^}]+\}")

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": ">",  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": "<",  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": ">",  # big-endian, nanoseconds
}

HTTP_METHODS = (
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"HEAD",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
)


def _text(data):
    """Decode bytes as text without ever raising."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", "replace")


def _clean(value):
    text = str(value)
    if len(text) > MAX_VALUE_LEN:
        text = text[:MAX_VALUE_LEN]
    return text


def _base64_decode(token):
    token = token.strip().strip("=")
    if not token:
        return None
    token = token.replace("-", "+").replace("_", "/")
    if len(token) % 4 == 1:
        return None
    token += "=" * ((4 - len(token) % 4) % 4)
    try:
        return base64.b64decode(token, validate=False)
    except (binascii.Error, ValueError):
        return None


def _hex_decode(token):
    if not token or len(token) % 2:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]+", token):
        return None
    try:
        return bytes.fromhex(token)
    except ValueError:
        return None


def _dns_names(qname):
    labels = [label for label in qname.split(".") if label]
    candidates = []
    if labels:
        candidates.append("".join(labels))
        if len(labels) > 1:
            candidates.append("".join(labels[:-1]))
        candidates.extend(labels)
    seen = set()
    ordered = []
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def _decode_flags(candidate):
    """Return brace-flags found by b64/hex decoding a DNS label candidate."""
    found = []
    for decoder in (_base64_decode, _hex_decode):
        data = decoder(candidate)
        if not data:
            continue
        text = _text(data)
        for match in FLAG_RE.finditer(text):
            value = match.group(0)
            if value not in found:
                found.append(value)
    return found


def _parse_dns_question(data, tcp=False):
    """Return (qname, qtype) for the first DNS question, or None."""
    if tcp:
        if len(data) < 2:
            return None
        msg_len = struct.unpack("!H", data[:2])[0]
        data = data[2 : 2 + msg_len]
    if len(data) < 12:
        return None
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        return None

    offset = 12
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 == 0xC0:
            # Compression pointer: cannot safely resolve within the first
            # question; stop with whatever labels we already have.
            return None
        if length > 63 or offset + length > len(data):
            return None
        try:
            labels.append(data[offset : offset + length].decode("latin-1"))
        except Exception:
            return None
        offset += length
    else:
        return None

    if offset + 2 > len(data):
        return None
    qtype = struct.unpack("!H", data[offset : offset + 2])[0]
    qname = ".".join(labels)
    if not qname:
        return None
    return qname, qtype


def _parse_ipv4(data):
    """Return (proto, src, dst, l4_offset, end) for IPv4, or None."""
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or ihl > len(data):
        return None
    total_len = struct.unpack("!H", data[2:4])[0]
    if total_len < ihl:
        return None
    end = min(len(data), total_len) if total_len else len(data)
    proto = data[9]
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])
    return proto, src, dst, ihl, end


def _parse_ipv6(data):
    """Return (proto, src, dst, payload_offset, end) for IPv6 or None."""
    if len(data) < 40 or (data[0] >> 4) != 6:
        return None
    payload_len = struct.unpack("!H", data[4:6])[0]
    next_header = data[6]
    end = min(len(data), 40 + payload_len) if payload_len else len(data)
    src = binascii.hexlify(data[8:24]).decode("ascii")
    dst = binascii.hexlify(data[24:40]).decode("ascii")
    src = ":".join(src[i : i + 4] for i in range(0, 32, 4))
    dst = ":".join(dst[i : i + 4] for i in range(0, 32, 4))

    offset = 40
    hops = 0
    while next_header in (0, 43, 60) and offset + 2 <= end and hops < 8:
        ext_len = (data[offset + 1] + 1) * 8
        next_header = data[offset]
        offset += ext_len
        hops += 1
    if next_header == 44:  # fragment header is fixed 8 bytes
        if offset + 8 <= end:
            next_header = data[offset]
            offset += 8
    if offset > end:
        return None
    return next_header, src, dst, offset, end


def _parse_l4(proto, data, offset, end):
    """Return (sport, dport, payload) for TCP/UDP or None."""
    if proto == 6:
        if offset + 20 > end:
            return None
        sport, dport = struct.unpack("!HH", data[offset : offset + 4])
        data_offset = (data[offset + 12] >> 4) * 4
        if data_offset < 20 or offset + data_offset > end:
            return None
        return sport, dport, data[offset + data_offset : end]
    if proto == 17:
        if offset + 8 > end:
            return None
        sport, dport, udp_len = struct.unpack("!HHH", data[offset : offset + 6])
        udp_end = min(end, offset + udp_len) if udp_len >= 8 else end
        return sport, dport, data[offset + 8 : udp_end]
    return None


def _looks_like_http(payload):
    if not payload:
        return False
    if b"HTTP/" in payload:
        return True
    for method in HTTP_METHODS:
        if payload.startswith(method + b" "):
            return True
    return False


def _parse_http(payload):
    """Return (method, path, body) for an HTTP request payload, or None."""
    head_end = payload.find(b"\r\n\r\n")
    if head_end < 0:
        head_end = payload.find(b"\n\n")
        if head_end < 0:
            header = payload
            body = b""
        else:
            header = payload[:head_end]
            body = payload[head_end + 2 :]
    else:
        header = payload[:head_end]
        body = payload[head_end + 4 :]

    lines = header.replace(b"\r\n", b"\n").split(b"\n")
    if not lines:
        return None
    request_line = lines[0].strip()
    parts = request_line.split()
    if len(parts) < 2:
        return None
    method = parts[0]
    if method not in HTTP_METHODS:
        return None
    path = parts[1].decode("latin-1", "replace")
    return method.decode("ascii", "replace"), path, body


def _credential_value(body):
    text = _text(body)
    pairs = {}
    for match in re.finditer(
        r"(?i)\b(user|username|pass|password)=([^&\s]+)", text
    ):
        key = match.group(1).lower()
        value = match.group(2)
        if key in ("user", "username") and "user" not in pairs:
            pairs["user"] = value
        elif key in ("pass", "password") and "pass" not in pairs:
            pairs["pass"] = value
    if not pairs:
        return None
    parts = []
    if "user" in pairs:
        parts.append("user=" + pairs["user"])
    if "pass" in pairs:
        parts.append("pass=" + pairs["pass"])
    return " ".join(parts)


class Scanner:
    def __init__(self):
        self.records = []
        self.packets = 0
        self.dns_count = 0
        self.http_count = 0
        self.dns_queries = 0
        self.dns_exfil = 0
        self.http_requests = 0
        self.http_creds = 0
        self.flags = 0
        self.seen_queries = set()
        self.seen_flags = set()
        self.seen_creds = set()

    def _base_record(self, kind, value, src, dst, sport, dport):
        return {
            "kind": kind,
            "value": _clean(value),
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
        }

    def _add_flag(self, value, src, dst, sport, dport):
        if self.flags >= MAX_FLAGS or value in self.seen_flags:
            return
        self.seen_flags.add(value)
        self.flags += 1
        self.records.append(
            self._base_record("flag_in_payload", value, src, dst, sport, dport)
        )

    def _scan_flags(self, text, src, dst, sport, dport):
        for match in FLAG_RE.finditer(text):
            self._add_flag(match.group(0), src, dst, sport, dport)

    def _handle_dns(self, payload, src, dst, sport, dport, tcp=False):
        parsed = _parse_dns_question(payload, tcp=tcp)
        if parsed is None:
            return
        qname, _qtype = parsed
        self.dns_count += 1

        if self.dns_queries < MAX_DNS_QUERIES and qname not in self.seen_queries:
            self.seen_queries.add(qname)
            self.dns_queries += 1
            self.records.append(
                self._base_record("dns_query", qname, src, dst, sport, dport)
            )

        if self.dns_exfil >= MAX_DNS_EXFIL:
            return
        emitted = set()
        for candidate in _dns_names(qname):
            for value in _decode_flags(candidate):
                if value in emitted or value in self.seen_flags:
                    continue
                emitted.add(value)
                self.seen_flags.add(value)
                self.dns_exfil += 1
                record = self._base_record(
                    "dns_exfil_flag", value, src, dst, sport, dport
                )
                record["detail"] = _clean(qname)
                self.records.append(record)
                if self.dns_exfil >= MAX_DNS_EXFIL:
                    return

    def _handle_http(self, payload, src, dst, sport, dport):
        if not _looks_like_http(payload):
            return
        parsed = _parse_http(payload)
        if parsed is None:
            return
        method, path, body = parsed
        self.http_count += 1

        if self.http_requests < MAX_HTTP_REQUESTS:
            self.http_requests += 1
            self.records.append(
                self._base_record(
                    "http_request",
                    "%s %s" % (method, path),
                    src,
                    dst,
                    sport,
                    dport,
                )
            )

        if self.http_creds < MAX_HTTP_CREDS:
            value = _credential_value(body)
            if value and value not in self.seen_creds:
                self.seen_creds.add(value)
                self.http_creds += 1
                self.records.append(
                    self._base_record(
                        "http_post_creds", value, src, dst, sport, dport
                    )
                )

    def process_packet(self, linktype, data):
        self.packets += 1
        if linktype == 1:  # Ethernet
            if len(data) < 14:
                return
            ethertype = struct.unpack("!H", data[12:14])[0]
            offset = 14
            if ethertype == 0x8100:  # 802.1Q VLAN
                if len(data) < 18:
                    return
                ethertype = struct.unpack("!H", data[16:18])[0]
                offset = 18
            if ethertype == 0x0800:
                ip_bytes = data[offset:]
                ip = _parse_ipv4(ip_bytes)
            elif ethertype == 0x86DD:
                ip_bytes = data[offset:]
                ip = _parse_ipv6(ip_bytes)
            else:
                return
        elif linktype == 101:  # Raw IP
            if not data:
                return
            ip_bytes = data
            version = data[0] >> 4
            if version == 4:
                ip = _parse_ipv4(ip_bytes)
            elif version == 6:
                ip = _parse_ipv6(ip_bytes)
            else:
                return
        elif linktype == 113:  # Linux cooked capture v1 (SLL)
            if len(data) < 16:
                return
            ethertype = struct.unpack("!H", data[14:16])[0]
            if ethertype == 0x0800:
                ip_bytes = data[16:]
                ip = _parse_ipv4(ip_bytes)
            elif ethertype == 0x86DD:
                ip_bytes = data[16:]
                ip = _parse_ipv6(ip_bytes)
            else:
                return
        elif linktype == 276:  # Linux cooked capture v2 (SLL2)
            if len(data) < 20:
                return
            ethertype = struct.unpack("!H", data[0:2])[0]
            if ethertype == 0x0800:
                ip_bytes = data[20:]
                ip = _parse_ipv4(ip_bytes)
            elif ethertype == 0x86DD:
                ip_bytes = data[20:]
                ip = _parse_ipv6(ip_bytes)
            else:
                return
        else:
            return

        if ip is None:
            return
        proto, src, dst, l4_offset, end = ip

        l4 = _parse_l4(proto, ip_bytes, l4_offset, end)
        if l4 is None:
            return
        sport, dport, payload = l4
        if not payload:
            return

        if proto == 6 and (sport == 53 or dport == 53):
            self._handle_dns(payload, src, dst, sport, dport, tcp=True)
        elif proto == 17 and (sport == 53 or dport == 53):
            self._handle_dns(payload, src, dst, sport, dport, tcp=False)

        if proto == 6:
            self._handle_http(payload, src, dst, sport, dport)

        self._scan_flags(_text(payload), src, dst, sport, dport)

    def summary(self):
        return {
            "summary": True,
            "packets": self.packets,
            "dns": self.dns_count,
            "http": self.http_count,
            "hits": len(self.records),
        }


def scan_file(path):
    scanner = Scanner()
    with open(path, "rb") as handle:
        header = handle.read(24)
        if len(header) < 4 or header[:4] not in PCAP_MAGICS:
            return [{"summary": True, "error": "unsupported_format"}], 0
        if len(header) < 24:
            return [{"summary": True, "error": "unsupported_format"}], 0
        order = PCAP_MAGICS[header[:4]]
        linktype = struct.unpack(order + "I", header[20:24])[0] & 0xFFFF

        while True:
            packet_header = handle.read(16)
            if len(packet_header) < 16:
                break
            _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack(
                order + "IIII", packet_header
            )
            if incl_len > MAX_PACKET_BYTES:
                break
            data = handle.read(incl_len)
            if len(data) < incl_len:
                break
            try:
                scanner.process_packet(linktype, data)
            except Exception:
                # Malformed/truncated packet: skip and keep going.
                continue

    output = list(scanner.records)
    output.append(scanner.summary())
    return output, 0


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: pcapscan.py <file.pcap>\n")
        return 2

    try:
        output, status = scan_file(argv[1])
    except (OSError, IOError) as exc:
        sys.stderr.write("pcapscan.py: %s\n" % exc)
        return 1

    for record in output:
        sys.stdout.write(json.dumps(record, ensure_ascii=False) + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
