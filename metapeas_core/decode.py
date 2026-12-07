#!/usr/bin/env python3
"""Recursive decode engine for MetaPEAS (stdlib only).

Extracts base64 and hex candidate tokens from the ASCII and UTF-16LE views of
an artifact, decodes them recursively (depth <= 3), and emits one JSONL record
per high-value hit plus a final summary record.

Usage:
    python3 metapeas_core/decode.py <file>
    python3 -m metapeas_core.decode <file>

Stdout is JSONL only. Exit status is 0 for any readable input and non-zero only
when the input file cannot be read.
"""

import base64
import hashlib
import json
import re
import sys
from collections import deque

MAX_READ = 64 * 1024 * 1024
MAX_B64_TOKENS = 5000
MAX_HEX_TOKENS = 2000
MAX_TOKEN_LEN = 100000
MAX_DEPTH = 3
MAX_VALUE_LEN = 300
MAX_HEAD_LEN = 400

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")

FLAG_RE = re.compile(r"(?:flag|ctf|raijin|kidlat|pico|htb|thm)\{[^}]+\}", re.IGNORECASE)
GENERIC_FLAG_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_]{2,20}\{[^}\s]{4,200}\}")
URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)

PS_MARKERS = (
    re.compile(r"powershell", re.IGNORECASE),
    re.compile(r"Invoke-WebRequest", re.IGNORECASE),
    re.compile(r"Invoke-Expression", re.IGNORECASE),
    re.compile(r"-EncodedCommand", re.IGNORECASE),
    re.compile(r"\$config=", re.IGNORECASE),
    re.compile(r"FromBase64String", re.IGNORECASE),
    re.compile(r"DownloadString", re.IGNORECASE),
)

KEY_MATERIAL_RES = (
    re.compile(r"cache-key=([0-9a-fA-F]+)", re.IGNORECASE),
    re.compile(r"api[_-]?key\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"secret\s*[:=]\s*\S+", re.IGNORECASE),
)


def printable_ratio(text):
    """Fraction of characters that are printable ASCII or common whitespace."""
    if not text:
        return 0.0
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\t\r\n")
    return printable / len(text)


def printable_escape(text):
    """Render text with non-printable characters escaped for a single line."""
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 32 <= code <= 126:
            out.append(ch)
        elif code <= 0xFF:
            out.append("\\x%02x" % code)
        elif code <= 0xFFFF:
            out.append("\\u%04x" % code)
        else:
            out.append("\\U%08x" % code)
    return "".join(out)


def interpret_bytes(data, base_encoding):
    """Interpret decoded bytes as text layers, in spec order."""
    layers = []

    text = None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            candidate = data.decode("latin-1")
            if printable_ratio(candidate) >= 0.90:
                text = candidate
        except Exception:
            text = None
    if text is not None and text:
        layers.append((base_encoding, text))

    even = data[: len(data) - (len(data) % 2)]
    if even:
        try:
            text16 = even.decode("utf-16-le")
        except UnicodeDecodeError:
            text16 = None
        if text16 is not None and text16:
            odd = even[1::2]
            odd_nul_ratio = (
                sum(1 for byte in odd if byte == 0) / len(odd) if odd else 0.0
            )
            if odd_nul_ratio >= 0.70 or printable_ratio(text16) >= 0.85:
                enc = "base64-utf16le" if base_encoding == "base64" else base_encoding
                layers.append((enc, text16))

    return layers


def b64_decode(token):
    """Decode standard base64, tolerating missing padding."""
    stripped = token.rstrip("=")
    if not stripped or len(stripped) % 4 == 1:
        return None
    padding = "=" * ((4 - len(stripped) % 4) % 4)
    try:
        return base64.b64decode(stripped + padding, validate=False)
    except Exception:
        return None


def hex_decode(token):
    if len(token) % 2:
        return None
    try:
        return bytes.fromhex(token)
    except ValueError:
        return None


class Extractor:
    """Bounded token extractor shared across all recursion layers."""

    def __init__(self):
        self.b64_count = 0
        self.hex_count = 0
        self.total_tokens = 0

    def from_text(self, text, offset_fn=None):
        items = []

        for match in B64_RE.finditer(text):
            if self.b64_count >= MAX_B64_TOKENS:
                break
            token = match.group(0)
            if len(token) > MAX_TOKEN_LEN:
                token = token[:MAX_TOKEN_LEN]
            if len(token) < 24:
                continue
            offset = offset_fn(token, match.start()) if offset_fn else None
            self.b64_count += 1
            self.total_tokens += 1
            items.append((token, "b64", offset))

        for match in HEX_RE.finditer(text):
            if self.hex_count >= MAX_HEX_TOKENS:
                break
            token = match.group(0)
            if len(token) > MAX_TOKEN_LEN:
                token = token[:MAX_TOKEN_LEN]
            if len(token) % 2:
                continue
            offset = offset_fn(token, match.start()) if offset_fn else None
            self.hex_count += 1
            self.total_tokens += 1
            items.append((token, "hex", offset))

        return items


def find_hits(text):
    """Return (kind, value) hits found in a text layer."""
    hits = []

    seen_flags = set()
    for regex in (FLAG_RE, GENERIC_FLAG_RE):
        for match in regex.finditer(text):
            value = match.group(0)
            if value not in seen_flags:
                seen_flags.add(value)
                hits.append(("flag", value))

    for match in URL_RE.finditer(text):
        value = match.group(0)
        if value:
            hits.append(("url", value))

    for regex in PS_MARKERS:
        for match in regex.finditer(text):
            hits.append(("ps_marker", match.group(0)))

    for regex in KEY_MATERIAL_RES:
        for match in regex.finditer(text):
            hits.append(("key_material", match.group(0)))

    return hits


def decode_file(path):
    """Decode an artifact and return the list of JSONL records."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_READ + 1)
    truncated = len(raw) > MAX_READ
    if truncated:
        raw = raw[:MAX_READ]

    records = []
    seen_hits = {}
    ps_group_seen = set()
    visited = set()
    extractor = Extractor()
    queue = deque()
    decoded_layers = 0
    ps_groups = 0

    def record_hit(depth, encoding, kind, value, head, offset):
        value = value[:MAX_VALUE_LEN]
        key = (kind, value)
        if key in seen_hits:
            return
        seen_hits[key] = depth
        records.append(
            {
                "depth": depth,
                "encoding": encoding,
                "kind": kind,
                "value": value,
                "decoded_head": head,
                "source_offset": offset,
            }
        )

    def scan_layer(text, depth, encoding, offset):
        nonlocal ps_groups
        head = printable_escape(text[:MAX_HEAD_LEN])
        markers = []
        for kind, value in find_hits(text):
            if kind == "ps_marker":
                markers.append(value[:MAX_VALUE_LEN])
                continue
            record_hit(depth, encoding, kind, value, head, offset)

        if markers:
            # Collapse every ps_marker in this decoded layer into a single
            # record so one PowerShell payload is not reported once per marker.
            layer_hash = hashlib.sha256(
                text.encode("utf-8", "ignore")
            ).hexdigest()
            group_key = (depth, encoding, layer_hash)
            if group_key not in ps_group_seen:
                ps_group_seen.add(group_key)
                ps_groups += 1
                records.append(
                    {
                        "depth": depth,
                        "encoding": encoding,
                        "kind": "ps_marker",
                        "value": markers[0],
                        "markers": sorted(set(markers)),
                        "decoded_head": head,
                        "source_offset": offset,
                    }
                )

    ascii_text = raw.decode("latin-1")
    scan_layer(ascii_text, 0, "plain", None)
    for token, token_type, offset in extractor.from_text(
        ascii_text, lambda _tok, pos: pos
    ):
        queue.append((token, token_type, 1, offset))

    utf16_text = raw[: len(raw) - (len(raw) % 2)].decode("utf-16-le", errors="ignore")
    if utf16_text:
        scan_layer(utf16_text, 0, "plain", None)

        def utf16_offset(token, _pos):
            encoded = token.encode("utf-16-le")
            found = raw.find(encoded)
            return found if found >= 0 else None

        for token, token_type, offset in extractor.from_text(
            utf16_text, utf16_offset
        ):
            queue.append((token, token_type, 1, offset))

    while queue:
        token, token_type, target_depth, offset = queue.popleft()

        if token_type == "b64":
            normalized = token.rstrip("=")
        else:
            normalized = token.lower()
        digest = hashlib.sha256(
            (token_type + "|" + normalized).encode("utf-8", "ignore")
        ).hexdigest()
        if digest in visited:
            continue
        visited.add(digest)

        if token_type == "b64":
            data = b64_decode(token)
            base_encoding = "base64"
        else:
            data = hex_decode(token)
            base_encoding = "hex"
        if not data:
            continue

        for encoding, text in interpret_bytes(data, base_encoding):
            decoded_layers += 1
            scan_layer(text, target_depth, encoding, offset)
            if target_depth < MAX_DEPTH:
                for child_token, child_type, _child_offset in extractor.from_text(text):
                    queue.append(
                        (child_token, child_type, target_depth + 1, offset)
                    )

    output = []
    if truncated:
        output.append({"truncated": True, "read_bytes": len(raw)})
    output.extend(records)
    output.append(
        {
            "summary": True,
            "tokens": extractor.total_tokens,
            "decoded_layers": decoded_layers,
            "hits": len(records),
            "ps_groups": ps_groups,
        }
    )
    return output


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: decode.py <file>\n")
        return 2

    try:
        output = decode_file(argv[1])
    except (OSError, IOError) as exc:
        sys.stderr.write("decode.py: %s\n" % exc)
        return 1

    for record in output:
        sys.stdout.write(json.dumps(record, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
