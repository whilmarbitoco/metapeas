#!/usr/bin/env bash
# MetaPEAS — PCAP / Network Forensics Playbook
# Protocol analysis, DNS/HTTP/TLS inspection, credential extraction, payload
# decode (base64/hex/URL), file/object extraction with recursion, anomaly
# scoring (shared lib/anomaly.sh), and evidence-timestamp correlation records.

source "$ROOT/playbooks/_common.sh"

# Per-run scratch directory and protocol coverage registry (module globals)
_P_WORK=""
_COVERAGE_WORK=""

# Deferred section headers: a check claims its header with _pcap_hdr, then
# flushes it only when it actually produces content. Empty sections (checked
# but nothing worth showing) stay quiet instead of printing a bare header.
_PCAP_HDR=""
_pcap_hdr() { _PCAP_HDR="$1"; }
_pcap_flush() { [[ -n "$_PCAP_HDR" ]] && { report_check_header "$_PCAP_HDR"; _PCAP_HDR=""; }; }

# Printable-byte ratio computed over a binary FILE (avoids command-substitution
# NUL-byte truncation/warnings that piping raw payload bytes through $() causes).
_pcap_pr_file() {
  LC_ALL=C awk '{ for (i=1; i<=length($0); i++) { c=substr($0,i,1); if (c ~ /[[:print:]\t]/) np++; n++ } }
    END { if (n==0) print "1.0000"; else printf "%.4f\n", np/n }' "$1"
}

_add_proto() {
  local kind="$1" name="$2"
  [[ -n "$_COVERAGE_WORK" ]] || _COVERAGE_WORK="$_P_WORK"
  printf '%s\n' "$name" >> "$_COVERAGE_WORK/protos_${kind}.tsv" 2>/dev/null
}

_tshark_field() {
  # Returns 0 if tshark knows <field> (probe once per session)
  local field="$1"
  [[ -n "${_TSH_FIELD_SKIP:-}" ]] || _TSH_FIELD_SKIP=""
  if [[ -z "$field" ]]; then return 1; fi
  tshark -G fields 2>/dev/null | grep -qP "\t${field}(\t|$)"
}

# ─── Stdlib Python fallback (classic pcap, tshark absent) ──────────────────
# Parses classic libpcap with metapeas_core/pcapscan.py and turns its JSONL
# records into findings. pcapng/unsupported formats yield no records and are
# silently ignored (the module reports unsupported_format in its summary).
_pcap_python_fallback() {
  local f="$1" work="$2"
  cmd_exists tshark && return 0
  local core_dir=""
  core_dir=$(metapeas_core_dir 2>/dev/null || true)
  local mod="${core_dir:+$core_dir/}pcapscan.py"
  [[ -n "$core_dir" ]] || mod="$ROOT/metapeas_core/pcapscan.py"
  [[ -f "$mod" ]] || return 0
  if ! cmd_exists python3; then
    warn "python3 unavailable; Python pcap fallback skipped"
    return 0
  fi

  local jsonl="$work/pcapscan.jsonl"
  python3 "$mod" "$f" > "$jsonl" 2>/dev/null || return 0

  local tsv
  tsv=$(python3 - "$jsonl" <<'PY' 2>/dev/null
import json
import sys

wanted = {
    "dns_exfil_flag", "flag_in_payload", "http_post_creds",
    "dns_query", "http_request",
}

def clean(value):
    return str(value).replace("\t", " ").replace("\r", " ").replace("\n", " ")[:400]

try:
    handle = open(sys.argv[1], encoding="utf-8", errors="replace")
except OSError:
    sys.exit(0)

with handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("summary"):
            continue
        kind = record.get("kind")
        if kind not in wanted:
            continue
        print("\t".join([
            clean(kind), clean(record.get("value", "")),
            clean(record.get("detail", "")), clean(record.get("src", "")),
            clean(record.get("dst", "")), clean(record.get("sport", "")),
            clean(record.get("dport", "")),
        ]))
PY
)
  [[ -n "$tsv" ]] || return 0

  local total=0 dns_q=0 http_r=0 had_dns=0 had_http=0
  local kind value detail src dst sport dport peers
  while IFS=$'\t' read -r kind value detail src dst sport dport; do
    [[ -n "$kind" ]] || continue
    (( total >= 25 )) && break
    peers="${src:-?}${sport:+:$sport} -> ${dst:-?}${dport:+:$dport}"

    case "$kind" in
      dns_exfil_flag)
        had_dns=1
        finding_detailed \
          "HIGH" "$CATEGORY_DATA_EXFIL" \
          "DNS label exfiltration decodes to flag" \
          "$f" \
          "A DNS query label carried content that base64/hex-decodes to a brace-flag — the classic DNS exfiltration channel, recoverable without payload inspection." \
          "HIGH" \
          --evidence "Flag: ${value}" \
          --evidence "Query: ${detail:-?}" \
          --evidence "Flow: ${peers}" \
          --recommend "Isolate the querying host and review its DNS history" \
          --recommend "Check for further encoded labels or TXT exfiltration"
        total=$((total + 1)) ;;
      flag_in_payload)
        finding_detailed \
          "HIGH" "$CATEGORY_HIDDEN_DATA" \
          "Flag in network payload" \
          "$f" \
          "A brace-flag string was recovered from cleartext TCP/UDP payload data in the capture." \
          "HIGH" \
          --evidence "Flag: ${value}" \
          --evidence "Flow: ${peers}" \
          --recommend "Reassemble the stream and review surrounding protocol content" \
          --recommend "Correlate with the host that sent or received the payload"
        total=$((total + 1)) ;;
      http_post_creds)
        had_http=1
        finding_detailed \
          "HIGH" "$CATEGORY_CREDENTIAL" \
          "Credentials submitted in POST body" \
          "$f" \
          "An HTTP POST body carries credential-like parameters (user/password) sent in cleartext — directly recoverable by any network observer." \
          "HIGH" \
          --evidence "Credentials: ${value}" \
          --evidence "Flow: ${peers}" \
          --recommend "Extract the full POST body and confirm the parameter names" \
          --recommend "Determine whether credentials are live and rotate if so"
        total=$((total + 1)) ;;
      dns_query)
        if (( dns_q < 5 )); then
          had_dns=1
          finding_detailed \
            "INTERESTING" "$CATEGORY_NETWORK" \
            "DNS query" \
            "$f" \
            "DNS query observed in the capture (sampled; the Python fallback reports the first few)." \
            "LOW" \
            --evidence "Query: ${value}" \
            --evidence "Flow: ${peers}" \
            --recommend "Review the full DNS inventory for anomalous domains"
          dns_q=$((dns_q + 1))
          total=$((total + 1))
        fi ;;
      http_request)
        if (( http_r < 5 )); then
          had_http=1
          finding_detailed \
            "INTERESTING" "$CATEGORY_NETWORK" \
            "HTTP request" \
            "$f" \
            "Cleartext HTTP request observed in the capture (sampled; the Python fallback reports the first few)." \
            "LOW" \
            --evidence "Request: ${value}" \
            --evidence "Flow: ${peers}" \
            --recommend "Review the full HTTP inventory for suspicious URIs or hosts"
          http_r=$((http_r + 1))
          total=$((total + 1))
        fi ;;
    esac
  done <<< "$tsv"

  (( had_dns )) && _add_proto analyzed dns
  (( had_http )) && _add_proto analyzed http
  (( total > 0 )) && log_value "Python pcap fallback records" "$total"
  return 0
}

playbook_pcap() {
  local f="$1"
  local work="$TMPROOT/pcap-$RANDOM"
  mkdir -p "$work"
  _P_WORK="$work"
  _COVERAGE_WORK="$work"

  playbook_header "PCAP / NETWORK"

  # ─── M1/Captures — metadata, protocol inventory, endpoints, convs/payloads
  _pcap_check_metadata "$f" "$work"
  _pcap_check_protocols "$f" "$work"
  _pcap_check_endpoints "$f" "$work"
  _pcap_check_conversations "$f" "$work"

  # ─── L4 applica0tion analysis
  _pcap_check_dns "$f" "$work"
  _pcap_check_http "$f" "$work"
  _pcap_check_tls "$f" "$work"
  _pcap_check_mail "$f" "$work"
  _pcap_check_ftp "$f" "$work"
  _pcap_check_smb "$f" "$work"
  _pcap_check_dhcp "$f" "$work"

  # ─── Stdlib Python fallback when tshark is unavailable (classic pcap only)
  _pcap_python_fallback "$f" "$work"

  # ─── Reactive checks
  _pcap_check_synscan "$f" "$work"
  _pcap_check_exfil "$f" "$work"

  # ─── M7 — aggregate credential exposure (reads creds accumulated by the
  # HTTP/FTP/mail checks above; must run after them)
  _pcap_credential_classes "$f" "$work"

  # ─── M3/M4 — payload hunt + object/extraction + recursion
  _pcap_check_payloads "$f" "$work"
  _pcap_extract_objects "$f" "$work"

  # ─── M9/M10 — anomaly + host profiles + context for rules
  _pcap_build_context "$f" "$work"
host_profile_findings "$f"

  # ─── Persist extracted artifacts and analysis workspace for --output runs ─
  _persist_extracted "$work" "pcap-$(basename "$f" | sed 's/[^A-Za-z0-9._-]/_/g')"

  # ─── M1/Capshots — explicit protocols-seen-vs-analyzed coverage block ─────
  _pcap_render_coverage "$f" "$work"
}

# ─── Capture Metadata ──────────────────────────────────────────────────────
_pcap_check_metadata() {
  local f="$1" work="$2"
  _pcap_hdr "Capture metadata"

  local first_ts="" last_ts=""
  if playbook_require capinfos "Capture file metadata"; then
    local meta
    meta=$(playbook_run "capinfos" capinfos "$f" 2>/dev/null)
    _pcap_flush
    playbook_output "Capture info" "$meta" 40

    local duration packets size first_last last_last
    duration=$(printf '%s\n' "$meta" | grep -i 'Duration:' | head -1 | awk -F': ' '{print $2}')
    packets=$(printf '%s\n' "$meta" | grep -i 'Number of packets' | head -1 | awk -F': ' '{print $2}')
    size=$(printf '%s\n' "$meta" | grep -i 'Capture file size' | head -1 | awk -F': ' '{print $2}')
    first_ts=$(printf '%s\n' "$meta" | grep -i 'First packet time' | head -1 | sed 's/.*: //')
    last_ts=$(printf '%s\n' "$meta" | grep -i 'Last packet time' | head -1 | sed 's/.*: //')

    [[ -n "$duration" ]]  && log_value "Duration" "$duration"
    [[ -n "$packets" ]]   && log_value "Packets" "$packets"
    [[ -n "$size" ]]      && log_value "Capture size" "$size"
    [[ -n "$first_ts" ]]  && log_value "First packet" "$first_ts"
    [[ -n "$last_ts" ]]   && log_value "Last packet" "$last_ts"
  fi

  # Evidence-timestamp correlation record (no analysis-time clock usage)
  if [[ -n "$first_ts" ]]; then
    correlate_event_evidence "$(date -u -d "$first_ts" +%s 2>/dev/null || echo "$first_ts")" \
      "network" "ANALYZE" "PCAP capture started: ${packets:-?} packets" ""
  fi
}

# ─── Protocol Inventory ─────────────────────────────────────────────────────
_pcap_check_protocols() {
  local f="$1" work="$2"
  _pcap_hdr "Protocol inventory"

  if ! playbook_require tshark "Protocol analysis"; then
    _add_proto seen "__tshark_missing__"
    _pcap_hdr ""
    return
  fi

  local phs
  phs=$(playbook_run "tshark-protocols" tshark -r "$f" -q -z io,phs 2>/dev/null)

  # The hierarchy table only renders when a supported tool-emitter is active
  # (suppressed in --quick and --quiet); flush the header only then.
  if [[ -n "$phs" && "$MODE" != "quick" && ! (( QUIET )) ]]; then
    _pcap_flush
    playbook_output "Protocol hierarchy statistics" "$phs" 60
  fi

  # Register every leaf protocol seen (rows indented under parents)
  printf '%s\n' "$phs" | awk '
    /^ +[^ ]/ { name=$1; gsub(":", "", name); print name }
  ' | while IFS= read -r p; do [[ -n "$p" ]] && _add_proto seen "$p"; done
}

# ─── Endpoints ──────────────────────────────────────────────────────────────
_pcap_check_endpoints() {
  local f="$1" work="$2"
  _pcap_hdr "IP endpoints"

  local eps
  eps=$(playbook_run "tshark-endpoints" tshark -r "$f" -q -z endpoints,ip 2>/dev/null)
  [[ -z "$eps" ]] && { _pcap_hdr ""; return; }

  # Table renders only in non-quick/non-quiet; the value line below is what
  # justifies the header in quick mode.
  if [[ "$MODE" != "quick" && ! (( QUIET )) ]]; then
    _pcap_flush
    playbook_output "IP endpoints" "$eps" 40
  fi

  local ep_count
  ep_count=$(printf '%s\n' "$eps" | grep -cE '^\s*[0-9]')
  (( ep_count > 0 )) && { _pcap_flush; log_value "Unique IP endpoints" "$ep_count"; }
}

# ─── Conversations, top flows, evidence connection records ──────────────────
_pcap_check_conversations() {
  local f="$1" work="$2"
  _pcap_hdr "IP conversations / connection evidence"

  local convs
  convs=$(playbook_run "tshark-conv" tshark -r "$f" -q -z conv,ip 2>/dev/null)
  if [[ -n "$convs" ]]; then
    if [[ "$MODE" != "quick" && ! (( QUIET )) ]]; then
      _pcap_flush
      playbook_output "IP conversations" "$convs" 40
    fi

    local conv_count
    conv_count=$(printf '%s\n' "$convs" | grep -cE '^\s*<')
    (( conv_count > 0 )) && { _pcap_flush; log_value "IP conversations" "$conv_count"; }
  fi

  # Evidence-timestamp connection records: one record per TCP connect attempt
  # (SYN, no ACK) using real frame times. Feeds correlate_build_chains so the
  # case timeline is anchored to artifact evidence, never analysis wall-clock.
  local conns="$work/connect_attempts.tsv"
  tshark -r "$f" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
    2>/dev/null | sort -u > "$conns" || true

  local conn_n
  conn_n=$(wc -l < "$conns" 2>/dev/null)
  if (( conn_n > 0 )); then
    _pcap_flush
    log_value "TCP connect attempts (evidence)" "$conn_n"
    while IFS=$'\t' read -r ts s d sp dp; do
      [[ -n "$ts" ]] || continue
      correlate_connection_record "$(correlate_ts_epoch "$ts")" "$s" "$d" "$sp" "$dp" "tcp" ""
    done < "$conns"
    correlate_event_evidence "$(cut -f1 "$conns" | head -1)" \
      "network" "CONNECT" "TCP connection attempts initiated" ""
  fi

  # Top flows by connect attempts → used for deep payload extraction
  local flows="$work/top_flows.tsv"
  awk -F'\t' '{ k = $3 ":" $5; f[$2 "->" k]++; h[$2 "->" k] = $2; d[$2 "->" k] = $3; dp[$2 "->" k] = $5 }
    END { for (x in f) print f[x] "\t" h[x] "\t" d[x] "\t" dp[x] }' "$conns" 2>/dev/null \
    | sort -t$'\t' -k1,1rn | head -20 > "$flows"

  # Beaconing (M9): periodic connections generalized through the shared reducer
  _pcap_beacon_check "$f" "$work"
  _pcap_hdr ""
}

_pcap_beacon_check() {
  local f="$1" work="$2"
  local conn_times="$work/beacon_ts.tsv"
  # Beacon = regular connect attempts to a fixed target. Key on dst:port so
  # parallel/multiplexed streams to the same server stay separate, and use SYN
  # setup times (not every data packet, which is far too dense to mean anything).
  : > "$conn_times"
  tshark -r "$f" -Y 'tcp.flags.syn==1' \
    -T fields -e frame.time_epoch -e ip.dst -e tcp.dstport \
    2>/dev/null | awk -F'\t' '{ print $1 "\t" $2 ":" $3 }' \
    | sort -t$'\t' -k2,2 -k1,1n > "$conn_times" || true

  if anomaly_run periodic "$conn_times"; then
    # Post-gate: require a real (>=1s) mean interval — sub-second bursts are
    # retransmit storms / parallel connects, not beaconing.
    local rows match
    rows=$(awk -F'\t' '$3 >= 1.0' "$ANOM_WORK/anomaly_periodic.tsv" 2>/dev/null)
    match=$(printf '%s\n' "$rows" | grep -c '.')
    if (( match > 0 )); then
      local n
      n=$match
      local minjit
      minjit=$(printf '%s\n' "$rows" | awk '{print $4}' | sort -n | head -1)
      _pcap_flush
      log_value "Beacon candidates" "$n"
      host_profile_add "beacon:$(printf '%s\n' "$rows" | head -1 | cut -f1)" beaconing "$n"

      finding_detailed \
        "POTENTIAL" "$CATEGORY_NETWORK" \
        "Periodic network beaconing detected" \
        "$f" \
        "$n target(s) (dst:port) receive connections at regular intervals with jitter below the population tolerance. Consistent with C2 beaconing, scheduled tasks, or automated check-ins." \
        "MEDIUM" \
        --evidence "Beacon targets (target | samples | mean interval s | jitter):" \
        --evidence "$(printf '%s\n' "$rows" | head -10 | sed 's/^/  /')" \
        --recommend "Investigate the beaconing destination IPs" \
        --recommend "Analyze connection payloads for C2 indicators" \
        --recommend "Correlate beacon timestamps with host activity"

      _pcap_ctxw BEACON_TARGETS "$n"
      _pcap_ctxw BEACON_MIN_JITTER "${minjit:-99}"
    fi
  fi

  local first_epoch
  first_epoch=$(cut -f1 "$conn_times" 2>/dev/null | head -1)
  [[ "$first_epoch" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_epoch" "network" "CONNECT" "Network activity observed" ""
}

# ─── DNS content decode layer (M2) ──────────────────────────────────────────
_pcap_check_dns() {
  local f="$1" work="$2"
  _add_proto analyzed dns

  _pcap_hdr "DNS analysis"

  local dns_file="$work/dns_queries.tsv"
  : > "$dns_file"
  tshark -r "$f" -Y 'dns.flags.response == 0 && dns.qry.name' \
    -T fields -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type \
    2>/dev/null > "$dns_file" || true

  # DNS answers (rdata) — the carrier for content exfil (dns.txt / dns.a / …)
  local ans_file="$work/dns_answers.tsv"
  : > "$ans_file"
  tshark -r "$f" -Y 'dns.flags.response == 1' \
    -T fields -E header=n -E separator=/t \
    -e frame.time_epoch -e ip.src -e ip.dst -e dns.qry.name -e dns.qry.type \
    -e dns.txt -e dns.a -e dns.cname \
    2>/dev/null > "$ans_file" || true

  local total_queries ans_n
  total_queries=$(wc -l < "$dns_file" 2>/dev/null)
  ans_n=$(wc -l < "$ans_file" 2>/dev/null)

  if (( total_queries == 0 )) && (( ans_n == 0 )); then
    _pcap_hdr ""
    check_result_none "DNS queries"
    return
  fi

  _pcap_flush
  log_value "Total DNS queries" "$total_queries"
  [[ -z "$total_queries" ]] && total_queries=0

  local unique_domains
  unique_domains=$(awk -F'\t' '{print $3}' "$dns_file" | sort -u | wc -l)
  log_value "Unique domains queried" "$unique_domains"

  # ── Per-label entropy + decode (b64/hex/URL) — anything DNS carries ─────
  local exfil="$work/dns_exfil_hosts.tsv"
  : > "$exfil"
  local decoded_hits=0
  local undec_n=0

  awk -F'\t' '{print $3}' "$dns_file" | sort -u | while IFS= read -r domain; do
    [[ -n "$domain" ]] || continue
    local clean="${domain%.}"
    # Root/parent domains inside labels only — inspect each label
    local nlabels i label
    nlabels=$(printf '%s' "$clean" | tr '.' '\n' | wc -l)
    i=1
    while (( i <= nlabels )); do
      label=$(printf '%s' "$clean" | cut -d. -f"$i")
      (( ${#label} >= 12 )) || { ((i++)); continue; }
      local dec lp
      if [[ "$label" =~ ^[A-Za-z0-9+/=]+$ ]] || [[ "$label" =~ ^[0-9a-fA-F]+$ ]]; then
        if dec_run "$label" 4; then
          dec="$DEC"
          lp=$(printf '%s' "$DECODE_ORIG" | tr -d '\n')
          if printf '%s' "$dec" | grep -aqiPe 'flag\{|CTF\{|picoCTF|H4G|password[ \t=:]|secret[ \t=:]|token[ \t=:]|AKIA[0-9A-Z]{16}|sk-'; then
            local src_h
            src_h=$(awk -F'\t' -v d="$domain" '$3==d || $3==d"." {print $2; exit}' "$dns_file")
            printf '%s\t%s\t%s\t%s\t%s\n' "$src_h" "$domain" "$label" "$DECODE_STEPS" "$dec" >> "$exfil"
            decoded_hits=$((decoded_hits + 1))
            finding_detailed \
              "HIGH" "$CATEGORY_DATA_EXFIL" \
              "DNS query label decodes to sensitive material" \
              "$f" \
              "A DNS query label carried content that decodes (${DECODE_STEPS}) to secret/flag-like data — the classic DNS exfiltration channel. Content hidden in qnames survives where payload inspection would not." \
              "HIGH" \
              --evidence "Querying host: ${src_h:-?}" \
              --evidence "Domain: ${domain}" \
              --evidence "Encoded label: ${label}" \
              --evidence "Decoded: ${dec}" \
              --evidence "Decode chain: ${DECODE_STEPS}" \
              --recommend "Isolate the querying host and its full DNS history" \
              --recommend "Check TXT answers and HTTP activity from the same host"
            [[ -n "$src_h" ]] && host_profile_add "$src_h" dns-label-exfil "$decoded_hits"
          fi
        else
          # encoded-looking but undecodable → note only (precision)
          undec_n=$((undec_n + 1))
        fi
      fi
      ((i++))
    done
  done

  if (( decoded_hits > 0 )); then
    log_value "DNS labels decoding to sensitive content" "$decoded_hits"
  elif (( undec_n >= 5 )); then
    log_value "High-entropy/encoded DNS labels (undecodable)" "$undec_n"
  fi

  # ── TXT content decode (SPF/DKIM/DMARC + arbitrary payload) ─────────────
  local txt_decoded=0 spf_dkim=0
  if (( ans_n > 0 )); then
    awk -F'\t' '$6 != "" { print $4 "\t" $2 "\t" $6 }' "$ans_file" | sort -u \
    | while IFS=$'\t' read -r qname src txtrd; do
      [[ -n "$txtrd" ]] || continue
      tl=$(printf '%s' "$txtrd" | tr '[:upper:]' '[:lower:]')
      if [[ "$tl" == *"v=spf1"* ]] || [[ "$tl" == *"v=dkim1"* ]] || [[ "$tl" == *"v=dmarc1"* ]]; then
        spf_dkim=$((spf_dkim + 1))
      fi
      if [[ "$txtrd" =~ ^[A-Za-z0-9+/=]{20,}$ ]]; then
        if dec_run "$txtrd" 4; then
          dec="$DEC"
          txt_decoded=$((txt_decoded + 1))
          if printf '%s' "$dec" | grep -aqiPe 'flag\{|CTF\{|picoCTF|H4G|password[ \t=:]|secret[ \t=:]|token[ \t=:]'; then
            printf '%s\t%s\n' "$qname" "$src" >> "$exfil"
            finding_detailed \
              "HIGH" "$CATEGORY_DATA_EXFIL" \
              "DNS TXT record decodes to sensitive material" \
              "$f" \
              "A TXT record at ${qname} carries payload that decodes (${DECODE_STEPS}) to secret/flag-like content — DNS-based data exfiltration via the answer channel." \
              "HIGH" \
              --evidence "Queried from: ${src:-?}" \
              --evidence "TXT rdata (raw): ${txtrd:0:120}" \
              --evidence "Decoded: ${dec:0:400}" \
              --recommend "Request the authoritative zone file for this domain" \
              --recommend "Correlate query volumes and hosts contacting this domain"
            [[ -n "$src" ]] && host_profile_add "$src" dns-txt-exfil "$txt_decoded"
          fi
        fi
      fi
    done
    (( spf_dkim > 0 )) && log_value "Policy/dkim/dmarc TXT records" "$spf_dkim"
  fi

  # ── Subdomain heuristics for tunneling context ────────────────────────────
  local entropy_report="$work/domain_entropy.tsv"
  : > "$entropy_report"
  awk -F'\t' '{print $3}' "$dns_file" | sort -u | head -n "${PCAP_MAX_DNS_DOMAINS:-100}" | while IFS= read -r domain; do
    [[ -z "$domain" ]] && continue
    local clean="${domain%.}"
    local maxle=0 le label
    local nlabels
    nlabels=$(printf '%s' "$clean" | tr '.' '\n' | wc -l)
    [[ -z "$nlabels" || ! "$nlabels" =~ ^[0-9]+$ ]] && nlabels=0
    (( nlabels > ${PCAP_MAX_DNS_LABELS:-8} )) && nlabels=${PCAP_MAX_DNS_LABELS:-8}
    for ((i=1; i<=nlabels; i++)); do
      label=$(printf '%s' "$clean" | cut -d. -f"$i")
      le=$(label_entropy "$label")
      awk -v a="$le" -v b="$maxle" 'BEGIN{exit a>b?0:1}' && maxle="$le"
    done
    printf '%s\t%s\n' "$maxle" "$clean"
  done > "$entropy_report"

  local randomized_count long_count
  randomized_count=$(awk -F'\t' '$1 > 3.5 { c++ } END { print c+0 }' "$entropy_report")
  long_count=$(awk -F'\t' '{ print $2 }' "$entropy_report" | awk 'length($0)>50 { c++ } END { print c+0 }')
  (( randomized_count > 0 )) && log_value "High-entropy labels (>3.5)" "$randomized_count"

  # ── Existing aggregate checks (feeding context, rules) ───────────────────
  local nxdomain
  nxdomain=$(tshark -r "$f" -Y 'dns.flags.rcode == 3' -T fields -e ip.src -e dns.qry.name 2>/dev/null | wc -l)
  (( nxdomain > 0 )) && log_value "NXDOMAIN responses" "$nxdomain"

  local tunnel_indicators=0
  (( randomized_count > 5 ))   && tunnel_indicators=$((tunnel_indicators + 1))
  (( long_count > 0 ))         && tunnel_indicators=$((tunnel_indicators + 1))
  if (( tunnel_indicators >= 2 )) || (( decoded_hits > 0 )); then
    finding_detailed \
      "POTENTIAL" "$CATEGORY_NETWORK" \
      "DNS tunneling / exfiltration indicators" \
      "$f" \
      "High-entropy subdomains, long labels, or encoded labels decoding to secrets were observed. Consistent with DNS-based C2 or data exfiltration." \
      "MEDIUM" \
      --evidence "High-entropy labels: ${randomized_count}" \
      --evidence "Long labels (>50 chars): ${long_count}" \
      --evidence "Labels/TXT decoding to secrets: ${decoded_hits}" \
      --recommend "Investigate high-entropy domains and their decode chains" \
      --recommend "Correlate suspicious DNS with HTTP/TLS from the same hosts"
  fi

  local dns_sample
  dns_sample=$(head -20 "$dns_file")
  playbook_output "DNS query sample" "$dns_sample" 20

  # Context + evidence correlation (M5)
  _pcap_ctxw DNS_UNIQUE_DOMAINS "$unique_domains"
  _pcap_ctxw DNS_NXDOMAIN "$nxdomain"
  local avg_entropy avg_length
  avg_entropy=$(awk -F'\t' '{s+=$1;n++} END{if(n)printf "%.2f", s/n; else print 0}' "$entropy_report")
  avg_length=$(awk -F'\t' '{s+=length($2);n++} END{if(n)printf "%.0f", s/n; else print 0}' "$entropy_report")
  _pcap_ctxw DNS_AVG_ENTROPY "$avg_entropy"
  _pcap_ctxw DNS_AVG_LENGTH "$avg_length"

  local first_q
  first_q=$(awk -F'\t' '{print $1; exit}' "$dns_file")
  [[ "$first_q" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_q" "network" "ANALYZE" "DNS: ${total_queries} queries, ${unique_domains} unique domains" ""
}

# ─── HTTP Analysis ──────────────────────────────────────────────────────────
_pcap_check_http() {
  local f="$1" work="$2"
  _add_proto analyzed http

  _pcap_hdr "HTTP analysis"

  local http_file="$work/http_requests.tsv"
  : > "$http_file"

  tshark -r "$f" -Y 'http.request' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.request.method \
    -e http.host -e http.request.uri -e http.user_agent -e http.content_type \
    -e http.authorization -e http.content_length \
    2>/dev/null > "$http_file" || true

  local http_count
  http_count=$(wc -l < "$http_file" 2>/dev/null)

  if (( http_count == 0 )); then
    _pcap_hdr ""
    return
  fi

  _pcap_flush
  log_value "HTTP requests" "$http_count"
  playbook_output "HTTP request sample" "$(head -20 "$http_file")" 20

  # ── User-Agent anomalies (fix: $7 = user_agent) ──────────────────────────
  local ua_anomalies="$work/ua_anomalies.tsv"
  awk -F'\t' '{
    ua = tolower($7); host = $5
    if (ua ~ /curl|wget|python|go-http|libwww|powershell|invoke-webrequest/) {
      if (host != "" && host !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)
        print $1 "\t" $2 "\t" $3 "\t" host "\t" $7
    }
  }' "$http_file" > "$ua_anomalies"

  local ua_anomaly_count
  ua_anomaly_count=$(wc -l < "$ua_anomalies" 2>/dev/null)
  if (( ua_anomaly_count > 0 )); then
    log_value "User-Agent anomalies" "$ua_anomaly_count"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_RECONNAISSANCE" \
      "Anomalous HTTP User-Agent detected" \
      "$f" \
      "HTTP requests with CLI-style User-Agent strings (curl, wget, python) were found directed at domain hosts — automated reconnaissance, scripting, or C2 communication." \
      "MEDIUM" \
      --evidence "$(head -10 "$ua_anomalies")" \
      --recommend "Identify source hosts for anomalous User-Agents" \
      --recommend "Correlate with DNS and TLS activity from same hosts"
  fi

  # ── HTTP Basic/Bearer auth (M7: proper column via http.authorization) ────
  # (Rows are harvested into credentials.tsv by _pcap_credential_classes, which
  # decodes the Basic pair properly — avoid double counting here.)
  local http_auth
  http_auth=$(awk -F'\t' '$9 != "" { print $1 "\t" $2 "\t" $3 "\t" $5 "\t" $6 "\t" $9 }' "$http_file" | head -30)
  if [[ -n "$http_auth" ]]; then
    log_value "HTTP Authorization headers" "$(printf '%s\n' "$http_auth" | grep -c '.')"
  fi

  # ── POST body creds + content (M6) ───────────────────────────────────────
  local bodies="$work/http_bodies.tsv"
  tshark -r "$f" -Y 'http.request.method == "POST" && http.file_data' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host \
    -e http.request.uri -e http.file_data \
    2>/dev/null > "$bodies" || true

  local body_creds
  body_creds=$(awk -F'\t' -v OFS='\t' '
    $6 !~ /^$/ && tolower($6) ~ /user=|pass|pwd=|token=/
      { print $1, $2, $3, $4, $5 }
  ' "$bodies" 2>/dev/null)
  if [[ -n "$body_creds" ]]; then
    local bc_n
    bc_n=$(printf '%s\n' "$body_creds" | grep -c '.')
    log_value "POST bodies with credential pairs" "$bc_n"
    finding_detailed \
      "HIGH" "$CATEGORY_CREDENTIAL" \
      "Credentials submitted in POST body" \
      "$f" \
      "HTTP POST request bodies carry credential-like parameters. Over plaintext HTTP these are directly interceptable." \
      "HIGH" \
      --evidence "$(printf '%s\n' "$body_creds" | head -10 | sed 's/^/  /')" \
      --recommend "Extract the full POST bodies and review parameter names" \
      --recommend "Check whether the transfer was over plaintext (port 80)" \
      --recommend "Determine credential validity and rotate if live"
  fi

  # ── Downloaded executables (request + response side) ─────────────────────
  local downloads
  downloads=$(awk -F'\t' '{
    ct = tolower($8); uri = tolower($6)
    if (ct ~ /application\/x-executable|application\/x-msdownload|application\/octet-stream|application\/x-dosexec/ ||
        uri ~ /\.(exe|dll|scr|msi|bat|cmd|ps1|vbs|hta)$/)
      print $1 "\t" $2 "\t" $3 "\t" $5 "\t" $6 "\t" $8
  }' "$http_file" | head -30)

  local resp_fields=(-e frame.time -e ip.src -e ip.dst -e http.content_type)
  if _tshark_field http.content_disposition; then
    resp_fields+=(-e http.content_disposition)
  fi
  local http_resp
  http_resp=$(tshark -r "$f" -Y 'http.response' -T fields "${resp_fields[@]}" 2>/dev/null | head -50)
  local resp_downloads
  resp_downloads=$(printf '%s\n' "$http_resp" | awk -F'\t' '{
    ct = tolower($4); disp = tolower($5)
    if (ct ~ /application\/x-msdownload|application\/x-executable|application\/x-dosexec|application\/octet-stream|application\/zip/ ||
        index(disp, "attachment") > 0) print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5
  }')

  [[ -n "$resp_downloads" ]] && downloads="${downloads}${downloads:+$'\n'}${resp_downloads}"
  local dl_count
  dl_count=$(printf '%s\n' "$downloads" | grep -c '.')
  if (( dl_count > 0 )); then
    log_value "Executable/archive downloads" "$dl_count"
    finding_detailed \
      "HIGH" "$CATEGORY_EXECUTION" \
      "Executable/archive download detected over HTTP" \
      "$f" \
      "HTTP responses with executable/archive content types or extensions were detected — malware delivery, staging, or tool transfer." \
      "HIGH" \
      --evidence "$(printf '%s\n' "$downloads" | head -10 | sed 's/^/  /')" \
      --recommend "Extract downloaded objects from the PCAP and hash them" \
      --recommend "Check threat intelligence for the hashes" \
      --recommend "Identify destination hosts and check for execution artifacts"
  fi

  local first_h
  first_h=$(awk -F'\t' '{print $1; exit}' "$http_file")
  [[ "$first_h" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_h" "network" "ANALYZE" "HTTP: ${http_count} requests analyzed" ""
}

# ─── TLS Analysis ───────────────────────────────────────────────────────────
_pcap_check_tls() {
  local f="$1" work="$2"
  _add_proto analyzed tls

  _pcap_hdr "TLS analysis"

  local sni_file="$work/tls_sni.tsv"
  : > "$sni_file"
  tshark -r "$f" -Y 'tls.handshake.type==1' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tls.handshake.extensions_server_name \
    2>/dev/null > "$sni_file" || true

  local sni_count
  sni_count=$(wc -l < "$sni_file" 2>/dev/null)
  if (( sni_count == 0 )); then
    _pcap_hdr ""
    _pcap_ctxw TLS_HANDSHAKES 0
    return
  fi

  _pcap_flush
  log_value "TLS Client Hello packets" "$sni_count"

  local unique_sni
  unique_sni=$(awk -F'\t' '{print $3}' "$sni_file" | sort -u | grep -v '^$' | wc -l)
  log_value "Unique SNI values" "$unique_sni"
  playbook_output "TLS SNI sample" "$(awk -F'\t' '$3 != ""' "$sni_file" | head -20)" 20

  # ── TLS to IP without SNI ────────────────────────────────────────────────
  local tls_no_sni
  tls_no_sni=$(awk -F'\t' '$3 == "" || $3 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/' "$sni_file" | head -20)
  local no_sni_count
  no_sni_count=$(printf '%s\n' "$tls_no_sni" | grep -c '.')
  if (( no_sni_count > 0 )); then
    log_value "TLS to IP (no SNI)" "$no_sni_count"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_NETWORK" \
      "TLS connection to raw IP without SNI" \
      "$f" \
      "$no_sni_count TLS handshake(s) to raw IP addresses without SNI — C2 communication, IP-pinned certificates, or deliberate SNI avoidance." \
      "MEDIUM" \
      --evidence "$(printf '%s\n' "$tls_no_sni" | head -8 | sed 's/^/  /')" \
      --recommend "Identify the IPs and check ownership" \
      --recommend "Extract certificates from these connections" \
      --recommend "Correlate with DNS lookups and HTTP activity"
  fi

  # ── Certificate deep-dive (M6, deep only): CN/issuer/validity via DER ────
  if [[ "$MODE" == "deep" ]] && playbook_require openssl "TLS certificate parsing"; then
    local certs_dir="$work/certs"
    mkdir -p "$certs_dir"

    local certhex
    certhex=$(tshark -r "$f" -Y 'tls.handshake.type==11' -T fields -e tls.handshake.certificate \
      2>/dev/null | head -40)

    local cn issuer notafter notbefore expired selfsigned_cn
    cn=""; issuer=""; notafter=""; notbefore=""; expired=""; selfsigned_cn=""
    local idx=0
    while IFS= read -r hexline; do
      [[ -n "$hexline" ]] || continue
      local splits
      splits=$(printf '%s\n' "$hexline" | python3 -c 'import binascii,sys
try:
    data=binascii.unhexlify(sys.stdin.read().strip())
except Exception:
    sys.exit(0)
i=0; certs=[]
while i+4<=len(data) and data[i]==0x30 and data[i+1]==0x82:
    ln=(data[i+2]<<8)|data[i+3]; certs.append(data[i:i+4+ln]); i+=4+ln
if len(certs)>1:
    sys.stdout.write("\n".join(c.hex() for c in certs))
elif certs:
    sys.stdout.write(certs[0].hex())' 2>/dev/null)
      if [[ -z "$splits" ]]; then
        splits="$hexline"
      fi
      while IFS= read -r cert; do
        [[ -n "$cert" ]] || continue
        (( idx>=30 )) && break
        idx=$((idx + 1))
        local der="$certs_dir/cert_${idx}.der"
        printf '%s' "$cert" | xxd -r -p > "$der" 2>/dev/null
        local sub iss valid
        sub=$(openssl x509 -inform DER -in "$der" -noout -subject 2>/dev/null | sed 's/^subject=//')
        iss=$(openssl x509 -inform DER -in "$der" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
        notafter=$(openssl x509 -inform DER -in "$der" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
        notbefore=$(openssl x509 -inform DER -in "$der" -noout -startdate 2>/dev/null | sed 's/^notBefore=//')
        [[ -n "${notafter:-}" ]] || continue
        if openssl x509 -inform DER -in "$der" -noout -checkend 0 >/dev/null 2>&1; then
          : # still valid
        else
          expired="${expired}${expired:+$'\n'}${sub:-?} (expired ${notafter})"
        fi
        if [[ "$sub" == "$iss" ]] && [[ -n "$sub" ]]; then
          selfsigned_cn="${selfsigned_cn}${selfsigned_cn:+$'\n'}${sub}"
        fi
      done <<< "$splits"
    done <<< "$certhex"

    if [[ -n "$expired" ]]; then
      finding_detailed \
        "POTENTIAL" "$CATEGORY_NETWORK" \
        "Expired TLS certificate in capture" \
        "$f" \
        "One or more TLS certificates in the capture are expired (notAfter in the past). Expired certificates on active connections typically indicate misconfiguration, or infrastructure that has changed hands." \
        "LOW" \
        --evidence "Expired certificates:" \
        --evidence "$(printf '%s\n' "$expired" | head -5 | sed 's/^/  /')" \
        --recommend "Note the affected destinations and their IP reputation"
    fi
    if [[ -n "$selfsigned_cn" ]]; then
      finding_detailed \
        "POTENTIAL" "$CATEGORY_NETWORK" \
        "Self-signed TLS certificate detected" \
        "$f" \
        "Certificates where issuer equals subject — common in C2 infrastructure, lab environments, or MITM." \
        "MEDIUM" \
        --evidence "$(printf '%s\n' "$selfsigned_cn" | head -8 | sed 's/^/  /')" \
        --recommend "Extract full certificate details and fingerprints" \
        --recommend "Compare against known C2 certificate patterns"
    fi
  fi

  _pcap_ctxw TLS_HANDSHAKES "$sni_count"

  local first_t
  first_t=$(awk -F'\t' '{print $1; exit}' "$sni_file")
  [[ "$first_t" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_t" "network" "ANALYZE" "TLS: ${sni_count} handshakes, ${unique_sni} unique SNIs" ""
}

# ─── Mail credential capture (SMTP/POP/IMAP) ────────────────────────────────
_pcap_check_mail() {
  local f="$1" work="$2"
  _add_proto analyzed smtp

  _pcap_hdr "Mail credential capture"

  local mail="$work/mail_creds.tsv"
  : > "$mail"
  local lines_file="$work/mail_lines.tsv"
  : > "$lines_file"

  local have=""
  for proto_p in 25 110 143; do
    local lines
    lines=$(tshark -r "$f" -Y "tcp.dstport==${proto_p} || tcp.srcport==${proto_p}" \
      -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.payload \
      2>/dev/null | head -400)
    [[ -n "$lines" ]] || continue
    have="$have $proto_p"
    printf '%s\n' "$lines" | while IFS=$'\t' read -r ts s d pay; do
      [[ -n "$pay" ]] || continue
      local txt
      txt=$(printf '%s' "$pay" | xxd -r -p 2>/dev/null | strings -n 4 | tr '\n' ' ')
      # Full line archive (all payloads) so the AUTH LOGIN decoder below can walk
      # the username/password payloads that follow the command.
      printf '%s\t%s\t%s\t%s\n' "$ts" "$s" "$d" "$txt" >> "$lines_file"
      case "$txt" in
        *"USER "*|*"AUTH LOGIN"*)
          printf '%s\t%s\t%s\t%s\n' "$(correlate_ts_epoch "$ts")" "$s" "$d" "$txt" >> "$mail"
          ;;
      esac
    done
  done
  # NOTE: absent mail ports must NOT register "smtp" as present — protocol
  # presence comes from the capture's protocol inventory only.

  # AUTH LOGIN: client sends base64(username) then base64(password) in the two
  # payloads following the "AUTH LOGIN" command, prompted by server 334 frames.
  local auth_hits="$work/mail_auth.tsv"
  : > "$auth_hits"
  if [[ -s "$lines_file" ]]; then
  sort -t$'\t' -k1,1n -k2,2 "$lines_file" | {
    local state=0 state_s="" state_ts="" user_dec="" pass_dec=""
    while IFS=$'\t' read -r ts s d txt; do
      [[ -n "$txt" ]] || continue
      if [[ "$txt" == *"AUTH LOGIN"* ]]; then
        state=1; state_s="$s"; state_ts="$ts"; user_dec=""; pass_dec=""
        continue
      fi
      (( state )) || continue
      [[ "$s" == "$state_s" ]] || continue
      local attr
      attr=$(printf '%s\n' "$txt" | grep -oE '[A-Za-z0-9+/]{4,}={0,2}' | head -1)
      [[ -n "$attr" ]] || continue
      if [[ -z "$user_dec" ]]; then
        user_dec=$(printf '%s' "$attr" | base64 -d 2>/dev/null | tr -d '\000' | strings -n 1 | head -1)
        [[ -n "$user_dec" ]] || continue
      else
        pass_dec=$(printf '%s' "$attr" | base64 -d 2>/dev/null | tr -d '\000' | strings -n 1 | head -1)
        [[ -n "$pass_dec" ]] || continue
        printf '%s\t%s\t%s\t%s\t%s\n' "$state_ts" "$state_s" "$d" "$user_dec" "$pass_dec" >> "$auth_hits"
        printf '%s\tSMTP AUTH LOGIN user=%s pass=%s\n' "$state_s" "$user_dec" "$pass_dec" >> "$work/credentials.tsv"
        finding_detailed \
          "HIGH" "$CATEGORY_CREDENTIAL" \
          "SMTP AUTH LOGIN credentials in cleartext" \
          "$f" \
          "SMTP AUTH LOGIN negotiation carried base64-encoded credentials user=${user_dec}. Base64 is not encryption — recoverable by any network observer." \
          "HIGH" \
          --evidence "Hosts: ${state_s} -> ${d}" \
          --evidence "Username (decoded): ${user_dec}" \
          --evidence "Password (decoded): ${pass_dec}" \
          --recommend "Notify the mailbox owner and rotate credentials" \
          --recommend "Require SMTP STARTTLS/SSL"
        state=0
      fi
    done
  }
  fi

  local mail_n
  mail_n=$(wc -l < "$mail" 2>/dev/null)
  if (( mail_n == 0 )); then
    _pcap_hdr ""
    return
  fi
  _pcap_flush
  log_value "Mail protocol credential exchanges" "$mail_n"
  _pcap_ctxw MAIL_CREDS "$mail_n"
}

# ─── FTP command analysis ───────────────────────────────────────────────────
_pcap_check_ftp() {
  local f="$1" work="$2"
  _pcap_hdr "FTP analysis"

  local ftp="$work/ftp_cmds.tsv"
  : > "$ftp"
  tshark -r "$f" -Y 'ftp' -T fields -e frame.time_epoch -e ip.src -e ip.dst \
    -e ftp.request.command -e ftp.request.arg \
    2>/dev/null | awk -F'\t' '$4 != "" { print }' > "$ftp" || true

  local ftp_n
  ftp_n=$(wc -l < "$ftp" 2>/dev/null)
  if (( ftp_n == 0 )); then
    _pcap_hdr ""
    return
  fi
  _add_proto analyzed ftp
  _pcap_flush
  log_value "FTP commands" "$ftp_n"

  # USER/PASS pairs
  awk -F'\t' '{ if ($4=="USER"||$4=="PASS") print }' "$ftp" | head -40 >> "$work/credentials.tsv"

  # RETR/STOR (file transfer indicators)
  local transfers
  transfers=$(awk -F'\t' '$4=="RETR" || $4=="STOR" { print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 }' "$ftp" | head -30)
  local tx_n
  tx_n=$(printf '%s\n' "$transfers" | grep -c '.')
  if (( tx_n > 0 )); then
    log_value "FTP file transfers" "$tx_n"
    finding_detailed \
      "INTERESTING" "$CATEGORY_COLLECTION" \
      "FTP file transfer activity" \
      "$f" \
      "$tx_n FTP RETR/STOR operations observed. RETR indicates pull/exfiltration potential; STOR indicates data upload. Filenames are listed in extracted-object filenames." \
      "LOW" \
      --evidence "$(printf '%s\n' "$transfers" | head -10 | sed 's/^/  /')" \
      --recommend "Map transfer filenames to sources and sizes" \
      --recommend "Reassemble FTP data flows for content review"
  fi

  local first_f
  first_f=$(cut -f1 "$ftp" | head -1)
  [[ "$first_f" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_f" "network" "CONNECT" "FTP session activity" ""
}

# ─── SMB/SMB2 analysis ──────────────────────────────────────────────────────
_pcap_check_smb() {
  local f="$1" work="$2"
  _add_proto analyzed smb

  _pcap_hdr "SMB/SMB2 analysis"

  local smb_file="$work/smb_transfers.tsv"
  : > "$smb_file"
  # SMB2 joins SMB for modern lateral movement (M7: not SMB1-only)
  tshark -r "$f" -Y 'smb.filename || smb2.filename' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e smb.filename -e smb2.filename \
    2>/dev/null | awk -F'\t' '{ fn=($4!=""?$4:$5); if (fn!="") print $1 "\t" $2 "\t" $3 "\t" fn }' > "$smb_file" || true

  local smb_count
  smb_count=$(wc -l < "$smb_file" 2>/dev/null)
  if (( smb_count == 0 )); then
    _pcap_hdr ""
    _pcap_ctxw SMB_EXE_TRANSFERS 0
    _pcap_ctxw SMB_SHARE_HOSTS 0
    return
  fi

  _pcap_flush
  log_value "SMB/SMB2 file-name transactions" "$smb_count"

  local smb_exes
  smb_exes=$(awk -F'\t' '{
    fn = tolower($4)
    if (fn ~ /\.(exe|dll|scr|ps1|bat|cmd|vbs|hta|msi|lnk)$/) print $1 "\t" $2 "\t" $3 "\t" $4
  }' "$smb_file" | head -30)

  local exe_count
  exe_count=$(printf '%s\n' "$smb_exes" | grep -c '.')
  if (( exe_count > 0 )); then
    log_value "Executable SMB transfers" "$exe_count"
    finding_detailed \
      "HIGH" "$CATEGORY_NETWORK" \
      "Executable file transfer over SMB/SMB2" \
      "$f" \
      "$exe_count executable file(s) transferred over SMB — lateral movement spreading tools, malware, or scripts." \
      "HIGH" \
      --evidence "$(printf '%s\n' "$smb_exes" | head -10 | sed 's/^/  /')" \
      --recommend "Identify source and destination hosts" \
      --recommend "Extract transferred executables and analyze" \
      --recommend "Check hosts for execution indicators"
  fi

  local share_access="$work/share_access.tsv"
  awk -F'\t' '{print $2 "\t" $3}' "$smb_file" | sort -u | \
  awk -F'\t' '{ shares[$1]++ } END { for (k in shares) if (shares[k] > 5) print k "\t" shares[k] }' \
    | sort -t$'\t' -k2 -rn > "$share_access"

  local multi_share_hosts
  multi_share_hosts=$(wc -l < "$share_access" 2>/dev/null)
  if (( multi_share_hosts > 0 )); then
    log_value "Hosts accessing multiple shares" "$multi_share_hosts"
    playbook_output "Multi-share access" "$(cat "$share_access")" 15
  fi

  _pcap_ctxw SMB_EXE_TRANSFERS "$exe_count"
  _pcap_ctxw SMB_SHARE_HOSTS "$multi_share_hosts"

  local first_s
  first_s=$(cut -f1 "$smb_file" | head -1)
  [[ "$first_s" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_s" "network" "ANALYZE" "SMB: ${smb_count} file transactions" ""
}

# ─── DHCP hostname → IP mapping ─────────────────────────────────────────────
_pcap_check_dhcp() {
  local f="$1" work="$2"
  _pcap_hdr "DHCP hostname mapping"

  local dhcp="$work/dhcp_hosts.tsv"
  : > "$dhcp"
  tshark -r "$f" -Y 'dhcp.option.hostname' \
    -T fields -e dhcp.ip.client -e dhcp.option.hostname -e frame.time_epoch \
    2>/dev/null | sort -u > "$dhcp" || true

  local dhcp_n
  dhcp_n=$(wc -l < "$dhcp" 2>/dev/null)
  if (( dhcp_n == 0 )); then
    _pcap_hdr ""
    return
  fi
  _add_proto analyzed dhcp
  _pcap_flush
  log_value "DHCP hostname→IP assignments" "$dhcp_n"
  playbook_output "DHCP hostname→IP" "$(awk -F'\t' '{ print $2 "\t" $1 }' "$dhcp" | head -20)" 20
  correlate_event_evidence "$(cut -f3 "$dhcp" | head -1)" \
    "network" "ANALYZE" "DHCP hostname mappings: ${dhcp_n}" ""
}

# ─── SYN scan detection ─────────────────────────────────────────────────────
_pcap_check_synscan() {
  local f="$1" work="$2"
  _pcap_hdr "SYN scan / recon"

  local syn="$work/syn_pkts.tsv"
  : > "$syn"
  tshark -r "$f" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \
    2>/dev/null > "$syn" || true

  local syn_n
  syn_n=$(wc -l < "$syn" 2>/dev/null)
  if (( syn_n < 5 )); then
    _pcap_hdr ""
    return
  fi

  # One row per distinct src→(dst:port) target; burst_top ranks sources by
  # distinct-target count with population gating.
  local srcs="$work/syn_src.tsv"
  awk -F'\t' '{ print $2 "\t" $3 ":" $4 }' "$syn" | sort -u > "$srcs"
  local prow workfile
  prow=$(mktemp)
  awk -F'\t' -v OFS='\t' '{ print 1, $1, $2 }' "$srcs" > "$prow"
  if anomaly_run burst_top "$prow"; then
    local rows n
    rows=$(cat "$ANOM_WORK/anomaly_burst_top.tsv")
    n=$ANOM_MATCH
    _pcap_flush
    log_value "Syndicate sources (many distinct targets)" "$n"
    local top
    top=$(printf '%s\n' "$rows" | head -3 | cut -f1 | tr '\n' ' ')
    host_profile_add "${top%% *}" syn-scan-distinct-targets "$n"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_RECONNAISSANCE" \
      "SYN scan reconnaissance" \
      "$f" \
      "$n source(s) initiated SYN probes to an unusually large number of distinct destination:port targets (population-gated). Consistent with port/service enumeration." \
      "MEDIUM" \
      --evidence "$(printf '%s\n' "$rows" | head -8 | sed 's/^/Source /' )" \
      --recommend "Review the scanning source's full conversation history" \
      --recommend "Correlate scan targets with subsequently exploited services"
  elif (( syn_n >= 20 )); then
    _pcap_flush
    log_value "SYN-only probes" "$syn_n"
    host_profile_add "unknown-src" syn-probes "$syn_n"
  fi
  [[ -n "$prow" ]] && rm -f "$prow"
}

# ─── Large outbound transfers (exfil candidates, M6) ────────────────────────
_pcap_check_exfil() {
  local f="$1" work="$2"
  _pcap_hdr "Large outbound transfers"

  local bytes="$work/flow_bytes.tsv"
  : > "$bytes"
  tshark -r "$f" -Y 'tcp.len > 0 || udp.length > 26' \
    -T fields -e ip.src -e ip.dst -e tcp.len -e udp.length \
    2>/dev/null | awk -F'\t' -v OFS='\t' '
    { len = ($3!="" ? $3 : ($4-28)); key = $1 "->" $2; b[key]+=len; s[key]=$1; d[key]=$2; n[key]++ }
    END { for (k in b) if (b[k] > 0) print b[k] "\t" s[k] "\t" d[k] "\t" n[k] }
  ' | sort -t$'\t' -k1,1rn | head -15 > "$bytes"

  local byte_n
  byte_n=$(wc -l < "$bytes" 2>/dev/null)
  (( byte_n == 0 )) && { _pcap_hdr ""; return; }

  # Outlier gating: flag flows > 2*IQR above the flow median, or > 5MB absolute.
  local huge
  huge=$(awk -F'\t' '
  { v[NR]=$1; s[NR]=$2; d[NR]=$3; n=NR }
  END {
    if (n < 2) exit
    for (i=1;i<=n;i++) c[i]=v[i]
    for (i=1;i<=n;i++) for (j=i+1;j<=n;j++) if (c[j]<c[i]) { t=c[i]; c[i]=c[j]; c[j]=t }
    med = (n%2) ? c[int((n+1)/2)] : (c[n/2]+c[n/2+1])/2
    qi = int((n+1)/4); if (qi<1) qi=1
    q3i = int(3*(n+1)/4); if (q3i>n) q3i=n
    iqr = c[q3i]-c[qi]
    cut = med + 2*iqr
    if (cut < 5242880) cut = 5242880
    for (i=1;i<=n;i++) if (v[i] >= cut) printf "%s\t%s\t%s\t%d\n", s[i], d[i], v[i], n
  }' "$bytes" | sort -t$'\t' -k3,3rn | head -8)

  local huge_n
  huge_n=$(printf '%s\n' "$huge" | grep -c '.')
  if (( huge_n > 0 )); then
    _pcap_flush
    log_value "Outlier outbound flows" "$huge_n"
    while IFS=$'\t' read -r s d by npk; do
      [[ -n "$s" ]] || continue
      host_profile_add "$s" "large-outbound-${d}" "$npk"
    done <<< "$huge"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_DATA_EXFIL" \
      "Large outbound data transfer" \
      "$f" \
      "$huge_n source→destination flow(s) carry volume well beyond the population norm (upper-fence gated) — a data-exfiltration candidate when going to a non-corporate destination." \
      "MEDIUM" \
      --evidence "$huge" \
      --recommend "Resolve destination ownership and reputation" \
      --recommend "Compare flow volume against destination on other hosts" \
      --recommend "Check concurrent DNS/TLS behavior from the same source"
  else
    _pcap_hdr ""
  fi
}

# ─── Payload hunt: TCP+UDP+ICMP content, decode pass + obfuscation (M3) ────
_pcap_check_payloads() {
  local f="$1" work="$2"
  _pcap_hdr "Payload content hunt"

  local pool="$work/payloads.bin"
  : > "$pool"

  # Sample TCP payload segments (bounded to keep memory/time sane)
  tshark -r "$f" -Y 'tcp.len > 0' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.payload \
    2>/dev/null | head -2500 > "$work/payload_segments.tsv" || true

  # UDP payloads too (syslog, DNS answers, TFTP …) — the presence fields are
  # empty for TCP-only rows, which the analysis loop ignores downstream.
  tshark -r "$f" -Y 'udp.payload' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e udp.srcport -e udp.dstport -e udp.payload \
    2>/dev/null | head -2500 >> "$work/payload_segments.tsv" || true

  local seg_n
  seg_n=$(wc -l < "$work/payload_segments.tsv" 2>/dev/null)

  # ICMP echo payloads reassembled in frame order — the classic one-byte-per-
  # packet covert channel (e.g. echo-carried flag). Append to the same pool.
  local icmp="$work/icmp_payload.bin"
  : > "$icmp"
  tshark -r "$f" -Y 'icmp.data' \
    -T fields -e icmp.data 2>/dev/null \
    | grep -v '^$' | tr -d '\n' | xxd -r -p > "$icmp" 2>/dev/null || true

  if (( seg_n == 0 )) && [[ ! -s "$icmp" ]]; then
    _pcap_hdr ""
    return
  fi
  _pcap_flush

  # Per-flow statistics for the encrypted/obfuscated classification
  local stats="$work/payload_stats.tsv"
  : > "$stats"

  local obf_n=0 enc_n=0 pool_bytes=0
  local segbin="$work/seg.bin"
  while IFS=$'\t' read -r ts s d sp dp pay; do
    [[ -n "$pay" ]] || continue
    # UDP 514 rows are syslog messages — they funnel through this same payload
    # hunt, so count syslog as analyzed rather than a coverage gap, and keep
    # even short messages in the pool (scancode/hex streams are real content).
    local is_syslog=0
    [[ "$sp" == "514" || "$dp" == "514" ]] && is_syslog=1
    (( is_syslog )) && _add_proto analyzed syslog
    local len=${#pay}
    if (( len < 40 )); then
      if (( is_syslog )) && (( pool_bytes < 33554432 )); then
        printf '%s' "$pay" | xxd -r -p >> "$pool" 2>/dev/null
        pool_bytes=$((pool_bytes + len / 2))
      fi
      continue
    fi
    printf '%s' "$pay" | xxd -r -p > "$segbin" 2>/dev/null
    local segsz
    segsz=$(wc -c < "$segbin" 2>/dev/null)
    (( segsz == 0 )) && continue
    local ent pr
    ent=$(_entropy_awk < "$segbin" 2>/dev/null)
    pr=$(_pcap_pr_file "$segbin")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ent" "$pr" "$s" "$d" "$sp" "$dp" "$len" >> "$stats"
    if (( pool_bytes < 33554432 )); then
      cat "$segbin" >> "$pool"
      pool_bytes=$((pool_bytes + segsz))
    fi
  done < "$work/payload_segments.tsv"
  rm -f "$segbin"

  local icmp_n=0
  if [[ -s "$icmp" ]]; then
    _add_proto analyzed icmp
    icmp_n=$(wc -c < "$icmp")
    log_value "ICMP payload bytes reassembled" "$icmp_n"
    if (( pool_bytes < 33554432 )); then
      cat "$icmp" >> "$pool"
      pool_bytes=$((pool_bytes + icmp_n))
    fi
  fi

  (( seg_n > 0 )) && log_value "Payload segments sampled" "$seg_n"

  # Encrypted-transport determination: any TLS records present? Those segments
  # are *expected* to be high-entropy → recorded as "uninspectable", not flagged.
  local tls_n
  tls_n=$(tshark -r "$f" -Y 'tls' -T fields -e frame.number 2>/dev/null | wc -l)

  # Classify flows in a single awk pass: opaque (low printability, high entropy)
  # flows on TLS ports and known-encrypted ports are "encrypted transport";
  # the same characteristics on any other port are treated as obfuscated.
  local obf_rows enc_rows
  obf_rows=$(mktemp); enc_rows=$(mktemp)
  awk -F'\t' -v tlsn="$tls_n" '
  {
    ent = $1 + 0; pr = $2 + 0
    flow = $3 "->" $4 ":" $6
    if (pr < 0.45 && ent > 6.0) {
      if (tlsn > 0 && ($6 == "443" || $6 == "465" || $6 == "587" || $6 == "993" || $6 == "995" || $6 == "8443"))
        encflow[flow]++
      else
        obfflow[flow]++
    }
  }
  END {
    for (k in obfflow) print k "\t" obfflow[k] > "'"$obf_rows"'"
    for (k in encflow) print k "\t" encflow[k] > "'"$enc_rows"'"
  }' "$stats" 2>/dev/null

  local on en
  on=$(wc -l < "$obf_rows" 2>/dev/null); en=$(wc -l < "$enc_rows" 2>/dev/null)

  # Obfuscated/encrypted stream finding (non-TLS): the payload is opaque, so the
  # raw scan can neither find nor clear it → flag the carrier loudly.
  if (( on > 0 )); then
    log_value "Obfuscated/encrypted (non-TLS) streams" "$on"
    host_profile_add "stream" obfuscated-streams "$on"
    finding_detailed \
      "POTENTIAL" "$CATEGORY_HIDDEN_DATA" \
      "Obfuscated or encrypted stream uninspectable in clear" \
      "$f" \
      "$on non-TLS streams carry high-entropy, low-printability payloads with no decryptable protocol structure. The raw payload scan cannot find credentials/flags here; treat as deliberately obfuscated or encrypted content, or a covert tunnel." \
      "MEDIUM" \
      --evidence "Opaque streams (flow | segments):" \
      --evidence "$(head -10 "$obf_rows" | sed 's/^/  /')" \
      --recommend "Reassemble the streams and look for protocol framing" \
      --recommend "Check entropy vs encryption vs compression signatures" \
      --recommend "Correlate with beaconing/connections from the same flows"
  fi

  # TLS transport (expected opaque) → recorded coverage note, not a finding.
  if (( en > 0 )); then
    log_value "Encrypted TLS streams (content uninspectable)" "$en"
  fi
  (( tls_n > 0 )) && log_value "TLS records present (encrypted transport)" "$tls_n"

  # Decode pass over the payload pool — the shared juicy decode resolver runs
  # b64/hex/URL chains and emits findings with Encoded/Decoded/offset evidence.
  if [[ -s "$pool" ]]; then
    if declare -F juicy_scan >/dev/null 2>&1 && (( JUICY_SCAN )); then
      juicy_scan "$pool" "pcap"
    fi
  fi

  rm -f "$obf_rows" "$enc_rows"

  local first_p
  first_p=$(cut -f1 "$work/payload_segments.tsv" | head -1)
  [[ "$first_p" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_p" "network" "ANALYZE" "Payload segments: ${seg_n} sampled" ""
}

# ─── Object/File extraction + recursion (M4) ────────────────────────────────
_pcap_extract_objects() {
  local f="$1" work="$2"
  _pcap_hdr "Object / file extraction"

  local objs="$work/objects"
  mkdir -p "$objs"
  local extracted=0

  # tshark export objects for every supported carrier (HTTP/SMB/IMF/TFTP)
  local export_kind dir rc
  for export_kind in http smb imf tftp; do
    dir="$objs/$export_kind"
    mkdir -p "$dir"
    rc=0
    tshark -r "$f" --export-objects "$export_kind,$dir" >/dev/null 2>&1 || rc=1
    local nested
    nested=$(find "$dir" -type f 2>/dev/null | wc -l)
    extracted=$((extracted + nested))
    (( nested > 0 )) && _add_proto analyzed "$export_kind-objects"
  done

  # Dedupe + prune: real captures (SOW-style multipart/encrypted HTTP) export
  # hundreds of byte-identical blobs. Collapse by content hash, drop empties
  # and sub-16-byte strays, then cap distinct artifacts so recursion stays on
  # meaningful, bounded work instead of analyzing the same blob 142 times.
  find "$objs" -type f -size 0 -delete 2>/dev/null
  local hf hit
  hit=$(mktemp)
  while IFS= read -r -d '' o; do
    hf=$(sha256sum "$o" 2>/dev/null | cut -d' ' -f1)
    if grep -qxF "$hf" "$hit"; then
      rm -f "$o"
    else
      printf '%s\n' "$hf" >> "$hit"
    fi
  done < <(find "$objs" -type f -print0 2>/dev/null)
  rm -f "$hit"
  find "$objs" -type d -empty -delete 2>/dev/null
  find "$objs" -type f -size -16c -delete 2>/dev/null
  local cap=120 keepfile rmcount=0 o2
  if (( $(find "$objs" -type f 2>/dev/null | wc -l) > cap )); then
    keepfile=$(mktemp)
    find "$objs" -type f -printf '%s %p\n' 2>/dev/null | sort -rn | head -"$cap" | cut -d' ' -f2- > "$keepfile"
    while IFS= read -r -d '' o2; do
      if ! grep -qxF "$o2" "$keepfile"; then
        rm -f "$o2"; rmcount=$((rmcount + 1))
      fi
    done < <(find "$objs" -type f -print0 2>/dev/null)
    rm -f "$keepfile"
    info "Pruned ${rmcount} duplicate/oversized exported object(s); kept ${cap}"
  fi
  extracted=$(find "$objs" -type f 2>/dev/null | wc -l)

  # TCP stream reassembly (deep): grep follow output for the top streams
  if [[ "$MODE" == "deep" ]]; then
    local follows="$work/follow"
    mkdir -p "$follows"
    local nfollow=0 stream_info
    stream_info=$(mktemp)
    tshark -r "$f" -Y 'tcp.len > 0' -T fields -e tcp.stream -e ip.src -e ip.dst \
      -e tcp.srcport -e tcp.dstport 2>/dev/null | sort -k1,1 \
      | awk '{ if (!($1 in seen)) { print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5; seen[$1]=1 } }' > "$stream_info"
    local sid saddr daddr sp dp asc
    while IFS=$'\t' read -r sid saddr daddr sp dp; do
      (( nfollow >= 12 )) && break
      [[ -n "$sid" ]] || continue
      nfollow=$((nfollow + 1))
      asc=$(tshark -r "$f" -z "follow,tcp,ascii,$sid" 2>/dev/null | sed -n '5,$p' | tr -d '\n')
      [[ -n "$asc" ]] || continue
      local named
      named="$follows/${saddr}_${daddr}_${dp}.asc"
      printf '%s\n' "$asc" > "$named"
    done < "$stream_info"
    rm -f "$stream_info"

    local fnamed fn
    for fnamed in "$follows"/*.asc; do
      [[ -f "$fnamed" ]] || continue
      (( extracted >= 400 )) && break
      local bn bytes
      bn=$(basename "$fnamed")
      bytes=$(size_bytes "$fnamed")
      if (( bytes > MAX_SIZE_MB * 1024 * 1024 )); then
        warn "Skipping oversized reassembled stream: $bn"
        continue
      fi
      cp "$fnamed" "$objs/reassembled_${bn#*.asc}.asc" 2>/dev/null
      extracted=$((extracted + 1))
    done

    # Carve the raw payload pool in deep mode (foremost; scalpel reported loudly
    # if present-but-unconfigured). Carved files land in $objs so the recursion
    # pass below analyzes them like every other extracted artifact.
    if [[ -s "$work/payloads.bin" ]]; then
      playbook_require scalpel "Carving files from raw payload data (deep)" || true
      if playbook_require foremost "Carving files from raw payload data (deep)"; then
        local carve_dir
        carve_dir=$(mktemp -d)
        playbook_run "foremost" foremost -q -t all -o "$carve_dir" "$work/payloads.bin" 2>/dev/null || true
        if find "$carve_dir" -type f 2>/dev/null | grep -q .; then
          mkdir -p "$objs/carved"
          cp -r "$carve_dir"/. "$objs/carved/" 2>/dev/null
          info "Carved $(find "$objs/carved" -type f 2>/dev/null | wc -l) file(s) from raw payload pool"
        fi
        rm -rf "$carve_dir"
      fi
    fi
  fi

  if (( extracted == 0 )); then
    _pcap_hdr ""
    return
  fi

  _pcap_flush
  log_value "Extracted objects & streams" "$extracted"
  playbook_output "Extracted file sample" \
    "$(find "$objs" -type f -printf '%p (%s bytes)\n' 2>/dev/null | head -20)" 20

  # Filename inventory → suspicious names (double ext, scripts, archives)
  local fnames
  fnames=$(find "$objs" -type f -printf '%f\n' 2>/dev/null | head -200)
  local sus
  sus=$(printf '%s\n' "$fnames" | grep -Ei '\.(exe|dll|scr|msi|bat|cmd|ps1|vbs|hta)$|\.(pdf|doc|docx|xls|png|jpg)\.(exe|dll|scr|bat|cmd|ps1|vbs|hta)$|\.(zip|7z|rar)$' | head -20)
  if [[ -n "$sus" ]]; then
    finding_detailed \
      "INTERESTING" "$CATEGORY_COLLECTION" \
      "Suspicious filenames among extracted objects" \
      "$f" \
      "Extracted object inventory contains executable/script/archive or double-extension names — potential malware delivery first-stage." \
      "MEDIUM" \
      --evidence "$(printf '%s\n' "$sus" | sed 's/^/  /')" \
      --recommend "Analyze the flagged objects first (hashes, strings, sandbox)" \
      --recommend "Check the requesting host for execution artifacts"
  fi

  # Recursively analyze every extracted object via the shared dispatch.
  # First exclude opaque transport fragments (RFC 4746 multipart/encrypted,
  # e.g. HTTP-Kerberos session blobs): they are wire bytes, not files, and
  # recurse-them-all is how 140 junk fragments drown a report (SOW-style).
  local opaque_dir="$objs/_opaque"
  mkdir -p "$opaque_dir"
  local opq=0
  while IFS= read -r -d '' o3; do
    if LC_ALL=C grep -qaiE 'multipart/encrypted|application/[A-Za-z0-9._-]*encrypted' "$o3" 2>/dev/null; then
      mv "$o3" "$opaque_dir/" 2>/dev/null && opq=$((opq + 1))
    fi
  done < <(find "$objs" -type f -not -path "$opaque_dir/*" -print0 2>/dev/null)
  if (( opq > 0 )); then
    info "Skipped ${opq} encrypted-session wire fragment(s) (opaque transport, not files)"
  fi

  info "Recursively analyzing extracted artifact(s)..."
  while IFS= read -r -d '' xobj; do
    (( ARTIFACTS >= MAX_FILES )) && break
    analyze_one "$xobj"
  done < <(find "$objs" -type f -not -path "$opaque_dir/*" -print0 2>/dev/null)

  local first_e
  first_e=$(find "$objs" -type f -printf '%T@\n' 2>/dev/null | sort -n | head -1 | cut -d. -f1)
  [[ "$first_e" =~ ^[0-9]+$ ]] && \
    correlate_event_evidence "$first_e" "network" "EXTRACT" "Objects extracted: ${extracted}" ""
}

# ─── Coverage block: protocols seen vs analyzed (M1) ────────────────────────
_pcap_render_coverage() {
  local f="$1" work="$2"
  local seen analyzed

  seen=$(sort -u "$work/protos_seen.tsv" 2>/dev/null | sed '/^$/d')
  analyzed=$(sort -u "$work/protos_analyzed.tsv" 2>/dev/null | sed '/^$/d')

  if [[ -z "$seen" ]] && [[ -z "$analyzed" ]]; then
    return
  fi

  section "PCAP COVERAGE"
  info "Protocols present in capture:"
  printf '%s\n' "$seen" | while IFS= read -r p; do log_dim "  $p"; done

  local skipped=""
  local p
  # Pervasive framing/routing leaves are expected on every capture and have no
  # meaningful application analysis of their own — never count them as skipped.
local -a pervasive=(frame eth ethernet sll ip ipv4 ipv6 tcp udp arp icmp \
                    icmpv6 data data-fragment nsh loop raw vlan mpls \
                    hipercontracer unknown)
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    local keep=1 x
    for x in "${pervasive[@]}"; do [[ "$p" == "$x" ]] && { keep=0; break; }; done
    (( keep )) || continue
    if ! printf '%s\n' "$analyzed" | grep -qx "$p"; then
      skipped="${skipped}${skipped:+$'\n'}${p}"
    fi
  done <<< "$seen"

  if [[ -n "$skipped" ]]; then
    info "Protocols present but NOT analyzed in this run:"
    printf '%s\n' "$skipped" | while IFS= read -r p; do log_dim "  $p"; done
    finding_detailed \
      "INTERESTING" "$CATEGORY_NETWORK" \
      "Network protocols present but skipped by analysis" \
      "$f" \
      "The capture contains protocol traffic that this run did not analyze (limits, missing tooling, or no dedicated check). Coverage transparency prevents silent gaps in the investigation." \
      "LOW" \
      --evidence "Skipped protocols:" \
      --evidence "$(printf '%s\n' "$skipped" | head -12 | sed 's/^/  /')" \
      --recommend "Re-run in --deep mode or add tooling for the skipped protocols" \
      --recommend "Confirm the skipped traffic is irrelevant to the case"
  else
    check_result_positive "Coverage" "all observed protocols had an analysis path"
  fi
}

# ─── Context dump consumed by rules engine (M5) ─────────────────────────────
_pcap_ctxw() {
  local key="$1" val="$2"
  local ctx="$TMPROOT/correlation/context_pcap.tsv"
  mkdir -p "$TMPROOT/correlation" 2>/dev/null
  printf '%s\t%s\n' "$key" "${val:-0}" >> "$ctx"
}

_pcap_build_context() {
  local f="$1" work="$2"
  # _pcap_ctxw calls throughout populate the file; fill gaps with 0 so rules
  # see every key they test.
  for key in DNS_UNIQUE_DOMAINS DNS_NXDOMAIN DNS_AVG_ENTROPY DNS_AVG_LENGTH \
             BEACON_TARGETS BEACON_MIN_JITTER CRED_EXPOSURES \
             SMB_EXE_TRANSFERS SMB_SHARE_HOSTS; do
    if ! grep -q "^${key}\t" "$TMPROOT/correlation/context_pcap.tsv" 2>/dev/null; then
      _pcap_ctxw "$key" 0
    fi
  done

  local creds_n
  creds_n=$(wc -l < "$work/credentials.tsv" 2>/dev/null)
  if (( creds_n > 0 )); then
    _pcap_ctxw CRED_EXPOSURES "$creds_n"
  fi
  if ! grep -q '^CRED_EXPOSURES\t' "$TMPROOT/correlation/context_pcap.tsv" 2>/dev/null; then
    _pcap_ctxw CRED_EXPOSURES 0
  fi
}

# ─── Credential extraction (aggregate) ──────────────────────────────────────
_pcap_credential_classes() {
  local f="$1" work="$2"
  _pcap_hdr "Credential exposure classes"

  # HTTP/FTP/mail/user creds all funnel into credentials.tsv via their checks.
  # This stage adds HTTP Basic (properly decoded) + NTLMv2, then summarizes.
  local creds_file="$work/credentials.tsv"
  [[ -f "$creds_file" ]] || : > "$creds_file"

  # HTTP Basic Auth (proper field, decode the base64)
  local basic
  basic=$(tshark -r "$f" -Y 'http.authorization' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host \
    -e http.request.uri -e http.authorization 2>/dev/null | head -50)
  while IFS=$'\t' read -r ts s d host uri auth; do
    [[ -n "$auth" || -n "$ts" ]] || continue
    local code userpass
    code=$(printf '%s' "$auth" | awk '{print $2}')
    userpass=$(printf '%s' "$code" | base64 -d 2>/dev/null | strings -n 1 | head -1)
    printf '%s%s\t%s\tHTTP Basic user:pass=%s\n' "$ts" "" "$userpass" >> "$creds_file"
  done <<< "$basic"

  # NTLMv2 hash chains over the payload pool (crackable format)
  if [[ -s "$work/payloads.bin" ]]; then
    local ntlm
    ntlm=$(strings -n 8 "$work/payloads.bin" 2>/dev/null \
      | grep -aoE '[A-Za-z0-9._\-]+::[A-Za-z0-9._\-]+:[0-9a-fA-F]{0,32}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}' | head -5)
    if [[ -n "$ntlm" ]]; then
      printf '%s\n' "$ntlm" >> "$creds_file"
    fi
  fi

  local cred_count
  cred_count=$(wc -l < "$creds_file" 2>/dev/null)
  if (( cred_count == 0 )); then
    _pcap_hdr ""
    return
  fi

  _pcap_flush
  log_value "Credential exposures" "$cred_count"
  finding_detailed \
    "HIGH" "$CATEGORY_CREDENTIAL" \
    "Cleartext / recoverable credential exposure in traffic" \
    "$f" \
    "$cred_count credential exposure(s) recovered from cleartext or weakly-protected protocols (HTTP Basic, FTP USER/PASS, SMTP AUTH LOGIN, NTLM hashes)." \
    "HIGH" \
    --evidence "$(head -15 "$creds_file" | sed 's/^/  /')" \
    --recommend "Identify affected hosts and services" \
    --recommend "Determine whether credentials are still valid" \
    --recommend "Rotate affected credentials and require TLS" \
    --recommend "Crack NTLMv2 hashes against the environment password policy"

  correlate_event_evidence "$(awk -F'\t' '$1 ~ /^[0-9]+$/ { print $1; exit }' "$creds_file" 2>/dev/null)" \
    "network" "DISCOVERED" "Credentials exposed: ${cred_count}" ""
}