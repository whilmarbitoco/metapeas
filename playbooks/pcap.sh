#!/usr/bin/env bash
# MetaPEAS — PCAP / Network Forensics Playbook
# Protocol analysis, DNS/HTTP/TLS inspection, credential extraction, object export.

source "$ROOT/playbooks/_common.sh"

playbook_pcap() {
  local f="$1"
  local work="$TMPROOT/pcap-$RANDOM"
  mkdir -p "$work"

  playbook_header "PCAP / NETWORK"

  # ─── Capture Metadata ────────────────────────────────────────────────────
  _pcap_check_metadata "$f" "$work"

  # ─── Protocol Hierarchy ──────────────────────────────────────────────────
  _pcap_check_protocols "$f" "$work"

  # ─── Endpoints ───────────────────────────────────────────────────────────
  _pcap_check_endpoints "$f" "$work"

  # ─── Conversations ───────────────────────────────────────────────────────
  _pcap_check_conversations "$f" "$work"

  # ─── DNS Analysis ────────────────────────────────────────────────────────
  _pcap_check_dns "$f" "$work"

  # ─── HTTP Analysis ───────────────────────────────────────────────────────
  _pcap_check_http "$f" "$work"

  # ─── TLS Analysis ────────────────────────────────────────────────────────
  _pcap_check_tls "$f" "$work"

  # ─── SMB Analysis ────────────────────────────────────────────────────────
  _pcap_check_smb "$f" "$work"

  # ─── Credential Extraction ──────────────────────────────────────────────
  _pcap_check_credentials "$f" "$work"

  # ─── HTTP Object Export & Recursion ──────────────────────────────────────
  _pcap_extract_objects "$f" "$work"
}

# ─── Capture Metadata ──────────────────────────────────────────────────────
_pcap_check_metadata() {
  local f="$1" work="$2"

  report_check_header "Capture metadata"

  if ! playbook_require capinfos "Capture file metadata"; then
    return
  fi

  local meta
  meta=$(playbook_run "capinfos" capinfos "$f" 2>/dev/null)
  playbook_output "Capture info" "$meta" 40

  # Parse key fields
  local duration packets size first_time last_time
  duration=$(printf '%s\n' "$meta" | grep -i 'Duration:' | head -1 | awk -F': ' '{print $2}')
  packets=$(printf '%s\n' "$meta" | grep -i 'Number of packets' | head -1 | awk -F': ' '{print $2}')
  size=$(printf '%s\n' "$meta" | grep -i 'Capture file size' | head -1 | awk -F': ' '{print $2}')
  first_time=$(printf '%s\n' "$meta" | grep -i 'First packet time' | head -1 | awk -F': ' '{print $2}')
  last_time=$(printf '%s\n' "$meta" | grep -i 'Last packet time' | head -1 | awk -F': ' '{print $2}')

  [[ -n "$duration" ]]  && log_value "Duration" "$duration"
  [[ -n "$packets" ]]   && log_value "Packets" "$packets"
  [[ -n "$size" ]]      && log_value "Capture size" "$size"
  [[ -n "$first_time" ]] && log_value "First packet" "$first_time"
  [[ -n "$last_time" ]]  && log_value "Last packet" "$last_time"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "PCAP: ${packets:-?} packets, duration ${duration:-?}" ""
}

# ─── Protocol Hierarchy ────────────────────────────────────────────────────
_pcap_check_protocols() {
  local f="$1" work="$2"

  report_check_header "Protocol hierarchy"

  if ! playbook_require tshark "Protocol analysis"; then
    return
  fi

  local phs
  phs=$(playbook_run "tshark-protocols" tshark -r "$f" -q -z io,phs 2>/dev/null)
  playbook_output "Protocol hierarchy statistics" "$phs" 60

  # Record for correlation
  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "Protocol hierarchy extracted" ""
}

# ─── Endpoints ─────────────────────────────────────────────────────────────
_pcap_check_endpoints() {
  local f="$1" work="$2"

  report_check_header "IP endpoints"

  local eps
  eps=$(playbook_run "tshark-endpoints" tshark -r "$f" -q -z endpoints,ip 2>/dev/null)
  playbook_output "IP endpoints" "$eps" 40

  local ep_count
  ep_count=$(printf '%s\n' "$eps" | grep -cE '^\s*[0-9]')
  (( ep_count > 0 )) && log_value "Unique IP endpoints" "$ep_count"
}

# ─── Conversations ─────────────────────────────────────────────────────────
_pcap_check_conversations() {
  local f="$1" work="$2"

  report_check_header "IP conversations"

  local convs
  convs=$(playbook_run "tshark-conv" tshark -r "$f" -q -z conv,ip 2>/dev/null)
  playbook_output "IP conversations" "$convs" 40

  local conv_count
  conv_count=$(printf '%s\n' "$convs" | grep -cE '^\s*<')
  (( conv_count > 0 )) && log_value "IP conversations" "$conv_count"
}

# ─── DNS Analysis ──────────────────────────────────────────────────────────
_pcap_check_dns() {
  local f="$1" work="$2"

  report_check_header "DNS analysis"

  local dns_file="$work/dns_queries.tsv"
  : > "$dns_file"

  # Extract ALL DNS queries (no limit)
  tshark -r "$f" -Y 'dns.qry.name' \
    -T fields -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type 2>/dev/null \
    > "$dns_file" || true

  local total_queries
  total_queries=$(wc -l < "$dns_file" 2>/dev/null)

  if (( total_queries == 0 )); then
    check_result_none "DNS queries"
    return
  fi

  log_value "Total DNS queries" "$total_queries"

  # ── Unique domains ────────────────────────────────────────────────────────
  local unique_domains
  unique_domains=$(awk -F'\t' '{print $3}' "$dns_file" | sort -u | wc -l)
  log_value "Unique domains queried" "$unique_domains"

  # ── Unique subdomains per parent domain ───────────────────────────────────
  local subdomain_report="$work/subdomain_counts.tsv"
  awk -F'\t' '{
    domain = $3
    # Remove trailing dot
    gsub(/\.$/, "", domain)
    # Extract parent domain (last 2 or 3 labels)
    n = split(domain, labels, ".")
    if (n >= 2) parent = labels[n-1] "." labels[n]
    else parent = domain
    parents[parent]++
  }
  END {
    for (p in parents) printf "%s\t%d\n", p, parents[p]
  }' "$dns_file" | sort -t$'\t' -k2 -rn > "$subdomain_report"

  # Show top subdomain-heavy parents
  local top_subdomains
  top_subdomains=$(head -10 "$subdomain_report")
  [[ -n "$top_subdomains" ]] && playbook_output "Top parent domains by subdomain count" "$top_subdomains" 15

  # ── Label entropy for each unique domain ──────────────────────────────────
  local entropy_report="$work/domain_entropy.tsv"
  : > "$entropy_report"

  awk -F'\t' '{print $3}' "$dns_file" | sort -u | while IFS= read -r domain; do
    [[ -z "$domain" ]] && continue
    local clean="${domain%.}"
    local entropy
    entropy=$(label_entropy "$clean")
    printf '%s\t%s\n' "$entropy" "$clean"
  done > "$entropy_report"

  # ── Detect high-entropy randomized subdomains (>3.5 entropy) ──────────────
  local randomized="$work/randomized_domains.tsv"
  awk -F'\t' '$1 > 3.5 {print $2 "\t" $1}' "$entropy_report" | head -50 > "$randomized"

  local randomized_count
  randomized_count=$(wc -l < "$randomized" 2>/dev/null)

  if (( randomized_count > 0 )); then
    log_value "High-entropy domains (>3.5)" "$randomized_count"
  fi

  # ── Detect long labels (>50 chars) ────────────────────────────────────────
  local long_labels="$work/long_labels.tsv"
  awk -F'\t' '{
    domain = $3
    gsub(/\.$/, "", domain)
    n = split(domain, labels, ".")
    for (i = 1; i <= n; i++) {
      if (length(labels[i]) > 50) {
        print domain "\t" labels[i] "\t" length(labels[i])
        break
      }
    }
  }' "$dns_file" | sort -u > "$long_labels"

  local long_count
  long_count=$(wc -l < "$long_labels" 2>/dev/null)

  # ── Detect NXDOMAIN responses ─────────────────────────────────────────────
  local nxdomain
  nxdomain=$(tshark -r "$f" -Y 'dns.flags.rcode == 3' \
    -T fields -e frame.time_epoch -e ip.src -e ip.dst -e dns.qry.name 2>/dev/null \
    | head -200)
  local nxdomain_count
  nxdomain_count=$(printf '%s\n' "$nxdomain" | grep -c '.')
  (( nxdomain_count > 0 )) && log_value "NXDOMAIN responses" "$nxdomain_count"

  # ── Detect TXT record queries ─────────────────────────────────────────────
  local txt_queries
  txt_queries=$(awk -F'\t' '$4 == "16" {print $2 "\t" $3}' "$dns_file" | head -50)
  local txt_count
  txt_count=$(printf '%s\n' "$txt_queries" | grep -c '.')
  (( txt_count > 0 )) && log_value "TXT record queries" "$txt_count"

  # ── DNS Tunneling Assessment ──────────────────────────────────────────────
  local tunnel_indicators=0
  local tunnel_evidence=""

  if (( randomized_count > 5 )); then
    tunnel_indicators=$((tunnel_indicators + 1))
    tunnel_evidence="${tunnel_evidence}High-entropy randomized subdomains: $randomized_count domains exceed 3.5 entropy threshold
"
  fi

  if (( long_count > 0 )); then
    tunnel_indicators=$((tunnel_indicators + 1))
    tunnel_evidence="${tunnel_evidence}Long DNS labels (>50 chars): $long_count domains
"
  fi

  if (( txt_count > 10 )); then
    tunnel_indicators=$((tunnel_indicators + 1))
    tunnel_evidence="${tunnel_evidence}Unusual TXT query volume: $txt_count queries (possible data exfil via TXT records)
"
  fi

  # Check for high subdomain count on single parent (C2 beaconing via DNS)
  local high_subdomain_parents
  high_subdomain_parents=$(awk -F'\t' '$2 > 100 {print $1 "\t" $2}' "$subdomain_report")
  if [[ -n "$high_subdomain_parents" ]]; then
    tunnel_indicators=$((tunnel_indicators + 1))
    tunnel_evidence="${tunnel_evidence}Parent domains with extreme subdomain counts:
${high_subdomain_parents}
"
  fi

  if (( tunnel_indicators >= 2 )); then
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_NETWORK" \
      "DNS tunneling indicators detected" \
      "$f" \
      "Multiple DNS tunneling indicators found including high-entropy subdomains, long labels, and/or elevated TXT query volume. This pattern is consistent with DNS-based data exfiltration or command-and-control communication." \
      "MEDIUM" \
      --evidence "$tunnel_evidence" \
      --recommend "Investigate high-entropy domains for encoding patterns" \
      --recommend "Analyze TXT record payloads for encoded data" \
      --recommend "Correlate suspicious DNS queries with HTTP connections from same hosts"
  fi

  # ── DNS sample output ─────────────────────────────────────────────────────
  local dns_sample
  dns_sample=$(head -20 "$dns_file")
  playbook_output "DNS query sample" "$dns_sample" 20

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "DNS: $total_queries queries, $unique_domains unique domains" ""
}

# ─── HTTP Analysis ─────────────────────────────────────────────────────────
_pcap_check_http() {
  local f="$1" work="$2"

  report_check_header "HTTP analysis"

  local http_file="$work/http_requests.tsv"
  : > "$http_file"

  tshark -r "$f" -Y 'http.request' \
    -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method \
    -e http.host -e http.request.uri -e http.user_agent -e http.content_type \
    2>/dev/null > "$http_file" || true

  local http_count
  http_count=$(wc -l < "$http_file" 2>/dev/null)

  if (( http_count == 0 )); then
    check_result_none "HTTP requests"
    return
  fi

  log_value "HTTP requests" "$http_count"

  local http_sample
  http_sample=$(head -20 "$http_file")
  playbook_output "HTTP request sample" "$http_sample" 20

  # ── User-Agent anomaly detection ──────────────────────────────────────────
  local ua_anomalies="$work/ua_anomalies.tsv"
  awk -F'\t' '{
    ua = tolower($7)
    host = $5
    # Detect CLI tools in browser context
    if (ua ~ /curl|wget|python|go-http|libwww|powershell|invoke-webrequest/) {
      if (host != "" && host !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
        print $1 "\t" $2 "\t" $3 "\t" host "\t" $7
      }
    }
  }' "$http_file" > "$ua_anomalies"

  local ua_anomaly_count
  ua_anomaly_count=$(wc -l < "$ua_anomalies" 2>/dev/null)
  if (( ua_anomaly_count > 0 )); then
    log_value "User-Agent anomalies" "$ua_anomaly_count"
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_RECONNAISSANCE" \
      "Anomalous HTTP User-Agent detected" \
      "$f" \
      "HTTP requests with CLI-style User-Agent strings (curl, wget, python) were found directed at domain hosts. This may indicate automated reconnaissance, scripting activity, or C2 communication." \
      "MEDIUM" \
      --evidence "$(head -10 "$ua_anomalies")" \
      --recommend "Identify source hosts for anomalous User-Agents" \
      --recommend "Check if requests match known C2 framework signatures" \
      --recommend "Correlate with DNS and TLS activity from same hosts"
  fi

  # ── POST to raw IP (no domain) ────────────────────────────────────────────
  local post_to_ip
  post_to_ip=$(awk -F'\t' '$4 == "POST" && $5 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
    print $1 "\t" $2 "\t" $3 "\t" $6 "\t" $7
  }' "$http_file" | head -20)

  local post_ip_count
  post_ip_count=$(printf '%s\n' "$post_to_ip" | grep -c '.')
  if (( post_ip_count > 0 )); then
    log_value "POST to raw IP" "$post_ip_count"
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_DATA_EXFIL" \
      "HTTP POST to raw IP address" \
      "$f" \
      "HTTP POST requests directed to raw IP addresses without a hostname were detected. This pattern is commonly associated with data exfiltration or C2 communication." \
      "MEDIUM" \
      --evidence "$post_to_ip" \
      --recommend "Inspect POST body content for exfiltrated data" \
      --recommend "Identify the destination IP ownership" \
      --recommend "Check for prior DNS resolution of the IP"
  fi

  # ── Downloaded executables ────────────────────────────────────────────────
  # Detect from request URIs (extension) and from response headers (Content-Type)
  local downloads
  downloads=$(awk -F'\t' '{
    ct = tolower($8)
    uri = tolower($6)
    if (ct ~ /application\/x-executable|application\/x-msdownload|application\/octet-stream|application\/x-dosexec/ ||
        uri ~ /\.(exe|dll|scr|msi|bat|cmd|ps1|vbs|hta)$/) {
      print $1 "\t" $2 "\t" $3 "\t" $5 "\t" $6 "\t" $8
    }
  }' "$http_file" | head -30)

  # Response-based detection: content-type / content-disposition on responses.
  # http.content_disposition is absent on some tshark builds; probe for it so
  # the query never hard-fails on an unsupported field name.
  local resp_fields=(-e frame.time -e ip.src -e ip.dst -e http.content_type)
  if tshark -G fields 2>/dev/null | grep -Eiq '^F[[:space:]]+.*http\.content_disposition'; then
    resp_fields+=(-e http.content_disposition)
  fi
  local http_resp
  http_resp=$(tshark -r "$f" -Y 'http.response' -T fields "${resp_fields[@]}" 2>/dev/null | head -50)

  local resp_downloads
  resp_downloads=$(printf '%s\n' "$http_resp" | awk -F'\t' '{
    ct = tolower($4)
    disp = tolower($5)
    if (ct ~ /application\/x-msdownload|application\/x-executable|application\/x-dosexec|application\/octet-stream/ ||
        ct ~ /application\/zip|application\/x-7z-compressed|application\/x-rar-compressed/ ||
        index(disp, "attachment") > 0) {
      print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5
    }
  }')

  [[ -n "$resp_downloads" ]] && downloads="${downloads}${downloads:+$'\n'}${resp_downloads}"

  local dl_count
  dl_count=$(printf '%s\n' "$downloads" | grep -c '.')
  if (( dl_count > 0 )); then
    log_value "Downloaded executables" "$dl_count"
    finding_detailed \
      "HIGH" \
      "$CATEGORY_EXECUTION" \
      "Executable download detected over HTTP" \
      "$f" \
      "HTTP responses with executable content types or extensions were detected. Downloaded executables may represent malware delivery, staging, or tool transfer." \
      "HIGH" \
      --evidence "$downloads" \
      --recommend "Extract downloaded executables from PCAP" \
      --recommend "Calculate hashes and check threat intelligence" \
      --recommend "Identify destination hosts and check for execution artifacts"
  fi

  # ── HTTP Basic Auth credentials ───────────────────────────────────────────
  local http_auth
  http_auth=$(awk -F'\t' '$7 != "" && $7 ~ /Basic / {
    print $2 "\t" $3 "\t" $5 "\t" $6 "\t" $7
  }' "$http_file" | head -20)

  if [[ -n "$http_auth" ]]; then
    local auth_count
    auth_count=$(printf '%s\n' "$http_auth" | grep -c '.')
    log_value "HTTP Basic Auth headers" "$auth_count"
    # Credentials are reported in the dedicated credential check
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "HTTP: $http_count requests analyzed" ""
}

# ─── TLS Analysis ──────────────────────────────────────────────────────────
_pcap_check_tls() {
  local f="$1" work="$2"

  report_check_header "TLS analysis"

  local sni_file="$work/tls_sni.tsv"
  : > "$sni_file"

  tshark -r "$f" -Y 'tls.handshake.type==1' \
    -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name \
    2>/dev/null > "$sni_file" || true

  local sni_count
  sni_count=$(wc -l < "$sni_file" 2>/dev/null)

  if (( sni_count == 0 )); then
    check_result_none "TLS SNI values"
    return
  fi

  log_value "TLS Client Hello packets" "$sni_count"

  # Unique SNI values
  local unique_sni
  unique_sni=$(awk -F'\t' '{print $3}' "$sni_file" | sort -u | grep -v '^$' | wc -l)
  log_value "Unique SNI values" "$unique_sni"

  local sni_sample
  sni_sample=$(awk -F'\t' '$3 != ""' "$sni_file" | head -20)
  playbook_output "TLS SNI sample" "$sni_sample" 20

  # ── TLS to IP (no SNI) ───────────────────────────────────────────────────
  local tls_no_sni
  tls_no_sni=$(awk -F'\t' '$3 == "" || $3 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/' "$sni_file" | head -20)
  local no_sni_count
  no_sni_count=$(printf '%s\n' "$tls_no_sni" | grep -c '.')
  if (( no_sni_count > 0 )); then
    log_value "TLS to IP (no SNI)" "$no_sni_count"
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_NETWORK" \
      "TLS connection to raw IP without SNI" \
      "$f" \
      "$no_sni_count TLS handshake(s) directed to raw IP addresses without a Server Name Indication. This may indicate C2 communication, use of IP-pinned certificates, or deliberate SNI avoidance." \
      "MEDIUM" \
      --evidence "$tls_no_sni" \
      --recommend "Identify the IP addresses and check ownership" \
      --recommend "Extract TLS certificates from these connections" \
      --recommend "Correlate with DNS lookups and HTTP activity"
  fi

  # ── Self-signed certificate detection ─────────────────────────────────────
  local certs_file="$work/tls_certs.tsv"
  : > "$certs_file"

  tshark -r "$f" -Y 'tls.handshake.type==11' \
    -T fields -e x509sat.uTF8String -e x509ce.dNSName \
    2>/dev/null > "$certs_file" || true

  # Detect issuer == subject (self-signed indicator)
  local self_signed
  self_signed=$(awk -F'\t' '$1 != "" && $1 == $2 {print $1}' "$certs_file" | sort -u | head -20)
  local self_signed_count
  self_signed_count=$(printf '%s\n' "$self_signed" | grep -c '.')
  if (( self_signed_count > 0 )); then
    log_value "Self-signed certificates" "$self_signed_count"
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_NETWORK" \
      "Self-signed TLS certificate detected" \
      "$f" \
      "TLS certificates where issuer matches subject were observed. Self-signed certificates are commonly used in C2 infrastructure, lab environments, or intercepted connections." \
      "MEDIUM" \
      --evidence "$self_signed" \
      --recommend "Extract full certificate details" \
      --recommend "Check certificate validity period and fingerprint" \
      --recommend "Compare with known C2 certificate patterns"
  fi

  # ── Beaconing detection (periodic connections) ────────────────────────────
  _pcap_detect_beaconing "$f" "$work"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "TLS: $sni_count handshakes, $unique_sni unique SNIs" ""
}

# ─── Beaconing Detection ───────────────────────────────────────────────────
_pcap_detect_beaconing() {
  local f="$1" work="$2"

  # Extract connection timestamps per destination IP
  local conn_times="$work/connection_times.tsv"
  : > "$conn_times"

  tshark -r "$f" -Y 'ip' \
    -T fields -e frame.time_epoch -e ip.dst \
    2>/dev/null | sort -t$'\t' -k2,2 -k1,1n > "$conn_times" || true

  # Detect regular intervals per destination (jitter < 20%)
  local beacon_candidates="$work/beacon_candidates.tsv"
  : > "$beacon_candidates"

  awk -F'\t' '{
    ip = $2; ts = $1 + 0
    if (ip == prev_ip) {
      delta = ts - prev_ts
      if (delta > 0 && delta < 3600) {
        deltas[ip] = deltas[ip] ? deltas[ip] "\t" delta : delta
        count[ip]++
      }
    }
    prev_ip = ip; prev_ts = ts
  }
  END {
    for (ip in deltas) {
      n = split(deltas[ip], d, "\t")
      if (n < 4) continue
      # Calculate mean and stddev
      sum = 0; sum2 = 0
      for (i = 1; i <= n; i++) {
        sum += d[i]; sum2 += d[i] * d[i]
      }
      mean = sum / n
      variance = (sum2 / n) - (mean * mean)
      if (variance < 0) variance = 0
      stddev = sqrt(variance)
      jitter = (mean > 0) ? (stddev / mean) : 1
      if (jitter < 0.20 && n >= 6) {
        printf "%s\t%d\t%.2f\t%.2f\n", ip, n, mean, jitter
      }
    }
  }' "$conn_times" | sort -t$'\t' -k3 -rn > "$beacon_candidates"

  local beacon_count
  beacon_count=$(wc -l < "$beacon_candidates" 2>/dev/null)

  if (( beacon_count > 0 )); then
    log_value "Potential beacon targets" "$beacon_count"
    local beacon_evidence
    beacon_evidence=$(head -10 "$beacon_candidates")
    finding_detailed \
      "POTENTIAL" \
      "$CATEGORY_NETWORK" \
      "Periodic network beaconing detected" \
      "$f" \
      "$beacon_count destination(s) exhibit regular connection intervals with jitter below 20%. This pattern is consistent with C2 beaconing, scheduled tasks, or automated check-ins." \
      "MEDIUM" \
      --evidence "IP | Connections | Mean interval(s) | Jitter:" \
      --evidence "$beacon_evidence" \
      --recommend "Investigate the beaconing destination IPs" \
      --recommend "Analyze connection payloads for C2 indicators" \
      --recommend "Correlate beaconing timestamps with host activity"
  fi
}

# ─── SMB Analysis ──────────────────────────────────────────────────────────
_pcap_check_smb() {
  local f="$1" work="$2"

  report_check_header "SMB analysis"

  local smb_file="$work/smb_transfers.tsv"
  : > "$smb_file"

  tshark -r "$f" -Y 'smb-trans' \
    -T fields -e frame.time -e ip.src -e ip.dst -e smb.filename \
    2>/dev/null > "$smb_file" || true

  local smb_count
  smb_count=$(wc -l < "$smb_file" 2>/dev/null)

  if (( smb_count == 0 )); then
    check_result_none "SMB file transfers"
    return
  fi

  log_value "SMB transactions" "$smb_count"

  # ── Executable transfers over SMB (lateral movement indicator) ─────────────
  local smb_exes
  smb_exes=$(awk -F'\t' '{
    fn = tolower($4)
    if (fn ~ /\.(exe|dll|scr|ps1|bat|cmd|vbs|hta|msi|lnk)$/) {
      print $1 "\t" $2 "\t" $3 "\t" $4
    }
  }' "$smb_file" | head -30)

  local exe_count
  exe_count=$(printf '%s\n' "$smb_exes" | grep -c '.')
  if (( exe_count > 0 )); then
    log_value "Executable SMB transfers" "$exe_count"
    finding_detailed \
      "HIGH" \
      "$CATEGORY_NETWORK" \
      "Executable file transfer over SMB" \
      "$f" \
      "$exe_count executable file(s) were transferred over SMB. Lateral movement via SMB is a common technique for spreading tools, malware, or scripts across a network." \
      "HIGH" \
      --evidence "$smb_exes" \
      --recommend "Identify source and destination hosts" \
      --recommend "Extract transferred executables and analyze" \
      --recommend "Check hosts for execution indicators (Prefetch, Amcache, logs)"
  fi

  # ── Hosts accessing many shares ───────────────────────────────────────────
  local share_access="$work/share_access.tsv"
  awk -F'\t' '{print $2 "\t" $3}' "$smb_file" | sort -u | \
  awk -F'\t' '{
    key = $1
    shares[key]++
  }
  END {
    for (k in shares) {
      if (shares[k] > 5) print k "\t" shares[k]
    }
  }' | sort -t$'\t' -k2 -rn > "$share_access"

  local multi_share_hosts
  multi_share_hosts=$(cat "$share_access" 2>/dev/null)
  if [[ -n "$multi_share_hosts" ]]; then
    log_value "Hosts accessing multiple shares" "$(wc -l < "$share_access")"
    playbook_output "Multi-share access" "$multi_share_hosts" 15
  fi

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "ANALYZE" "SMB: $smb_count transactions" ""
}

# ─── Credential Extraction ─────────────────────────────────────────────────
_pcap_check_credentials() {
  local f="$1" work="$2"

  report_check_header "Credential extraction"

  local creds_file="$work/credentials.tsv"
  : > "$creds_file"

  # ── HTTP Authorization headers ────────────────────────────────────────────
  local http_auth
  http_auth=$(tshark -r "$f" -Y 'http.authorization' \
    -T fields -e frame.time -e ip.src -e ip.dst -e http.host \
    -e http.request.uri -e http.authorization 2>/dev/null \
    | head -50)

  if [[ -n "$http_auth" ]]; then
    printf '%s\n' "$http_auth" >> "$creds_file"
  fi

  # ── FTP PASS commands ─────────────────────────────────────────────────────
  local ftp_pass
  ftp_pass=$(tshark -r "$f" -Y 'ftp.request.command == "PASS"' \
    -T fields -e frame.time -e ip.src -e ip.dst -e ftp.request.arg 2>/dev/null \
    | head -50)

  if [[ -n "$ftp_pass" ]]; then
    printf '%s\n' "$ftp_pass" >> "$creds_file"
  fi

  # ── Telnet data (may contain credentials) ─────────────────────────────────
  local telnet_data
  telnet_data=$(tshark -r "$f" -Y 'telnet' \
    -T fields -e frame.time -e ip.src -e ip.dst -e telnet.data 2>/dev/null \
    | grep -iE 'password|login|username|user' | head -20)

  if [[ -n "$telnet_data" ]]; then
    printf '%s\n' "$telnet_data" >> "$creds_file"
  fi

  local cred_count
  cred_count=$(wc -l < "$creds_file" 2>/dev/null)

  if (( cred_count == 0 )); then
    check_result_none "Cleartext credentials"
    return
  fi

  log_value "Potential credential exposures" "$cred_count"

  finding_detailed \
    "HIGH" \
    "$CATEGORY_CREDENTIAL" \
    "Cleartext credential exposure in network traffic" \
    "$f" \
    "$cred_count potential credential exposure(s) detected in cleartext protocols (HTTP Basic Auth, FTP PASS, Telnet). Credential material transmitted in cleartext can be intercepted by any network observer." \
    "HIGH" \
    --evidence "$(head -20 "$creds_file")" \
    --recommend "Identify affected hosts and services" \
    --recommend "Determine if credentials are still valid" \
    --recommend "Replace compromised credentials immediately" \
    --recommend "Implement encrypted transport (TLS/SFTP) for affected services"

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "DISCOVERED" "Cleartext credentials: $cred_count found" ""
}

# ─── HTTP Object Export & Recursion ────────────────────────────────────────
_pcap_extract_objects() {
  local f="$1" work="$2"

  report_check_header "HTTP object export"

  local objs="$work/objects"
  mkdir -p "$objs"

  tshark -r "$f" --export-objects http,"$objs" >/dev/null 2>&1 || true

  local extracted
  extracted=$(find "$objs" -type f 2>/dev/null | wc -l)

  if (( extracted == 0 )); then
    check_result_none "Exportable HTTP objects"
    return
  fi

  log_value "Exported HTTP objects" "$extracted"

  local obj_sample
  obj_sample=$(find "$objs" -type f -printf '%p (%s bytes)\n' 2>/dev/null | head -20)
  playbook_output "Exported objects" "$obj_sample" 20

  # Recursively analyze each extracted object
  info "Recursively analyzing $extracted exported artifact(s)..."
  while IFS= read -r -d '' xobj; do
    analyze_one "$xobj"
  done < <(find "$objs" -type f -print0 2>/dev/null)

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
    "network" "EXTRACT" "HTTP objects exported: $extracted" ""
}
