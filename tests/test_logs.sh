#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/tests/helpers.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

test_suite_start "MetaPEAS logs.sh Playbook Tests"

# ─── Fixture 1: syslog with auth failures + sudo abuse ──────────────────────
mkdir -p "$TMP/syslog"
cat > "$TMP/syslog/auth.log" << 'EOF'
Sep 17 03:12:01 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:03 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:05 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:07 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:09 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:11 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:12:13 restore sshd[2345]: Failed password for root from 10.0.0.5 port 4421 ssh2
Sep 17 03:14:22 restore sudo: pam_unix(sudo:session): session opened for user root by bob(uid=1001)
Sep 17 03:14:25 restore sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash
Sep 17 04:00:01 restore CRON[5001]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)
Sep 17 10:30:00 restore sshd[8001]: Accepted password for alice from 192.168.1.50 port 5000 ssh2
Sep 17 10:30:05 restore sshd[8002]: pam_unix(sshd:session): session opened for user alice(uid=1000)
EOF

# ─── Fixture 2: Apache combined log ─────────────────────────────────────────
mkdir -p "$TMP/apache"
cat > "$TMP/apache/access.log" << 'EOF'
192.168.1.10 - - [17/Sep/2026:10:00:01 +0800] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
192.168.1.10 - - [17/Sep/2026:10:00:02 +0800] "GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"
10.0.0.5 - - [17/Sep/2026:10:01:00 +0800] "GET /wp-admin HTTP/1.1" 404 320 "-" "curl/7.68.0"
10.0.0.5 - - [17/Sep/2026:10:01:01 +0800] "POST /wp-login.php HTTP/1.1" 200 800 "-" "curl/7.68.0"
10.0.0.5 - - [17/Sep/2026:10:01:03 +0800] "GET /wp-content/uploads/backdoor.php HTTP/1.1" 200 2048 "-" "curl/7.68.0"
192.168.1.10 - - [17/Sep/2026:10:05:00 +0800] "GET /images/logo.png HTTP/1.1" 200 4096 "http://example.com/" "Mozilla/5.0"
192.168.1.10 - - [17/Sep/2026:10:05:01 +0800] "GET /favicon.ico HTTP/1.1" 404 256 "-" "Mozilla/5.0"
EOF

# ─── Fixture 3: Elasticsearch JSON ──────────────────────────────────────────
mkdir -p "$TMP/es"
cat > "$TMP/es/security.json" << 'EOF'
{"@timestamp":"2026-09-17T03:12:01.000Z","_index":"security-2026.09.17","_type":"log","message":"Failed password for root from 10.0.0.5","source":{"ip":"10.0.0.5"},"user":{"name":"root"},"event":{"code":"515","action":"user-login"}}
{"@timestamp":"2026-09-17T03:12:03.000Z","_index":"security-2026.09.17","message":"Failed password for root from 10.0.0.5","source":{"ip":"10.0.0.5"},"user":{"name":"root"},"event":{"code":"515"}}
{"@timestamp":"2026-09-17T03:14:22.000Z","_index":"audit-2026.09.17","message":"sudo: bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash","user":{"name":"bob"},"event":{"code":"8001"}}
{"@timestamp":"2026-09-17T10:30:00.000Z","_index":"security-2026.09.17","message":"Accepted password for alice from 192.168.1.50","source":{"ip":"192.168.1.50"},"user":{"name":"alice"},"event":{"code":"514"}}
{"@timestamp":"2026-09-17T10:01:00.000Z","_index":"security-2026.09.17","message":"AWS API call using access key AKIAIOSFODNN7EXAMPLE","user":"alice","src_ip":"10.0.0.1","aws":{"access_key_id":"AKIAIOSFODNN7EXAMPLE"}}
EOF

# ─── Fixture 4: Splunk JSON ──────────────────────────────────────────────────
mkdir -p "$TMP/splunk"
cat > "$TMP/splunk/forwarder.json" << 'EOF'
{"_raw":"Sep 17 03:12:01 restore sshd[2345]: Failed password for root from 10.0.0.5","sourcetype":"syslog","_time":"2026-09-17T03:12:01.000+08:00","host":"restore","source":"/var/log/auth.log"}
{"_raw":"Sep 17 03:14:22 restore sudo: pam_unix(sudo:session): session opened for user root by bob","sourcetype":"syslog","_time":"2026-09-17T03:14:22.000+08:00","host":"restore","source":"/var/log/auth.log"}
{"_raw":"Sep 17 10:30:00 restore sshd[8001]: Accepted password for alice from 192.168.1.50","sourcetype":"syslog","_time":"2026-09-17T10:30:00.000+08:00","host":"restore","source":"/var/log/auth.log"}
EOF

# ─── Fixture 5: Windows Event XML (Event 4688 suspicious + 4625 failures) ──
mkdir -p "$TMP/winevents"
cat > "$TMP/winevents/security.evtx.xml" << 'EOF'
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-09-17T03:12:01.0000000Z'/></System>
  <EventData><Data Name='TargetUserName'>root</Data><Data Name='IpAddress'>10.0.0.5</Data><Data Name='LogonType'>10</Data></EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-09-17T03:12:03.0000000Z'/></System>
  <EventData><Data Name='TargetUserName'>root</Data><Data Name='IpAddress'>10.0.0.5</Data><Data Name='LogonType'>10</Data></EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><TimeCreated SystemTime='2026-09-17T03:14:22.0000000Z'/></System>
  <EventData><Data Name='CommandLine'>powershell -enc SQBFRFMgW1...</Data><Data Name='NewProcessName'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data></EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4720</EventID><TimeCreated SystemTime='2026-09-17T10:30:00.0000000Z'/></System>
  <EventData><Data Name='TargetUserName'>backdoor_svc</Data><Data Name='SubjectUserName'>admin</Data></EventData>
</Event>
EOF

# ─── Fixture 6: sensitive file access in syslog-like ────────────────────────
mkdir -p "$TMP/sensitive"
cat > "$TMP/sensitive/access.log" << 'EOF'
2026-09-17T10:00:00Z user=alice action=open path=/etc/shadow result=success
2026-09-17T10:00:05Z user=bob action=read path=/etc/passwd result=success
2026-09-17T10:00:10Z user=charlie action=open path=/var/www/wp-config.php result=success
2026-09-17T10:00:15Z user=admin action=cat path=/etc/sudoers result=failed
2026-09-17T10:05:00Z user=www-data action=read path=/proc/self/environ result=success
EOF

# ─── Fixture 7: IAM credential exposure in JSON log ─────────────────────────
mkdir -p "$TMP/creds"
cat > "$TMP/creds/app.log" << 'EOF'
{"timestamp":"2026-09-17T10:00:00Z","level":"INFO","message":"Connecting to database","config":{"host":"db.internal","password":"s3cret!@#"}}
{"timestamp":"2026-09-17T10:01:00Z","level":"DEBUG","message":"Using AWS credentials","aws":{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}
EOF

echo ""
echo "  ── Test L1: syslog quick-mode — format classification ──"
out=$("$ROOT/metapeas" --no-color "$TMP/syslog/auth.log" 2>&1)
ec=$?
assert_exit_code 0 $ec "syslog quick-mode exits 0"
assert_contains "$out" "auth.log" "syslog identified"
assert_contains "$out" "Format" "Format reported"
assert_contains "$out" "syslog" "syslog format detected"
echo "    ✓ syslog quick-mode works"

echo ""
echo "  ── Test L2: syslog deep — brute-force SSH detection ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/syslog/auth.log" 2>&1)
assert_contains "$out" "brute-force" "Brute force detected in syslog"
assert_contains "$out" "10.0.0.5" "Attacker IP surfaced"
assert_contains "$out" "Failed auths" "Failed auth count reported"
echo "    ✓ SSH brute-force flagged"

echo ""
echo "  ── Test L3: syslog deep — sudo abuse detection ──"
assert_contains "$out" "sudo" "sudo activity mentioned"
assert_contains "$out" "bob" "sudo abuse user surfaced"
echo "    ✓ sudo abuse noted"

echo ""
echo "  ── Test L4: Apache log — suspicious curl/wget ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/apache/access.log" 2>&1)
assert_contains "$out" "access.log" "Apache log identified"
assert_contains "$out" "10.0.0.5" "scanner IP surfaced"
assert_contains "$out" "curl" "curl user-agent detected"
echo "    ✓ Apache log processed, suspicious UA flagged"

echo ""
echo "  ── Test L5: Elasticsearch JSON — quick-mode ──"
out=$("$ROOT/metapeas" --no-color "$TMP/es/security.json" 2>&1)
ec=$?
assert_exit_code 0 $ec "ES JSON quick-mode exits 0"
assert_contains "$out" "Elasticsearch" "ES format label found"
assert_contains "$out" "security-2026.09.17" "index name surfaced"
assert_contains "$out" "ES documents" "document count reported"
echo "    ✓ ES JSON classification + stats work"

echo ""
echo "  ── Test L6: Elasticsearch JSON — deep (credential exposure) ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/es/security.json" 2>&1)
echo "$out" > /tmp/l6_debug_output.txt
ec=$?
assert_exit_code 0 $ec "ES JSON deep-mode exits 0"
assert_contains "$out" "AKIA" "AWS key pattern matched in ES JSON (or skipped if jq missing)"

echo ""
echo "  ── Test L7: Splunk JSON recognized ──"
out=$("$ROOT/metapeas" --no-color "$TMP/splunk/forwarder.json" 2>&1)
ec=$?
assert_exit_code 0 $ec "Splunk JSON exits 0"
assert_contains "$out" "Splunk" "Splunk format label found"
echo "    ✓ Splunk JSON classified"

echo ""
echo "  ── Test L8: CloudWatch JSON recognized ──"
cat > "$TMP/cw.json" << 'EOF'
{"timestamp":"2026-09-17T10:00:00.000Z","message":"User login successful","user":"alice","src_ip":"192.168.1.50"}
{"timestamp":"2026-09-17T10:01:00.000Z","message":"Failed password for root","user":"root","src_ip":"10.0.0.5"}
EOF
out=$("$ROOT/metapeas" --no-color "$TMP/cw.json" 2>&1)
ec=$?
assert_exit_code 0 $ec "CloudWatch JSON exits 0"
assert_contains "$out" "CloudWatch" "CloudWatch format label found"
echo "    ✓ CloudWatch JSON classified"

echo ""
echo "  ── Test L9: journald JSON export recognized ──"
cat > "$TMP/journald.json" << 'EOF'
{"__CURSOR":"s=ABC123","__REALTIME_TIMESTAMP":"12345678901234567","__MONOTONIC_TIMESTAMP":"1234567890123456","_BOOT_ID":"abc123","_MACHINE_ID":"def456","_HOSTNAME":"node1","_UID":"0","_GID":"0","_SYSTEMD_SLICE":"system.slice","_SYSTEMD_UNIT":"sshd.service","PRIORITY":"6","CODE_FILE":"src/login/ssh-auth.c","CODE_LINE":"420","CODE_FUNCTION":"auth_callback","MESSAGE":"Failed password for root from 10.0.0.5 port 4421 ssh2","_COMM":"sshd","_EXE":"/usr/sbin/sshd","_SYSTEMD_INVOKER":"uid=0","_SYSTEMD_OWNER_UID":"1000","log_level":"info"}
{"__CURSOR":"s=ABC124","__REALTIME_TIMESTAMP":"12345678911234567","PRIORITY":"6","MESSAGE":"sudo: pam_unix(sudo:session): session opened for user root by bob","_COMM":"sudo","log_level":"info"}
EOF
out=$("$ROOT/metapeas" --no-color "$TMP/journald.json" 2>&1)
ec=$?
assert_exit_code 0 $ec "journald JSON exits 0"
assert_contains "$out" "journald" "journald format label found"
assert_contains "$out" "Journald entries" "journald entry count reported"
echo "    ✓ journald JSON classified"

echo ""
echo "  ── Test L10: timeline gap detection (syslog fixture with gaps) ──"
# Create a syslog file with a clear time gap
mkdir -p "$TMP/gap"
cat > "$TMP/gap/log.txt" << 'EOF'
Sep 17 03:00:00 server sshd[1000]: Accepted password for alice
Sep 17 03:00:05 server sshd[1001]: Accepted password for bob
Sep 17 10:00:00 server sshd[1002]: Accepted password for charlie
Sep 17 10:00:05 server sshd[1003]: Accepted password for dave
EOF
out=$("$ROOT/metapeas" --no-color --deep "$TMP/gap/log.txt" 2>&1)
# A ~7-hour gap should be detected as a timeline gap
assert_contains "$out" "gap" "Timeline gap mentioned (case-insensitive)"
echo "    ✓ Timeline gap detection fires on obvious gap"

echo ""
echo "  ── Test L11: sensitive file access detection ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/sensitive/access.log" 2>&1)
assert_contains "$out" "Sensitive file access" "sensitive file access mentioned"
assert_contains "$out" "/etc/shadow" "shadow access surfaced"
assert_contains "$out" "/wp-config.php" "wp-config access surfaced"
echo "    ✓ sensitive path access flagged"

echo ""
echo "  ── Test L12: AWS credential exposure in JSON ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/creds/app.log" 2>&1)
assert_contains "$out" "AKIA" "AWS access key pattern detected in JSON log"
assert_contains "$out" "password" "password field in JSON logged"
echo "    ✓ JSON credential exposure caught"

echo ""
echo "  ── Test L13: Windows Event XML — classified correctly ──"
out=$("$ROOT/metapeas" --no-color "$TMP/winevents/security.evtx.xml" 2>&1)
ec=$?
assert_exit_code 0 $ec "Windows XML exits 0"
assert_contains "$out" "Format" "Format reported for Windows XML"
assert_contains "$out" "Event" "Event records mentioned"
echo "    ✓ Windows Event XML recognized as log format"

echo ""
echo "  ── Test L14: Windows Event XML — 4625 brute-force + 4688 encoded cmd ──"
out=$("$ROOT/metapeas" --no-color --deep "$TMP/winevents/security.evtx.xml" 2>&1)
assert_contains "$out" "4625" "Event ID 4625 (logon failure) surface check"
assert_contains "$out" "4688" "Event ID 4688 (process creation) surface check"
assert_contains "$out" "powershell" "suspicious command line in 4688 flagged"
echo "    ✓ Windows Event XML deep-mode patterns fire"

echo ""
echo "  ── Test L15: --no-juice disables log juicy scan ──"
out=$("$ROOT/metapeas" --no-color --no-juice "$TMP/sensitive/access.log" 2>&1)
assert_not_contains "$out" "JUICY" "no JUICY section without juicy"
assert_contains "$out" "access.log" "file still identified"
echo "    ✓ --no-juice respected for logs"

echo ""
echo "  ── Test L17: scattered flag across 3 log lines is detected ──"
# Flag deliberately split: "flag{" on line 1, payload on line 2, "}" on line 3
mkdir -p "$TMP/scatter"
cat > "$TMP/scatter/scattered.log" << 'EOF'
2026-09-17T03:12:01Z server app: session token flag{
2026-09-17T03:12:02Z server app: payload abc123-def456-ghi789
2026-09-17T03:12:03Z server app: session closed, status ok}
2026-09-17T03:12:04Z server app: next request processed
EOF
out=$("$ROOT/metapeas" --no-color --deep "$TMP/scatter/scattered.log" 2>&1)
assert_contains "$out" "flag{" "Scattered flag detected (flag{ present in output)"
assert_contains "$out" "scattered" "Scatter detection annotation present"
echo "    ✓ Scattered flag across 3 lines is detected"

echo ""
echo "  ── Test L18: empty / minimal file does not crash ──"
echo "hello" > "$TMP/minimal.txt"
out=$("$ROOT/metapeas" --no-color "$TMP/minimal.txt" 2>&1)
ec=$?
assert_exit_code 0 $ec "minimal file exits 0"
assert_contains "$out" "Plain text" "falls back to plain text"
echo "    ✓ minimal file handled gracefully"

echo ""
echo "  ── Test L17: multiple log files in directory ──"
mkdir -p "$TMP/multi"
cp "$TMP/syslog/auth.log" "$TMP/multi/"
cp "$TMP/apache/access.log" "$TMP/multi/"
out=$("$ROOT/metapeas" --no-color "$TMP/multi/" 2>&1)
ec=$?
assert_exit_code 0 $ec "multi-file dir scan exits 0"
assert_contains "$out" "auth.log" "auth.log found in multi-file scan"
assert_contains "$out" "access.log" "access.log found in multi-file scan"
echo "    ✓ directory with multiple log types processed"

echo ""
echo "  ── Test L19: web access-log attack indicators ──"
mkdir -p "$TMP/webattack"
{
  for n in $(seq 1 25); do
    printf '203.0.113.9 - - [17/Sep/2026:10:%02d:00 +0800] "GET /admin-%d HTTP/1.1" 404 320 "-" "Mozilla/5.0"\n' "$((n % 60))" "$n"
  done
  for n in $(seq 1 12); do
    printf '203.0.113.9 - - [17/Sep/2026:10:%02d:00 +0800] "GET /broken-%d HTTP/1.1" 500 128 "-" "Mozilla/5.0"\n' "$((n % 60))" "$n"
  done
  cat << 'EOF'
203.0.113.9 - - [17/Sep/2026:10:20:00 +0800] "GET /search?q=test;cat%20/etc/passwd HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.9 - - [17/Sep/2026:10:20:01 +0800] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.9 - - [17/Sep/2026:10:20:02 +0800] "GET /item?id=1%27%20union%20select%20password%20from%20users HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.9 - - [17/Sep/2026:10:20:03 +0800] "GET /download?file=../../etc/passwd HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.9 - - [17/Sep/2026:10:20:04 +0800] "GET /.env HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.9 - - [17/Sep/2026:10:20:05 +0800] "GET /wp-login.php HTTP/1.1" 200 512 "-" "sqlmap/1.8#stable"
203.0.113.9 - - [17/Sep/2026:10:20:06 +0800] "GET /tmp/payload.sh HTTP/1.1" 200 512 "-" "Mozilla/5.0"
EOF
} > "$TMP/webattack/access.log"
out=$("$ROOT/metapeas" --no-color "$TMP/webattack/access.log" 2>&1)
ec=$?
assert_exit_code 0 $ec "web attack log scan exits 0"
assert_contains "$out" "Web attack indicators" "web attack section rendered"
assert_contains "$out" "Abnormal web error-status volume" "status spike flagged"
assert_contains "$out" "Potential command injection" "command injection flagged"
assert_contains "$out" "Potential XSS pattern" "XSS flagged"
assert_contains "$out" "Potential SQL injection" "SQLi flagged"
assert_contains "$out" "Potential path traversal" "path traversal flagged"
assert_contains "$out" "Request for known exploit path" "exploit path flagged"
assert_contains "$out" "Suspicious executable/script fetched over HTTP" "suspicious download flagged"
assert_contains "$out" "Web vulnerability scanner or probe" "scanner user-agent flagged"
echo "    ✓ web attack indicators detected in access log"

echo ""
echo "  ── Test L20: clean web log produces no attack findings ──"
mkdir -p "$TMP/webclean"
printf '192.0.2.10 - - [17/Sep/2026:11:00:00 +0800] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n' > "$TMP/webclean/access.log"
printf '192.0.2.10 - - [17/Sep/2026:11:00:01 +0800] "GET /about.html HTTP/1.1" 200 2048 "-" "Mozilla/5.0"\n' >> "$TMP/webclean/access.log"
out=$("$ROOT/metapeas" --no-color "$TMP/webclean/access.log" 2>&1)
ec=$?
assert_exit_code 0 $ec "clean web log scan exits 0"
assert_not_contains "$out" "Potential command injection" "clean log has no injection finding"
assert_not_contains "$out" "Web vulnerability scanner or probe" "clean log has no scanner finding"
assert_not_contains "$out" "Abnormal web error-status volume" "clean log has no status spike finding"
echo "    ✓ clean web log produces no attack findings"

test_suite_end
