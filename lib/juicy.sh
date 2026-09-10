#!/usr/bin/env bash
# MetaPEAS — Juicy String Pattern Engine
# Heavy regex matching across every artifact's printable strings (and filename)
# for flags, credentials, keys, tokens, hashes, and other high-value content.
# Runs automatically for every dispatched artifact via _playbook_dispatch.

# ─── Toggle & Bounds ────────────────────────────────────────────────────────
JUICY_SCAN="${JUICY_SCAN:-1}"
JUICE_MAX_MB="${JUICE_MAX_MB:-512}"

# Base64-encoded flag hits found in the current artifact (shared with juicy_scan).
JUICE_B64_HITS=0

# ─── Pattern Groups ─────────────────────────────────────────────────────────
# Each group: LABEL | SEV | CAT | RE (PCRE). Group sets are selected per module.

declare -A JUICY_GROUP_LABEL JUICY_GROUP_SEV JUICY_GROUP_CAT JUICY_GROUP_RE

JUICY_GROUP_LABEL[flags]="CTF flag"
JUICY_GROUP_SEV[flags]="HIGH"
JUICY_GROUP_CAT[flags]="HIDDEN_DATA"
JUICY_GROUP_RE[flags]='\b(?:flag|ctf|picoCTF|H4G|\w*CTF)\{[A-Za-z0-9_\-./+=]{1,512}\}'

JUICY_GROUP_LABEL[ssh_keys]="SSH/PGP private key"
JUICY_GROUP_SEV[ssh_keys]="HIGH"
JUICY_GROUP_CAT[ssh_keys]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[ssh_keys]='-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|PRIVATE KEY BLOCK|ssh-(?:rsa|ed25519|dss|ecdsa) AAAA[0-9A-Za-z+/]{16,}'

JUICY_GROUP_LABEL[cloud_keys]="Cloud/API key"
JUICY_GROUP_SEV[cloud_keys]="HIGH"
JUICY_GROUP_CAT[cloud_keys]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[cloud_keys]='\b(?:AKIA|ASIA|A3T[A-Z0-9]|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b|AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[0-9A-Za-z]{36,}|glpat-[0-9A-Za-z\-_]{20,}|(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|\bAC[0-9a-f]{32}\b'

JUICY_GROUP_LABEL[jwt_bearer]="JWT/bearer token"
JUICY_GROUP_SEV[jwt_bearer]="HIGH"
JUICY_GROUP_CAT[jwt_bearer]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[jwt_bearer]='\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b|(?:Authorization|Bearer):\s*Bearer [A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+'

JUICY_GROUP_LABEL[secrets]="Secret/token assignment"
JUICY_GROUP_SEV[secrets]="POTENTIAL"
JUICY_GROUP_CAT[secrets]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[secrets]='\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|refresh[_-]?token|secret[_-]?key|private[_-]?key|session[_-]?id|account[_-]?key|consumer[_-]?secret)\b[ \t=:]*[A-Za-z0-9_\-+/=.]{8,128}'

JUICY_GROUP_LABEL[passwords]="Password assignment"
JUICY_GROUP_SEV[passwords]="POTENTIAL"
JUICY_GROUP_CAT[passwords]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[passwords]='\b(?:password|passwd|pwd|passphrase)\b[ \t=:]\S{4,128}'

JUICY_GROUP_LABEL[connection_uris]="Database/URI connection string"
JUICY_GROUP_SEV[connection_uris]="POTENTIAL"
JUICY_GROUP_CAT[connection_uris]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[connection_uris]='\b(?:postgres|postgresql|mysql|mariadb|sqlserver|redis|mongodb(?:\+srv)?|amqp|amqps|ftp|sftp|imap|imaps|pop3|pop3s|smtp)://\S{4,200}|jdbc:[a-z0-9]+://\S{4,200}'

JUICY_GROUP_LABEL[hashes]="Password hash"
JUICY_GROUP_SEV[hashes]="POTENTIAL"
JUICY_GROUP_CAT[hashes]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[hashes]='\$(?:2[aby]|5|6|1)\$[./0-9A-Za-z]{2,}(?:\$[./0-9A-Za-z]{20,})?|\$apr1\$[./0-9A-Za-z]{2,}\$[./0-9A-Za-z]{20,}|\$[PH]\$[./0-9A-Za-z]{30,}|\{SHA\}[0-9A-Za-z+/]{20,}={0,2}'

JUICY_GROUP_LABEL[usernames]="Username assignment"
JUICY_GROUP_SEV[usernames]="INTERESTING"
JUICY_GROUP_CAT[usernames]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[usernames]='\b(?:username|uname|login|user(?:name)?|admin[_ ]?user|dbuser)\b[ \t=:]\S{3,64}'

JUICY_GROUP_LABEL[query_creds]="Credential in URI query"
JUICY_GROUP_SEV[query_creds]="INTERESTING"
JUICY_GROUP_CAT[query_creds]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[query_creds]='[?&](?:token|key|apikey|api[_-]?key|password|pass|auth|sig|secret|access[_-]?key?)[=][A-Za-z0-9%_\-+.]{4,96}'

JUICY_GROUP_LABEL[emails]="Email address"
JUICY_GROUP_SEV[emails]="INTERESTING"
JUICY_GROUP_CAT[emails]="RECONNAISSANCE"
JUICY_GROUP_RE[emails]='\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'

JUICY_GROUP_LABEL[certs]="PEM certificate"
JUICY_GROUP_SEV[certs]="INTERESTING"
JUICY_GROUP_CAT[certs]="HIDDEN_DATA"
JUICY_GROUP_RE[certs]='-----BEGIN CERTIFICATE-----|-----BEGIN CERTIFICATE REQUEST-----'

JUICY_GROUP_LABEL[webhooks_bots]="Webhook/bot token"
JUICY_GROUP_SEV[webhooks_bots]="HIGH"
JUICY_GROUP_CAT[webhooks_bots]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[webhooks_bots]='discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_\-]{20,}|\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{30,}\b'

JUICY_GROUP_LABEL[docker_auth]="Docker registry auth blob"
JUICY_GROUP_SEV[docker_auth]="INTERESTING"
JUICY_GROUP_CAT[docker_auth]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[docker_auth]='"auth"\s*:\s*"[A-Za-z0-9+/=]{20,}"'

# Per-module extras (deep mode only)
declare -A JUICY_MODULE_EXTRA
JUICY_MODULE_EXTRA[pcap]="http_auth ntlmssp"
JUICY_MODULE_EXTRA[memory]="env_secrets cli_secrets"
JUICY_MODULE_EXTRA[image]="stego_hints"
JUICY_MODULE_EXTRA[audio]="stego_hints"
JUICY_MODULE_EXTRA[video]="stego_hints"
JUICY_MODULE_EXTRA[document]="macro_secrets"
JUICY_MODULE_EXTRA[database]=""
JUICY_MODULE_EXTRA[disk]=""
JUICY_MODULE_EXTRA[ntfs]=""
JUICY_MODULE_EXTRA[linux]=""
JUICY_MODULE_EXTRA[windows]=""
JUICY_MODULE_EXTRA[executable]=""
JUICY_MODULE_EXTRA[archive]=""

JUICY_GROUP_LABEL[http_auth]="HTTP basic/bearer auth"
JUICY_GROUP_SEV[http_auth]="HIGH"
JUICY_GROUP_CAT[http_auth]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[http_auth]='Authorization: Basic [A-Za-z0-9+/=]{8,200}|Authorization: Bearer [A-Za-z0-9_\-.]{10,600}'

JUICY_GROUP_LABEL[ntlmssp]="NTLM challenge/response"
JUICY_GROUP_SEV[ntlmssp]="INTERESTING"
JUICY_GROUP_CAT[ntlmssp]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[ntlmssp]='NTLMSSP[0-9A-Za-z_\-.]{0,8}|NEGOTIATE_MESSAGE|CHALLENGE_MESSAGE|AUTHENTICATE_MESSAGE'

JUICY_GROUP_LABEL[env_secrets]="Credential in environment"
JUICY_GROUP_SEV[env_secrets]="HIGH"
JUICY_GROUP_CAT[env_secrets]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[env_secrets]='\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|PGPASSWORD|MYSQL_PWD|GITHUB_TOKEN|SLACK_TOKEN|TELEGRAM_BOT_TOKEN|DISCORD_TOKEN|STRIPE_SECRET_KEY|AZURE_(?:STORAGE|CLIENT)_[A-Z_]+|SPRING_DATASOURCE_PASSWORD|JENKINS_PASSWORD|GITLAB_TOKEN)\b[ \t=:]*\S{6,128}'

JUICY_GROUP_LABEL[cli_secrets]="Secret on command line"
JUICY_GROUP_SEV[cli_secrets]="POTENTIAL"
JUICY_GROUP_CAT[cli_secrets]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[cli_secrets]='--(?:password|token|secret|apikey|access-key)[= ][^[:space:]]{4,128}|-p [^[:space:]]{4,64}'

JUICY_GROUP_LABEL[stego_hints]="Steganography tooling hint"
JUICY_GROUP_SEV[stego_hints]="INTERESTING"
JUICY_GROUP_CAT[stego_hints]="HIDDEN_DATA"
JUICY_GROUP_RE[stego_hints]='\b(?:sstv|morse|dtmf|slow[\- ]?scan|stegano|outguess|stegsolve|jsteg|steg\b|radio|spectrogram)\b'

JUICY_GROUP_LABEL[macro_secrets]="Office macro secret handling"
JUICY_GROUP_SEV[macro_secrets]="INTERESTING"
JUICY_GROUP_CAT[macro_secrets]="COLLECTION"
JUICY_GROUP_RE[macro_secrets]='\b(vbPassword|OpenTextFile|ReadLine|StrReverse|GetSetting|GetEnv)\b'

# ─── Group Selection ────────────────────────────────────────────────────────
JUICY_BASE_GROUPS="flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
JUICY_DEEP_GROUPS="usernames query_creds emails certs webhooks_bots docker_auth"

_juicy_groups_for() {
  local module="$1"
  local out="$JUICY_BASE_GROUPS"
  if [[ "$MODE" == "deep" ]]; then
    out="$out $JUICY_DEEP_GROUPS"
    out="$out ${JUICY_MODULE_EXTRA[$module]:-}"
  fi
  printf '%s\n' "$out"
}

# ─── Strings Cache (once per artifact, re-used across patterns) ─────────────
_juicy_cache() {
  local f="$1"
  [[ -r "$f" ]] || return 1
  local key
  key=$(printf '%s' "$f" | md5sum | awk '{print $1}')
  local dir="$TMPROOT/juice"
  mkdir -p "$dir"
  local cache="$dir/$key.txt"
  [[ -s "$cache" ]] && { echo "$cache"; return 0; }

  local sz cap
  sz=$(size_bytes "$f")
  cap=$((JUICE_MAX_MB * 1024 * 1024))

  if (( sz > cap )); then
    head -c "$cap" "$f" 2>/dev/null | timeout 20 sh -c 'strings -n 4 -a - && echo && strings -n 4 -a -el -' > "$cache" 2>/dev/null || true
  else
    { timeout 20 strings -n 4 -a "$f" 2>/dev/null; timeout 20 strings -n 4 -a -el "$f" 2>/dev/null; } > "$cache" 2>/dev/null || true
  fi

  [[ -s "$cache" ]] && { echo "$cache"; return 0; }
  return 1
}

# ─── Findings ───────────────────────────────────────────────────────────────
# First cache line (strings index + full text) that contains the hit — the
# grep-style "sneak peek" context around a matched secret.
_juicy_context_line() {
  local cache="$1" hit="$2"
  [[ -r "$cache" ]] || return 1
  grep -aFn -m1 -F -- "$hit" "$cache" 2>/dev/null || return 1
}

_juicy_emit() {
  local sev="$1" cat="$2" label="$3" f="$4" module="$5"
  shift 5
  local cache="$1"
  shift

  local -a ev=()
  ev+=( --evidence "Pattern: ${label} (module: ${module})" )
  local line ctx_mode=0
  for line in "$@"; do
    if [[ "$line" == "--" ]]; then
      ctx_mode=1
      continue
    fi
    if (( ctx_mode )); then
      ev+=( --evidence "Context: ${line}" )
    else
      ev+=( --evidence "Matched: ${line}" )
    fi
  done

  local rec1
  case "$sev" in
    HIGH)
      rec1="Confirmed likely secret/flag; validate and rotate if real" ;;
    POTENTIAL)
      rec1="Assess whether the matched credential is live or historical" ;;
    *)
      rec1="Review matched strings for investigative value" ;;
  esac

  finding_detailed \
    "$sev" "$cat" \
    "Juicy strings: ${label}" \
    "$f" \
    "Artifact content matched ${label} indicators in ${module} context. High-value strings warrant extraction, validation, and correlation with other case artifacts." \
    "MEDIUM" \
    "${ev[@]}" \
    --recommend "$rec1" \
    --recommend "Search the case for related artifacts or lateral usage of the same string" \
    --recommend "Extract surrounding bytes and verify against original evidence"
}

_juicy_filename_finding() {
  local sev="$1" cat="$2" title="$3" f="$4" base="$5"
  finding_detailed \
    "$sev" "$cat" "$title" "$f" \
    "The filename '${base}' is a high-value artifact indicator (flag, private key, or credential store)." \
    "MEDIUM" \
    --evidence "Filename: ${base}" \
    --recommend "Analyze this file's contents and extraction origin" \
    --recommend "Check for related renames, copies, or exfiltration routes"
}

# ─── Base64-Encoded Flag Detection ──────────────────────────────────────────
# Flags are often stored obfuscated in EXIF/IPTC metadata, comments, or stego
# payloads. Decodes base64-looking strings in the artifact and reports any that
# decode to a CTF flag pattern. Bounded and low-noise: only fired when the
# decoded bytes actually contain a flag. Sets JUICE_B64_HITS for callers.
_juicy_base64_flags() {
  local f="$1" module="$2" cache="$3"
  local toks tok dec flag ctx
  toks=$(grep -aoP '(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])' "$cache" 2>/dev/null \
    | awk 'length($0) <= 300' | head -n 3000 | sort -u | head -n 25 || true)
  [[ -n "$toks" ]] || return 0

  while IFS= read -r tok; do
    [[ -n "$tok" ]] || continue
    (( ${#tok} % 4 == 1 )) && continue

    dec=$(printf '%s' "$tok" | base64 -d 2>/dev/null | strings -a || true)
    [[ -n "$dec" ]] || continue
    flag=$(printf '%s' "$dec" | grep -aoP "${JUICY_GROUP_RE[flags]}" 2>/dev/null | head -1 || true)
    [[ -n "$flag" ]] || continue

    ctx=$(_juicy_context_line "$cache" "$tok" 2>/dev/null || true)
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Base64-encoded CTF flag in artifact" \
      "$f" \
      "A base64 string in the artifact decodes to a CTF flag, indicating the flag value was encoded/obfuscated in place — common in EXIF/IPTC fields, XML/XMP comments, registry values, and stego payloads." \
      "HIGH" \
      --evidence "Matched: ${flag}" \
      --evidence "Encoded: ${tok}" \
      ${ctx:+--evidence "Context: ${ctx}"} \
      --recommend "Decode and submit the flag; record the metadata field or byte offset where it surfaced" \
      --recommend "Scan the same field for further base64/hex-encoded values"

    JUICE_B64_HITS=$((JUICE_B64_HITS + 1))
    (( JUICE_B64_HITS >= 5 )) && break
  done <<< "$toks"
  return 0
}

# ─── Filename Scan (cheap, always on) ───────────────────────────────────────
_juicy_filename_scan() {
  local f="$1"
  local base bl
  base=$(basename "$f")
  bl="${base,,}"

  if [[ "$bl" =~ (^|[._-])(flag|\.flag|flag[0-9a-z]*)(\.|$) ]] || [[ "$bl" =~ ^flag\{ ]]; then
    _juicy_filename_finding "HIGH" "$CATEGORY_HIDDEN_DATA" "Flag artifact filename" "$f" "$base"
    return
  fi

  case "$bl" in
    id_rsa|id_dsa|id_ed25519|id_ecdsa|id_rsa.pub|id_dsa.pub|id_ed25519.pub)
      _juicy_filename_finding "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" "SSH identity artifact" "$f" "$base" ;;
    *.pem|*.pfx|*.p12|*.pkcs12|*.der|*.jks|keystore*)
      _juicy_filename_finding "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" "Private key/keystore artifact" "$f" "$base" ;;
    .env|.env.*|.aws/*|credentials|.git-credentials|.htpasswd|wallet.dat|*.key|secret*.yaml|secret*.yml|.dockercfg)
      _juicy_filename_finding "POTENTIAL" "$CATEGORY_CREDENTIAL_ACCESS" "Credentials/config artifact" "$f" "$base" ;;
  esac
}

# ─── Engine Entry Point ─────────────────────────────────────────────────────
juicy_scan() {
  local f="$1" module="${2:-generic}"

  (( JUICY_SCAN )) || return 0
  [[ -f "$f" ]] || return 0

  if ! declare -F report_check_header >/dev/null 2>&1 || ! declare -F finding_detailed >/dev/null 2>&1; then
    return 0
  fi

  _juicy_filename_scan "$f"
  (( JUICY_SCAN )) || return 0

  local cache
  cache=$(_juicy_cache "$f") || return 0

  (( QUIET )) || report_check_header "Juicy pattern scan ($module)"

  local groups module_group
  groups=$(_juicy_groups_for "$module")

  local matched=0 high=0 b64hits=0
  local group re sev cat label hits lines cap ctx
  cap=8
  [[ "$MODE" == "quick" ]] && cap=5

  for group in $groups; do
    [[ -n "${JUICY_GROUP_RE[$group]:-}" ]] || continue
    re="${JUICY_GROUP_RE[$group]}"
    sev="${JUICY_GROUP_SEV[$group]}"
    cat="${JUICY_GROUP_CAT[$group]}"
    label="${JUICY_GROUP_LABEL[$group]}"

    hits=$(grep -aoiPe "$re" "$cache" 2>/dev/null | sort -u | head -n "$cap" || true)

    if [[ -n "$hits" ]]; then
      matched=$((matched + 1))
      [[ "$sev" == "HIGH" ]] && high=$((high + 1))

      lines=()
      ctx=()
      local nctx=0 hit ctxline
      while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        lines+=( "${line:0:160}" )
        if (( nctx < 3 )); then
          if ctxline=$(_juicy_context_line "$cache" "$line"); then
            ctx+=( "${ctxline:0:200}" )
            nctx=$((nctx + 1))
          fi
        fi
      done <<< "$hits"

      if (( ${#ctx[@]} )); then
        _juicy_emit "$sev" "$cat" "$label" "$f" "$module" "$cache" "${lines[@]}" "--" "${ctx[@]}"
      else
        _juicy_emit "$sev" "$cat" "$label" "$f" "$module" "$cache" "${lines[@]}"
      fi
    fi
  done

  # Base64-encoded flags (e.g. EXIF License field holding an encoded flag)
  JUICE_B64_HITS=0
  _juicy_base64_flags "$f" "$module" "$cache"
  b64hits=$JUICE_B64_HITS

  # Aggregated severity rules
  if (( high > 0 )) || (( b64hits > 0 )); then
    finding_detailed \
      "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
      "High-value secret material present in artifact" \
      "$f" \
      "At least one high-confidence secret/flag pattern ($high group(s)) matched in the artifact's strings. Prioritize manual review of this artifact." \
      "HIGH" \
      --evidence "High-confidence groups matched: $high" \
      --recommend "Manually inspect this artifact first in the investigation" \
      --recommend "Correlate the secret with observed network/filesystem activity"
  fi

  if (( matched >= 4 )); then
    finding_detailed \
      "INTERESTING" "$CATEGORY_COLLECTION" \
      "Multiple juicy pattern groups matched" \
      "$f" \
      "The artifact simultaneously matches $matched distinct credential/secret pattern families, increasing the likelihood of captured sensitive content." \
      "LOW" \
      --evidence "Groups matched: $matched" \
      --recommend "Systematically extract all matched strings with offsets" \
      --recommend "Review artifact origin and capture context"
  fi

  if (( matched == 0 )) && (( b64hits == 0 )) && ! (( QUIET )); then
    check_result_none "Juicy patterns ($module)"
  fi
}

# ─── Render-time Highlight Regex ────────────────────────────────────────────
# Union of every juicy group pattern, consumed by _evidence_highlight_line()
# in lib/findings.sh so evidence lines get grep-style highlighting.
JUICY_HL_RE=""
for _juice_hl_group in "${!JUICY_GROUP_RE[@]}"; do
  [[ -n "${JUICY_GROUP_RE[$_juice_hl_group]:-}" ]] || continue
  if [[ -n "$JUICY_HL_RE" ]]; then
    JUICY_HL_RE="${JUICY_HL_RE}|${JUICY_GROUP_RE[$_juice_hl_group]}"
  else
    JUICY_HL_RE="${JUICY_GROUP_RE[$_juice_hl_group]}"
  fi
done