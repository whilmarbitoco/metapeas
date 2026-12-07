#!/usr/bin/env bash
# MetaPEAS — Juicy String Pattern Engine
# Heavy regex matching across every artifact's printable strings (and filename)
# for flags, credentials, keys, tokens, hashes, and other high-value content.
# Runs automatically for every dispatched artifact via _playbook_dispatch.

# ─── Scatter Detection Pass ──────────────────────────────────────────────────
# Reassembles consecutive lines from text artifacts and runs juicy group
# regexes against the assembled candidates. Catches flags/credentials split
# across line boundaries (e.g. "flag{" on line N, "abc...}" on line N+2).
# Bounded: window size, hit cap, group whitelist, text-only (binary uses
# the existing strings-cache path which already concatenates printable runs).

JUICY_SCATTER_WINDOW="${JUICY_SCATTER_WINDOW:-5}"
JUICY_SCATTER_CAP="${JUICY_SCATTER_CAP:-3}"
JUICY_SCATTER_GROUPS="flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"

# Quick heuristic: 95% printable ASCII+common-whitespace in the first 8 KB → text.
_juicy_is_text_file() {
  local f="$1"
  [[ -r "$f" && -s "$f" ]] || return 1
  local printable total
  read -r total < <(head -c 8192 "$f" 2>/dev/null | wc -c || echo 0)
  (( total == 0 )) && return 1
  read -r printable < <(head -c 8192 "$f" 2>/dev/null | tr -d '[:print:]\t\n\r' | wc -c || echo 0)
  (( printable * 100 / total <= 5 ))
}

# Scatter detection: slide a window over consecutive raw-file lines, join,
# and check against scatter-friendly juicy groups. Prevents flags/credentials
# split across line boundaries from slipping through the single-line pass.
_juicy_scatter_detect() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0
  [[ -n "${JUICY_SCATTER_GROUPS:-}" ]] || return 0

  local use_raw=0
  _juicy_is_text_file "$f" && use_raw=1

  if (( use_raw )); then
    # Raw file path: read lines directly, slide window over consecutive lines.
    local window="${JUICY_SCATTER_WINDOW:-5}"
    local cap="${JUICY_SCATTER_CAP:-3}"
    local max_lines=${JUICY_SCATTER_MAX_LINES:-400}
    local total_lines=0
    local line_i=0
    local -a window_lines=()
    local line joined matched groups="flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
    local sev cat label re hit match_key off

    # Scatter detection helper: produce a whitespace-stripped joined string
    # and a scatter-tuned regex per group. The original group regex uses \b
    # and restrictive char classes that assume single-line content; for scatter
    # we strip whitespace and relax the pattern so fragmented flags/credentials
    # spanning line boundaries are still matched.
    _juicy_scatter_match() {
      local joined="$1" stripped="$2" group="$3" re="$4"
      # Remove leading \b for scatter (whitespace-stripped content has unreliable boundaries)
      local scatter_re="${re#\\b}"
      # flags group: relax the brace content class so non-class chars (spaces, colons,
      # etc.) between { and } do not break the match
      if [[ "$group" == "flags" ]]; then
        scatter_re="${JUICY_GROUP_RE[flags]}"
      fi
      printf '%s' "$stripped" | grep -aoiPe "$scatter_re" 2>/dev/null | head -1 || true
    }

    # Build one combined pattern so each window costs a single grep process
    # instead of one per group (the old approach made --deep unbounded on logs).
    local combined_re="" group re
    for group in $groups; do
      re="${JUICY_GROUP_RE[$group]:-}"
      [[ -n "$re" ]] || continue
      combined_re="${combined_re}${combined_re:+|}${re}"
    done

    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      window_lines+=("$line")
      total_lines=$((total_lines + 1))
      (( total_lines > max_lines )) && break

      if (( ${#window_lines[@]} >= window )); then
        joined=$(printf '%s ' "${window_lines[@]}")
        stripped=$(printf '%s' "$joined" | tr -d '[:space:]')
        hit=$(printf '%s' "$stripped" | grep -aoiPe "$combined_re" 2>/dev/null | head -1 || true)
        [[ -n "$hit" ]] || { window_lines=("${window_lines[@]:1}"); continue; }
        hit_group=""
        for group in $groups; do
          re="${JUICY_GROUP_RE[$group]:-}"
          [[ -n "$re" ]] || continue
          if printf '%s' "$hit" | grep -aqiPe "$re"; then
            hit_group="$group"
            break
          fi
        done
        [[ -n "$hit_group" ]] || { window_lines=("${window_lines[@]:1}"); continue; }
        group="$hit_group"
        match_key="${group}\t${hit:0:120}"
          if ! _juice_seen "$match_key" scatter; then
            continue
          fi
          sev="${JUICY_GROUP_SEV[$group]:-}"
          cat="${JUICY_GROUP_CAT[$group]:-}"
          label="${JUICY_GROUP_LABEL[$group]:-}"
          off=$(grep -aobF -m1 -f <(printf '%s' "$hit") "$f" 2>/dev/null | head -1 | cut -d: -f1 || echo 0)
          finding_detailed \
            "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
            "Juicy strings: ${label} (scattered across lines)" \
            "$f" \
            "Log entries ${label} indicator assembled from ${window}-line window (lines $((total_lines - window + 1))–${total_lines}). The single-line pass did not catch this — the pattern was fragmented across consecutive log entries." \
            "MEDIUM" \
            --evidence "Matched: ${hit:0:200}" \
            --evidence "Window: ${window} lines" \
            --evidence "Assembled content: ${joined:0:300}" \
            ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
            --recommend "Reassemble surrounding log entries to recover the full secret/flag" \
            --recommend "Check neighboring entries for additional fragments" \
            --recommend "Rotate the credential if live; submit the flag if CTF"
          ttp_annotate "$LAST_FID" "$(ttp_of_group "$group" 2>/dev/null)" 2>/dev/null
          (( cap-- > 0 )) || break 2
        # Slide: drop the oldest line
        window_lines=("${window_lines[@]:1}")
      fi
    done < "$f"

    # EOF: check any remaining lines in the window (handles files shorter
    # than the configured window size — e.g. a 3-line file with a 5-line window).
    if (( ${#window_lines[@]} >= 2 )); then
      local actual_window=${#window_lines[@]}
      local start_line=$(( total_lines - actual_window + 1 ))
      joined=$(printf '%s ' "${window_lines[@]}")
      stripped=$(printf '%s' "$joined" | tr -d '[:space:]')
      for group in $groups; do
        re="${JUICY_GROUP_RE[$group]:-}"
        [[ -n "$re" ]] || continue
        hit=$(_juicy_scatter_match "$joined" "$stripped" "$group" "$re")
        [[ -n "$hit" ]] || continue
        match_key="${group}\t${hit:0:120}"
        if ! _juice_seen "$match_key" scatter; then
          continue
        fi
        sev="${JUICY_GROUP_SEV[$group]:-}"
        cat="${JUICY_GROUP_CAT[$group]:-}"
        label="${JUICY_GROUP_LABEL[$group]:-}"
        off=$(grep -aobF -m1 -f <(printf '%s' "$hit") "$f" 2>/dev/null | head -1 | cut -d: -f1 || echo 0)
        finding_detailed \
          "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
          "Juicy strings: ${label} (scattered across lines)" \
          "$f" \
          "Log entries ${label} indicator assembled from ${actual_window}-line window (lines ${start_line}–${total_lines}). The single-line pass did not catch this — the pattern was fragmented across consecutive log entries." \
          "MEDIUM" \
          --evidence "Matched: ${hit:0:200}" \
          --evidence "Window: ${actual_window} lines (EOF residual)" \
          --evidence "Assembled content: ${joined:0:300}" \
          ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
          --recommend "Reassemble surrounding log entries to recover the full secret/flag" \
          --recommend "Check neighboring entries for additional fragments" \
          --recommend "Rotate the credential if live; submit the flag if CTF"
        local _ttp
        _ttp=$(ttp_of_group "$group" 2>/dev/null)
        [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null
        (( cap-- > 0 )) && break
      done
    fi
  else
    # Binary artifact fallback: slide window over strings cache lines.
    # Less precise (line boundaries lost) but catches flags split by a single
    # non-printable byte that `strings` would otherwise separate.
    [[ -r "$cache" ]] || return 0
    local window="${JUICY_SCATTER_WINDOW:-5}"
    local cap="${JUICY_SCATTER_CAP:-3}"
    local -a lines=()
    readarray -t lines < "$cache" 2>/dev/null || true
    (( ${#lines[@]} == 0 )) && return 0
    local total=${#lines[@]}
    local max_lines=${JUICY_SCATTER_MAX_LINES:-400}
    (( total > max_lines )) && total=$max_lines
    local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
    local group re hit match_key sev cat label off n
    local combined_re=""
    for group in $groups; do
      re="${JUICY_GROUP_RE[$group]:-}"
      [[ -n "$re" ]] || continue
      combined_re="${combined_re}${combined_re:+|}${re}"
    done
    for (( i = 0; i < total; i++ )); do
      local window_lines=()
      for (( n = 0; n < window && i + n < total; n++ )); do
        window_lines+=("${lines[i + n]}")
      done
      local joined
      joined=$(printf '%s ' "${window_lines[@]}")
      hit=$(printf '%s' "$joined" | grep -aoiPe "$combined_re" 2>/dev/null | head -1 || true)
      [[ -n "$hit" ]] || continue
      hit_group=""
      for group in $groups; do
        re="${JUICY_GROUP_RE[$group]:-}"
        [[ -n "$re" ]] || continue
        if printf '%s' "$hit" | grep -aqiPe "$re"; then
          hit_group="$group"
          break
        fi
      done
      [[ -n "$hit_group" ]] || continue
      group="$hit_group"
      match_key="${group}\t${hit:0:120}"
        if ! _juice_seen "$match_key" scatter; then
          continue
        fi
        sev="${JUICY_GROUP_SEV[$group]:-}"
        cat="${JUICY_GROUP_CAT[$group]:-}"
        label="${JUICY_GROUP_LABEL[$group]:-}"
        finding_detailed \
          "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
          "Juicy strings: ${label} (scattered across strings)" \
          "$f" \
          "Strings cache reassembly produced a ${label} match from ${#window_lines[@]} consecutive printable runs. The pattern was fragmented by non-printable bytes in the original artifact." \
          "MEDIUM" \
          --evidence "Matched: ${hit:0:200}" \
          --evidence "Window: ${#window_lines[@]} strings" \
          --recommend "Carve the surrounding byte range from the original artifact" \
          --recommend "Verify whether the recovered secret is live"
      local _ttp
      _ttp=$(ttp_of_group "$group" 2>/dev/null)
      [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null
    done
  fi
  return 0
}

# Base64-encoded flag hits found in the current artifact (shared with juicy_scan).
# ─── Try Reassemble: Partial Pattern Recovery ─────────────────────────────────
# When a flag/credential fragment is found but the complementary part is outside
# the scatter window, this function searches nearby lines to recover the full
# pattern. Handles cases like: flag{ ... [many lines] ... } where the open and
# close are too far apart for the fixed window.
_juicy_try_reassemble() {
  local f="$1" module="$2" cache="$3"
  _juicy_is_text_file "$f" || return 0
  local cap=3
  local -A seen_keys=()
  local -a lines=()
  local total=0
  while IFS= read -r line; do
    lines+=("$line")
    total=$((total + 1))
  done < "$f"
  (( total == 0 )) && return 0
  local -a open_parts=() open_lines=()
  local -a close_parts=() close_lines=()
  for i in "${!lines[@]}"; do
    local line="${lines[$i]}"
    local ln=$(( i + 1 ))
    if [[ "$line" =~ flag\{[^}]*$ ]]; then
      open_parts+=("$line")
      open_lines+=("$ln")
    elif [[ "$line" =~ \} ]]; then
      close_parts+=("$line")
      close_lines+=("$ln")
    fi
  done
  local pair_count=0
  for oi in "${!open_parts[@]}"; do
    (( pair_count >= cap )) && break
    local open_line="${open_parts[$oi]}"
    local open_ln="${open_lines[$oi]}"
    for ci in "${!close_parts[@]}"; do
      (( pair_count >= cap )) && break
      local close_line="${close_parts[$ci]}"
      local close_ln="${close_lines[$ci]}"
      (( close_ln <= open_ln )) && continue
      local distance=$(( close_ln - open_ln ))
      (( distance > 100 )) && continue
      local joined=""
      for l in $(seq "$open_ln" "$close_ln"); do
        joined+="${lines[$(( l - 1 ))]} "
      done
      local stripped=$(printf '%s' "$joined" | tr -d '[:space:]')
      local hit=""
      if [[ "$stripped" =~ (flag|ctf|h4g|pwn|thm|htb|chtb|umh4g)\{[^}]+\} ]]; then
        hit="${BASH_REMATCH[0]}"
      fi
      if [[ -n "$hit" ]]; then
        local match_key="${hit:0:120}"
        if [[ -n "${seen_keys[$match_key]:-}" ]]; then
          continue
        fi
        seen_keys[$match_key]=1
        finding_detailed \
          "HIGH" "HIDDEN_DATA" \
          "Juicy strings: CTF flag (reassembled across distant lines)" \
          "$f" \
          "Flag fragment detected at line ${open_ln} (flag{) and line ${close_ln} (}). Reassembled from ${distance} lines apart — beyond the default ${JUICY_SCATTER_WINDOW:-5}-line scatter window." \
          "MEDIUM" \
          --evidence "Matched: ${hit:0:200}" \
          --evidence "Open fragment (line ${open_ln}): ${open_line:0:120}" \
          --evidence "Close fragment (line ${close_ln}): ${close_line:0:120}" \
          --evidence "Reassembled content: ${joined:0:300}" \
          --recommend "Extract lines ${open_ln}–${close_ln} from the artifact" \
          --recommend "Review surrounding log entries for context" \
          --recommend "Rotate the credential if live; submit the flag if CTF"
        pair_count=$((pair_count + 1))
      fi
    done
  done
}
JUICE_B64_HITS=0

# ─── Pattern Groups ─────────────────────────────────────────────────────────
# Each group: LABEL | SEV | CAT | RE (PCRE). Group sets are selected per module.

declare -A JUICY_GROUP_LABEL JUICY_GROUP_SEV JUICY_GROUP_CAT JUICY_GROUP_RE

JUICY_GROUP_LABEL[flags]="CTF flag"
JUICY_GROUP_SEV[flags]="HIGH"
JUICY_GROUP_CAT[flags]="HIDDEN_DATA"
JUICY_GROUP_RE[flags]='(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|uiuctf|nahamcon|defcamp|dadsec|backdoor|mayhem|zero|0x|hack|risec|shell|run|cube|glacier|pbctf|ractf|actf|nctf|hsctf|zer0pts|codegate|defcon|key|token|KEY|TOKEN)\{[^}]{1,512}\}'

JUICY_GROUP_LABEL[generic_flags]="Unrecognized brace-shaped flag token"
JUICY_GROUP_SEV[generic_flags]="POTENTIAL"
JUICY_GROUP_CAT[generic_flags]="HIDDEN_DATA"
JUICY_GROUP_RE[generic_flags]='\b[A-Za-z][A-Za-z0-9_]{2,20}\{[A-Za-z0-9_@!#$%&*+\-./:=,;?~ ]{4,200}\}'

JUICY_GROUP_LABEL[ssh_keys]="SSH/PGP private key"
JUICY_GROUP_SEV[ssh_keys]="HIGH"
JUICY_GROUP_CAT[ssh_keys]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[ssh_keys]='-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|PRIVATE KEY BLOCK|ssh-(?:rsa|ed25519|dss|ecdsa) AAAA[0-9A-Za-z+/]{16,}'

JUICY_GROUP_LABEL[cloud_keys]="Cloud/API key"
JUICY_GROUP_SEV[cloud_keys]="HIGH"
JUICY_GROUP_CAT[cloud_keys]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[cloud_keys]='\b(?:AKIA|ASIA|A3T[A-Z0-9]|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b|AIza[0-9A-Za-z\-_]{35}|github_pat_[0-9A-Za-z_]{50,}|gh[pousr]_[0-9A-Za-z]{36,}|glpat-[0-9A-Za-z\-_]{20,}|(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}|\bsk-[A-Za-z0-9]{24,}\b|\brk-[A-Za-z0-9]{24,}\b|xox[baprs]-[0-9A-Za-z-]{10,}|\bAC[0-9a-f]{32}\b|\b[0-9]{12}-[0-9a-z]{32}\.apps\.googleusercontent\.com\b'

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

JUICY_GROUP_LABEL[azure]="Azure credential material"
JUICY_GROUP_SEV[azure]="HIGH"
JUICY_GROUP_CAT[azure]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[azure]='\b(?:AccountKey|AZURE_(?:STORAGE|CLIENT|TENANT|SUBSCRIPTION)_[A-Z0-9_]+|StorageConnectionString)\b[ \t=:]*[A-Za-z0-9+/_.\-=;]{8,128}'

JUICY_GROUP_LABEL[gcp]="GCP service account"
JUICY_GROUP_SEV[gcp]="INTERESTING"
JUICY_GROUP_CAT[gcp]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[gcp]='\b[0-9]{12}-[0-9a-z]{32}\.apps\.googleusercontent\.com\b|type\b[ \t]*:[ \t]*"?service_account"?'

JUICY_GROUP_LABEL[smtp_creds]="SMTP/email credential assignment"
JUICY_GROUP_SEV[smtp_creds]="POTENTIAL"
JUICY_GROUP_CAT[smtp_creds]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[smtp_creds]='\b(?:SMTP_PASSWORD|SMTP_USER(?:NAME)?|SMTP_HOST|MAIL_PASSWORD|MAIL_USERNAME|EMAIL_PASSWORD)\b[ \t=:]*\S{4,160}'

JUICY_GROUP_LABEL[mssql_creds]="MSSQL/ODBC connection credential"
JUICY_GROUP_SEV[mssql_creds]="POTENTIAL"
JUICY_GROUP_CAT[mssql_creds]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[mssql_creds]='\b(?:jdbc:)?sqlserver://\S{4,200}|(?:user|uid)\s*=\s*[^;&\s]{1,64};\s*(?:password|pwd)\s*=\s*[^;&\s]{1,64}\b'

JUICY_GROUP_LABEL[snowflake]="Snowflake credential"
JUICY_GROUP_SEV[snowflake]="POTENTIAL"
JUICY_GROUP_CAT[snowflake]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[snowflake]='\bSNOWFLAKE_(?:ACCOUNT|USER|PASSWORD|WAREHOUSE|DATABASE)\b[ \t=:]*\S{4,160}'

JUICY_GROUP_LABEL[pwrsh_cmds]="PowerShell abuse command"
JUICY_GROUP_SEV[pwrsh_cmds]="HIGH"
JUICY_GROUP_CAT[pwrsh_cmds]="EXECUTION"
JUICY_GROUP_RE[pwrsh_cmds]='(?i)\b(?:IEX|Invoke-Expression|DownloadString|DownloadData|Invoke-Mimikatz|ConvertFrom-SecureString)\b|\b(?:powershell|pwsh)\b[^\r\n]{0,40}\s+-enc[ =\t]|reg\s+save\s+(?:hklm|hku)\b|certutil[^\r\n]{0,40}-urlcache\b|\b(?:bitsadmin|schtasks)\s+/create\b|\bBypass-AMSI\b'

JUICY_GROUP_LABEL[sys_paths]="Attack-surface path"
JUICY_GROUP_SEV[sys_paths]="INTERESTING"
JUICY_GROUP_CAT[sys_paths]="EXECUTION"
JUICY_GROUP_RE[sys_paths]='\b(?:C:\\Users\\Public\\|C:\\Windows\\Temp\\|C:\\ProgramData\\|C:\\Users\\[^\\]+\\AppData\\Local\\Temp\\|/tmp/|/var/tmp/|/dev/shm/)[\x21-\x7e]{2,120}'

JUICY_GROUP_LABEL[web_attacks]="Web attack payload"
JUICY_GROUP_SEV[web_attacks]="HIGH"
JUICY_GROUP_CAT[web_attacks]="INITIAL_ACCESS"
JUICY_GROUP_RE[web_attacks]='(?i)\bUNION[[:space:]]+(?:ALL[[:space:]]+)?SELECT\b|(?:pg_)?sleep\([0-9]{1,3}\)|benchmark\([0-9]{1,6}[,]|\binformation_schema\b|\bINTO[[:space:]]+OUTFILE\b|\beval\([[:space:]]*(?:base64_|gzuncompress|str_rot13)|/etc/passwd|C:\\Windows\\system.ini'

JUICY_GROUP_LABEL[cred_refs]="Credential in query/body"
JUICY_GROUP_SEV[cred_refs]="HIGH"
JUICY_GROUP_CAT[cred_refs]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[cred_refs]='[?&](?:user|pass|pwd|token|apikey|api[_-]?key|password|access[_-]?key?)=[A-Za-z0-9%_\-+.]{4,96}|Authorization: Basic [A-Za-z0-9+/=]{8,200}'

JUICY_GROUP_LABEL[ioc_refs]="Pivot indicator (URL/IP)"
JUICY_GROUP_SEV[ioc_refs]="INTERESTING"
JUICY_GROUP_CAT[ioc_refs]="RECONNAISSANCE"
JUICY_GROUP_RE[ioc_refs]='\bhttps?://[A-Za-z0-9._\-]+(?::[0-9]{1,5})?(?:/[^\s"'"'"']{0,200})?\b'

JUICY_GROUP_LABEL[ftp_commands]="FTP command session"
JUICY_GROUP_SEV[ftp_commands]="INTERESTING"
JUICY_GROUP_CAT[ftp_commands]="INITIAL_ACCESS"
JUICY_GROUP_RE[ftp_commands]='^\s*(?:(?:USER|PASS|RETR|STOR|DELE|MKD|RMD|SITE|QUOTE|CWD|PWD|LIST|PORT|PASV|TYPE)\s+\S+)\s*$'

JUICY_GROUP_LABEL[http_form]="HTTP form credential submission"
JUICY_GROUP_SEV[http_form]="POTENTIAL"
JUICY_GROUP_CAT[http_form]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[http_form]='[?&](?:user(?:name)?|pass(?:word)?|token|apikey|api[_-]?key|email|login)[=][A-Za-z0-9%_\-+.]{4,96}'

JUICY_GROUP_LABEL[smb_ntlmv2]="NTLMv2 crackable hash chain"
JUICY_GROUP_SEV[smb_ntlmv2]="HIGH"
JUICY_GROUP_CAT[smb_ntlmv2]="CREDENTIAL_ACCESS"
JUICY_GROUP_RE[smb_ntlmv2]='\b[A-Za-z0-9._\-]+::[A-Za-z0-9._\-]+:[0-9a-fA-F]{0,32}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b|NTLMv2[^[:cntrl:]]{0,40}(?:Response|Proof)'

# Per-module extras (deep mode only)
declare -A JUICY_MODULE_EXTRA
JUICY_MODULE_EXTRA[pcap]="http_auth ntlmssp ftp_commands http_form smb_ntlmv2 ioc_refs"
JUICY_MODULE_EXTRA[memory]="env_secrets cli_secrets"
JUICY_MODULE_EXTRA[image]="stego_hints"
JUICY_MODULE_EXTRA[audio]="stego_hints"
JUICY_MODULE_EXTRA[video]="stego_hints"
JUICY_MODULE_EXTRA[document]="macro_secrets web_attacks"
JUICY_MODULE_EXTRA[database]=""
JUICY_MODULE_EXTRA[disk]="sys_paths pwrsh_cmds"
JUICY_MODULE_EXTRA[ntfs]="sys_paths pwrsh_cmds"
JUICY_MODULE_EXTRA[linux]=""
JUICY_MODULE_EXTRA[windows]=""
JUICY_MODULE_EXTRA[executable]="pwrsh_cmds sys_paths web_attacks"
JUICY_MODULE_EXTRA[archive]=""
JUICY_MODULE_EXTRA[evtx]="evtx_cmdline evtx_service_binary evtx_account"
JUICY_MODULE_EXTRA[log]="log_cmdline log_ip_cluster log_sensitive_path"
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

# ─── EVTX-specific juicy patterns ────────────────────────────────────────────
JUICY_GROUP_LABEL[evtx_cmdline]="Suspicious process command line in EVTX"
JUICY_GROUP_SEV[evtx_cmdline]="HIGH"
JUICY_GROUP_CAT[evtx_cmdline]="EXECUTION"
JUICY_GROUP_RE[evtx_cmdline]='(?i)(?:powershell|pwsh|cmd|wmic|certutil|bitsadmin|mshta|cscript|wscript|reg|net|whoami|ipconfig|nslookup|ping|tracert|arp|netstat|tasklist|systeminfo)\b[^\r\n]{0,80}\s+(?:-[a-z0-9]\s+)?(?:-[a-z0-9]\s+[^\r\n]{4,120}|[^\r\n]{4,120})'

JUICY_GROUP_LABEL[evtx_service_binary]="Suspicious service binary path in EVTX"
JUICY_GROUP_SEV[evtx_service_binary]="HIGH"
JUICY_GROUP_CAT[evtx_service_binary]="PERSISTENCE"
JUICY_GROUP_RE[evtx_service_binary]='(?i)(?:C:\\Users\\[^\\]+\\AppData\\|C:\\Users\\Public\\|C:\\Windows\\Temp\\|C:\\ProgramData\\|\\.\\Temp\\|\\.\\Downloads\\)[^\r\n]{4,120}\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|msi)'

JUICY_GROUP_LABEL[evtx_account]="Account creation/modification in EVTX"
JUICY_GROUP_SEV[evtx_account]="INTERESTING"
JUICY_GROUP_CAT[evtx_account]="RECONNAISSANCE"
JUICY_GROUP_RE[evtx_account]='(?i)(?:TargetUserName|SubjectUserName|NewTargetUserName|PrivilegeList|MemberName)\b[^\r\n]{0,40}\b[A-Za-z0-9_\-]{3,64}'

JUICY_GROUP_LABEL[log_cmdline]="Suspicious command in text log"
JUICY_GROUP_SEV[log_cmdline]="HIGH"
JUICY_GROUP_CAT[log_cmdline]="EXECUTION"
JUICY_GROUP_RE[log_cmdline]='(?i)(?:curl|wget|python[23]?\b|perl\b|ruby\b|php\b|bash\s+-c|sh\s+-c|nc\b|ncat|\bnmap\b)\b[^\r\n]{0,80}(?:\.(?:exe|bin|sh|py|pl|rb|php|jsp|asp|aspx|war)|[>|]\s*(?:bash|sh|sudo|python|perl|ruby|nc)|-[a-z]\s+[^\r\n]{4,120}|[^\r\n]{4,120})'

JUICY_GROUP_LABEL[log_ip_cluster]="Repeated IP address in log"
JUICY_GROUP_SEV[log_ip_cluster]="INTERESTING"
JUICY_GROUP_CAT[log_ip_cluster]="RECONNAISSANCE"
JUICY_GROUP_RE[log_ip_cluster]='\b(?:\d{1,3}\.){3}\d{1,3}\b'

JUICY_GROUP_LABEL[log_sensitive_path]="Sensitive file access in log"
JUICY_GROUP_SEV[log_sensitive_path]="HIGH"
JUICY_GROUP_CAT[log_sensitive_path]="COLLECTION"
JUICY_GROUP_RE[log_sensitive_path]='(?i)(?:/etc/(?:shadow|passwd|sudoers|group|security)|/proc/(?:self/)?(?:environ|cmdline)|SAM|SECURITY|SYSTEM|NTDS\.dit|\.env|\.aws/credentials|wp-config\.php|web\.config|database\.yml|application\.properties|settings\.py|id_rsa|id_ed25519|pg_hba\.conf)\b'

# ─── Group Selection ────────────────────────────────────────────────────────
JUICY_BASE_GROUPS="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
JUICY_DEEP_GROUPS="usernames query_creds emails certs webhooks_bots docker_auth azure gcp smtp_creds mssql_creds snowflake pwrsh_cmds web_attacks cred_refs"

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
  local cache="$dir/${key}.$$"
  [[ -s "$cache" ]] && { echo "$cache"; return 0; }

  local sz cap
  sz=$(size_bytes "$f")
  cap=$((JUICE_MAX_MB * 1024 * 1024))

  if (( sz > cap )); then
    head -c "$cap" "$f" 2>/dev/null | timeout 20 sh -c 'strings -n 4 -a && echo && strings -n 4 -a -el' > "$cache" 2>/dev/null || true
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
  local _ttp
  _ttp=$(ttp_of_group "$group" 2>/dev/null)
  [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null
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
    flag=$(printf '%s' "$dec" | grep -aoiPe "${JUICY_GROUP_RE[flags]}" 2>/dev/null | head -1 || true)
    [[ -n "$flag" ]] || continue

    _juice_seen "$flag" b64 || continue

    ctx=$(_juicy_context_line "$cache" "$tok" 2>/dev/null || true)
    local off
    off=$(grep -aobF -m1 -- "$tok" "$f" 2>/dev/null | head -1 | cut -d: -f1)
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Base64-encoded CTF flag in artifact" \
      "$f" \
      "A base64 string in the artifact decodes to a CTF flag, indicating the flag value was encoded/obfuscated in place — common in EXIF/IPTC fields, XML/XMP comments, registry values, and stego payloads." \
      "HIGH" \
      --evidence "Matched: ${flag}" \
      --evidence "Encoded: ${tok}" \
      ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
      ${ctx:+--evidence "Context: ${ctx}"} \
      --recommend "Decode and submit the flag; record the metadata field or byte offset where it surfaced" \
      --recommend "Scan the same field for further base64/hex-encoded values"

    JUICE_B64_HITS=$((JUICE_B64_HITS + 1))
    (( JUICE_B64_HITS >= 5 )) && break
  done <<< "$toks"
  return 0
}

# ─── Deep Obfuscation Detection ─────────────────────────────────────────────
# Catches serious obfuscation that single-pass and scatter detection miss:
# non-consecutive fragment reassembly, whitespace-stripped scanning,
# control-char stripping, reversal, separator-stripped b64/hex, tag stripping,
# and ROT/CAESAR variants beyond ROT13.
# Wired into juicy_scan() below.

# ─── Helper: strip control characters (keep \t \n \r) ───────────────────────
_juicy_strip_ctrl() {
  # Remove null bytes and control chars except tab, newline, carriage return.
  # Splits tokens that were separated by non-printable bytes.
  tr -d '\000\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037' 2>/dev/null || tr -d '\000-\037' 2>/dev/null || cat
}

# ─── Helper: strip HTML/XML tags ────────────────────────────────────────────
_juicy_strip_tags() {
  sed 's/<[^>]*>//g' 2>/dev/null || tr -d '<>' 2>/dev/null || cat
}

# ─── Helper: strip all whitespace (spaces, tabs, newlines) ──────────────────
_juicy_strip_ws() {
  tr -d '[:space:]' 2>/dev/null || tr -d ' \t\n\r' 2>/dev/null || cat
}

# ─── Helper: strip common separators from base64/hex candidates ─────────────
_juicy_strip_sep() {
  # Remove spaces, tabs, colons, dashes, dots between base64/hex chars.
  # Turns "Z m F s Z W z" into "ZmFsZWz", "66:6c:61:67" into "666c6167".
  tr -d ' \t\n\r:.-' 2>/dev/null || cat
}

# ─── Helper: reverse a string (for reversal-obfuscation detection) ──────────
_juicy_reverse() {
  local s="$1"
  local len=${#s}
  local rev=""
  local i
  for (( i = len - 1; i >= 0; i-- )); do
    rev="${rev}${s:$i:1}"
  done
  printf '%s' "$rev"
}

# ─── Helper: apply ROT-N (Caesar cipher with variable shift) ────────────────
_juicy_rotn() {
  local s="$1" n="$2"
  # Normalize shift to 0-25
  n=$(( (n % 26 + 26) % 26 ))
  (( n == 0 )) && { printf '%s' "$s"; return; }
  # Build translation strings by appending characters directly
  local upper_from lower_from upper_to lower_to
  upper_from=$(printf '%s' {A..Z})
  lower_from=$(printf '%s' {a..z})
  upper_to=""
  lower_to=""
  local c hex
  for c in {A..Z}; do
    hex=$(printf '%02x' $(( ($(printf '%d' "'$c") - 65 + n) % 26 + 65 )))
    upper_to+=$(printf "\\x$hex")
  done
  for c in {a..z}; do
    hex=$(printf '%02x' $(( ($(printf '%d' "'$c") - 97 + n) % 26 + 97 )))
    lower_to+=$(printf "\\x$hex")
  done
  printf '%s' "$s" | tr "$upper_from$lower_from" "$upper_to$lower_to" 2>/dev/null || printf '%s' "$s"
}

# ─── Deep scatter: reassemble fragments across arbitrary line distances ──────
# Extracts all lines containing potential flag/secret fragments, sorts by line
# number, and tries to reassemble them in order. Catches flags split across
# non-adjacent lines (e.g. line 1 has "flag{", line 50 has "abc", line 100
# has "}").
_juicy_deep_scatter() {
  local f="$1" module="$2" cache="$3"
  local window="${JUICY_SCATTER_WINDOW:-5}"
  [[ -r "$f" && -s "$f" ]] || return 0

  local -a frag_lines=()
  local -a frag_numbers=()
  local line_num=0
  local total_frags=0

  # Extract lines with potential flag/secret fragments
  while IFS= read -r line; do
    line_num=$((line_num + 1))
    [[ -z "$line" ]] && continue

    # Check for opening patterns: flag{, AKIA, -----BEGIN, etc.
    if [[ "$line" =~ (flag|ctf|FLAG|CTF|h4g|AKIA|ASIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|-----BEGIN|secret|token|api[_-]?key|password|passwd|pwd)[[:space:]]*[:=\{] ]]; then
      frag_lines+=("$line")
      frag_numbers+=("$line_num")
      total_frags=$((total_frags + 1))
    fi

    # Check for closing patterns: }
    if [[ "$line" =~ []}] ]]; then
      # Only add if we haven't already captured this line as an opener
      local already=0
      for (( i = 0; i < total_frags; i++ )); do
        [[ "${frag_lines[$i]}" == "$line" ]] && { already=1; break; }
      done
      if (( ! already )); then
        frag_lines+=("$line")
        frag_numbers+=("$line_num")
        total_frags=$((total_frags + 1))
      fi
    fi
  done < "$f"

  (( total_frags < 2 )) && return 0

  # Try reassembling consecutive fragments (in line order)
  local assembled="" prev_num=0
  local -a assembled_parts=()
  local gap_threshold=$(( window * 3 ))  # Allow gaps up to 3x window size

  for (( i = 0; i < total_frags; i++ )); do
    local fnum=${frag_numbers[$i]}
    local fline="${frag_lines[$i]}"

    if (( i == 0 )); then
      assembled_parts+=("$fline")
      prev_num=$fnum
      continue
    fi

    local gap=$(( fnum - prev_num ))
    if (( gap <= gap_threshold )); then
      # Close enough to be part of the same scattered payload
      assembled_parts+=("$fline")
    else
      # Gap too large — flush current assembly and start new one
      if (( ${#assembled_parts[@]} >= 2 )); then
        local joined
        joined=$(printf '%s ' "${assembled_parts[@]}")
        local stripped
        stripped=$(printf '%s' "$joined" | _juicy_strip_ws)
        _juicy_deep_match "$f" "$module" "$cache" "$stripped" "${assembled_parts[0]}" "$assembled_parts[-1]"
      fi
      assembled_parts=("$fline")
    fi
    prev_num=$fnum
  done

  # Flush remaining
  if (( ${#assembled_parts[@]} >= 2 )); then
    local joined
    joined=$(printf '%s ' "${assembled_parts[@]}")
    local stripped
    stripped=$(printf '%s' "$joined" | _juicy_strip_ws)
    _juicy_deep_match "$f" "$module" "$cache" "$stripped" "${assembled_parts[0]}" "${assembled_parts[-1]}"
  fi

  return 0
}

# ─── Deep match: check assembled content against juicy groups ────────────────
_juicy_deep_match() {
  local f="$1" module="$2" cache="$3" stripped="$4" first="$5" last="$6"
  local match_key hit hit_full
  local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
  local group re sev cat label

  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    # For flags group, use scatter-tuned regex that allows any non-} chars
    # between { and } (the restrictive char class fails on non-class chars
    # like timestamps that appear between fragments in assembled content).
    if [[ "$group" == "flags" ]]; then
      scatter_re="${JUICY_GROUP_RE[flags]}"
      hit=$(printf '%s' "$stripped" | grep -aoiPe "$scatter_re" 2>/dev/null | head -1 || true)
    else
      hit=$(printf '%s' "$stripped" | grep -aoiPe "$re" 2>/dev/null | head -1 || true)
    fi

    match_key="${group}\t${hit:0:120}"
    if ! _juice_seen "$match_key" deep_scatter; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    # Get the full matched content (not just the regex match)
    if [[ "$group" == "flags" ]]; then
      local flags_re="${JUICY_GROUP_RE[flags]}"
      hit_full=$(printf '%s' "$stripped" | grep -aoiPe "$flags_re" 2>/dev/null | head -1 || echo "$hit")
    else
      hit_full=$(printf '%s' "$stripped" | grep -aoiPe "(?<!\w)${re}" 2>/dev/null | head -1 || echo "$hit")
    fi

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (deep scattered across non-adjacent lines)" \
      "$f" \
      "High-value ${label} content was assembled from fragments found across non-adjacent lines in this artifact (lines containing '${first:0:40}...' through '${last:0:40}...'). The single-line and consecutive-line scatter passes did not catch this — the fragments were too far apart." \
      "${sev:-MEDIUM}" \
      --evidence "Matched: ${hit_full:0:200}" \
      --evidence "First fragment: ${first:0:100}" \
      --evidence "Last fragment: ${last:0:100}" \
      --recommend "Reassemble the full scattered content from the original artifact" \
      --recommend "Check all lines between the first and last fragment for additional context" \
      --recommend "Rotate the credential if live; submit the flag if CTF"
    local _ttp
    _ttp=$(ttp_of_group "$group" 2>/dev/null)
    [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null

    return 0
  done

  return 1
}

# ─── Whitespace-stripped full-file scan ──────────────────────────────────────
# Strips ALL whitespace from the file and scans the result. Catches per-character
# spacing obfuscation: "f l a g { t e s t }" → "flag{test}".
_juicy_ws_strip_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  local stripped
  stripped=$(_juicy_strip_ws < "$f" 2>/dev/null || true)
  [[ -z "$stripped" || ${#stripped} -lt 10 ]] && return 0

  local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
  local group re hit match_key sev cat label

  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    # For flags group, use scatter-tuned regex that allows any non-} chars
    # between { and } (the restrictive char class fails on non-class chars
    # like ':' that may appear in obfuscated content).
    if [[ "$group" == "flags" ]]; then
      local scatter_re="${JUICY_GROUP_RE[flags]}"
      ws_re="$scatter_re"
    else
      # Remove leading \b for ws-stripped content (word boundaries are unreliable
      # when spaces are removed — "flag{test}" has no boundary before "flag" if
      # the preceding char is a letter from a previous word)
      ws_re="${re#\\b}"
    fi
    hit=$(printf '%s' "$stripped" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    [[ -n "$hit" ]] || continue

    match_key="${group}\t${hit:0:120}"
    if ! _juice_seen "$match_key" ws_strip; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (whitespace-stripped detection)" \
      "$f" \
      "A ${label} pattern was detected after stripping all whitespace from the artifact. This indicates the content was obfuscated by inserting spaces, tabs, or newlines between characters — a technique used to evade simple string matching." \
      "${sev:-MEDIUM}" \
      --evidence "Matched (whitespace-stripped): ${hit:0:200}" \
      --recommend "Review the original artifact for the whitespace-obfuscated content" \
      --recommend "Check for additional whitespace-obfuscated strings" \
      --recommend "Rotate the credential if live; submit the flag if CTF"
    local _ttp
    _ttp=$(ttp_of_group "$group" 2>/dev/null)
    [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null

    return 0
  done

  return 1
}

# ─── Control-character-stripped scan ─────────────────────────────────────────
# Strips null bytes and control characters, then scans. Catches null-byte
# separation: "f\x00l\x00a\x00g\x00{\x00t\x00e\x00s\x00t\x00}".
_juicy_ctrl_strip_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  local stripped
  stripped=$(_juicy_strip_ctrl < "$f" 2>/dev/null | _juicy_strip_ws 2>/dev/null || true)
  [[ -z "$stripped" || ${#stripped} -lt 10 ]] && return 0

  local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
  local group re hit match_key sev cat label

  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    # For flags group, use scatter-tuned regex that allows any non-} chars
    # between { and } (the restrictive char class fails on non-class chars
    # like ':' that may appear in obfuscated content).
    if [[ "$group" == "flags" ]]; then
      ws_re="${JUICY_GROUP_RE[flags]}"
    else
      ws_re="${re#\\b}"
    fi
    hit=$(printf '%s' "$stripped" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    [[ -n "$hit" ]] || continue

    match_key="${group}\t${hit:0:120}"
    if ! _juice_seen "$match_key" ctrl_strip; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (control-char-stripped detection)" \
      "$f" \
      "A ${label} pattern was detected after stripping null bytes and control characters from the artifact. This indicates the content was obfuscated using non-printable character separation — a technique that defeats both `strings` and simple grep scans." \
      "${sev:-MEDIUM}" \
      --evidence "Matched (control-char-stripped): ${hit:0:200}" \
      --recommend "Review the original artifact binary for the control-char-obfuscated content" \
      --recommend "Use a hex editor to locate the obfuscated string" \
      --recommend "Rotate the credential if live; submit the flag if CTF"
    local _ttp
    _ttp=$(ttp_of_group "$group" 2>/dev/null)
    [[ -n "$_ttp" ]] && ttp_annotate "$LAST_FID" "$_ttp" 2>/dev/null

    return 0
  done

  return 1
}

# ─── Reversal detection ──────────────────────────────────────────────────────
# Reverses the file content and scans for flag patterns in the reversed form.
# Catches reversed flags: "}tset{galf" → "flag{test}".
_juicy_reverse_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  local reversed
  reversed=$(tail -r "$f" 2>/dev/null || {
    # Fallback: reverse character by character
    local s=""
    while IFS= read -r line; do
      s="${line}${s}"
    done < "$f"
    _juicy_reverse "$s"
  }) 2>/dev/null || true

  [[ -z "$reversed" || ${#reversed} -lt 10 ]] && return 0

  # Also try whitespace-stripped reversed
  local rev_stripped
  rev_stripped=$(printf '%s' "$reversed" | _juicy_strip_ws 2>/dev/null || true)
  [[ -z "$rev_stripped" || ${#rev_stripped} -lt 10 ]] && return 0

  local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
  local group re hit match_key sev cat label

  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    local ws_re="${re#\b}"

    # Check reversed (with whitespace)
    hit=$(printf '%s' "$reversed" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    [[ -n "$hit" ]] || continue

    # Reverse the hit back to normal form for reporting
    local normal_hit
    normal_hit=$(_juicy_reverse "$hit")

    match_key="${group}\t${normal_hit:0:120}"
    if ! _juice_seen "$match_key" reverse; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (reversal-detected)" \
      "$f" \
      "A ${label} pattern was detected in reversed form. The content was obfuscated by reversing the string — a simple but effective technique against forward-only scanners." \
      "${sev:-MEDIUM}" \
      --evidence "Matched (reversed): ${hit:0:200}" \
      --evidence "Normal form: ${normal_hit:0:200}" \
      --recommend "Review the original artifact for the reversed content" \
      --recommend "Check for additional reversed strings" \
      --recommend "Rotate the credential if live; submit the flag if CTF"

    return 0
  done

  # Also check whitespace-stripped reversed
  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    local ws_re="${re#\b}"
    hit=$(printf '%s' "$rev_stripped" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    [[ -n "$hit" ]] || continue

    local normal_hit
    normal_hit=$(_juicy_reverse "$hit")

    match_key="${group}\t${normal_hit:0:120}"
    if ! _juice_seen "$match_key" reverse_ws; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (reversal-detected, whitespace-stripped)" \
      "$f" \
      "A ${label} pattern was detected in reversed and whitespace-stripped form — combining two obfuscation techniques." \
      "${sev:-MEDIUM}" \
      --evidence "Matched (reversed+ws-stripped): ${hit:0:200}" \
      --evidence "Normal form: ${normal_hit:0:200}" \
      --recommend "Review the original artifact for the obfuscated content" \
      --recommend "Rotate the credential if live; submit the flag if CTF"

    return 0
  done

  return 1
}

# ─── Separator-stripped base64/hex scan ──────────────────────────────────────
# Extracts base64/hex tokens with separators (spaces, colons, dashes) and
# strips the separators before decoding. Catches "Z m F s Z W z" and
# "66:6c:61:67" style obfuscation.
# Scans BOTH the raw file AND the strings cache — separated tokens may not
# survive the `strings` filter if spaces break the printable run.
_juicy_sep_strip_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  local candidates=""

  # Scan raw file for base64-like tokens with separators
  candidates=$(grep -aoP '[A-Za-z0-9+\/]{4,}(?:[ \t:.\-][A-Za-z0-9+\/]{4,}){2,}|[0-9a-fA-F]{2,}(?:[ \t:.\-][0-9a-fA-F]{2,}){2,}' "$f" 2>/dev/null | head -n 100 || true)

  # Also check strings cache
  if [[ -n "$candidates" ]]; then
    :
  else
    candidates=$(grep -aoP '[A-Za-z0-9+\/]{4,}(?:[ \t:.\-][A-Za-z0-9+\/]{4,}){2,}|[0-9a-fA-F]{2,}(?:[ \t:.\-][0-9a-fA-F]{2,}){2,}' "$cache" 2>/dev/null | head -n 100 || true)
  fi

  [[ -z "$candidates" ]] && return 0

  local group re hit match_key sev cat label
  local groups="flags secrets passwords cloud_keys jwt_bearer ssh_keys connection_uris hashes"

  while IFS= read -r cand; do
    [[ -z "$cand" || ${#cand} -lt 12 ]] && continue

    # Strip separators
    local stripped
    stripped=$(printf '%s' "$cand" | tr -d ' \t\n\r:.-' 2>/dev/null || true)
    [[ -z "$stripped" || ${#stripped} -lt 12 ]] && continue

    # Try decoding the stripped version
    dec_run "$stripped" 4 || continue
    [[ -n "$DEC" ]] && [[ "$DEC" != "$stripped" ]] || continue

    # Check if decoded content matches any juicy group
    local decoded="$DEC"
    local steps="${DECODE_STEPS:-}"
    local found_group=""

    for group in $groups; do
      re="${JUICY_GROUP_RE[$group]:-}"
      [[ -n "$re" ]] || continue
      if printf '%s' "$decoded" | grep -aqiPe "$re" 2>/dev/null; then
        found_group="$group"
        break
      fi
    done

    [[ -n "$found_group" ]] || continue

    match_key="${found_group}\t${decoded:0:120}"
    if ! _juice_seen "$match_key" sep_strip; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$found_group]:-}"
    cat="${JUICY_GROUP_CAT[$found_group]:-}"
    label="${JUICY_GROUP_LABEL[$found_group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Encoded ${label} revealed by separator-stripped decode" \
      "$f" \
      "A ${label} pattern was found after stripping separators from an encoded token and decoding it. The original token used separators to evade detection, then was encoded (${steps})." \
      "${sev:-MEDIUM}" \
      --evidence "Pattern: ${label}" \
      --evidence "Decoded: ${decoded:0:200}" \
      --evidence "Encoded (with separators): ${cand:0:200}" \
      --evidence "Steps: ${steps}" \
      --recommend "Validate the recovered string; rotate it if it is a live credential" \
      --recommend "Check for additional separator-obfuscated encoded tokens"

    return 0
  done <<< "$candidates"

  return 1
}

# ─── Tag-stripped scan ───────────────────────────────────────────────────────
# Strips HTML/XML tags from the file and scans the result. Catches
# "f<a>l<b>g{c<d>d{e}f<g>}" style obfuscation where tags are inserted
# between characters.
_juicy_tag_strip_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  # Only run on files that appear to contain tags (have < and > with text between)
  if ! grep -qP '<[a-zA-Z][^>]*>' "$f" 2>/dev/null; then
    return 0
  fi

  # Try two stripping strategies: (1) remove tags entirely, (2) replace tags
  # with their inner text (handles cases where tag names ARE the obfuscated chars,
  # e.g. "f<a>l<b>g" where <a> and <b> are noise but the real chars are
  # between/around them — actually for "f<a>l<b>g{c<d>d{e}f<g>}" the tags
  # contain chars that belong in the flag, so replace tags with their text content).
  local stripped_remove stripped_replace
  stripped_remove=$(_juicy_strip_tags < "$f" 2>/dev/null | _juicy_strip_ws 2>/dev/null || true)
  # Replace tags with their content: <tag>text</tag> → text, <tag/> → empty
  stripped_replace=$(sed 's/<[^>]*>//g' < "$f" 2>/dev/null | _juicy_strip_ws 2>/dev/null || true)
  # Also try: tags where the tag name IS the character — extract tag names
  # "f<a>l<b>g" → tag names are a, b → "falg"
  stripped_tags_as_chars=$(grep -oaP '<([a-zA-Z0-9]+)[^>]*>' "$f" 2>/dev/null | cut -d: -f2 | tr -d '\n' 2>/dev/null || true)
  [[ -z "$stripped_remove" && -z "$stripped_replace" && -z "$stripped_tags_as_chars" ]] && return 0

  local groups="flags generic_flags ssh_keys cloud_keys jwt_bearer secrets passwords connection_uris hashes"
  local group re hit match_key sev cat label ws_re

  for group in $groups; do
    re="${JUICY_GROUP_RE[$group]:-}"
    [[ -n "$re" ]] || continue

    # For flags group, use scatter-tuned regex that allows any non-} chars
    # between { and } (the restrictive char class fails on non-class chars
    # like ':' that may appear in obfuscated content).
    if [[ "$group" == "flags" ]]; then
      ws_re="${JUICY_GROUP_RE[flags]}"
    else
      ws_re="${re#\\b}"
    fi

    # Try each stripping strategy
    hit=""
    if [[ -n "$stripped_remove" ]]; then
      hit=$(printf '%s' "$stripped_remove" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    fi
    if [[ -z "$hit" && -n "$stripped_replace" ]]; then
      hit=$(printf '%s' "$stripped_replace" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    fi
    if [[ -z "$hit" && -n "$stripped_tags_as_chars" ]]; then
      hit=$(printf '%s' "$stripped_tags_as_chars" | grep -aoiPe "$ws_re" 2>/dev/null | head -1 || true)
    fi
    [[ -n "$hit" ]] || continue

    match_key="${group}\t${hit:0:120}"
    if ! _juice_seen "$match_key" tag_strip; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$group]:-}"
    cat="${JUICY_GROUP_CAT[$group]:-}"
    label="${JUICY_GROUP_LABEL[$group]:-}"

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Juicy strings: ${label} (tag-stripped detection)" \
      "$f" \
      "A ${label} pattern was detected after stripping HTML/XML tags from the artifact. The content was obfuscated by inserting tags between characters — a technique that hides the real content from simple string extraction." \
      "${sev:-MEDIUM}" \
      --evidence "Matched (tag-stripped): ${hit:0:200}" \
      --recommend "Review the original artifact for the tag-obfuscated content" \
      --recommend "Check for additional tag-obfuscated strings" \
      --recommend "Rotate the credential if live; submit the flag if CTF"

    return 0
  done

  return 1
}

# ─── ROT-N scan (Caesar cipher variants beyond ROT13) ───────────────────────
# Tries ROT-1 through ROT-25 on brace-shaped tokens and checks for flag patterns.
# ROT13 is already handled separately; this catches ROT3, ROT5, ROT8, ROT21, etc.
_juicy_rotn_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  # Extract brace-shaped tokens (potential flags in some rotated form)
  local toks
  toks=$(grep -aoP '[A-Za-z][A-Za-z0-9_./+=-]*\{[A-Za-z0-9_./+=:,-]{4,100}\}' "$cache" 2>/dev/null \
    | awk 'length($0) <= 300' | head -n 2000 | sort -u | head -n 60 || true)

  [[ -n "$toks" ]] || return 0

  local tok dec flag
  local groups="flags secrets cred_refs"
  local g re

  while IFS= read -r tok; do
    [[ -n "$tok" ]] || continue

    # Skip if this already matches a group in its raw form (no rotation needed)
    for g in $groups; do
      re="${JUICY_GROUP_RE[$g]:-}"
      [[ -n "$re" ]] || continue
      if printf '%s' "$tok" | grep -aqiPe "$re" 2>/dev/null; then
        continue 2
      fi
    done

    # Try ROT-1 through ROT-25 (skip ROT-13, already handled)
    for (( n = 1; n <= 25; n++ )); do
      (( n == 13 )) && continue
      dec=$(_juicy_rotn "$tok" "$n")
      [[ "$dec" != "$tok" ]] || continue

      for g in $groups; do
        re="${JUICY_GROUP_RE[$g]:-}"
        [[ -n "$re" ]] || continue
        flag=$(printf '%s' "$dec" | grep -aoiPe "$re" 2>/dev/null | head -1 || true)
        [[ -n "$flag" ]] && break
      done
      [[ -n "$flag" ]] && break
    done

    [[ -n "$flag" ]] || continue

    local match_key="${g}\t${flag:0:120}"
    if ! _juice_seen "$match_key" rotn; then
      continue
    fi

    local off
    off=$(grep -aobF -m1 -- "$tok" "$f" 2>/dev/null | head -1 | cut -d: -f1)

    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "ROT-${n}-encoded flag revealed by decode" \
      "$f" \
      "A brace-shaped token in this artifact decrypts via ROT-${n} (Caesar cipher with shift ${n}) to a CTF flag pattern. This is a variant of the classic pico-style obfuscation that uses a non-standard rotation to evade ROT13-only scans." \
      "HIGH" \
      --evidence "Matched: ${flag}" \
      --evidence "Encoded: ${tok}" \
      --evidence "Steps: rot${n}" \
      ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
      --recommend "Decode and submit the flag; record where it surfaced" \
      --recommend "Check for ROT-${n} or other Caesar variants of the same string elsewhere in the case"

    return 0
  done <<< "$toks"

  return 1
}

# ─── Hex-encoded content scan ────────────────────────────────────────────────
# Extracts pure hex strings (32+ hex chars), decodes them, and checks for
# juicy group matches. Catches flags/conents encoded as hex.
_juicy_hex_scan() {
  local f="$1" module="$2" cache="$3"
  [[ -r "$f" && -s "$f" ]] || return 0

  local hex_tokens
  hex_tokens=$(grep -aoP '(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F]{1,4})' "$cache" 2>/dev/null \
    | awk 'length($0) >= 32 && length($0) <= 400' | head -n 2000 | sort -u | head -n 60 || true)

  [[ -n "$hex_tokens" ]] || return 0

  local tok dec hit match_key
  local groups="flags secrets passwords cloud_keys jwt_bearer ssh_keys connection_uris hashes"
  local group re sev cat label

  while IFS= read -r tok; do
    [[ -n "$tok" ]] || continue
    (( ${#tok} % 2 != 0 )) && continue

    dec_run "$tok" 4 || continue
    [[ -n "$DEC" ]] && [[ "$DEC" != "$tok" ]] || continue

    local decoded="$DEC"
    local steps="${DECODE_STEPS:-}"
    local found_group=""

    for group in $groups; do
      re="${JUICY_GROUP_RE[$group]:-}"
      [[ -n "$re" ]] || continue
      if printf '%s' "$decoded" | grep -aqiPe "$re" 2>/dev/null; then
        found_group="$group"
        break
      fi
    done

    [[ -n "$found_group" ]] || continue

    match_key="${found_group}\t${decoded:0:120}"
    if ! _juice_seen "$match_key" hex; then
      continue
    fi

    sev="${JUICY_GROUP_SEV[$found_group]:-}"
    cat="${JUICY_GROUP_CAT[$found_group]:-}"
    label="${JUICY_GROUP_LABEL[$found_group]:-}"

    local off
    off=$(grep -aobF -m1 -- "$tok" "$f" 2>/dev/null | head -1 | cut -d: -f1)

    finding_detailed \
      "${sev:-MEDIUM}" "${cat:-CREDENTIAL_ACCESS}" \
      "Hex-encoded ${label} revealed by decode" \
      "$f" \
      "A ${label} pattern was found after decoding a hex-encoded token. The original content was hex-encoded to evade detection." \
      "${sev:-MEDIUM}" \
      --evidence "Pattern: ${label}" \
      --evidence "Decoded: ${decoded:0:200}" \
      --evidence "Encoded: ${tok:0:200}" \
      --evidence "Steps: ${steps}" \
      ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
      --recommend "Validate the recovered string; rotate it if it is a live credential" \
      --recommend "Check for additional hex-encoded tokens"

    return 0
  done <<< "$hex_tokens"

  return 1
}

# ─── Deep obfuscation scan entry point ───────────────────────────────────────
# Runs all deep obfuscation detection passes. Called from juicy_scan() after
# the standard scans (single-line, scatter, b64, rot13, decode).
_juicy_deep_obfuscation_scan() {
  local f="$1" module="$2" cache="$3"

  (( JUICY_SCAN )) || return 0
  [[ -f "$f" ]] || return 0

  # Obfuscation passes always-on for CTF; gated by JUICY_DEEP_OBFUSCATION=0 to disable
  [[ "${JUICY_DEEP_OBFUSCATION:-1}" == "0" ]] || return 0

  # 1. Non-consecutive deep scatter
  _juicy_deep_scatter "$f" "$module" "$cache"

  # 2. Whitespace-stripped full-file scan
  _juicy_ws_strip_scan "$f" "$module" "$cache"

  # 3. Control-character-stripped scan
  _juicy_ctrl_strip_scan "$f" "$module" "$cache"

  # 4. Reversal detection
  _juicy_reverse_scan "$f" "$module" "$cache"

  # 5. Separator-stripped base64/hex scan
  _juicy_sep_strip_scan "$f" "$module" "$cache"

  # 6. Tag-stripped scan
  _juicy_tag_strip_scan "$f" "$module" "$cache"

  # 7. ROT-N scan (Caesar variants beyond ROT13)
  _juicy_rotn_scan "$f" "$module" "$cache"

  # 8. Hex-encoded content scan
  _juicy_hex_scan "$f" "$module" "$cache"
}

# ─── Sentence-Context Flag Detection ────────────────────────────────────
# Catches flags embedded in natural language:
# "Your flag is: flag{...}", "Here is your flag: flag{...}", etc.
_juicy_sentence_flags() {
  local f="$1" module="$2" cache="$3"
  local prefixes='flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|key|token|KEY|TOKEN'
  if [[ -n "${CONFIG_FLAG_PREFIXES_CSV:-}" ]]; then
    prefixes="${prefixes}|${CONFIG_FLAG_PREFIXES_CSV//,/|}"
  fi
  local pattern="(?i)(?:your flag is|here is your flag|the flag is|congratulations|you got|well done|the answer is|try|hint[:\s]*the flag is|flag[:\s]*)\s*(?:${prefixes})\{[^}]{1,512}\}"

  grep -aoiPe "$pattern" "$cache" 2>/dev/null | head -n 50 | sort -u | while IFS= read -r hit; do
    [[ -n "$hit" ]] || continue
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Juicy strings: sentence-context flag" \
      "$f" \
      "A flag embedded in natural language context was not caught by the inline regex." \
      "HIGH" \
      --evidence "Matched: ${hit:0:200}" \
      --recommend "Submit the flag and check for additional context clues"
    ttp_annotate "$LAST_FID" "T1027" 2>/dev/null
  done
}

# ─── ROT13 Pass ─────────────────────────────────────────────────────────────
# pico-style flags arrive case-spun (cvpbPGS{...}). Brace-shaped tokens that
# did NOT match a group in their raw form are ROT13-rotated once and re-checked.
# Fires only on a fresh group hit, so plaintext flags are never double-reported.
_juicy_rot13_flags() {
  local f="$1" module="$2" cache="$3"
  local toks tok dec flag groups g re
  toks=$(grep -aoP '[A-Za-z][A-Za-z0-9_./+=-]*\{[A-Za-z0-9_./+=:,-]{4,30}\}' \
    "$cache" 2>/dev/null \
    | awk 'length($0) <= 300' | head -n 2000 | sort -u | head -n 40 || true)
  [[ -n "$toks" ]] || return 0

  local groups="flags secrets cred_refs"
  while IFS= read -r tok; do
    [[ -n "$tok" ]] || continue

    dec=$(printf '%s' "$tok" | tr 'A-Za-z' 'N-ZA-Mn-za-m')
    [[ "$dec" != "$tok" ]] || continue

    flag=""
    for g in $groups; do
      re="${JUICY_GROUP_RE[$g]:-}"
      [[ -n "$re" ]] || continue
      flag=$(printf '%s' "$dec" | grep -aoiPe "$re" 2>/dev/null | head -1 || true)
      [[ -n "$flag" ]] && break
    done
    [[ -n "$flag" ]] || continue

    _juice_seen "$flag" rot13 || continue

    local off
    off=$(grep -aobF -m1 -- "$tok" "$f" 2>/dev/null | head -1 | cut -d: -f1)
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "ROT13-encoded flag revealed by decode" \
      "$f" \
      "A brace-shaped token in this artifact decrypts via a single ROT13 rotation to a CTF flag pattern — a classic pico-style whole-word obfuscation used to slip past naive grep scans." \
      "HIGH" \
      --evidence "Matched: ${flag}" \
      --evidence "Encoded: ${tok}" \
      --evidence "Steps: rot13" \
      ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
      --recommend "Decode and submit the flag; record where it surfaced" \
      --recommend "Check for ROT13 or Caesar variants of the same string elsewhere in the case"

    _JUICE_ROT_HITS=$((_JUICE_ROT_HITS + 1))
    (( _JUICE_ROT_HITS >= 3 )) && return 0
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

# ─── Encoded-Secret Decode Pass ─────────────────────────────────────────────
# Chained decode resolver over b64/hex/URL-encoded candidates in the strings
# cache. Only fires when the decoded text actually matches a juicy group —
# never on the undecodable noise. Reports Decoded/Encoded/steps/offset evidence
# with the source module attribution (pcap streams land here via payload files).
_juicy_decode_pass() {
  local f="$1" module="$2" cache="$3"
  local toks tok decoded tmatch
  toks=$(grep -aoP '(?<![A-Za-z0-9+/%=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])|(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F]{1,4})' \
    "$cache" 2>/dev/null \
    | awk 'length($0) >= 24 && length($0) <= 400' | head -n 2000 | sort -u | head -n 60 || true)
  [[ -n "$toks" ]] || return 0

  local groups="flags passwords secrets cloud_keys jwt_bearer ssh_keys connection_uris hashes web_attacks cred_refs"
  local g re lab sev match steps
  _JUICE_DECODE_HITS=0

  while IFS= read -r tok; do
    [[ -n "$tok" ]] || continue
    (( ${#tok} % 4 == 1 )) && continue

    dec_run "$tok" 4 || continue
    [[ -n "$DEC" ]] && [[ "$DEC" != "$tok" ]] || continue
    decoded="$DEC"
    steps="${DECODE_STEPS:-}"

    local hit_group="" hit_sev="" hit_label="" hit_match=""
    for g in $groups; do
      re="${JUICY_GROUP_RE[$g]:-}"
      [[ -n "$re" ]] || continue
      if printf '%s' "$decoded" | grep -aqiPe "$re"; then
        hit_group=$g; hit_sev="${JUICY_GROUP_SEV[$g]}"
        hit_label="${JUICY_GROUP_LABEL[$g]}"
        hit_match=$(printf '%s' "$decoded" | grep -aoiPe "$re" | head -1 || true)
        break
      fi
    done
    [[ -n "$hit_group" ]] || continue

    _juice_seen "$hit_match" dec || continue

    local off
    off=$(grep -aobF -m1 -- "$tok" "$f" 2>/dev/null | head -1 | cut -d: -f1)

    finding_detailed \
      "$hit_sev" "$CATEGORY_HIDDEN_DATA" \
      "Encoded ${hit_label} revealed by decode" \
      "$f" \
      "A '${hit_group}' pattern was obfuscated as ${steps} encoding in this artifact. Chained decode resolution recovered the plaintext — consistent with deliberate hiding of high-value material." \
      "HIGH" \
      --evidence "Pattern: ${hit_label} (module: ${module})" \
      --evidence "Decoded: ${hit_match}" \
      --evidence "Encoded: ${tok}" \
      --evidence "Steps: ${steps}" \
      ${off:+--evidence "Offset: 0x$(printf '%x' "$off")"} \
      --recommend "Validate the recovered string; rotate it if it is a live credential" \
      --recommend "Scan adjacent fields for further encoded values"

    _JUICE_DECODE_HITS=$((_JUICE_DECODE_HITS + 1))
    (( _JUICE_DECODE_HITS >= 8 )) && break
  done <<< "$toks"
  return 0
}

# ─── Recursive Decode Engine ────────────────────────────────────────────────
# Delegates to the stdlib-only Python core (metapeas_core/decode.py) when it is
# available. The module extracts base64 (including long/unpadded tokens) and
# hex candidates from the artifact's ASCII and UTF-16LE views, decodes them
# recursively to depth 3, and emits JSONL hits. This wrapper turns those hits
# into findings, deduped through _juice_seen. Missing python/module is silent so
# the existing passes still run.
_juicy_decode_engine() {
  local f="$1" module="$2" cache="$3"
  local root="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)}"
  local core_dir=""
  core_dir=$(ROOT="$root" metapeas_core_dir 2>/dev/null || true)
  local engine="${core_dir:+$core_dir/}decode.py"
  [[ -n "$core_dir" ]] || engine="$root/metapeas_core/decode.py"

  # Per-artifact correlation inputs (read by the chain rule in juicy_scan).
  _DECODE_PS_COUNT=0
  _DECODE_SAW_PS=0
  _DECODE_SAW_KEY=0
  _DECODE_SAW_URL=0
  _DECODE_SAW_FLAG=0
  _DECODE_FIRST_KEY=""
  _DECODE_FIRST_URL=""

  command -v python3 >/dev/null 2>&1 || return 0
  [[ -f "$engine" ]] || return 0
  [[ -f "$f" ]] || return 0

  local tsv
  tsv=$(python3 "$engine" "$f" 2>/dev/null | python3 -c '
import sys, json

def clean(value):
    return str(value).replace("\t", " ").replace("\n", " ").replace("\r", " ")

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except Exception:
        continue
    if "kind" not in rec:
        continue
    try:
        depth = int(rec.get("depth", 0))
    except Exception:
        depth = 0
    enc = clean(rec.get("encoding", "") or "")
    kind = clean(rec.get("kind", "") or "")
    value = clean(rec.get("value", "") or "")
    markers = rec.get("markers") or []
    if isinstance(markers, list):
        markers = ",".join(clean(m) for m in markers)
    else:
        markers = clean(markers)
    head = clean(rec.get("decoded_head", "") or "")
    off = rec.get("source_offset", "")
    if off is None:
        off = ""
    print("\t".join([str(depth), enc, kind, value, markers, head, str(off)]))
' 2>/dev/null) || return 0
  [[ -n "$tsv" ]] || return 0

  local depth enc kind value markers head off
  local count=0
  while IFS=$'\t' read -r depth enc kind value markers head off; do
    [[ -n "$kind" ]] || continue
    (( count >= 25 )) && break

    case "$kind" in
      flag)
        _DECODE_SAW_FLAG=1
        _juice_seen "decode:${kind}:${value}" engine || continue
        finding_detailed \
          "HIGH" "$CATEGORY_HIDDEN_DATA" \
          "Decoded flag (recursive decode engine)" \
          "$f" \
          "A recursive decode of the artifact's encoded content (module: ${module}) recovered a flag-shaped token, indicating deliberately obfuscated hidden data." \
          "HIGH" \
          --evidence "Encoding: ${enc} (depth ${depth})" \
          --evidence "Matched value: ${value}" \
          --evidence "Decoded layer: ${head:0:300}" \
          --recommend "Validate the recovered flag and record the encoding chain and depth" \
          --recommend "Scan adjacent layers and artifacts for related encoded material"
        ;;
      ps_marker)
        if (( depth >= 1 )) || [[ "$value" == *"-EncodedCommand"* ]] || [[ "$value" == *"FromBase64String"* ]]; then
          _DECODE_SAW_PS=1
          (( _DECODE_PS_COUNT >= 3 )) && continue
          _juice_seen "decode:${kind}:${value}" engine || continue
          local -a _ps_ev=(
            --evidence "Encoding: ${enc} (depth ${depth})"
            --evidence "Matched value: ${value}"
          )
          [[ -n "$markers" ]] && _ps_ev+=( --evidence "Markers: ${markers}" )
          _ps_ev+=(
            --evidence "Decoded layer: ${head:0:300}"
            --recommend "Recover the full decoded script and trace its C2 endpoints"
            --recommend "Hunt for the same encoded command line in process and event logs"
          )
          finding_detailed \
            "HIGH" "$CATEGORY_EXECUTION" \
            "Encoded PowerShell payload decoded" \
            "$f" \
            "An encoded layer in the artifact decodes to PowerShell execution content, consistent with fileless or scripted payload delivery." \
            "HIGH" \
            "${_ps_ev[@]}"
          _DECODE_PS_COUNT=$((_DECODE_PS_COUNT + 1))
        else
          continue
        fi
        ;;
      url|key_material)
        (( depth >= 1 )) || continue
        if [[ "$kind" == "url" ]]; then
          _DECODE_SAW_URL=1
          [[ -n "$_DECODE_FIRST_URL" ]] || _DECODE_FIRST_URL="$value"
        else
          _DECODE_SAW_KEY=1
          [[ -n "$_DECODE_FIRST_KEY" ]] || _DECODE_FIRST_KEY="$value"
        fi
        _juice_seen "decode:${kind}:${value}" engine || continue
        finding_detailed \
          "POTENTIAL" "$CATEGORY_HIDDEN_DATA" \
          "Decoded layer contains URL/key material" \
          "$f" \
          "A decoded layer exposes network or key material hidden behind encoding, which may indicate staging or command-and-control configuration." \
          "MEDIUM" \
          --evidence "Encoding: ${enc} (depth ${depth})" \
          --evidence "Matched value: ${value}" \
          --evidence "Decoded layer: ${head:0:300}" \
          --recommend "Validate whether the URL/key is live and associated with the incident" \
          --recommend "Correlate the decoded layer with network and credential findings"
        ;;
      *)
        continue
        ;;
    esac
    count=$((count + 1))
  done <<< "$tsv"
  return 0
}

# ─── Engine Entry Point ─────────────────────────────────────────────────────
# One-shot dedup shared across analyze_one subprocesses (a flag embedded in
# 140 near-identical exporter blobs is reported exactly once). File-backed via
# TMPROOT so child shells see the same reserved values. Returns 0 when the
# value is new (caller reports), 1 when already reserved.
_juice_seen() {
  local seenf="${TMPROOT:-/tmp}/.juice_seen.$$" k
  printf -v k '%s\t%s' "$1" "$2"
  grep -aqF -- "$k" "$seenf" 2>/dev/null && return 1
  printf '%s\n' "$k" >> "$seenf" 2>/dev/null
  return 0
}

juicy_scan() {
  local f="$1" module="${2:-generic}"

  # Reset per-artifact decode/correlation state up front.
  _DECODE_PS_COUNT=0
  _DECODE_SAW_PS=0
  _DECODE_SAW_KEY=0
  _DECODE_SAW_URL=0
  _DECODE_SAW_FLAG=0
  _DECODE_FIRST_KEY=""
  _DECODE_FIRST_URL=""
  _DECODE_CHAIN_FIRED=0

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
  local _gf_line _gf_kept
  cap=8
  [[ "$MODE" == "quick" ]] && cap=5

  for group in $groups; do
    [[ -n "${JUICY_GROUP_RE[$group]:-}" ]] || continue
    re="${JUICY_GROUP_RE[$group]}"
    sev="${JUICY_GROUP_SEV[$group]}"
    cat="${JUICY_GROUP_CAT[$group]}"
    label="${JUICY_GROUP_LABEL[$group]}"

    hits=$(grep -aoiPe "$re" "$cache" 2>/dev/null | sort -u | head -n "$cap" || true)

    # Brace-token dedupe: a token already covered by the flags group must not
    # also be reported as an "unrecognized" generic_flags hit (single-line path).
    if [[ -n "$hits" && "$group" == "generic_flags" ]]; then
      _gf_kept=""
      while IFS= read -r _gf_line; do
        [[ -n "$_gf_line" ]] || continue
        if printf '%s' "$_gf_line" | grep -aqiPe "${JUICY_GROUP_RE[flags]}"; then
          continue
        fi
        _gf_kept+="${_gf_line}"$'\n'
      done <<< "$hits"
      hits="${_gf_kept%$'\n'}"
    fi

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

  # Scatter detection: reassemble consecutive lines to catch fragmented patterns
  _juicy_scatter_detect "$f" "$module" "$cache"
  # Try reassemble: recover flags split across distant lines beyond scatter window
  _juicy_try_reassemble "$f" "$module" "$cache"


  # Base64-encoded flags (e.g. EXIF License field holding an encoded flag)
  JUICE_B64_HITS=0
  _juicy_base64_flags "$f" "$module" "$cache"

  # Recursive decode engine (Python core) — long/unpadded b64, UTF-16LE -enc,
  # hex, nested layers, URL/key/PS markers. Silent when Python is absent.
  _juicy_decode_engine "$f" "$module" "$cache"

  # Correlated exfil chain: an encoded PowerShell layer plus C2/key material in
  # the same artifact's decoded layers is one intrusion chain, not disjoint hits.
  if (( ! _DECODE_CHAIN_FIRED )) && (( _DECODE_SAW_PS )) && \
     (( _DECODE_SAW_URL || _DECODE_SAW_KEY )); then
    local -a _chain_ev=()
    [[ -n "$_DECODE_FIRST_KEY" ]] && _chain_ev+=( --evidence "First key material: ${_DECODE_FIRST_KEY}" )
    [[ -n "$_DECODE_FIRST_URL" ]] && _chain_ev+=( --evidence "First URL anchor: ${_DECODE_FIRST_URL}" )
    _chain_ev+=( --evidence "Module: ${module}" )
    _chain_ev+=( --evidence "Artifact: ${f}" )
    finding_detailed \
      "HIGH" "$CATEGORY_EXECUTION" \
      "Correlated exfil chain: encoded command with key material/C2 in artifact" \
      "$f" \
      "The artifact contains an encoded PowerShell layer together with decoded key material or a C2 URL. These are linked stages of one execution/exfiltration chain rather than independent indicators." \
      "HIGH" \
      "${_chain_ev[@]}" \
      --recommend "Decode the embedded config to recover the full C2 and exfil parameters" \
      --recommend "Treat the recovered URL as a C2 indicator and hunt for related network contact" \
      --recommend "Hunt the scheduled task or service that launched the encoded command"
    ttp_annotate "$LAST_FID" "T1059.001" 2>/dev/null
    _DECODE_CHAIN_FIRED=1
  fi

  # ROT13-obfuscated brace-shaped flags (cvpbPGS{...} → picoCTF{...})
  _JUICE_ROT_HITS=0
  _juicy_rot13_flags "$f" "$module" "$cache"
  b64hits=$JUICE_B64_HITS

  # Chained decode pass (b64 -> hex -> URL) over all encoded-looking strings
  _juicy_decode_pass "$f" "$module" "$cache"

  # Deep obfuscation scan: non-consecutive scatter, ws-strip, ctrl-strip,
  # reversal, separator-stripped b64/hex, tag-strip, ROT-N, hex-encoded.
  # Only runs in deep mode; catches obfuscation that single-pass and
  # consecutive-line scatter miss.
  _juicy_deep_obfuscation_scan "$f" "$module" "$cache"

  # Sentence-context flags: "Your flag is: flag{...}", etc.
  _juicy_sentence_flags "$f" "$module" "$cache"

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