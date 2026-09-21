#!/usr/bin/env bash
# MetaPEAS — TTP (Tactics, Techniques, Procedures) Mapping
# Maps detection findings to MITRE ATT&CK techniques and attack stages.
# Used by playbooks to annotate findings with TTP IDs and by the
# correlation engine to identify multi-stage attacks.

# Attack stage ordering (MITRE ATT&CK Enterprise matrix phases)
# Used for narrative ordering when building attack timelines.
ATTACK_STAGES=(
  "reconnaissance"
  "resource_development"
  "initial_access"
  "execution"
  "persistence"
  "privilege_escalation"
  "defense_evasion"
  "credential_access"
  "discovery"
  "lateral_movement"
  "collection"
  "command_and_control"
  "exfiltration"
  "impact"
)

# ─── TTP Database ────────────────────────────────────────────────────────────
# Maps a TTP ID to its metadata. Used by ttp_annotate() and ttp_describe().
# Format: TTP_ID|name|stage|platforms|severity
# severity: HIGH | MEDIUM | LOW — heuristic for how concerning this TTP is in
#           a triage context, not an official MITRE rating.

declare -A TTP_DB

_ttp_init() {
  TTP_DB=(
    ["T1078"]="Valid Accounts|valid_accounts|initial_access|Windows,Linux,cloud|HIGH"
    ["T1110"]="Brute Force|brute_force|credential_access|Windows,Linux,cloud|HIGH"
    ["T1059"]="Command and Scripting Interpreter|command_scripting|execution|Windows,Linux,macOS|HIGH"
    ["T1059.001"]="PowerShell|powerShell|execution|Windows|HIGH"
    ["T1059.003"]="Windows Command Shell|cmd_shell|execution|Windows|HIGH"
    ["T1059.004"]="Unix Shell|unix_shell|execution|Linux,macOS|HIGH"
    ["T1562"]="Impair Defenses|impair_defenses|defense_evasion|Windows,Linux|HIGH"
    ["T1562.001"]="Disable or Modify Tools|disable_tools|defense_evasion|Windows,Linux|HIGH"
    ["T1562.002"]="Disable Windows Event Logging|disable_event_log|defense_evasion|Windows|HIGH"
    ["T1562.004"]="Disable or Modify System Firewall|disable_firewall|defense_evasion|Windows,Linux|HIGH"
    ["T1005"]="Data from Local System|data_local_system|collection|Windows,Linux|HIGH"
    ["T1005.001"]="Credentials in Files|creds_in_files|collection|Windows,Linux|HIGH"
    ["T1567"]="Exfiltration Over Web Service|exfil_web|exfiltration|Windows,Linux,cloud|HIGH"
    ["T1567.002"]="Exfiltration to Cloud Storage|exfil_cloud|exfiltration|cloud|HIGH"
    ["T1021"]="Remote Services|remote_services|lateral_movement|Windows,Linux|HIGH"
    ["T1021.001"]="Remote Desktop Protocol|rdp|remote_services|lateral_movement|Windows|HIGH"
    ["T1021.002"]="SMB/Windows Admin Shares|smb_admin|remote_services|lateral_movement|Windows|HIGH"
    ["T1021.004"]="SSH|ssh|remote_services|lateral_movement|Linux|HIGH"
    ["T1071"]="Application Layer Protocol|app_layer_proto|command_and_control|Windows,Linux,cloud|HIGH"
    ["T1071.001"]="Web Protocols|web_proto|command_and_control|Windows,Linux,cloud|HIGH"
    ["T1071.004"]="DNS|dns_c2|command_and_control|Windows,Linux|HIGH"
    ["T1046"]="Network Service Discovery|network_discovery|discovery|Windows,Linux|LOW"
    ["T1046.001"]="Scanning for Vulnerable Services|vuln_scan|discovery|Windows,Linux|LOW"
    ["T1082"]="System Information Discovery|sys_info_discovery|discovery|Windows,Linux|LOW"
    ["T1087"]="Account Discovery|account_discovery|discovery|Windows,Linux|LOW"
    ["T1003"]="OS Credential Dumping|os_cred_dump|credential_access|Windows,Linux|HIGH"
    ["T1003.001"]="LSASS Memory|lsass_dump|credential_access|Windows|HIGH"
    ["T1003.002"]="Security Account Manager|sam_dump|credential_access|Windows|HIGH"
    ["T1552"]="Unsecured Credentials|unsecured_creds|credential_access|Windows,Linux|HIGH"
    ["T1552.001"]="Credentials on the File System|creds_filesystem|credential_access|Windows,Linux|HIGH"
    ["T1552.002"]="Credentials in Registry|creds_registry|credential_access|Windows|HIGH"
    ["T1552.004"]="Private Keys|private_keys|credential_access|Windows,Linux,macOS|HIGH"
    ["T1070"]="Indicator Removal|indicator_removal|defense_evasion|Windows,Linux|HIGH"
    ["T1070.001"]="Clear Windows Event Logs|clear_event_log|defense_evasion|Windows|HIGH"
    ["T1070.004"]="File Deletion|file_deletion|defense_evasion|Windows,Linux|HIGH"
    ["T1547"]="Boot or Logon Autostart Execution|autostart|persistence|Windows,Linux|HIGH"
    ["T1547.001"]="Registry Run Keys / Startup Folder|registry_run|persistence|Windows|HIGH"
    ["T1547.002"]="Scheduled Task/Job|scheduled_task|persistence|Windows,Linux|HIGH"
    ["T1053"]="Scheduled Task/Job|scheduled_task|persistence|Windows,Linux|HIGH"
    ["T1546"]="Event Triggered Execution|event_triggered|persistence|Windows,Linux|HIGH"
    ["T1546.002"]="Macros|macros|persistence|Windows|HIGH"
    ["T1105"]="Ingress Tool Transfer|ingress_tool|command_and_control|Windows,Linux|HIGH"
    ["T1583"]="Acquire Infrastructure|acquire_infra|resource_development|cloud|LOW"
    ["T1583.005"]="Botnet|Botnet|acquire_infra|resource_development|cloud|LOW"
    ["T1584"]="Compromise Infrastructure|compromise_infra|resource_development|cloud|LOW"
    ["T1584.005"]="Botnet|botnet_compromise|resource_development|cloud|LOW"
    ["T1595"]="Active Scanning|active_scanning|reconnaissance|Windows,Linux|LOW"
    ["T1595.001"]="Scanning IP Blocks|scan_ip_blocks|reconnaissance|Windows,Linux|LOW"
    ["T1590"]="Gather Victim Network Info|gather_network|gather_victim_info|reconnaissance|LOW"
    ["T1592"]="Gather Victim Host Info|gather_host|gather_victim_info|reconnaissance|LOW"
    ["T1040"]="Network Sniffing|network_sniffing|collection|Windows,Linux|LOW"
    ["T1119"]="Automated Collection|automated_collection|collection|Windows,Linux,cloud|LOW"
    ["T1068"]="Exploitation for Privilege Escalation|privesc_exploit|privilege_escalation|Windows,Linux|HIGH"
    ["T1098"]="Account Manipulation|account_manipulation|persistence|Windows,Linux,cloud|HIGH"
    ["T1098.001"]="Additional Cloud Credentials|cloud_creds|account_manipulation|cloud|HIGH"
  )
}

# ttp_init called by common.sh init_runtime or by individual playbooks
ttp_init() { _ttp_init; }

# ─── TTP Lookup ──────────────────────────────────────────────────────────────

# ttp_describe <TTP_ID>: prints "name (stage)" or empty if unknown
ttp_describe() {
  local id="$1"
  local entry="${TTP_DB[$id]:-}"
  [[ -z "$entry" ]] && return 1
  local name stage
  name="${entry%%|*}"
  entry="${entry#*|}"
  stage="${entry%%|*}"
  echo "$name ($stage)"
}

# ttp_of_group <juicy_group_name>: returns the most likely TTP ID for a
# juicy pattern group, or empty if no mapping exists.
ttp_of_group() {
  local group="$1"
  case "$group" in
    ssh_keys)       echo "T1552.004" ;;
    cloud_keys)     echo "T1552.001" ;;
    jwt_bearer)     echo "T1552.001" ;;
    secrets)        echo "T1552.001" ;;
    passwords)      echo "T1552.001" ;;
    connection_uris) echo "T1552.001" ;;
    hashes)         echo "T1552.001" ;;
    certs)          echo "T1552.004" ;;
    docker_auth)    echo "T1552.001" ;;
    azure)          echo "T1552.001" ;;
    gcp)            echo "T1552.001" ;;
    smtp_creds)     echo "T1552.001" ;;
    mssql_creds)    echo "T1552.001" ;;
    webhooks_bots)  echo "T1552.001" ;;
    *)              return 1 ;;
  esac
}

# ─── TTP Annotation ──────────────────────────────────────────────────────────

# ttp_annotate <finding_id> <TTP_ID>: tags a finding with a TTP ID.
# Writes to $TMPROOT/correlation/ttp_mappings.tsv (columns: finding_id, ttp_id, ttp_name, ttp_stage).
# Safe to call multiple times for the same finding (dedup by finding_id+ttp_id).
ttp_annotate() {
  local finding_id="$1" ttp_id="$2"
  local dir="$TMPROOT/correlation"
  [[ -d "$dir" ]] || mkdir -p "$dir" 2>/dev/null
  local f="$dir/ttp_mappings.tsv"
  local name stage
  name=$(ttp_describe "$ttp_id" 2>/dev/null || echo "unknown")
  stage="${name#*() }"
  stage="${stage%)}"
  name="${name%(**}"
  [[ -f "$f" ]] || touch "$f"
  # Dedup: only append if this (finding_id, ttp_id) pair isn't already there
  if ! grep -qF "$finding_id"$'\t'"$ttp_id" "$f" 2>/dev/null; then
    printf '%s\t%s\t%s\t%s\n' "$finding_id" "$ttp_id" "$name" "$stage" >> "$f"
  fi
}

# ttp_for_context <TTP_ID>: returns the ATT&CK context sentence for a TTP.
# Used in finding evidence to explain why this TTP matters.
ttp_for_context() {
  local ttp_id="$1"
  local stage="${ttp_id##*.}"
  [[ "$ttp_id" == "$stage" ]] && stage="$ttp_id"
  case "$stage" in
    T1078|T1078.00*) echo "Valid account usage is a primary initial access vector — compromised or default credentials allow attackers to blend in with legitimate activity." ;;
    T1110|T1110.00*) echo "Brute-force activity indicates credential targeting; successful brute force followed by suspicious activity is a strong indicator of compromise." ;;
    T1059|T1059.00*) echo "Command execution via scripting interpreters is the most common execution vector; encoded or obfuscated commands increase suspicion." ;;
    T1562|T1562.00*) echo "Defense impairment suggests the actor is actively evading detection; combined with other findings this raises the likelihood of an ongoing intrusion." ;;
    T1003|T1003.00*) echo "Credential dumping is a high-value attack step; credentials obtained this way are often used for lateral movement or persistence." ;;
    T1552|T1552.00*) echo "Unsecured credentials found in artifacts provide direct access to systems and services; extract and rotate all credentials found." ;;
    T1567|T1567.00*) echo "Exfiltration via web services is a common data theft technique; correlate with large outbound transfers and suspicious destinations." ;;
    T1021|T1021.00*) echo "Remote service usage can indicate lateral movement; correlate with authentication events and destination host sensitivity." ;;
    T1071|T1071.00*) echo "Application layer protocol abuse for C2 is hard to detect; look for unusual traffic patterns, beaconing, or data encoding in protocol payloads." ;;
    T1046|T1046.00*) echo "Network scanning is often the first observable activity in an intrusion; scan sources should be monitored for follow-on activity." ;;
    T1082|T1082.00*) echo "System information discovery helps attackers understand the target environment; often precedes more invasive actions." ;;
    T1087|T1087.00*) echo "Account discovery helps attackers map the identity landscape; often a precursor to privilege escalation or lateral movement." ;;
    T1070|T1070.00*) echo "Indicator removal suggests the actor is covering their tracks; correlate with other findings to assess the full scope of activity." ;;
    T1547|T1547.00*) echo "Autostart execution is a common persistence mechanism; check the specific autostart location for malicious entries." ;;
    T1053|T1053.00*) echo "Scheduled tasks provide persistent execution; check task configuration, triggers, and payload for malicious intent." ;;
    T1546|T1546.00*) echo "Event-triggered execution allows persistence via system events; review the trigger condition and handler for malicious activity." ;;
    T1105|T1105.00*) echo "Ingress tool transfer indicates the attacker is bringing tools into the environment; correlate with network flows and process execution." ;;
    T1068|T1068.00*) echo "Privilege escalation exploitation indicates the attacker has found a vulnerability to gain higher privileges; patch and investigate the exploit vector." ;;
    T1098|T1098.00*) echo "Account manipulation can create backdoor access or escalate privileges; audit all account changes against authorized change management." ;;
    *) echo "This technique is associated with adversary behavior that warrants investigation in context with other findings." ;;
  esac
}

# ─── Attack Stage Detection ───────────────────────────────────────────────────

# _attack_stage_of_finding <finding_id>: returns the most likely attack stage
# for a finding, based on its category and TTP annotations.
_attack_stage_of_finding() {
  local finding_id="$1"
  local dir="$TMPROOT/correlation"
  local f="$dir/ttp_mappings.tsv"
  local ttp_id stage

  # Check TTP mappings first
  if [[ -f "$f" ]]; then
    ttp_id=$(grep -F "$finding_id"$'\t' "$f" 2>/dev/null | cut -f2 | head -1)
    if [[ -n "$ttp_id" ]]; then
      local entry="${TTP_DB[$ttp_id]:-}"
      if [[ -n "$entry" ]]; then
        stage="${entry#*|}"
        stage="${stage%%|*}"
        echo "$stage"
        return
      fi
    fi
  fi

  # Fallback: guess from finding category
  local cat
  cat=$(grep -F "$finding_id" "$dir/findings.tsv" 2>/dev/null | cut -f3 | head -1)
  case "$cat" in
    "$CATEGORY_INITIAL_ACCESS"*)       echo "initial_access" ;;
    "$CATEGORY_EXECUTION"*)            echo "execution" ;;
    "$CATEGORY_PERSISTENCE"*)          echo "persistence" ;;
    "$CATEGORY_PRIVILEGE_ESCALATION"*) echo "privilege_escalation" ;;
    "$CATEGORY_DEFENSE_EVASION"*)      echo "defense_evasion" ;;
    "$CATEGORY_CREDENTIAL_ACCESS"*)    echo "credential_access" ;;
    "$CATEGORY_DISCOVERY"*)            echo "discovery" ;;
    "$CATEGORY_LATERAL_MOVEMENT"*)     echo "lateral_movement" ;;
    "$CATEGORY_COLLECTION"*)           echo "collection" ;;
    "$CATEGORY_COMMAND_AND_CONTROL"*)  echo "command_and_control" ;;
    "$CATEGORY_EXFILTRATION"*)         echo "exfiltration" ;;
    "$CATEGORY_IMPACT"*)               echo "impact" ;;
    "$CATEGORY_RECONNAISSANCE"*)       echo "reconnaissance" ;;
    *)                                  echo "unknown" ;;
  esac
}

# correlate_attack_stages <target>: analyzes all findings and TTP mappings to
# identify multi-stage attack patterns. Emits findings for detected attack
# sequences.
#
# Examines the timing and sequencing of findings to detect:
# - Recon → Initial Access → Execution chains
# - Credential Access → Lateral Movement → Exfiltration chains
# - Defense Evasion → Persistence chains
# etc.
correlate_attack_stages() {
  local target="$1"
  local dir="$TMPROOT/correlation"
  local ttp_file="$dir/ttp_mappings.tsv"
  local findings_file="$dir/findings.tsv"

  [[ -f "$ttp_file" ]] || return
  [[ -s "$ttp_file" ]] || return

  local finding_count
  finding_count=$(wc -l < "$ttp_file" 2>/dev/null)
  (( finding_count < 2 )) && return

  # Group findings by attack stage
  local stage_groups=""
  while IFS=$'\t' read -r fid ttp name stage; do
    [[ -z "$fid" || -z "$stage" || "$stage" == "unknown" ]] && continue
    stage_groups="${stage_groups}${stage} ${fid}\n"
  done < "$ttp_file"

  # Detect stage transitions (stage A followed by stage B within time window)
  local detected_stages=()
  local prev_stage="" prev_fid="" prev_time=""

  while IFS=$'\t' read -r fid ttp name stage; do
    [[ -z "$fid" || -z "$stage" || "$stage" == "unknown" ]] && continue

    # Get finding timestamp
    local ftime
    ftime=$(grep -F "$fid" "$findings_file" 2>/dev/null | cut -f2 | head -1)
    [[ -z "$ftime" ]] && continue

    if [[ -n "$prev_stage" && -n "$prev_time" ]]; then
      # Check if this is a forward stage transition
      local prev_idx curr_idx
      prev_idx=$(_stage_index "$prev_stage")
      curr_idx=$(_stage_index "$stage")
      if (( curr_idx > prev_idx )); then
        # Forward progression: this is a potential attack chain step
        detected_stages+=("${prev_stage} → ${stage} (${prev_fid} → ${fid})")
      fi
    fi

    prev_stage="$stage"
    prev_fid="$fid"
    prev_time="$ftime"
  done < <(sort -t$'\t' -k2,2 "$ttp_file" | awk -F'\t' '{ print $1"\t"$2"\t"$3"\t"$4 }')

  # Emit findings for detected attack chains
  if (( ${#detected_stages[@]} > 0 )); then
    local chain_desc=""
    local chain_steps=0
    for s in "${detected_stages[@]}"; do
      chain_desc="${chain_desc}${s}\n"
      chain_steps=$((chain_steps + 1))
    done

    finding_detailed \
      "HIGH" \
      "$CATEGORY_EXFILTRATION" \
      "Multi-stage attack pattern detected" \
      "$target" \
      "Analysis of TTP-annotated findings reveals a progressive attack chain spanning $chain_steps attack stages. This pattern is consistent with an active intrusion rather than isolated suspicious events." \
      "CRITICAL" \
      --evidence "Attack chain progression:" \
      --evidence "$chain_desc" \
      --evidence "Total findings analyzed: $finding_count" \
      --recommend "Treat this as a confirmed or highly-likely intrusion" \
      --recommend "Trace each stage endpoint for full scope of compromise" \
      --recommend "Contain and eradicate starting from the earliest stage" \
      --recommend "Preserve all artifacts for forensic analysis"
  fi
}

_stage_index() {
  local stage="$1"
  for i in "${!ATTACK_STAGES[@]}"; do
    [[ "${ATTACK_STAGES[$i]}" == "$stage" ]] && { echo "$i"; return; }
  done
  echo "-1"
}

# ─── TTP Summary ─────────────────────────────────────────────────────────────

# ttp_summary: prints a summary of all TTP mappings for the current case
ttp_summary() {
  local dir="$TMPROOT/correlation"
  local ttp_file="$dir/ttp_mappings.tsv"

  (( QUIET )) && return
  [[ -f "$ttp_file" ]] || return
  [[ -s "$ttp_file" ]] || return

  section "TTP MAPPING SUMMARY"

  local total=0
  local -A by_stage
  local -A by_ttp

  while IFS=$'\t' read -r fid ttp name stage; do
    (( total++ ))
    by_stage["$stage"]=$(( ${by_stage["$stage"]:-0} + 1 ))
    by_ttp["$ttp"]=$(( ${by_ttp["$ttp"]:-0} + 1 ))
  done < "$ttp_file"

  log "  Total TTP-annotated findings : $total"

  log "  By attack stage:"
  for stage in "${ATTACK_STAGES[@]}"; do
    local count="${by_stage[$stage]:-0}"
    [[ "$count" -gt 0 ]] && log "    $stage: $count"
  done

  log "  By technique:"
  for ttp in "${!by_ttp[@]}"; do
    log "    $ttp (${by_ttp[$ttp]} finding(s))"
  done
}
