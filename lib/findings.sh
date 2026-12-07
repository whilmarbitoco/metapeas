#!/usr/bin/env bash
# MetaPEAS — Structured Finding Engine
# Creates, manages, deduplicates, and outputs findings with categories, evidence, and provenance.

FINDING_COUNTER=0

# ─── Finding Categories ─────────────────────────────────────────────────────
# Maps to investigative questions / MITRE ATT&CK-like taxonomy
CATEGORY_EXECUTION="EXECUTION"
CATEGORY_PERSISTENCE="PERSISTENCE"
CATEGORY_LATERAL="LATERAL_MOVEMENT"
CATEGORY_CREDENTIAL="CREDENTIAL_ACCESS"
CATEGORY_CREDENTIAL_ACCESS="CREDENTIAL_ACCESS"
CATEGORY_NETWORK="NETWORK"
CATEGORY_FILE_SYSTEM="FILE_SYSTEM"
CATEGORY_ANTI_FORENSICS="ANTI_FORENSICS"
CATEGORY_DATA_EXFIL="DATA_EXFILTRATION"
CATEGORY_INITIAL_ACCESS="INITIAL_ACCESS"
CATEGORY_PRIVILEGE_ESCAL="PRIVILEGE_ESCALATION"
CATEGORY_HIDDEN_DATA="HIDDEN_DATA"
CATEGORY_CORRUPTION="CORRUPTION"
CATEGORY_RECONNAISSANCE="RECONNAISSANCE"
CATEGORY_COLLECTION="COLLECTION"
CATEGORY_IMPACT="IMPACT"

# ─── Severity Colors ────────────────────────────────────────────────────────
_severity_color() {
  local sev="$1"
  case "$sev" in
    HIGH)         echo "${CLR_HIGH:-}${BOLD}" ;;
    POTENTIAL)    echo "${CLR_POTENTIAL:-}${BOLD}" ;;
    INTERESTING)  echo "${CLR_INTERESTING:-}${BOLD}" ;;
    NORMAL)       echo "${CLR_NORMAL:-}${BOLD}" ;;
    *)            echo "${CLR_INTERESTING:-}${BOLD}" ;;
  esac
}

_severity_tag() {
  local sev="$1"
  case "$sev" in
    HIGH)         echo "!!" ;;
    POTENTIAL)    echo "!" ;;
    INTERESTING)  echo "?" ;;
    NORMAL)       echo "+" ;;
    *)            echo "?" ;;
  esac
}

# ─── Finding Creation ───────────────────────────────────────────────────────
finding() {
  local sev="$1" title="$2" target="$3" assessment="$4" confidence="$5"
  local recommendations="${6:-}" evidence="${7:-}" category="${8:-UNSPECIFIED}"

  FINDING_COUNTER=$((FINDING_COUNTER + 1))
  FINDINGS=$((FINDINGS + 1))
  local fid="F$(printf '%03d' "$FINDING_COUNTER")"

  case "$sev" in
    HIGH)         HIGH=$((HIGH + 1)) ;;
    POTENTIAL)    POTENTIAL=$((POTENTIAL + 1)) ;;
    INTERESTING)  INTERESTING=$((INTERESTING + 1)) ;;
    NORMAL)       NORMAL=$((NORMAL + 1)) ;;
  esac

  # Write structured finding to temp file
  local fpath="$TMPROOT/findings_store/${fid}.finding"
  {
    echo "FID=$fid"
    echo "SEVERITY=$sev"
    echo "CATEGORY=$category"
    echo "TITLE=$title"
    echo "TARGET=$target"
    echo "ASSESSMENT=$assessment"
    echo "CONFIDENCE=$confidence"
    echo "TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'unknown')"

    # Parse evidence (newline-separated, stored as indexed keys)
    local eidx=1
    if [[ -n "$evidence" ]]; then
      while IFS= read -r line; do
        [[ -n "$line" ]] && echo "EVIDENCE_${eidx}=$line"
        ((eidx++))
      done <<< "$evidence"
    fi
    echo "EVIDENCE_COUNT=$((eidx - 1))"

    # Parse recommendations (newline-separated or semicolon-separated)
    local ridx=1
    if [[ -n "$recommendations" ]]; then
      local rec_clean="${recommendations//;/\\n}"
      while IFS= read -r line; do
        line="${line#      → }"
        line="${line#→ }"
        line="${line#  }"
        [[ -n "$line" ]] && echo "RECOMMENDATION_${ridx}=$line"
        ((ridx++))
      done <<< "$(printf '%b' "$rec_clean")"
    fi
    echo "RECOMMENDATION_COUNT=$((ridx - 1))"

  } > "$fpath"

  # Output to terminal
  _finding_output_terminal "$fpath"

  # Record event for timeline
  timeline_add_event "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "finding" "FINDING" "$sev: $title" "$fid"

  echo "$fid"
}

# ─── Enhanced Finding Function with Explicit Evidence List ──────────────────
finding_detailed() {
  local sev="$1" category="$2" title="$3" target="$4" assessment="$5"
  local confidence="$6"
  shift 6

  FINDING_COUNTER=$((FINDING_COUNTER + 1))
  FINDINGS=$((FINDINGS + 1))
  local fid="F$(printf '%03d' "$FINDING_COUNTER")"

  case "$sev" in
    HIGH)         HIGH=$((HIGH + 1)) ;;
    POTENTIAL)    POTENTIAL=$((POTENTIAL + 1)) ;;
    INTERESTING)  INTERESTING=$((INTERESTING + 1)) ;;
    NORMAL)       NORMAL=$((NORMAL + 1)) ;;
  esac

  local fpath="$TMPROOT/findings_store/${fid}.finding"
  {
    echo "FID=$fid"
    echo "SEVERITY=$sev"
    echo "CATEGORY=$category"
    echo "TITLE=$title"
    echo "TARGET=$target"
    echo "ASSESSMENT=$assessment"
    echo "CONFIDENCE=$confidence"
    echo "TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'unknown')"

    local eidx=1
    local ridx=1
    local in_evidence=0
    local in_recommendations=0

    for arg in "$@"; do
      case "$arg" in
        --evidence)    in_evidence=1; in_recommendations=0; continue ;;
        --recommend)   in_evidence=0; in_recommendations=1; continue ;;
        --provenance)  in_evidence=0; in_recommendations=0; continue ;;
      esac
      if (( in_evidence )); then
        echo "EVIDENCE_${eidx}=$arg"
        ((eidx++))
      elif (( in_recommendations )); then
        echo "RECOMMENDATION_${ridx}=$arg"
        ((ridx++))
      fi
    done
    echo "EVIDENCE_COUNT=$((eidx - 1))"
    echo "RECOMMENDATION_COUNT=$((ridx - 1))"

  } > "$fpath"

  _finding_output_terminal "$fpath"

  timeline_add_event "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "finding" "FINDING" "$sev: $title" "$fid"

  echo "$fid"
  LAST_FID="$fid"
}

# ─── Finding Enrichment (LinPEAS-style what/where/why) ──────────────────────

_rule() {
  local n="${1:-76}" i
  for ((i = 0; i < n; i++)); do printf '═'; done
}

_category_label() {
  local category="$1"
  case "$category" in
    EXECUTION)          echo "Execution" ;;
    PERSISTENCE)        echo "Persistence" ;;
    LATERAL_MOVEMENT)   echo "Lateral movement" ;;
    CREDENTIAL_ACCESS)  echo "Credential access" ;;
    NETWORK)            echo "Network activity" ;;
    FILE_SYSTEM)        echo "Filesystem evidence" ;;
    ANTI_FORENSICS)     echo "Anti-forensics" ;;
    DATA_EXFILTRATION)  echo "Data exfiltration" ;;
    INITIAL_ACCESS)     echo "Initial access" ;;
    PRIVILEGE_ESCALATION) echo "Privilege escalation" ;;
    HIDDEN_DATA)        echo "Hidden data" ;;
    CORRUPTION)         echo "Corruption" ;;
    RECONNAISSANCE)     echo "Reconnaissance" ;;
    COLLECTION)         echo "Collection" ;;
    IMPACT)             echo "Impact" ;;
    *)                  echo "$category" ;;
  esac
}

# "What is it" — a plain-language definition of the artifact class.
_finding_what() {
  local title="$1" target="$2"
  local t
  t=$(printf '%s' "$title" | tr '[:upper:]' '[:lower:]')
  case "$t" in
    *ssh*|*rsa*|*dsa*|*ecdsa*|*ed25519*|*pgp*|"*private key*"|*pubkey*)
      echo "Asymmetric private key material. Whoever holds it can authenticate exactly as the original identity, with no further proof." ;;
    *flag*|*ctf*)
      echo "Challenge flag — a unique objective marker whose presence proves hidden content was successfully extracted from the artifact." ;;
    *password*|*passwd*|*shadow*)
      echo "Plaintext credential (password or password hash) usable to authenticate somewhere." ;;
    *token*|"*api key*"|*api_key*|*secret*|*bearer*|*jwt*)
      echo "Authentication token or secret that grants API/service access without interactive login." ;;
    "*connection string*"|*postgres*|*mysql*|*mongodb*|*sqlite*|*://*@*)
      echo "Database/URI connection string revealing a reachable service, account, and credential pair." ;;
    *deleted*|*carve*|*unallocated*|*fragment*|"*slack space*")
      echo "Deleted or unallocated data recovered from free space — content that was not supposed to survive." ;;
    *entropy*|*stego*|*hidden*|*embedded*|*lsb*|*zsteg*|*steghide*|*binwalk*)
      echo "High-entropy or embedded payload consistent with steganography or appended/trailing data." ;;
    *malware*|*payload*|*shellcode*|*dropper*|*rat*|"*reverse shell*"|*executable*|"*suspicious process*")
      echo "Executable or payload artifact with characteristics that warrant deeper inspection." ;;
    *dns*|*domain*|*pcap*|*capture*|*network*|*http*|*tls*|*ssl*)
      echo "Network-relevant artifact: traffic capture, destination host, protocol, or DNS trait." ;;
    *process*|*tree*|*parent*|*spawn*|*cmd.exe*|*powershell*|*bash*)
      echo "Process relationship that may indicate injection, deceptive spawning, or scripted lateral movement." ;;
    *) echo "$title" ;;
  esac
}

# "Why it matters" — significance in an investigative context. Matched per
# title/target keyword first, falling back to the MITRE-style category.
_finding_why() {
  local title="$1" category="$2" target="$3"
  local t res=""
  t=$(printf '%s' "$title" | tr '[:upper:]' '[:lower:]')
  case "$t" in
    *ssh*|*rsa*|*dsa*|*ecdsa*|*ed25519*|*pgp*|"*private key*")
      res="A captured private key is a confirmed credential: it grants the same access as its owner, is routinely reused across lab and production environments, and enables silent persistence and lateral movement long after the original intrusion is cleaned up. Hash it and test it against the environment (and a key-exposure feed)." ;;
    *flag*|*ctf*)
      res="Flags are the engagement's objective markers: recovering one proves the hidden-data step succeeded. Record its exact value, format, and planting location to correlate with the challenge context." ;;
    *password*|*passwd*|*shadow*)
      res="Recovered credentials are routinely reused across hosts, admin portals, and cloud consoles — one plaintext password can unlock many systems. Validate it against the environment to measure how much access it grants." ;;
    *token*|"*api key*"|*api_key*|*secret*|*bearer*|*jwt*)
      res="Stolen tokens/keys authenticate without a password, survive password changes, and often carry long validity. Preserve the exact value, scope, and creation time so accidental access can be revoked cleanly." ;;
    "*connection string*"|*postgres*|*mysql*|*mongodb*|*sqlite*)
      res="A live connection string is a map straight to the data backend: its network reachability, its account, and its password. It directly enables data theft — confirm whether the credential still works and which hosts can reach it." ;;
    *deleted*|*carve*|*unallocated*|*fragment*)
      res="Deleted content is often the pre-attack baseline or deliberately destroyed evidence; the timestamps on recovered files can contradict an attacker's account of when activity happened." ;;
    *entropy*|*stego*|*hidden*|*embedded*|*lsb*)
      res="Steganography hides the real payload inside an innocent-looking container — the public format is the decoy, so the actual content only becomes visible after extraction." ;;
    *malware*|*payload*|*shellcode*|*dropper*|*rat*|"*reverse shell*")
      res="An executable/payload is the delivery or conduct component of the intrusion: isolate it (hash, strings, sandbox), then map its command-and-control contact back into the timeline." ;;
    *dns*|*domain*|*pcap*|*network*|*http*)
      res="Network evidence anchors the intrusion in time and space: flows, certificates, and DNS queries reveal the attack's scope, its command-and-control, and what data left the environment." ;;
    *process*|*tree*|*parent*|*spawn*|*cmd.exe*|*powershell*)
      res="Suspicious parent-child process relations are a hallmark of fileless execution and script-driven lateral movement — recover the full command line and any resulting network activity." ;;
  esac
  [[ -n "$res" ]] && { echo "$res"; return; }
  case "$category" in
    CREDENTIAL_ACCESS)   res="Credential material is a forced pivot: an attacker who authenticates as a legitimate identity bypasses delivery-based controls entirely. Confirm scope, validity, and rotation." ;;
    PERSISTENCE)         res="Persistence outlives reboots and clean-ups — locate the exact re-launch trigger, remove it, and verify the host stays clean afterwards." ;;
    LATERAL_MOVEMENT)    res="Lateral-movement indicators size the blast radius — pair them with authentication logs to determine which hosts were reached and with which identities." ;;
    EXECUTION)           res="Code execution is the decisive compromise signal: identify process, parent, arguments, and payload, then reconstruct the full chain end to end." ;;
    ANTI_FORENSICS)      res="Deliberate concealment (type mismatches, wiping, timestamp edits) implies the artifact was worth hiding — treat surrounding evidence as potentially tampered." ;;
    DATA_EXFILTRATION)   res="Exfiltration turns an intrusion into a breach: confirm what left, in what volume, over which channel, and to where before declaring containment." ;;
    NETWORK|RECONNAISSANCE) res="Network or recon activity maps attacker discovery and reach-back; cross-reference endpoint artifacts to build a single coherent timeline." ;;
    HIDDEN_DATA)         res="Hidden data frequently carries the actual objective or a covert backup of attacker activity — extraction belongs near the top of the response queue." ;;
    FILE_SYSTEM)         res="Filesystem evidence underwrites the incident timeline; anomalies and discrepancies here often prove or refute attacker activity." ;;
    *)                   res="Treat this as a lead to validate against the remaining artifact set and available threat intelligence before dismissing it." ;;
  esac
  echo "$res"
}

# Known high-signal locations/patterns in the target path.
_where_hint() {
  local target="$1" lower
  lower=$(printf '%s' "$target" | tr '[:upper:]' '[:lower:]')
  case "$lower" in
    */.ssh/*)                     echo "SSH configuration directory — identities, config, authorized_keys" ;;
    */.aws/*)                     echo "AWS CLI region/key configuration profiles" ;;
    */.env|*/.env.*)              echo "Environment store that routinely holds application secrets" ;;
    *id_rsa|*id_ecdsa|*id_ed25519|*id_dsa)
                                  echo "Default user SSH identity; also check the matching .pub and authorized_keys" ;;
    *credential*|*credentials*)   echo "Credential store — prime target for credential-access activity" ;;
    *appsettings*.json|*web.config|*wp-config.php|*database.php|*config.php|*settings.py|*application.properties)
                                  echo "Application configuration that frequently embeds live credentials" ;;
    *docker-compose*|*dockerfile) echo "Container build/run configuration; secrets are often baked in at build time" ;;
    *flag*|*challenge*)           echo "CTF/challenge artifact" ;;
    *)                            echo "" ;;
  esac
}

# ─── Evidence Highlighting (grep-style "sneak peek") ────────────────────────
# Wraps juicy/credential tokens inside evidence lines in color the way `grep
# --color` does: the matched region is colored, surrounding context stays plain.
# High-signal tokens (flags, private keys, cloud/API keys, JWTs) render red,
# everything else yellow. JUICY_HL_RE (union of all juicy groups) is composed
# by lib/juicy.sh; a keyword fallback keeps standalone use highlighted.

JUICY_HL_KEYWORDS='\b(password|passwd|pwd|secret|token|apikey|api[_-]?key|access[_-]?key|private[_-]?key|flag|ctf|bearer|jwt)\b|AKIA[0-9A-Z]{16}|https?://|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}'

JUICY_HL_CRIT='[A-Za-z0-9_./+=]*\b(?:picoCTF|H4G|[A-Za-z0-9_]*CTF|flag)\{[A-Za-z0-9_\-./+=]{1,512}\}|-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY|CERTIFICATE)-----|AKIA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{50,}|glpat-[0-9A-Za-z\-_]{20,}|(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}|\bsk-[A-Za-z0-9]{24,}\b|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}|discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_\-]{20,}'

_evidence_highlight_line() {
  local line="$1"
  [[ -n "$line" ]] || { printf '%s' "$line"; return; }
  [[ -n "${R:-}${Y:-}" ]] || { printf '%s' "$line"; return; }
  (( ${#line} > 512 )) && { printf '%s' "$line"; return; }

  local hl_re="${JUICY_HL_RE:-$JUICY_HL_KEYWORDS}"
  local -a hits=()
  mapfile -t hits < <(printf '%s\n' "$line" | GREP_COLORS='' grep -aboPi -e "$hl_re" 2>/dev/null || true)

  if (( ${#hits[@]} == 0 )); then
    printf '%s' "$line"
    return
  fi

  local em off tok pos=0 out=""
  for em in "${hits[@]}"; do
    off=${em%%:*}
    tok=${em#*:}
    local color="$Y"
    if printf '%s\n' "$tok" | grep -qPi -e "$JUICY_HL_CRIT" 2>/dev/null; then
      color="$R"
    fi
    out+="${line:$pos:$((off - pos))}"
    out+="${color}${tok}${RESET}"
    pos=$((off + ${#tok}))
  done
  out+="${line:$pos}"
  printf '%s' "$out"
}

# ─── Terminal Output ────────────────────────────────────────────────────────
_finding_output_terminal() {
  local fpath="$1"
  local sev="" title="" target="" assessment="" confidence="" category=""
  local -a evidences=() recommendations=()
  local ecount=0 rcount=0

  while IFS='=' read -r key val; do
    case "$key" in
      SEVERITY)   sev="$val" ;;
      CATEGORY)   category="$val" ;;
      TITLE)      title="$val" ;;
      TARGET)     target="$val" ;;
      ASSESSMENT) assessment="$val" ;;
      CONFIDENCE) confidence="$val" ;;
      EVIDENCE_COUNT) ecount="$val" ;;
      RECOMMENDATION_COUNT) rcount="$val" ;;
    esac
    if [[ "$key" =~ ^EVIDENCE_[0-9]+$ ]]; then
      evidences+=("$val")
    fi
    if [[ "$key" =~ ^RECOMMENDATION_[0-9]+$ ]]; then
      recommendations+=("$val")
    fi
  done < "$fpath"

  local sev_color tag what why hint cat_label fid
  sev_color=$(_severity_color "$sev")
  tag=$(_severity_tag "$sev")
  fid=$(basename "$fpath" .finding)

  (( QUIET )) && {
    printf '%s[%s] %s — %s%s\n' "$sev_color" "$tag" "$sev" "$title" "$RESET"
    return
  }

  what=$(_finding_what "$title" "$target")
  why=$(_finding_why "$title" "$category" "$target")
  hint=$(_where_hint "$target")
  cat_label=$(_category_label "$category")

  printf '\n%s%s%s\n' "$sev_color" "$(_rule)" "$RESET"
  printf '%s[%s] %s — %s%s\n' "$sev_color" "$tag" "$sev" "$title" "$RESET"

  printf '  %s%-11s%s %s%s%s\n' "$CLR_LABEL" "WHAT" "$RESET" "$W" "$what" "$RESET"
  printf '  %s%-11s%s %s%s%s\n' "$CLR_LABEL" "WHERE" "$RESET" "$C" "$target" "$RESET"
  if [[ -n "$hint" ]]; then
    printf '%-14s%s%s%s\n' '' "$DIM" "↳ $hint" "$RESET"
  fi
  printf '  %s%-11s%s %s%s%s\n' "$CLR_LABEL" "WHY" "$RESET" "$W" "$assessment" "$RESET"
  [[ -z "$why" ]] || [[ "$why" == "$assessment" ]] || \
    printf '%-14s%s%s%s\n' '' "$DIM" "↳ $why" "$RESET"

  if (( ecount > 0 )); then
    printf '  %s%-11s%s\n' "$CLR_LABEL" "EVIDENCE" "$RESET"
    for e in "${evidences[@]}"; do
      printf '%-14s%s%s %s%s\n' '' "$CLR_ARROW" "⤷" "$(_evidence_highlight_line "$e")" "$RESET"
    done
  fi

  if (( rcount > 0 )); then
    printf '  %s%-11s%s\n' "$CLR_LABEL" "RECOMMENDED" "$RESET"
    for r in "${recommendations[@]}"; do
      printf '%-14s%s%s %s%s%s\n' '' "$CLR_ARROW" "⤷" "$C" "$r" "$RESET"
    done
  fi

  printf '%-14s%s%s · Confidence %s · %s%s\n' '' "$DIM" "$cat_label" "$confidence" "$fid" "$RESET"
  printf '%s%s%s\n' "$sev_color" "$(_rule)" "$RESET"
}

# ─── Finding Helpers ────────────────────────────────────────────────────────
rec() { printf '→ %s' "$*"; }

# ─── Counter Reconciliation ────────────────────────────────────────────────
# Recompute running totals and the next finding id from the file-backed store.
# Budgeted analysis runs playbooks in a subshell: findings persist as files but
# in-memory counters do not cross the process boundary, so resync from disk.
finding_recount() {
  local fpath sev fid maxid=0
  FINDINGS=0
  HIGH=0
  POTENTIAL=0
  INTERESTING=0
  NORMAL=0

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    FINDINGS=$((FINDINGS + 1))

    sev=""
    while IFS='=' read -r key val; do
      [[ "$key" == "SEVERITY" ]] && { sev="$val"; break; }
    done < "$fpath"
    case "$sev" in
      HIGH)        HIGH=$((HIGH + 1)) ;;
      POTENTIAL)   POTENTIAL=$((POTENTIAL + 1)) ;;
      INTERESTING) INTERESTING=$((INTERESTING + 1)) ;;
      NORMAL)      NORMAL=$((NORMAL + 1)) ;;
    esac

    fid="${fpath##*/}"
    fid="${fid%.finding}"
    fid="${fid#F}"
    if [[ "$fid" =~ ^[0-9]+$ ]]; then
      fid=$((10#$fid))
      (( fid > maxid )) && maxid=$fid
    fi
  done

  FINDING_COUNTER=$maxid
}

# ─── Deduplication ──────────────────────────────────────────────────────────
finding_deduplicate() {
  local dedup_file="$TMPROOT/findings_store/.dedup_keys"
  : > "$dedup_file"

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    local sev="" category="" title="" target=""
    while IFS='=' read -r key val; do
      case "$key" in
        SEVERITY) sev="$val" ;;
        CATEGORY) category="$val" ;;
        TITLE)    title="$val" ;;
        TARGET)   target="$val" ;;
      esac
    done < "$fpath"

    local dedup_key="${category}:${target}:${title}"
    # Value-aware dedup: decode-layer findings expose "Matched: <value>"; two
    # findings that recovered the SAME value (even in different targets, e.g.
    # the pcap payload pool vs an extracted object carrying the same flag)
    # collapse to one, keyed on the recovered value instead of the file.
    local mat
    mat=$(grep -aoP 'EVIDENCE_[0-9]+=\s*Matched:[ \t]+\S.*$' "$fpath" 2>/dev/null | head -1 | sed 's/^EVIDENCE_[0-9]*=[ \t]*//')
    [[ -n "$mat" ]] && dedup_key="VALUE:${mat}"
    if grep -aqF -- "$dedup_key" "$dedup_file" 2>/dev/null; then
      rm -f "$fpath"
      FINDINGS=$((FINDINGS - 1))
      case "$sev" in
        HIGH)       HIGH=$((HIGH - 1)) ;;
        POTENTIAL)  POTENTIAL=$((POTENTIAL - 1)) ;;
        INTERESTING) INTERESTING=$((INTERESTING - 1)) ;;
        NORMAL)     NORMAL=$((NORMAL - 1)) ;;
      esac
    else
      echo "$dedup_key" >> "$dedup_file"
    fi
  done
  rm -f "$dedup_file"
}

# ─── Cross-Referencing ─────────────────────────────────────────────────────
finding_link() {
  local fid1="$1" fid2="$2"
  local f1="$TMPROOT/findings_store/${fid1}.finding"
  local f2="$TMPROOT/findings_store/${fid2}.finding"
  [[ -f "$f1" ]] && echo "LINKED=$fid2" >> "$f1"
  [[ -f "$f2" ]] && echo "LINKED=$fid1" >> "$f2"
}

# ─── Priority Queue ────────────────────────────────────────────────────────
finding_priority_queue() {
  (( QUIET )) && return

  section "PRIORITY QUEUE"

  local -a high_findings=()
  local -a potential_findings=()
  local -a interesting_findings=()

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    local sev="" title="" target=""
    while IFS='=' read -r key val; do
      case "$key" in
        SEVERITY) sev="$val" ;;
        TITLE)    title="$val" ;;
        TARGET)   target="$val" ;;
      esac
    done < "$fpath"

    case "$sev" in
      HIGH)       high_findings+=("$sev|$title|$target") ;;
      POTENTIAL)  potential_findings+=("$sev|$title|$target") ;;
      INTERESTING) interesting_findings+=("$sev|$title|$target") ;;
    esac
  done

  local rank=0
  for item in "${high_findings[@]}" "${potential_findings[@]}" "${interesting_findings[@]}"; do
    ((rank++))
    IFS='|' read -r sev title target <<< "$item"
    local sev_color
    sev_color=$(_severity_color "$sev")
    local tag
    tag=$(_severity_tag "$sev")

    printf '  %s[%d]%s  %s[%s] %-12s%s %s%s%s\n' \
      "$CLR_ARROW" "$rank" "$RESET" \
      "$sev_color" "$tag" "$sev" "$RESET" \
      "$Y" "$target" "$RESET"
    printf '       %sReason:%s  %s%s%s\n' "$CLR_LABEL" "$RESET" "$W" "$title" "$RESET"
  done

  (( rank == 0 )) && log_dim "No prioritized findings."
}

# ─── Render All Findings ────────────────────────────────────────────────────
finding_render_all() {
  local sort_by_severity=1

  if (( sort_by_severity )); then
    # Render in severity order: HIGH → POTENTIAL → INTERESTING → NORMAL
    for sev in HIGH POTENTIAL INTERESTING NORMAL; do
      for fpath in "$TMPROOT/findings_store"/*.finding; do
        [[ -f "$fpath" ]] || continue
        local fsev=""
        while IFS='=' read -r key val; do
          [[ "$key" == "SEVERITY" ]] && { fsev="$val"; break; }
        done < "$fpath"
        [[ "$fsev" == "$sev" ]] && _finding_output_terminal "$fpath"
      done
    done
  else
    for fpath in "$TMPROOT/findings_store"/*.finding; do
      [[ -f "$fpath" ]] || continue
      _finding_output_terminal "$fpath"
    done
  fi
}

# ─── Juicy Secret Recap (grep-style cheat-sheet) ────────────────────────────
# Dumps every high-signal matched string (flags, keys, credentials) surfaced by
# the juicy scan, deduped, one per line with the match highlighted — a quick
# glance at "what was actually found".
finding_recap() {
  (( QUIET )) && return
  (( ${JUICY_SCAN:-1} )) || return

  local -a rows=()
  local seen=""
  local fpath sev cat target tok pick val

  for fpath in "$TMPROOT/findings_store"/*.finding; do
    [[ -f "$fpath" ]] || continue
    sev="" cat="" target="" tok="" pick=""
    while IFS='=' read -r key val; do
      case "$key" in
        SEVERITY) sev="$val" ;;
        CATEGORY) cat="$val" ;;
        TARGET)   target="$val" ;;
        EVIDENCE_*)
          case "$val" in
            Matched:*)   [[ -z "$tok" ]] && tok="${val#Matched: }" ;;
            Filename:*)  [[ -z "$tok" && -z "$pick" ]] && pick="${val#Filename: }" ;;
          esac ;;
      esac
    done < "$fpath"

    case "$sev" in HIGH|POTENTIAL) ;; *) continue ;; esac
    case "$cat" in CREDENTIAL_ACCESS|HIDDEN_DATA) ;; *) continue ;; esac
    [[ -z "$tok" ]] && tok="$pick"
    [[ -n "$tok" ]] || continue
    [[ "$tok" == "Pattern:"* ]] && continue

    if ! printf '%s\n' "$seen" | grep -qF "$tok" 2>/dev/null; then
      seen="$seen$tok"$'\n'
      rows+=("$target|$tok")
    fi
  done

  section "JUICY STRINGS FOUND"
  local n=0 row tgt tok
  if (( ${#rows[@]} )); then
    for row in "${rows[@]}"; do
      ((n++))
      if (( n > 40 )); then
        log_dim "... and $(( ${#rows[@]} - 40 )) more unique strings (deduped)"
        break
      fi
      tgt="${row%%|*}"
      tok="${row#*|}"
      printf '  %s%s%s %s\n' "$CLR_ARROW" "→" "$RESET" "$tgt"
      printf '     %s%s%s %s\n' "$CLR_ARROW" "→" "$RESET" "$(_evidence_highlight_line "$tok")"
    done
  else
    log_dim "No high-signal secret strings surfaced by the juicy scan."
  fi
}
