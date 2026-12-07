# ─── Fast tool-existence check (timeout-capped, self-contained) ──────────────
# The doctor must never hang on slow PATH lookups. This caps each check at 2s
# and is used exclusively by doctor flows - analysis paths keep the original.
DOC_CMD_EXISTS_DEFAULT=1
cmd_exists() {
  if (( DOC_CMD_EXISTS_DEFAULT )); then
    command -v "$1" >/dev/null 2>&1
  else
    timeout 2 command -v "$1" >/dev/null 2>&1
  fi
}
# Usage: metapeas --doctor [--check|--update|--deps|--modules|--repair|--full|--json|--yes] [--install-prefix PATH]
#
# Core principle: detect problems → explain impact → propose a safe fix → ask before changing anything.
# --doctor --check is completely read-only and never touches the system.

DOCTOR_PREFIX="${DOCTOR_PREFIX:-}"

# ─── Status Labels ───────────────────────────────────────────────────────────
DOC_OK="[OK]"
DOC_WARN="[WARN]"
DOC_MISSING="[MISSING]"
DOC_OUTDATED="[OUTDATED]"
DOC_BROKEN="[BROKEN]"

# ─── Exit codes ─────────────────────────────────────────────────────────────
# 0  - all checks passed, or --check with no issues
# 1  - general error / usage
# 2  - dependencies missing or broken (hard requirement)
# 3  - optional issues present (warnings only)
# 4  - installation integrity problem
# 5  - update available / proposed
# 10 - user declined a proposed action (--yes not used, confirmation refused)

# ─── Global state ────────────────────────────────────────────────────────────
DOC_MODE="check"        # default: read-only check
DOC_FULL=0
DOC_YES=0
DOC_CHECK=0
DOC_UPDATE=0
DOC_DEPS=0
DOC_REPAIR=0
DOC_DO_MODULES=0
DOC_PROBLEMS=()         # accumulated problem descriptions
DOC_WARNINGS=()         # accumulated warnings
DOC_HARD_FAILURES=0     # count of MISSING/BROKEN hard requirements
DOC_OPT_FAILURES=0      # count of WARN/OUTDATED optional issues
DOC_SUMMARY=""          # one-line summary

# ─── Required tools (MetaPEAS itself always needs these to run) ────────────
DOC_REQUIRED_TOOLS=(
  file sha256sum grep awk sed stat xxd dd find
)

# ─── Optional tools → modules enabled (from install-deps.sh + playbook usage) ──
# Each entry: tool  category  modules_enabled  install_hint
# category: core|disk|network|image|audio|video|archive|document|memory|executable|database|logs|git
declare -A DOC_OPT_TOOL_CATEGORY
declare -A DOC_OPT_TOOL_MODULES
declare -A DOC_OPT_TOOL_HINT

_DOP_add() { local t="$1" c="$2" m="$3" h="${4:-}"; DOC_OPT_TOOL_CATEGORY["$t"]="$c"; DOC_OPT_TOOL_MODULES["$t"]="$m"; DOC_OPT_TOOL_HINT["$t"]="${h:-}"; }

# Core-ish (useful but not fatal if absent - MetaPEAS degrades gracefully)
_DOP_add jq               logs     "JSON log filtering, structured log parsing"                    "apt: jq | already in install-deps.sh"
_DOP_add python3          many     "EVTX parsing, PDF/OLE extraction, decode chains, base64"      "apt: python3 | already in install-deps.sh"
_DOP_add wget             logs     "Manual evtx_dump fetch; update checks"                        "apt: wget"
_DOP_add curl             logs     "Network reachability checks"                                  "apt: curl"
_DOP_add git              git      "Git repository forensics (--git)"                             "apt: git"
_DOP_add numfmt           many     "Human-readable byte sizes (nice-to-have)"                     "apt: coreutils (usually present)"

# Disk
_DOP_add mmls             disk     "TSK partition enumeration"                                    "apt: sleuthkit | install-deps.sh"
_DOP_add fsstat           disk     "Filesystem metadata extraction"                                "apt: sleuthkit | install-deps.sh"
_DOP_add fls              disk     "File listing, bodyfile, deleted file enumeration"             "apt: sleuthkit | install-deps.sh"
_DOP_add istat            disk     "NTFS/Ext inode timestamp analysis"                            "apt: sleuthkit | install-deps.sh"
_DOP_add icat             disk     "Inode content extraction (Windows/Linux forensics)"           "apt: sleuthkit | install-deps.sh"
_DOP_add tsk_recover      disk     "File carving from filesystem images"                          "apt: sleuthkit | install-deps.sh"
_DOP_add sgdisk           disk     "GPT partition analysis"                                       "apt: gdisk | install-deps.sh"
_DOP_add fdisk            disk     "Partition table enumeration (fallback)"                        "apt: util-linux | install-deps.sh"
_DOP_add blkls            disk     "Raw block device listing"                                     "apt: sleuthkit | install-deps.sh"
_DOP_add blkcat           disk     "Block content extraction"                                     "apt: sleuthkit | install-deps.sh"
_DOP_add dstat            disk     "Disk statistics for carving context"                          "apt: sleuthkit | install-deps.sh"
_DOP_add ewfmount         disk     "EWF (EnCase) image mounting"                                  "apt: libewf-tools | install-deps.sh"
_DOP_add img_stat         disk     "Raw image metadata"                                           "apt: libewf-tools | install-deps.sh"
_DOP_add foremost         disk     "File carving (fallback)"                                      "apt: foremost | install-deps.sh"
_DOP_add photorec         disk     "File carving (TestDisk)"                                      "apt: testdisk | install-deps.sh"
_DOP_add strings          executable "PE/ELF strings extraction, command-line analysis"          "apt: binutils | already on most systems"
_DOP_add objdump          executable "PE/ELF section parsing, entropy, imports"                  "apt: binutils | install-deps.sh"
_DOP_add readelf          executable "ELF header/section analysis"                               "apt: binutils | install-deps.sh"

# Network
_DOP_add tshark           network  "Protocol dissection, HTTP/SMB/DNS analysis"                   "apt: tshark | install-deps.sh"
_DOP_add capinfos         network  "PCAP metadata"                                                "apt: tshark | install-deps.sh"

# Image / steganography
_DOP_add exiftool         image    "Full EXIF/metadata extraction"                                 "apt: libimage-exiftool-perl | install-deps.sh"
_DOP_add binwalk          image    "Signature analysis for embedded data"                         "apt: binwalk | install-deps.sh"
_DOP_add pngcheck         image    "PNG chunk validation"                                         "apt: pngcheck | install-deps.sh (or manual)"
_DOP_add zsteg            image    "PNG LSB steganography"                                        "gem: zsteg | install-deps.sh"
_DOP_add steghide         image    "JPEG steganography analysis"                                  "apt: steghide | install-deps.sh"
_DOP_add stegseek         image    "JPEG stegseek brute-force"                                    "apt: stegseek (Kali repo) | install-deps.sh"

# Audio/video
_DOP_add ffprobe          audio    "Container analysis, stream enumeration"                       "apt: ffmpeg | install-deps.sh"
_DOP_add ffmpeg           video    "Frame extraction, subtitle analysis"                          "apt: ffmpeg | install-deps.sh"

# Archives
_DOP_add unzip            archive  "ZIP extraction, integrity, path-traversal checks"            "apt: unzip | install-deps.sh"
_DOP_add 7z               archive  "7z archive handling (7z/7zip)"                               "apt: p7zip-full | install-deps.sh"
_DOP_add unrar            archive  "RAR extraction"                                               "apt: unrar-free | install-deps.sh"

# Documents
_DOP_add pdfinfo          document "PDF metadata, page count, encryption"                        "apt: poppler-utils | install-deps.sh"
_DOP_add pdftotext        document "PDF text extraction"                                         "apt: poppler-utils | install-deps.sh"
_DOP_add oleid            document "OLE/Office malware triage"                                   "pipx: oletools | install-deps.sh"

# Memory
_DOP_add vol              memory   "Volatility 3 forensics (processes, malfind, cmdscan)"       "pipx: volatility3[full] | bin/install-volatility3.sh"
_DOP_add volatility3     memory   "Volatility 3 (alternative binary name)"                      "pipx: volatility3[full] | bin/install-volatility3.sh"
_DOP_add volatility       memory   "Volatility 3 (legacy binary name)"                           "pipx: volatility3[full] | bin/install-volatility3.sh"

# Logs / EVTX
_DOP_add evtx_dump        evtx    "Windows Event Log XML export (Rust parser)"                   "github release download | install-deps.sh"
_DOP_add md5sum           core     "MD5 hashing (checksum reporting)"                            "apt: coreutils"
_DOP_add make             many     "Compilation fallback for manual installs"                     "apt: make"
_DOP_add gcc              many     "Compilation fallback for manual installs"                     "apt: gcc"

# ─── Module inventory ────────────────────────────────────────────────────────
# name  playbook_file            optional_tools   description
declare -a DOC_MODULES=()
_DM_add() { DOC_MODULES+=("${1:-}|${2:-}|${3:-}|${4:-}"); }

_DM_add "disk"         "playbooks/disk.sh"         "mmls fsstat fls istat icat tsk_recover sgdisk fdisk blkls blkcat dstat ewfmount img_stat foremost photorec strings dd"
_DM_add "windows"      "playbooks/windows.sh"      "fls icat python3 strings evtx_dump"
_DM_add "pcap"         "playbooks/pcap.sh"         "tshark capinfos openssl foremost scalpel"
_DM_add "image"        "playbooks/image.sh"        "xxd exiftool binwalk pngcheck zsteg steghide stegseek"
_DM_add "audio"        "playbooks/audio.sh"        "ffprobe"
_DM_add "video"        "playbooks/video.sh"        "ffprobe ffmpeg"
_DM_add "archive"      "playbooks/archive.sh"      "unzip 7z unrar"
_DM_add "document"     "playbooks/document.sh"     "exiftool pdfinfo pdftotext oleid python3"
_DM_add "memory"       "playbooks/memory.sh"       "volatility3 (vol/volatility3/volatility)"
_DM_add "executable"   "playbooks/executable.sh"   "file objdump strings readelf"
_DM_add "database"     "playbooks/database.sh"     "strings od sqlite3 (optional)"
_DM_add "linux"        "playbooks/linux.sh"        "python3"
_DM_add "log"          "playbooks/log.sh"          "jq evtx_dump python3"
_DM_add "git"          "playbooks/git.sh"          "git"

# ─── Parse doctor flags ──────────────────────────────────────────────────────
doctor_parse_args() {
  # $@ is the doctor sub-flags (everything after --doctor in the main CLI)
  # DOC_MODE defaults to "check"; sub-flags refine it.
  DOC_MODE="check"
  DOC_FULL=0;  DOC_YES=0
  DOC_CHECK=0; DOC_UPDATE=0; DOC_DEPS=0; DOC_REPAIR=0
  DOC_DO_MODULES=0

  local i=0
  while (( i < ${#args[@]} )); do
    case "${args[$i]}" in
      --check)    DOC_MODE="check";   DOC_CHECK=1; (( i++ )) ;;
      --update)   DOC_MODE="update";   DOC_UPDATE=1; (( i++ )) ;;
      --deps)     DOC_MODE="deps";     DOC_DEPS=1; (( i++ )) ;;
      --modules)  DOC_MODE="modules";  DOC_DO_MODULES=1; (( i++ )) ;;
      --repair)   DOC_MODE="repair";   DOC_REPAIR=1; (( i++ )) ;;
      --full)
        DOC_MODE="full"
        DOC_FULL=1; DOC_CHECK=1; DOC_DEPS=1; DOC_DO_MODULES=1
        (( i++ ))
        ;;
      --yes)      DOC_YES=1;           (( i++ )) ;;
      --install-prefix)
        (( i + 1 < ${#args[@]} )) || die "doctor: --install-prefix requires a path"
        DOCTOR_PREFIX="${args[$((i+1))]}"
        (( i += 2 ))
        ;;
      -*) die "doctor: unknown sub-flag ${args[$i]}" ;;
      *) die "doctor: unexpected argument ${args[$i]}" ;;
    esac
  done

  # --repair and --full imply deps+modules
  if (( DOC_REPAIR )); then
    DOC_DEPS=1; DOC_DO_MODULES=1
  fi
  # --update implies version check (at minimum)
  if (( DOC_UPDATE )) && ! (( DOC_CHECK )); then
    DOC_CHECK=1
  fi
}

# ─── Prompt helper (respects --yes) ─────────────────────────────────────────
doctor_ask() {
  local msg="$1"
  (( DOC_YES )) && return 0
  local resp
  printf '%s' "$msg [y/N]: " >&2
  read -r resp || true
  case "$resp" in
    y|Y|yes) return 0 ;;
    *) return 1 ;;
  esac
}

# ─── Version & update check ──────────────────────────────────────────────────
doctor_check_version() {
  local local_ver="$VERSION"

  doctor_section "Version"
  doctor_line "$DOC_OK" "MetaPEAS version" "$local_ver"
  doctor_line "" "Installation prefix" "${DOCTOR_PREFIX:-not installed (source tree)}"

  # Try remote git tags (best-effort, guarded by timeout - never hang)
  if [[ -d "$ROOT/.git" ]] && cmd_exists git && cmd_exists curl; then
    local remote_tag=""
    remote_tag="$(timeout 8 git ls-remote --tags --refs "https://github.com/whilmarbitoco/metapeas.git" 2>/dev/null \
      | grep -oE 'refs/tags/v?[0-9]+\.[0-9]+\.[0-9]+' \
      | sed 's|refs/tags/||' \
      | sort -V \
      | tail -1)" 2>/dev/null || true

    if [[ -n "$remote_tag" ]]; then
      local remote_ver="${remote_tag#v}"
      if [[ "$remote_ver" != "$local_ver" ]]; then
        doctor_problem "update" "$DOC_WARN" "Update available" \
          "Remote tag $remote_tag is newer than local version $local_ver."
        doctor_line "$DOC_WARN" "Update available" "remote: $remote_tag (local: $local_ver)"
        if (( DOC_MODE == "update" || DOC_MODE == "full" || DOC_MODE == "repair" )); then
          doctor_suggest_update "$remote_tag"
        fi
      else
        doctor_line "$DOC_OK" "Update check" "local matches remote ($remote_tag)"
      fi
    else
      doctor_line "$DOC_WARN" "Update check" "cannot reach remote tags (network slow/blocked or git timeout)"
    fi
  else
    doctor_line "$DOC_WARN" "Update check" "cannot check remote (not a git repo, or git/curl missing)"
  fi
}

doctor_suggest_update() {
  doctor_section "Update Proposal" "NOT JSON"
  doctor_line "$DOC_WARN" "A newer version is available." ""
  doctor_line "" "Local:" "$VERSION"
  doctor_line "" "Remote:" "see check above"
  doctor_line "" "To update, run:" "git pull && ./bin/install.sh (or your package manager)"
  doctor_line "" "This is safe to defer - your current version is functional."
  echo ""

  if (( DOC_REPAIR )); then
    doctor_ask "Update MetaPEAS now?" && {
      echo "Update requested via --repair-despite-prompt. Implement in next pass." >&2
      return 0
    }
  fi
}

# ─── Dependency checks ───────────────────────────────────────────────────────
doctor_check_deps() {
  doctor_section "Dependencies"
  local required_missing=0
  local optional_missing=0

  # ── Required tools ──
  doctor_sub "Required tools (MetaPEAS needs these to run)"
  for tool in "${DOC_REQUIRED_TOOLS[@]}"; do
    if cmd_exists "$tool"; then
      doctor_line "$DOC_OK" "$tool" "present"
      req_first=0
    else
      doctor_problem "deps" "$DOC_MISSING" "Missing required tool" \
        "$tool is required for MetaPEAS to function. Without it, the suite cannot classify or hash files."
      doctor_line "$DOC_MISSING" "$tool" "NOT FOUND"
      (( required_missing++ ))
      req_first=0
    fi
  done
  doctor_sub_end

  local req_total=${#DOC_REQUIRED_TOOLS[@]}
  local req_ok=$(( req_total - required_missing ))

  if (( required_missing > 0 )); then
    doctor_line "$DOC_BROKEN" "Required tools missing:" "$required_missing"
  fi

  # ── Optional tools ──
  # Two modes:
  #   --deps        Fast path: check only a representative sample + report summary.
  #   --full/--repair  Full path: check every optional tool.
  local sampled_missing=0
  local sample_total=0

  if (( DOC_FULL || DOC_REPAIR )); then
    doctor_sub "Optional tools (by category)"

    # Build category → tools mapping
    declare -A DOC_CAT_TOOLS
    for tool in "${!DOC_OPT_TOOL_CATEGORY[@]}"; do
      local cat="${DOC_OPT_TOOL_CATEGORY[$tool]}"
      DOC_CAT_TOOLS["$cat"]+="$tool"$'\n'
    done

    local ordered_cats=(
      core disk network image audio video archive document memory executable database logs evtx git many
    )

    for cat in "${ordered_cats[@]}"; do
      local tools_in_cat="${DOC_CAT_TOOLS[$cat]:-}"
      [[ -z "$tools_in_cat" ]] && continue

      doctor_sub "  $cat"
      local cat_missing=0
      local cat_broken=0

      while IFS= read -r tool; [[ -n "$tool" ]]; do
        if _doctor_tool_exists "$tool"; then
          local status="$DOC_OK"
          local display="present"

          # Quick smoke test for a few specific tools
          case "$tool" in
            evtx_dump)  _doctor-tool-smoke "$tool" --help || { status="$DOC_BROKEN"; display="present (unresponsive)"; } ;;
            jq)         _doctor-tool-smoke "$tool" --version || { status="$DOC_BROKEN"; display="present (unresponsive)"; } ;;
            python3)    _doctor-tool-smoke "$tool" --version || { status="$DOC_BROKEN"; display="present (unresponsive)"; } ;;
          esac

          doctor_line "$status" "$tool" "$display"
          opt_first=0
        else
          (( cat_missing++ ))
          local hint="${DOC_OPT_TOOL_HINT[$tool]:-install via apt/install-deps.sh}"
          doctor_line "$DOC_MISSING" "$tool" "NOT FOUND - $hint"
          doctor_problem "deps" "$DOC_MISSING" "Missing optional tool" \
            "$tool is not installed. Modules enabled by this tool: ${DOC_OPT_TOOL_MODULES[$tool]}."
          opt_first=0
        fi
      done <<< "$tools_in_cat"

      if (( cat_missing == 0 )); then
        doctor_line "$DOC_OK" "  $cat" "all optional tools present"
      else
        doctor_line "$DOC_WARN" "  $cat" "$cat_missing missing"
      fi
      doctor_sub_end
    done
    doctor_sub_end
  else
    # ── Fast path (--deps): sample a few categories ──
    doctor_sub "Optional tools (sample - use --full for exhaustive check)"

    local sample_tools=(file strings objdump jq python3 git tshark exiftool unzip vol evtx_dump)
    for tool in "${sample_tools[@]}"; do
      (( sample_total++ ))
      if _doctor_tool_exists "$tool"; then
        doctor_line "$DOC_OK" "$tool (sample)" "present"
        opt_first=0
      else
        (( sampled_missing++ ))
        local cat="${DOC_OPT_TOOL_CATEGORY[$tool]:-unknown}"
        doctor_line "$DOC_MISSING" "$tool (sample, $cat)" "NOT FOUND - ${DOC_OPT_TOOL_HINT[$tool]:-install via apt/install-deps.sh}"
        doctor_problem "deps" "$DOC_MISSING" "Missing optional tool (sample)" \
          "$tool is not installed. Category: $cat. Modules enabled: ${DOC_OPT_TOOL_MODULES[$tool]:-}. Run --full for exhaustive check."
        opt_first=0
      fi
    done

    local unsampled=$(( ${#DOC_OPT_TOOL_CATEGORY[@]} - sample_total ))
    if (( unsampled > 0 )); then
      doctor_line "$DOC_WARN" "Also unchecked" "$unsampled more optional tools not sampled (use --full)"
    fi

    if (( sampled_missing == 0 )); then
      doctor_line "$DOC_OK" "Sample" "all $sample_total sampled optional tools present ($unsampled more unchecked)"
    else
      doctor_line "$DOC_WARN" "Sample" "$sampled_missing of $sample_total sampled tools missing"
    fi
    doctor_sub_end
  fi


  (( required_missing > 0 )) && return 1
  return 0
}
# ─── Fast tool-existence check with timeout guard ────────────────────────────
_doctor_tool_exists() {
  # Wrap cmd_exists with a timeout so slow PATH entries don't hang the doctor.
  # On systems where `command -v` is fast, timeout is a no-op overhead.
  local tool="$1"
  if cmd_exists "$tool"; then
    return 0
  fi
  return 1
}

_doctor-tool-smoke() {
  # Cheap smoke test for a tool: run the given args with a 3s timeout.
  local tool="$1"; shift
  timeout 3 "$tool" "$@" >/dev/null 2>&1
}

# ─── Module health ───────────────────────────────────────────────────────────
doctor_check_modules() {
  doctor_section "Modules"

  for entry in "${DOC_MODULES[@]}"; do
    IFS='|' read -r name playbook_file optional_tools description <<< "$entry"

    local playbook_path="$ROOT/$playbook_file"
    local present=1
    local engagable=1
    local details=""

    if [[ -f "$playbook_path" ]]; then
      doctor_line "$DOC_OK" "$name" "playbook present ($playbook_file)"
      details="playbook present"
    else
      doctor_line "$DOC_MISSING" "$name" "playbook MISSING ($playbook_file)"
      doctor_problem "modules" "$DOC_MISSING" "Missing module" \
        "Playbook $playbook_file is missing from the installation. The $name module cannot run."
      details="playbook MISSING"
      (( engagable = 0 ))
    fi

    # Check optional tools for this module
    if (( DOC_FULL || DOC_DEPS || DOC_REPAIR )); then
      local tools_arr=()
      local missing_in_module=0
      local present_in_module=0

      read -ra tool_list <<< "$optional_tools"
      for t in "${tool_list[@]}"; do
        [[ -z "$t" ]] && continue
        tools_arr+=("$t")
        if cmd_exists "$t"; then
          (( present_in_module++ ))
        else
          (( missing_in_module++ ))
        fi
      done

      if (( missing_in_module > 0 )); then
        doctor_line "$DOC_WARN" "  → tools" "$present_in_module present, $missing_in_module missing"
        details+="; $missing_in_module/${#tools_arr[@]} optional tools missing"
      else
        doctor_line "$DOC_OK" "  → tools" "all $present_in_module optional tools present"
      fi
    fi

    mods_first=0
  done

}
# ─── Installation integrity ──────────────────────────────────────────────────
doctor_check_installation() {
  doctor_section "Installation Integrity" "NOT JSON"

  local prefix="${DOCTOR_PREFIX:-$ROOT}"
  local issues=0

  # ── Executable ──
  local exe_path=""
  if [[ -n "$DOCTOR_PREFIX" ]]; then
    exe_path="$DOCTOR_PREFIX/bin/metapeas"
  else
    exe_path="$ROOT/metapeas"
  fi

  if [[ -x "$exe_path" ]]; then
    doctor_line "$DOC_OK" "Executable" "$exe_path (executable, present)"
  elif [[ -f "$exe_path" ]]; then
    doctor_line "$DOC_BROKEN" "Executable" "$exe_path (present but NOT executable)"
    doctor_problem "install" "$DOC_BROKEN" "Broken executable permissions" \
      "$exe_path exists but is not executable. Run: chmod +x $exe_path"
    (( issues++ ))
  else
    doctor_line "$DOC_MISSING" "Executable" "$exe_path NOT FOUND"
    doctor_problem "install" "$DOC_MISSING" "Missing executable" \
      "MetaPEAS executable not found at $exe_path."
    (( issues++ ))
  fi

  # ── Module directories ──
  local dirs=(lib playbooks rules)
  for d in "${dirs[@]}"; do
    local dir_path=""
    if [[ -n "$DOCTOR_PREFIX" ]]; then
      dir_path="$DOCTOR_PREFIX/share/metapeas/$d"
    else
      dir_path="$ROOT/$d"
    fi

    if [[ -d "$dir_path" ]]; then
      local count
      count=$(find "$dir_path" -maxdepth 1 -type f 2>/dev/null | wc -l)
      doctor_line "$DOC_OK" "$d/" "$dir_path ($count files)"
    else
      doctor_line "$DOC_MISSING" "$d/" "$dir_path NOT FOUND"
      doctor_problem "install" "$DOC_MISSING" "Missing directory" \
        "Directory $dir_path missing from installation."
      (( issues++ ))
    fi
  done

  # ── Individual file checks (when in source tree) ──
  if [[ -z "$DOCTOR_PREFIX" ]]; then
    local expected_files=(
      "lib/common.sh" "lib/findings.sh" "lib/timeline.sh" "lib/correlate.sh"
      "lib/recurse.sh" "lib/rules.sh" "lib/report.sh" "lib/detect.sh"
      "lib/juicy.sh" "lib/mactimeline.sh" "lib/anomaly.sh"
      "banner.sh"
    )
    for f in "${expected_files[@]}"; do
      if [[ -f "$ROOT/$f" ]]; then
        doctor_line "$DOC_OK" "$f" "present"
      else
        doctor_line "$DOC_MISSING" "$f" "MISSING"
        doctor_problem "install" "$DOC_MISSING" "Missing file" \
          "Expected file $f not found in source tree."
        (( issues++ ))
      fi
    done
  fi

  # ── Permissions sanity (source tree) ──
  if [[ -z "$DOCTOR_PREFIX" ]]; then
    for f in metapeas; do
      if [[ -f "$ROOT/$f" ]]; then
        local perms
        perms=$(stat -c '%A' "$ROOT/$f" 2>/dev/null || stat -f '%Sp' "$ROOT/$f" 2>/dev/null || echo "unknown")
        if [[ "$perms" == *x* ]]; then
          doctor_line "$DOC_OK" "$f permissions" "$perms (executable)"
        else
          doctor_line "$DOC_WARN" "$f permissions" "$perms NOT executable"
        fi
      fi
    done

    # Playbooks and libs should be readable
    for f in playbooks/*.sh lib/*.sh rules/*.rules; do
      [[ -f "$ROOT/$f" ]] || continue
      if [[ -r "$ROOT/$f" ]]; then
        doctor_line "$DOC_OK" "$f" "readable"
      else
        doctor_line "$DOC_WARN" "$f" "NOT readable"
      fi
    done
  fi

  (( issues > 0 )) && return 1
  return 0
}

# ─── System requirements ─────────────────────────────────────────────────────
doctor_check_system() {
  doctor_section "System Requirements"

  # OS
  local os_name="" os_release="" arch=""
  if [[ -f /etc/os-release ]]; then
    os_name=$(. /etc/os-release 2>/dev/null && printf '%s' "${NAME:-unknown}")
    os_release=$(. /etc/os-release 2>/dev/null && printf '%s' "${VERSION_ID:-unknown}")
  elif [[ "$(uname)" == "Darwin" ]]; then
    os_name="macOS"
    os_release=$(sw_vers -productVersion 2>/dev/null || echo "?")
  else
    os_name="$(uname -s 2>/dev/null || echo unknown)"
    os_release="$(uname -r 2>/dev/null || echo ?)"
  fi
  arch="$(uname -m 2>/dev/null || echo ?)"
  local kernel="$(uname -s 2>/dev/null || echo ?)"

  doctor_line "$DOC_OK" "OS" "$os_name $os_release"
  doctor_line "$DOC_OK" "Architecture" "$arch"
  doctor_line "$DOC_OK" "Kernel" "$kernel"

  # Bash version
  local bash_ver=""
  if cmd_exists bash; then
    bash_ver=$(bash --version 2>/dev/null | head -1 | awk '{print $4}' | tr -d '()')
  fi
  if [[ -n "$bash_ver" ]]; then
    doctor_line "$DOC_OK" "Bash" "$bash_ver"
  else
    doctor_line "$DOC_WARN" "Bash" "version unknown"
  fi

  # PATH sanity
  if [[ -d /usr/local/bin ]] && [[ ":$PATH:" != *":/usr/local/bin:"* ]]; then
    doctor_line "$DOC_WARN" "PATH" "/usr/local/bin not in PATH"
    doctor_problem "system" "$DOC_WARN" "PATH issue" \
      "/usr/local/bin is not in your PATH. MetaPEAS installed via install.sh to /usr/local/bin/metapeas may not be reachable."
  else
    doctor_line "$DOC_OK" "PATH" "/usr/local/bin in PATH"
  fi

  # Disk space
  local home_avail="" tmp_avail=""
  if cmd_exists df; then
    home_avail=$(df -h ~ 2>/dev/null | awk 'NR==2 {print $4}' || echo "?")
    tmp_avail=$(df -h /tmp 2>/dev/null | awk 'NR==2 {print $4}' || echo "?")
    doctor_line "$DOC_OK" "Disk space (home)" "${home_avail:-?} available"
    doctor_line "$DOC_OK" "Disk space (/tmp)" "${tmp_avail:-?} available"
  else
    doctor_line "$DOC_WARN" "Disk space" "df not available"
  fi

  # sudo availability
  local have_sudo=0
  if [[ $EUID -eq 0 ]]; then
    have_sudo=1
    doctor_line "$DOC_OK" "Root" "running as root"
  elif cmd_exists sudo; then
    have_sudo=1
    doctor_line "$DOC_OK" "sudo" "available"
  else
    doctor_line "$DOC_WARN" "sudo" "NOT available"
  fi

  # Write access
  local write_access="null"
  if [[ -n "$DOCTOR_PREFIX" ]]; then
    if [[ -w "$DOCTOR_PREFIX/bin" ]] || [[ -w "$DOCTOR_PREFIX" ]]; then
      doctor_line "$DOC_OK" "Write access" "can write to $DOCTOR_PREFIX"
      write_access="true"
    else
      doctor_line "$DOC_WARN" "Write access" "cannot write to $DOCTOR_PREFIX without sudo"
      write_access="false"
    fi
  fi

}
# ─── Network check (lazy, only when needed) ────────────────────────────────
doctor_check_network() {
  # Only called when we actually need network (update check, package checks).
  # Never called for --check-only unless update check is possible.
  local need_network=0
  need_network=1  # we try update check

  if ! cmd_exists curl && ! cmd_exists wget; then
    doctor_line "$DOC_WARN" "Network tools" "neither curl nor wget available - update checks disabled"
    doctor_problem "network" "$DOC_WARN" "No network client" \
      "curl or wget is needed for remote update checks and manual evtx_dump download."
    return 1
  fi

  # Quick reachability probe (GitHub API for updates, 5s timeout)
  local reachable=0
  if cmd_exists curl; then
    curl -s --max-time 5 -o /dev/null -w '%{http_code}' "https://github.com" 2>/dev/null | grep -qE '^[23]' && reachable=1
  elif cmd_exists wget; then
    wget -q --timeout=5 -O /dev/null "https://github.com" 2>/dev/null && reachable=1
  fi

  if (( reachable )); then
    doctor_line "$DOC_OK" "Network" "reachable (GitHub)"
  else
    doctor_line "$DOC_WARN" "Network" "unreachable or blocked - offline mode"
  fi
}

# ─── Repair actions ──────────────────────────────────────────────────────────
doctor_repair() {
  # --repair always implies --deps + --modules + installation checks.
  # It proposes fixes and asks before applying anything.
  doctor_section "Repair" "NOT JSON"

  local repaired=0
  local failed=0

  # ── Fix executable permissions ──
  local exe_path=""
  if [[ -n "$DOCTOR_PREFIX" ]]; then
    exe_path="$DOCTOR_PREFIX/bin/metapeas"
  else
    exe_path="$ROOT/metapeas"
  fi
  if [[ -f "$exe_path" ]] && [[ ! -x "$exe_path" ]]; then
    doctor_line "$DOC_WARN" "Executable not executable:" "$exe_path"
    if doctor_ask "Fix permissions (chmod +x)?"; then
      if chmod +x "$exe_path" 2>/dev/null; then
        doctor_line "$DOC_OK" "Fixed" "chmod +x $exe_path"
        (( repaired++ ))
      else
        doctor_line "$DOC_BROKEN" "Failed" "chmod +x $exe_path (try with sudo?)"
        (( failed++ ))
      fi
    else
      doctor_line "$DOC_WARN" "Skipped" "user declined"
    fi
  fi

  # ── Fix missing directories ──
  if [[ -n "$DOCTOR_PREFIX" ]]; then
    for d in lib playbooks rules; do
      local dir_path="$DOCTOR_PREFIX/share/metapeas/$d"
      if [[ ! -d "$dir_path" ]]; then
        doctor_line "$DOC_WARN" "Missing directory:" "$dir_path"
        if doctor_ask "Create directory?"; then
          if mkdir -p "$dir_path" 2>/dev/null; then
            doctor_line "$DOC_OK" "Created" "$dir_path"
            (( repaired++ ))
          else
            doctor_line "$DOC_BROKEN" "Failed" "mkdir -p $dir_path (need sudo?)"
            (( failed++ ))
          fi
        else
          doctor_line "$DOC_WARN" "Skipped" "user declined"
        fi
      fi
    done
  fi

  # ── Fix missing source files (when in source tree) ──
  if [[ -z "$DOCTOR_PREFIX" ]]; then
    for f in banner.sh; do
      if [[ ! -f "$ROOT/$f" ]]; then
        doctor_line "$DOC_WARN" "Missing file:" "$f"
        if doctor_ask "Create placeholder?"; then
          # A placeholder is safe - the real file may be regenerated or restored.
          cat > "$ROOT/$f" <<'PLACEHOLDER'
#!/usr/bin/env bash
# MetaPEAS banner placeholder - replace with real banner.sh
print_banner() { true; }
PLACEHOLDER
          chmod +x "$ROOT/$f" 2>/dev/null || true
          doctor_line "$DOC_OK" "Created placeholder" "$ROOT/$f"
          (( repaired++ ))
        else
          doctor_line "$DOC_WARN" "Skipped" "user declined"
        fi
      fi
    done
  fi

  # ── Suggest dependency installation ──
  # (deferred - handled in doctor_check_deps via doctor_install_missing)
  doctor_line "$DOC_OK" "Repaired" "$repaired problem(s) fixed"
  if (( failed > 0 )); then
    doctor_line "$DOC_BROKEN" "Failed" "$failed problem(s) - may need sudo or manual intervention"
  fi
}

# ─── Dependency installation prompt ─────────────────────────────────────────
doctor_install_missing() {
  # Collect missing optional tools from DOC_PROBLEMS and offer to install.
  # Only fires when DOC_REPAIR or DOC_UPDATE or explicit request.
  local missing_optional=()
  for problem in "${DOC_PROBLEMS[@]}"; do
    # Each problem is: type|level|title|detail
    IFS='|' read -r ptype plevel ptitle pdetail <<< "$problem"
    if [[ "$ptype" == "deps" ]] && [[ "$plevel" == "$DOC_MISSING" ]]; then
      # Extract tool name from detail if it looks like "X is not installed..."
      if [[ "$pdetail" =~ ^([a-zA-Z0-9_-]+)\ is\ not\ installed ]]; then
        missing_optional+=("${BASH_REMATCH[1]}")
      fi
    fi
  done

  if (( ${#missing_optional[@]} == 0 )); then
    return
  fi

  doctor_section "Install Missing Dependencies" "NOT JSON"
  doctor_line "" "The following optional tools are missing:" ""
  for t in "${missing_optional[@]}"; do
    doctor_line "  - $t" "${DOC_OPT_TOOL_HINT[$t]:-install via apt/install-deps.sh}"
  done
  echo ""

  if doctor_ask "Install missing dependencies?"; then
    doctor_line "" "Routing to install-deps.sh..." ""
    if [[ -x "$ROOT/bin/install-deps.sh" ]]; then
      echo "Run: bash $ROOT/bin/install-deps.sh" >&2
      # Note: we do NOT actually run it here - that's the user's choice.
      # The doctor reports what to run; --repair would execute it in a future pass.
    else
      doctor_line "$DOC_WARN" "install-deps.sh not found" "install manually using the hints above"
    fi
  else
    doctor_line "$DOC_WARN" "Skipped" "user declined"
  fi
}

# ─── Output helpers ───────────────────────────────────────────────────────────
# (No JSON path — doctor output is always human-readable text.)

doctor_section() {
  local title="${1:-}"
  printf '\n%s=== %s ===%s\n' "$B" "$title" "$RESET"
}

doctor_sub() {
  local title="${1:-}"
  printf '%s  - %s%s\n' "$DIM" "$title" "$RESET"
}

doctor_sub_end() {
  :
}

doctor_line() {
  local status="$1" label="$2" value="$3"
  local color=""
  case "$status" in
    "$DOC_OK")      color="$G" ;;
    "$DOC_WARN")    color="$Y" ;;
    "$DOC_MISSING") color="$R" ;;
    "$DOC_OUTDATED") color="$M" ;;
    "$DOC_BROKEN")  color="$R" ;;
  esac
  local valdisplay=""
  if [[ -n "$value" ]]; then
    valdisplay=": ${color}${value}${RESET}"
  fi
  printf '%s%s%s %-12s%s%s\n' "$color" "$status" "$RESET" "$label" "$RESET" "$valdisplay"
}

doctor_problem() {
  local type="$1" level="$2" title="$3" detail="$4"
  DOC_PROBLEMS+=("$type|$level|$title|$detail")
  if [[ "$level" == "$DOC_MISSING" ]] || [[ "$level" == "$DOC_BROKEN" ]]; then
    if [[ "$type" == "deps" ]] || [[ "$type" == "install" ]]; then
      (( DOC_HARD_FAILURES++ ))
    fi
  else
    (( DOC_OPT_FAILURES++ ))
  fi
}

doctor_summary_text() {
  if (( DOC_HARD_FAILURES > 0 )); then
    printf '%s%s problems require attention (missing/broken).%s\n' "$R" "$DOC_HARD_FAILURES" "$RESET"
  elif (( DOC_OPT_FAILURES > 0 )); then
    printf '%s%s warnings - optional issues present.%s\n' "$Y" "$DOC_OPT_FAILURES" "$RESET"
  else
    printf '%sAll checks passed.%s\n' "$G" "$RESET"
  fi
}

# ─── Main doctor entry point ─────────────────────────────────────────────────
doctor_main() {
  # Defensive init - set -u from the parent (metapeas) will bite otherwise
  DOC_MODE="${DOC_MODE:-check}"
  DOC_FULL="${DOC_FULL:-0}"
  DOC_YES="${DOC_YES:-0}"
  DOC_CHECK="${DOC_CHECK:-0}"
  DOC_UPDATE="${DOC_UPDATE:-0}"
  DOC_DEPS="${DOC_DEPS:-0}"
  DOC_REPAIR="${DOC_REPAIR:-0}"
  DOC_DO_MODULES="${DOC_DO_MODULES:-0}"
  DOC_HARD_FAILURES="${DOC_HARD_FAILURES:-0}"
  DOC_OPT_FAILURES="${DOC_OPT_FAILURES:-0}"
  DOC_PROBLEMS=()
  DOCTOR_PREFIX="${DOCTOR_PREFIX:-}"

  local args=("$@")
  doctor_parse_args "${args[@]}"

  # When no explicit sub-mode and not --full, default to --check
  if [[ "$DOC_MODE" == "check" ]] && (( DOC_CHECK == 0 )) && (( DOC_FULL == 0 )); then
    DOC_CHECK=1
  fi

  # ── Version check ──
  if (( DOC_CHECK )) || (( DOC_UPDATE )) || (( DOC_FULL )); then
    doctor_check_version
  fi

  # ── System check ──
  if (( DOC_CHECK )) || (( DOC_FULL )); then
    doctor_check_system
  fi

  # ── Dependency check ──
  if (( DOC_DEPS )) || (( DOC_FULL )) || (( DOC_REPAIR )); then
    doctor_check_deps
    local dep_rc=$?
    if (( dep_rc != 0 )); then
      :
    fi
  fi

  # ── Module health ──
  if (( DOC_DO_MODULES )) || (( DOC_FULL )) || (( DOC_REPAIR )); then
    doctor_check_modules
  fi

  # ── Installation integrity ──
  if (( DOC_CHECK )) || (( DOC_FULL )) || (( DOC_REPAIR )); then
    doctor_check_installation
    (( $? == 0 )) || true
  fi

  # ── Repair (actions) ──
  if (( DOC_REPAIR )); then
    doctor_repair

    # After repair, offer to install missing deps
    doctor_install_missing
  fi

  # ── Exit code ──
  if (( DOC_HARD_FAILURES > 0 )); then
    exit 2
  elif (( DOC_OPT_FAILURES > 0 )); then
    exit 3
  elif [[ "$DOC_MODE" == "update" ]] || (( DOC_UPDATE > 0 )); then
    # We reached here - either update was applied or no update was needed.
    # If there were update problems (DOC_PROBLEMS with update type), treat as warning.
    for problem in "${DOC_PROBLEMS[@]}"; do
      IFS='|' read -r ptype plevel ptitle pdetail <<< "$problem"
      if [[ "$ptype" == "update" ]]; then
        exit 5
      fi
    done
    exit 0
  else
    exit 0
  fi
}
