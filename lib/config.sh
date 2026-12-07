#!/usr/bin/env bash
# MetaPEAS — metapeas.conf loader
# Parses the INI-like config as data only (never sourced or eval'd) and turns
# it into CONFIG_* globals used as defaults beneath CLI flags.

# ─── Internal helpers ──────────────────────────────────────────────────────

_config_warn() {
  if declare -F warn >/dev/null 2>&1; then
    warn "$*"
  else
    printf '[?] %s\n' "$*" >&2
  fi
}

_config_die() {
  if declare -F die >/dev/null 2>&1; then
    die "$*"
  else
    printf '[!] %s\n' "$*" >&2
    exit 1
  fi
}

_config_trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

_config_bool() {
  local val="${1,,}" var="$2"
  case "$val" in
    true|1|yes)  printf -v "$var" '%s' 1 ;;
    false|0|no)  printf -v "$var" '%s' 0 ;;
  esac
}

_config_bool_word() {
  case "${1:-0}" in
    1|true|yes|on) printf 'true' ;;
    *)             printf 'false' ;;
  esac
}

_config_set_prefixes() {
  local raw="$1" entry out=""
  local -a parts=()
  IFS=',' read -ra parts <<< "$raw"
  for entry in "${parts[@]}"; do
    entry=$(_config_trim "$entry")
    [[ -n "$entry" ]] || continue
    if [[ "$entry" =~ ^[A-Za-z0-9_]+$ ]]; then
      out="${out:+$out,}$entry"
    else
      _config_warn "config: ignoring invalid flag prefix: $entry"
    fi
  done
  CONFIG_FLAG_PREFIXES="$out"
}

# ─── Parse ─────────────────────────────────────────────────────────────────

# config_load <path> — parse file into CONFIG_* globals. Absent keys stay unset.
config_load() {
  local path="$1"
  [[ -f "$path" ]] || return 0
  CONFIG_PATH="$path"

  local line section="" key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    line=$(_config_trim "$line")
    [[ -z "$line" ]] && continue
    [[ "$line" == \#* ]] && continue

    if [[ "$line" =~ ^\[([^]]+)\]$ ]]; then
      section="${BASH_REMATCH[1]}"
      continue
    fi

    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key=$(_config_trim "$key")
    val=$(_config_trim "$val")

    case "$section" in
      flags)
        case "$key" in
          prefixes)        _config_set_prefixes "$val" ;;
          pattern)         CONFIG_FLAG_PATTERN="$val" ;;
          generic_pattern) CONFIG_GENERIC_PATTERN="$val" ;;
        esac
        ;;
      scan)
        case "$key" in
          mode)           if [[ "$val" =~ ^(quick|deep)$ ]]; then CONFIG_MODE="$val"; fi ;;
          max_depth)      if [[ "$val" =~ ^[0-9]+$ ]]; then CONFIG_MAX_DEPTH="$val"; fi ;;
          max_size_mb)    if [[ "$val" =~ ^[0-9]+$ ]]; then CONFIG_MAX_SIZE_MB="$val"; fi ;;
          max_files)      if [[ "$val" =~ ^[0-9]+$ ]]; then CONFIG_MAX_FILES="$val"; fi ;;
          per_artifact_timeout_s) if [[ "$val" =~ ^[1-9][0-9]*$ ]]; then CONFIG_PER_ARTIFACT_TIMEOUT_S="$val"; fi ;;
          juice_max_mb)   if [[ "$val" =~ ^[0-9]+$ ]]; then CONFIG_JUICE_MAX_MB="$val"; fi ;;
          recurse)        _config_bool "$val" CONFIG_RECURSE ;;
          juicy)          _config_bool "$val" CONFIG_JUICY ;;
          sde)            _config_bool "$val" CONFIG_SDE ;;
          quiet)          _config_bool "$val" CONFIG_QUIET ;;
          json)           _config_bool "$val" CONFIG_JSON ;;
          no_color)       _config_bool "$val" CONFIG_NO_COLOR ;;
        esac
        ;;
    esac
  done < "$path"

  return 0
}

# ─── Discovery ─────────────────────────────────────────────────────────────

# config_discover — resolve path (CLI > env > cwd > install root), load it.
# Missing explicit paths are fatal; absence of any file is silent.
config_discover() {
  local path=""

  if [[ -n "${CONFIG_CLI_PATH:-}" ]]; then
    path="$CONFIG_CLI_PATH"
    [[ -f "$path" ]] || _config_die "Config file not found: $path"
  elif [[ -n "${METAPEAS_CONFIG:-}" ]]; then
    path="$METAPEAS_CONFIG"
    [[ -f "$path" ]] || _config_die "Config file not found: $path"
  elif [[ -f "./metapeas.conf" ]]; then
    path="./metapeas.conf"
  elif [[ -f "${ROOT:-}/metapeas.conf" ]]; then
    path="${ROOT}/metapeas.conf"
  fi

  if [[ -n "$path" ]]; then
    config_load "$path"
  fi
  return 0
}

# ─── Apply ─────────────────────────────────────────────────────────────────

# config_apply_flags — must run after lib/juicy.sh is sourced. Extends or
# overrides the flag pattern groups and exports extra prefixes for juicy.sh.
config_apply_flags() {
  local builtin="${JUICY_GROUP_RE[flags]:-}"

  if [[ -n "${CONFIG_FLAG_PATTERN:-}" ]]; then
    JUICY_GROUP_RE[flags]="$CONFIG_FLAG_PATTERN"
  elif [[ -n "${CONFIG_FLAG_PREFIXES:-}" && -n "$builtin" ]]; then
    # Insert |p1|p2 just before the closing )\{ of the built-in shape
    # (?:...)\{[^}]{1,512}\}.
    local pre="${builtin%\)\\{*}"
    local suf="${builtin##*\)\\{}"
    if [[ "$pre" != "$builtin" ]]; then
      JUICY_GROUP_RE[flags]="${pre}|${CONFIG_FLAG_PREFIXES//,/|})\\{${suf}"
    fi
  fi

  if [[ -n "${CONFIG_GENERIC_PATTERN:-}" ]]; then
    JUICY_GROUP_RE[generic_flags]="$CONFIG_GENERIC_PATTERN"
  fi

  CONFIG_FLAG_PREFIXES_CSV="${CONFIG_FLAG_PREFIXES:-}"
  export CONFIG_FLAG_PREFIXES_CSV
  return 0
}

# ─── Report ────────────────────────────────────────────────────────────────

# config_print — print the effective configuration as key=value lines.
# Regex bodies are never printed; only set/unset.
config_print() {
  local pat="unset" gen="unset"
  if [[ -n "${CONFIG_FLAG_PATTERN:-}" ]]; then pat="set"; fi
  if [[ -n "${CONFIG_GENERIC_PATTERN:-}" ]]; then gen="set"; fi

  printf 'config_path=%s\n' "${CONFIG_PATH:-}"
  printf 'flags.prefixes=%s\n' "${CONFIG_FLAG_PREFIXES:-}"
  printf 'flags.pattern=%s\n' "$pat"
  printf 'flags.generic_pattern=%s\n' "$gen"
  printf 'scan.mode=%s\n' "${MODE:-quick}"
  printf 'scan.max_depth=%s\n' "${MAX_DEPTH:-4}"
  printf 'scan.max_size_mb=%s\n' "${MAX_SIZE_MB:-100}"
  printf 'scan.max_files=%s\n' "${MAX_FILES:-200}"
  printf 'scan.per_artifact_timeout_s=%s\n' "${PER_ARTIFACT_TIMEOUT_S:-${CONFIG_PER_ARTIFACT_TIMEOUT_S:-120}}"
  printf 'scan.juice_max_mb=%s\n' "${JUICE_MAX_MB:-512}"
  printf 'scan.recurse=%s\n' "$(_config_bool_word "${RECURSE:-1}")"
  printf 'scan.juicy=%s\n' "$(_config_bool_word "${JUICY_SCAN:-1}")"
  printf 'scan.sde=%s\n' "$(_config_bool_word "${SDE_SCAN:-1}")"
  printf 'scan.quiet=%s\n' "$(_config_bool_word "${QUIET:-0}")"
  printf 'scan.json=%s\n' "$(_config_bool_word "${JSON:-0}")"
  printf 'scan.no_color=%s\n' "$(_config_bool_word "${NO_COLOR:-0}")"
}
