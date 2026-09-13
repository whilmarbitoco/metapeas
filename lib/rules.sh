#!/usr/bin/env bash
# MetaPEAS — Rules Engine
# Loads external rule files and evaluates conditions against playbook check results.
# Rules are bash functions that return 0 (match) or 1 (no match).

# ─── Rule Storage ───────────────────────────────────────────────────────────
declare -A RULE_SEVERITY
declare -A RULE_CATEGORY
declare -A RULE_TITLE
declare -A RULE_ASSESSMENT
declare -A RULE_CONFIDENCE
declare -A RULE_MODULE
RULE_NAMES=()

# ─── Load Rules ─────────────────────────────────────────────────────────────
load_rules() {
  local rule_file="$1"
  [[ -f "$rule_file" ]] || return 1

  # Source the rule file (defines bash functions and metadata variables)
  local _saved_functions
  _saved_functions=$(declare -F | awk '{print $3}' | sort)

  source "$rule_file" 2>/dev/null || return 1

  # The rule file's module = its basename (disk.rules → module "disk"). Only the
  # module's own rules are evaluated against its context file, so per-file rules
  # with positional-arg signatures never collide with other modules' contexts.
  local module
  module=$(basename "$rule_file"); module="${module%.rules}"

  # Discover new functions that match RULE_* pattern
  local new_functions
  new_functions=$(declare -F | awk '{print $3}' | sort)

  # Find newly added RULE_ functions
  local rule_name
  while IFS= read -r fn; do
    if [[ "$fn" =~ ^RULE_ ]] && [[ ! " ${_saved_functions} " =~ " ${fn} " ]]; then
      rule_name="$fn"
      local _dup=0 _existing
      for _existing in "${RULE_NAMES[@]}"; do
        [[ "$_existing" == "$rule_name" ]] && { _dup=1; break; }
      done
      (( _dup )) && continue
      RULE_NAMES+=("$rule_name")
      RULE_MODULE["$rule_name"]="$module"
      # Load metadata from variables set by the rule file
      local meta_prefix="${rule_name}" value
      value="${meta_prefix}_SEVERITY";          RULE_SEVERITY["$rule_name"]="${!value:-POTENTIAL}"
      value="${meta_prefix}_CATEGORY";          RULE_CATEGORY["$rule_name"]="${!value:-UNSPECIFIED}"
      value="${meta_prefix}_TITLE";             RULE_TITLE["$rule_name"]="${!value:-Rule match}"
      value="${meta_prefix}_ASSESSMENT";        RULE_ASSESSMENT["$rule_name"]="${!value:-Condition matched by rule}"
      value="${meta_prefix}_CONFIDENCE";        RULE_CONFIDENCE["$rule_name"]="${!value:-MEDIUM}"
    fi
  done <<< "$new_functions"
}

# ─── Evaluate a Rule ────────────────────────────────────────────────────────
rule_evaluate() {
  local rule_name="$1"
  shift

  if declare -F "$rule_name" >/dev/null 2>&1; then
    "$rule_name" "$@"
    return $?
  fi
  return 1
}

# ─── Evaluate All Loaded Rules ──────────────────────────────────────────────
# <context_file> is the module's KEY<TAB>VALUE context dump; <module> restricts
# evaluation to that module's own rules (context-aware rule files opt in by
# naming their file after the module, e.g. rules/pcap.rules). Legacy rules that
# expect positional file/count arguments are never touched with a context file.
rule_evaluate_all() {
  local context_file="$1" module="${2:-}"
  [[ -f "$context_file" ]] || return

  for rule_name in "${RULE_NAMES[@]}"; do
    [[ -n "$module" ]] && [[ "${RULE_MODULE[$rule_name]-}" != "$module" ]] && continue
    if rule_evaluate "$rule_name" "$context_file"; then
      local sev="${RULE_SEVERITY[$rule_name]}"
      local cat="${RULE_CATEGORY[$rule_name]}"
      local title="${RULE_TITLE[$rule_name]}"
      local assessment="${RULE_ASSESSMENT[$rule_name]}"
      local confidence="${RULE_CONFIDENCE[$rule_name]}"

      finding_detailed "$sev" "$cat" "$title" "$context_file" "$assessment" "$confidence" \
        --evidence "Matched rule: $rule_name" \
        --recommend "Investigate based on rule: $rule_name"
    fi
  done
}

# ─── Condition Helpers ──────────────────────────────────────────────────────
# These can be used in rule files for common condition checks

# context_read <ctx-file> <KEY>: value for KEY written by a playbook context
# dump (tab-separated KEY<TAB>VALUE). Empty when absent.
context_read() {
  local ctx="$1" key="$2"
  awk -F'\t' -v k="$key" '$1 == k { print $2 }' "$ctx" 2>/dev/null | head -1
}

# context_num <ctx-file> <KEY>: numeric value, 0 when absent/non-numeric.
context_num() {
  local v
  v=$(context_read "$1" "$2")
  [[ "$v" =~ ^-?[0-9]+(\.[0-9]+)?$ ]] || v=0
  printf '%s' "$v"
}

condition_file_size_gt() {
  local file="$1" threshold="$2"
  local size
  size=$(size_bytes "$file")
  (( size > threshold ))
}

condition_entropy_gt() {
  local file="$1" threshold="$2"
  local entropy
  entropy=$(entropy_calc "$file" 65536)
  awk "BEGIN { exit ($entropy > $threshold) ? 0 : 1 }"
}

condition_string_count_gt() {
  local file="$1" pattern="$2" threshold="$3"
  local count
  count=$(strings -n 8 "$file" 2>/dev/null | grep -ciE "$pattern" || true)
  (( count > threshold ))
}

condition_has_extension() {
  local file="$1" ext="$2"
  [[ "${file,,}" == *".$ext" ]]
}

condition_age_days_lt() {
  local file="$1" days="$2"
  local mtime
  mtime=$(stat -c '%Y' "$file" 2>/dev/null || true)
  local now
  now=$(date +%s)
  local age=$(( (now - mtime) / 86400 ))
  (( age < days ))
}

# ─── Initialize (deferred — called after TMPROOT is set) ───────────────────
rules_init() {
  : > "$TMPROOT/rules_loaded.txt" 2>/dev/null
  [[ -d "$ROOT/rules" ]] || return 0
  local rf
  for rf in "$ROOT"/rules/*.rules; do
    [[ -e "$rf" ]] || continue
    if load_rules "$rf"; then
      printf '%s\n' "$(basename "$rf")" >> "$TMPROOT/rules_loaded.txt"
    fi
  done
}
