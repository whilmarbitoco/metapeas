#!/usr/bin/env bash
# MetaPEAS — Git Repository Forensics Playbook
# Detect, enumerate, and analyze Git repositories for forensics artifacts:
# refs, commits, objects, dangling/unreachable objects, deleted files,
# reconstructed content, secrets, and correlations.

source "$ROOT/playbooks/_common.sh"

playbook_git() {
  local target="$1"
  local work="${2:-}"
  [[ -z "$work" ]] && work="$TMPROOT/git-$RANDOM"
  mkdir -p "$work"

  playbook_header "GIT REPOSITORY FORENSICS"

  # ─── 1. Detect Git repository ─────────────────────────────────────────────
  _git_detect "$target" "$work"

  local repo_root repo_valid=0
  repo_root=$(cat "$work/git_root" 2>/dev/null || echo "")
  repo_valid=$(cat "$work/git_valid" 2>/dev/null || echo 0)

  if (( repo_valid == 0 )); then
    check_result_none "Git repository"
    return
  fi

  log_value "Repository root" "$repo_root"
  log_value "HEAD branch" "$(cat "$work/git_head" 2>/dev/null || echo 'detached')"

  # ─── 2. Git environment analysis ────────────────────────────────────────────
  _git_environment_analysis "$repo_root" "$work"

  # ─── 3. Enumerate refs ────────────────────────────────────────────────────
  _git_enum_refs "$repo_root" "$work"

  # ─── 3. Enumerate commits ─────────────────────────────────────────────────
  _git_enum_commits "$repo_root" "$work"

  # ─── 4. Enumerate Git objects ─────────────────────────────────────────────
  _git_enum_objects "$repo_root" "$work"

  # ─── 5. Identify unreachable/dangling objects ─────────────────────────────
  _git_dangling "$repo_root" "$work"

  # ─── 6. Reconstruct commits/trees/blobs ───────────────────────────────────
  _git_reconstruct "$repo_root" "$work"

  # ─── 7. Recover historical/deleted files ───────────────────────────────────
  _git_recover_deleted "$repo_root" "$work"

  # ─── 8. Extract textual/binary-readable content ───────────────────────────
  _git_extract_content "$repo_root" "$work"

  # ─── 9. Run juicy-string engine on .git objects ───────────────────────────
  if declare -F juicy_scan >/dev/null 2>&1; then
    juicy_scan "$repo_root/.git" "git"
  fi

  # ─── 10. Correlate findings with Git metadata ─────────────────────────────
  _git_correlate "$repo_root" "$work"

  # ─── 11. Save recovered artifacts ─────────────────────────────────────────
  _git_save_artifacts "$work"

  # ─── 12. Produce prioritized findings ─────────────────────────────────────
  _git_priority_findings "$work"
}

# ─── Git Environment Analysis ─────────────────────────────────────────────────
# Checks git environment artifacts that may contain forensic value:
# hooks, config credentials, submodules, notes, reflog, packed refs, LFS, alternates.
_git_environment_analysis() {
  local repo_root="$1" work="$2"
  local git_dir="$repo_root/.git"

  report_check_header "Git environment analysis"

  # ─── 1. Git hooks ──────────────────────────────────────────────────────────
  local hooks_dir="$git_dir/hooks"
  if [[ -d "$hooks_dir" ]]; then
    local hook_count=0
    local active_hooks=""
    local hook_files
    hook_files=$(find "$hooks_dir" -type f -not -name '*.sample' 2>/dev/null || true)
    if [[ -n "$hook_files" ]]; then
      while IFS= read -r hf; do
        [[ -z "$hf" ]] && continue
        local hname=$(basename "$hf")
        hook_count=$((hook_count + 1))
        active_hooks="$active_hooks $hname"
        log_dim "  Active hook: $hname ($(size_h "$hf"))"
      done <<< "$hook_files"
    fi
    log_value "Git hooks" "$([ "$hook_count" -gt 0 ] && echo "$hook_count active" || echo "none (templates only)")"

    if (( hook_count > 0 )); then
      finding_detailed \
        "POTENTIAL" "$CATEGORY_INITIAL_ACCESS" \
        "Git hooks present — review for malicious code or credentials" \
        "$hooks_dir" \
        "Git hook scripts were found in the repository. Hooks execute automatically on git events (pre-commit, post-commit, pre-push, etc.) and can contain malicious code, credentials, or persistence mechanisms. In a forensic context, hooks may have been used to exfiltrate data or maintain access." \
        "MEDIUM" \
        --evidence "Active hooks: $(echo $active_hooks | tr ' ' '\n' | tr '\n' ', ')" \
        --evidence "Hook directory: $hooks_dir" \
        --recommend "Review each hook script for suspicious code or credentials" \
        --recommend "Check git config for hook path overrides (core.hooksPath)" \
        --recommend "Compare hook scripts against known-good templates"
    fi
  else
    log_value "Git hooks" "none"
  fi

  # ─── 2. Git config credentials ─────────────────────────────────────────────
  local config_file="$git_dir/config"
  if [[ -f "$config_file" ]]; then
    local config_issues=0
    # Check for URLs with embedded credentials
    local cred_urls
    cred_urls=$(grep -E '^\s*url\s*=' "$config_file" 2>/dev/null | grep -E '://[^:]+:[^@]+@' || true)
    if [[ -n "$cred_urls" ]]; then
      config_issues=$((config_issues + 1))
      log_dim "  URLs with embedded credentials:"
      printf '%s\n' "$cred_urls" | while IFS= read -r line; do
        log_dim "    $line"
      done
    fi
    # Check for credential helper settings
    local cred_helpers
    cred_helpers=$(grep -E 'credential\.helper' "$config_file" 2>/dev/null || true)
    if [[ -n "$cred_helpers" ]]; then
      config_issues=$((config_issues + 1))
      log_dim "  Credential helper settings:"
      printf '%s\n' "$cred_helpers" | while IFS= read -r line; do
        log_dim "    $line"
      done
    fi
    # Check for http.proxy settings that may exfiltrate
    local proxies
    proxies=$(grep -E 'http\.proxy|https\.proxy' "$config_file" 2>/dev/null || true)
    if [[ -n "$proxies" ]]; then
      config_issues=$((config_issues + 1))
      log_dim "  Proxy settings:"
      printf '%s\n' "$proxies" | while IFS= read -r line; do
        log_dim "    $line"
      done
    fi
    # Check for sensitive key values (privkey, password, token, secret in config values)
    local sensitive_vals
    sensitive_vals=$(grep -iE '(privkey|private[key\s]*|password|passwd|pwd|token|secret|api[_-]?key|credential)' "$config_file" 2>/dev/null | grep -v '^\s*#' || true)
    if [[ -n "$sensitive_vals" ]]; then
      config_issues=$((config_issues + 1))
      log_dim "  Sensitive values in config:"
      printf '%s\n' "$sensitive_vals" | while IFS= read -r line; do
        log_dim "    $line"
      done
    fi

    log_value "Config credentials" "$([ "$config_issues" -gt 0 ] && echo "$config_issues issue(s)" || echo "none")"

    if (( config_issues > 0 )); then
      finding_detailed \
        "HIGH" "$CATEGORY_CREDENTIAL_ACCESS" \
        "Credentials or sensitive configuration in .git/config" \
        "$config_file" \
        "Git configuration contains settings that may expose credentials or exfiltrate data. URLs with embedded credentials, credential helpers, or proxy settings can leak authentication material or route traffic through attacker-controlled endpoints." \
        "HIGH" \
        --evidence "Config issues found: $config_issues" \
        --recommend "Remove embedded credentials from URLs; use credential helpers or netrc instead" \
        --recommend "Review credential helper configuration for insecure storage" \
        --recommend "Verify proxy settings point to legitimate endpoints"
    fi
  else
    log_value "Config credentials" "none"
  fi

  # ─── 3. Git submodules ──────────────────────────────────────────────────────
  local submodules_dir="$git_dir/modules"
  local gitmodules_file="$repo_root/.gitmodules"
  local has_submodules=0

  if [[ -d "$submodules_dir" ]] || [[ -f "$gitmodules_file" ]]; then
    has_submodules=1
  fi

  # Also check for submodule entries in the index
  if [[ -f "$git_dir/index" ]]; then
    local submodule_entries
    submodule_entries=$(git -C "$repo_root" ls-files --stage 2>/dev/null | grep '^160000' || true)
    if [[ -n "$submodule_entries" ]]; then
      has_submodules=1
    fi
  fi

  log_value "Submodules" "$([ "$has_submodules" -eq 1 ] && echo "present" || echo "none")"

  if (( has_submodules )); then
    local submodule_info=""
    if [[ -f "$gitmodules_file" ]]; then
      submodule_info=$(grep -E '^\s*path\s*=' "$gitmodules_file" 2>/dev/null | sed 's/.*= //' | tr '\n' ', ')
    fi
    if [[ -d "$submodules_dir" ]]; then
      local sub_count
      sub_count=$(find "$submodules_dir" -maxdepth 1 -type d 2>/dev/null | wc -l)
      submodule_info="$submodule_info ($sub_count submodule repos in .git/modules)"
    fi

    finding_detailed \
      "INTERESTING" "$CATEGORY_RECONNAISSANCE" \
      "Git submodules present — analyze submodule repos for secrets" \
      "$repo_root" \
      "Git submodules were detected in this repository. Submodules are separate git repositories embedded within the main repository. They may contain independent secrets, credentials, or forensic artifacts not present in the main repository's history." \
      "MEDIUM" \
      --evidence "Submodule paths: ${submodule_info:-none}" \
      --recommend "Analyze each submodule repository separately with MetaPEAS" \
      --recommend "Check if submodules have been updated with sensitive content" \
      --recommend "Review .gitmodules for suspicious remote URLs"
  fi

  # ─── 4. Git notes ───────────────────────────────────────────────────────────
  local notes_ref="refs/notes/commits"
  local has_notes=0

  # Check if notes ref exists
  if git -C "$repo_root" show-ref --verify --quiet "refs/notes/commits" 2>/dev/null; then
    has_notes=1
  elif git -C "$repo_root" for-each-ref --format='%(refname)' refs/notes/ 2>/dev/null | grep -q .; then
    has_notes=1
  fi

  # Also check packed refs
  local packed_refs="$git_dir/packed-refs"
  if [[ -f "$packed_refs" ]] && grep -q 'refs/notes/' "$packed_refs" 2>/dev/null; then
    has_notes=1
  fi

  log_value "Git notes" "$([ "$has_notes" -eq 1 ] && echo "present" || echo "none")"

  if (( has_notes )); then
    local note_count
    note_count=$(git -C "$repo_root" notes list 2>/dev/null | wc -l || echo 0)

    finding_detailed \
      "INTERESTING" "$CATEGORY_RECONNAISSANCE" \
      "Git notes present — may contain hidden annotations" \
      "$repo_root" \
      "Git notes were detected in this repository. Notes are annotations attached to commits that are stored separately from the commit history. They can contain hidden metadata, annotations, or potentially sensitive information not visible in the standard git log." \
      "LOW" \
      --evidence "Notes ref: refs/notes/commits" \
      --evidence "Note count: $note_count" \
      --recommend "Review git notes content: git notes list" \
      --recommend "Check note content for each commit: git notes show <commit>" \
      --recommend "Examine note commit objects for hidden data"
  fi

  # ─── 5. Reflog state ────────────────────────────────────────────────────────
  local logs_dir="$git_dir/logs"
  local reflog_present=0
  local reflog_cleared=0

  if [[ -d "$logs_dir" ]]; then
    local log_files
    log_files=$(find "$logs_dir" -type f 2>/dev/null || true)
    if [[ -n "$log_files" ]]; then
      reflog_present=1
      local log_count
      log_count=$(echo "$log_files" | wc -l)
      local log_size
      log_size=$(du -sh "$logs_dir" 2>/dev/null | cut -f1)
      log_value "Reflog" "present ($log_count files, ${log_size:-unknown})"

      # Check for expire/expire-unreachable records indicating cleanup
      if grep -q 'expire\|expire-unreachable' "$logs_dir"/* 2>/dev/null; then
        reflog_cleared=1
      fi
    else
      log_value "Reflog" "directory exists but empty"
    fi
  else
    log_value "Reflog" "not present"
  fi

  if (( reflog_cleared )); then
    finding_detailed \
      "POTENTIAL" "$CATEGORY_ANTI_FORENSICS" \
      "Reflog cleanup records detected — possible anti-forensics" \
      "$logs_dir" \
      "Evidence of reflog expiration or cleanup was found. Reflog records the history of where HEAD and branches have pointed, providing a timeline of repository activity even after commits are reset, amended, or removed. Intentional clearing of reflog data may indicate an attempt to hide activity." \
      "MEDIUM" \
      --evidence "Reflog cleanup records present" \
      --recommend "Check if reflog was recently cleared: git reflog expire --check" \
      --recommend "Correlate with other anti-forensics indicators (dangling objects, filter-branch)" \
      --recommend "If reflog is still partially available, extract all entries for timeline analysis"
  elif (( reflog_present )); then
    log_arrow "Reflog available — review for additional history not in branch commits"
  fi

  # ─── 6. Packed refs ─────────────────────────────────────────────────────────
  local packed_refs_file="$git_dir/packed-refs"
  if [[ -f "$packed_refs_file" ]]; then
    local packed_count
    packed_count=$(wc -l < "$packed_refs_file" 2>/dev/null || echo 0)
    local packed_branches
    packed_branches=$(grep -c 'refs/heads/' "$packed_refs_file" 2>/dev/null || echo 0)

    log_value "Packed refs" "$(wc -l < "$packed_refs_file" 2>/dev/null || echo 0) refs ($packed_branches branches)"

    if (( packed_count > 0 )); then
      finding_detailed \
        "INTERESTING" "$CATEGORY_RECONNAISSANCE" \
        "Packed refs present — review for hidden or deleted refs" \
        "$packed_refs_file" \
        "Packed refs contain references that may not appear in the refs/ directory. This includes old branch references, deleted branches, and other refs that have been packed for efficiency. In a forensic context, packed refs can reveal branch activity that is not immediately visible." \
        "LOW" \
        --evidence "Total packed refs: $packed_count" \
        --evidence "Branch refs: $packed_branches" \
        --recommend "Review packed refs for deleted or old branch references" \
        --recommend "Compare packed refs with active refs to identify removed branches" \
        --recommend "Check for refs/notes/ or other non-branch refs in packed refs"
    fi
  else
    log_value "Packed refs" "none"
  fi

  # ─── 7. Git LFS pointers ────────────────────────────────────────────────────
  local lfs_pointers=0
  if [[ -f "$git_dir/index" ]]; then
    local lfs_entries
    lfs_entries=$(git -C "$repo_root" ls-files --stage 2>/dev/null | grep -E '^[0-9]+ .*git-lfs' || true)
    if [[ -n "$lfs_entries" ]]; then
      lfs_pointers=$(echo "$lfs_entries" | wc -l)
    fi
  fi
  # Also check working tree for LFS pointer files
  if [[ "$reflog_present" == "0" ]]; then
    local lfs_files
    lfs_files=$(grep -r -l 'version https://git-lfs.github.com/spec/v1' "$repo_root" 2>/dev/null | head -5 || true)
    if [[ -n "$lfs_files" ]]; then
      lfs_pointers=$((lfs_pointers + $(echo "$lfs_files" | wc -l)))
    fi
  fi

  log_value "Git LFS" "$lfs_pointers pointer(s)"

  if (( lfs_pointers > 0 )); then
    finding_detailed \
      "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
      "Git LFS pointers present — large files may exist in LFS storage" \
      "$repo_root" \
      "Git Large File Storage (LFS) pointers were detected. LFS replaces large files with pointer files in the repository, storing the actual content in a separate LFS storage system. The pointer files reveal what large files were tracked and can be used to retrieve the actual files from LFS storage if accessible." \
      "LOW" \
        --evidence "LFS pointers: $lfs_pointers" \
        --recommend "Check .lfsconfig for LFS server configuration" \
        --recommend "Retrieve LFS objects if storage is accessible: git lfs fetch --all" \
        --recommend "Review LFS-tracked files for sensitive large content"
  fi

  # ─── 8. Alternate object stores ─────────────────────────────────────────────
  local alternates_file="$git_dir/objects/info/alternates"
  if [[ -f "$alternates_file" ]]; then
    local alt_lines
    alt_lines=$(cat "$alternates_file" 2>/dev/null || true)
    local alt_count
    alt_count=$(echo "$alt_lines" | grep -c . || echo 0)

    log_value "Alternate object stores" "$alt_count configured"

    if (( alt_count > 0 )); then
      finding_detailed \
        "INTERESTING" "$CATEGORY_RECONNAISSANCE" \
        "Alternate object stores configured — check external object sources" \
        "$alternates_file" \
        "Alternate object stores allow this repository to access git objects from external sources. This can be used legitimately for shared repositories or build systems, but may also be used to hide objects outside the main repository's object directory, complicating forensic analysis." \
        "LOW" \
        --evidence "Alternate paths: $(echo "$alt_lines" | tr '\n' ', ')" \
        --recommend "Verify each alternate path is a legitimate object store" \
        --recommend "Check alternate stores for objects not in the main repository" \
        --recommend "Investigate why alternates are configured in this repository"
    fi
  else
    log_value "Alternate object stores" "none"
  fi
}

# ─── 1. Detect Git repository ────────────────────────────────────────────────
_git_detect() {
  local target="$1" work="$2"

  report_check_header "Git repository detection"

  # Resolve to actual repo root: if target is a file, find enclosing .git
  local root=""
  if [[ -f "$target" ]] || [[ -L "$target" ]]; then
    # Try to find the repo from a file path
    local dir
    dir=$(cd "$(dirname "$target")" 2>/dev/null && pwd) || dir=""
    if [[ -n "$dir" ]]; then
      root=$(cd "$dir" 2>/dev/null && git rev-parse --show-toplevel 2>/dev/null || true)
    fi
  elif [[ -d "$target" ]]; then
    # If target is a .git directory itself, parent is the repo root
    if [[ "$(basename "$target")" == ".git" ]]; then
      root=$(cd "$(dirname "$target")" 2>/dev/null && pwd) || root=""
    else
      root=$(cd "$target" 2>/dev/null && git rev-parse --show-toplevel 2>/dev/null || true)
    fi
  fi

  # Fallback: check if target itself or any parent has .git
  if [[ -z "$root" ]] && [[ -d "$target/.git" ]]; then
    root=$(cd "$target" 2>/dev/null && pwd) || root=""
  fi

  if [[ -z "$root" ]]; then
    echo 0 > "$work/git_valid"
    echo "" > "$work/git_root"
    log_dim "  Not a Git repository (no .git directory found)"
    return
  fi

  echo "$root" > "$work/git_root"
  echo 1 > "$work/git_valid"

  # HEAD info
  local head_ref
  head_ref=$(git -C "$root" symbolic-ref --short HEAD 2>/dev/null || echo "detached")
  echo "$head_ref" > "$work/git_head"
  log_value "HEAD" "$head_ref"

  # Repo stats
  local git_dir
  git_dir="$root/.git"
  log_value ".git directory" "$git_dir"
  log_value ".git size" "$(size_h "$git_dir" 2>/dev/null || echo 'unknown')"

  # Check for packed refs
  local has_packed=0
  [[ -f "$git_dir/packed-refs" ]] && has_packed=1
  log_value "Packed refs" "$([ "$has_packed" -eq 1 ] && echo 'yes' || echo 'no')"

  # Check for alternates / alternates
  local has_alternates=0
  if [[ -f "$git_dir/objects/info/alternates" ]] || [[ -f "$git_dir/objects/info/alternate" ]]; then
    has_alternates=1
  fi
  log_value "Object alternates" "$([ "$has_alternates" -eq 1 ] && echo 'yes' || echo 'no')"

  finding_detailed \
    "NORMAL" \
    "$CATEGORY_RECONNAISSANCE" \
    "Git repository identified" \
    "$target" \
    "A valid Git repository was detected at $root. The repository contains version-controlled data that may include sensitive history, deleted files, or forensic artifacts relevant to the investigation." \
    "LOW" \
    --evidence "Repository root: $root" \
    --evidence "HEAD: $head_ref" \
    --evidence ".git size: $(size_h "$git_dir" 2>/dev/null || echo 'unknown')" \
    --recommend "Enumerate all refs (branches, tags, remote tracking)" \
    --recommend "List all commits reachable from any ref" \
    --recommend "Check for unreachable/dangling objects" \
    --recommend "Scan for secrets, credentials, and sensitive data in commit history"
}

# ─── 2. Enumerate refs ────────────────────────────────────────────────────────
_git_enum_refs() {
  local repo_root="$1" work="$2"

  report_check_header "Ref enumeration"

  local refs_file="$work/refs.tsv"
  : > "$refs_file"

  # Branches
  local branches
  branches=$(git -C "$repo_root" for-each-ref --format='%(refname:short)|%(objecttype)|%(objectname)|%(objectname:short)|%(objectdate:unix)|%(HEAD)|%(color:green)%(refname:short)' refs/heads/ 2>/dev/null)

  if [[ -n "$branches" ]]; then
    local branch_count=0
    while IFS='|' read -r ref type objhash objshorthash objdate head_flag display_ref; do
      [[ -z "$ref" ]] && continue
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$ref" "$type" "$objhash" "$objshorthash" "$objdate" "$display_ref" >> "$refs_file"
      branch_count=$((branch_count + 1))
    done <<< "$branches"
    log_value "Branches" "$branch_count"
  else
    log_value "Branches" "0"
  fi

  # Tags
  local tags
  tags=$(git -C "$repo_root" for-each-ref --format='%(refname:short)|%(objecttype)|%(objectname)|%(objectname:short)|%(objectdate:unix)' refs/tags/ 2>/dev/null)

  if [[ -n "$tags" ]]; then
    local tag_count=0
    while IFS='|' read -r ref type objhash objshorthash objdate; do
      [[ -z "$ref" ]] && continue
      printf '%s\t%s\t%s\t%s\t%s\n' "$ref" "$type" "$objhash" "$objshorthash" "$objdate" >> "$refs_file"
      tag_count=$((tag_count + 1))
    done <<< "$tags"
    log_value "Tags" "$tag_count"
  else
    log_value "Tags" "0"
  fi

  # Remote tracking branches
  local remotes
  remotes=$(git -C "$repo_root" for-each-ref --format='%(refname:short)|%(objecttype)|%(objectname)|%(objectname:short)|%(objectdate:unix)' refs/remotes/ 2>/dev/null)

  if [[ -n "$remotes" ]]; then
    local remote_count=0
    while IFS='|' read -r ref type objhash objshorthash objdate; do
      [[ -z "$ref" ]] && continue
      printf '%s\t%s\t%s\t%s\t%s\n' "$ref" "$type" "$objhash" "$objshorthash" "$objdate" >> "$refs_file"
      remote_count=$((remote_count + 1))
    done <<< "$remotes"
    log_value "Remote tracking refs" "$remote_count"
  else
    log_value "Remote tracking refs" "0"
  fi

  # Stash (if present)
  local stash_hash=""
  stash_hash=$(git -C "$repo_root" rev-parse refs/stash 2>/dev/null || true)
  if [[ -n "$stash_hash" ]]; then
    printf 'refs/stash\tcommit\t%s\t%s\t%s\n' "$stash_hash" "${stash_hash:0:7}" "$(git -C "$repo_root" log -1 --format=%ct refs/stash 2>/dev/null || echo 0)" >> "$refs_file"
    log_value "Stash" "present ($(echo "$stash_hash" | cut -c1-7))"
  else
    log_value "Stash" "not present"
  fi

  # Total refs
  local total_refs
  total_refs=$(wc -l < "$refs_file" 2>/dev/null || echo 0)
  log_value "Total refs" "$total_refs"

  # Show sample refs
  if (( total_refs > 0 )); then
    log_dim "  Sample refs (first 10):"
    head -10 "$refs_file" | while IFS=$'\t' read -r ref type objhash objshorthash objdate display_ref; do
      [[ -n "$display_ref" ]] && log_dim "    $display_ref ($objshorthash, $(date -u -d "@$objdate" '+%Y-%m-%d' 2>/dev/null || echo $objdate))" || log_dim "    $ref ($objshorthash)"
    done
  fi
}

# ─── 3. Enumerate commits ────────────────────────────────────────────────────
_git_enum_commits() {
  local repo_root="$1" work="$2"

  report_check_header "Commit enumeration"

  local commits_file="$work/commits.tsv"
  : > "$commits_file"

  # All commits reachable from any ref
  local all_commits
  all_commits=$(git -C "$repo_root" rev-list --all --reverse --date-order 2>/dev/null || true)

  if [[ -z "$all_commits" ]]; then
    log_value "Total commits" "0"
    check_result_none "Commits"
    return
  fi

  local commit_count=0
  while IFS= read -r hash; do
    [[ -z "$hash" ]] && continue
    local short author date msg parents
    short="${hash:0:7}"
    author=$(git -C "$repo_root" log -1 --format='%an <%ae>' "$hash" 2>/dev/null || echo "unknown")
    date=$(git -C "$repo_root" log -1 --format=%ct "$hash" 2>/dev/null || echo 0)
    msg=$(git -C "$repo_root" log -1 --format=%s "$hash" 2>/dev/null || echo "(no message)")
    parents=$(git -C "$repo_root" log -1 --format='%P' "$hash" 2>/dev/null || echo "")
    parents="${parents:-none}"

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$hash" "$short" "$author" "$date" "$msg" "$parents" >> "$commits_file"
    commit_count=$((commit_count + 1))
  done <<< "$all_commits"

  log_value "Total commits" "$commit_count"
  log_value "Commit range" "$(echo "$all_commits" | head -1 | cut -c1-7) ... $(echo "$all_commits" | tail -1 | cut -c1-7)"

  # Authors
  local authors
  authors=$(cut -f3 "$commits_file" 2>/dev/null | sort -u || true)
  if [[ -n "$authors" ]]; then
    log_value "Unique authors" "$(echo "$authors" | wc -l)"
    log_dim "  Authors:"
    echo "$authors" | while IFS= read -r author; do
      [[ -n "$author" ]] && log_dim "    $author"
    done
  fi

  # Date range
  local min_date max_date
  min_date=$(head -1 "$commits_file" | cut -f4)
  max_date=$(tail -1 "$commits_file" | cut -f4)
  log_value "Earliest commit" "$(date -u -d "@$min_date" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$min_date")"
  log_value "Latest commit" "$(date -u -d "@$max_date" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$max_date")"

  # Show sample commits
  log_dim "  Sample commits (first 5):"
  head -5 "$commits_file" | while IFS=$'\t' read -r hash short author date msg parents; do
    log_dim "    $short — $msg — $author — $(date -u -d "@$date" '+%Y-%m-%d' 2>/dev/null || echo $date)"
  done

  # Store context for rules
  printf 'commit_count\t%s\n' "$commit_count" > "$work/context.tsv"
  printf 'author_count\t%s\n' "$(echo "$authors" | grep -c . 2>/dev/null || echo 0)" >> "$work/context.tsv"
}

# ─── 4. Enumerate Git objects ────────────────────────────────────────────────
_git_enum_objects() {
  local repo_root="$1" work="$2"

  report_check_header "Object enumeration"

  local objects_file="$work/objects.tsv"
  : > "$objects_file"

  local git_dir="$repo_root/.git"
  local obj_count=0
  local type_counts=""

  # Enumerate loose objects by type directory
  local obj_types=("commit" "tree" "blob" "tag")
  local type_stats=""
  for obj_type in "${obj_types[@]}"; do
    local type_dir="$git_dir/objects/$obj_type"
    if [[ -d "$type_dir" ]]; then
      local count
      count=$(find "$type_dir" -type f 2>/dev/null | wc -l)
      type_stats="$type_stats${obj_type}:${count} "
      obj_count=$((obj_count + count))
    fi
  done

  # Also count pack files
  local pack_dir="$git_dir/objects/pack"
  local pack_count=0
  if [[ -d "$pack_dir" ]]; then
    local packs
    packs=$(find "$pack_dir" -name '*.pack' -type f 2>/dev/null || true)
    if [[ -n "$packs" ]]; then
      while IFS= read -r pack_file; do
        [[ -z "$pack_file" ]] && continue
        local idx_file="${pack_file%.pack}.idx"
        local pack_objects
        if [[ -f "$idx_file" ]] && cmd_exists git; then
          pack_objects=$(git -C "$repo_root" verify-pack --verbose "$pack_file" 2>/dev/null | grep -c '^[0-9a-f]\{40\} ' || echo 0)
        else
          pack_objects=0
        fi
        obj_count=$((obj_count + pack_objects))
        pack_count=$((pack_count + 1))
        log_dim "  Pack: $(basename "$pack_file") — ~$pack_objects objects"
      done <<< "$packs"
    fi
  fi

  log_value "Loose objects" "$(echo "$type_stats" | sed 's/ *$//')"
  log_value "Pack files" "$pack_count"
  log_value "Total objects (approx)" "$obj_count"

  # Use git cat-file --batch-check for a more accurate count
  # Pipe only object hashes (rev-list --objects emits "hash\tpath"; cut to get just hash)
  local batch_check_output
  batch_check_output=$(git -C "$repo_root" rev-list --all --objects 2>/dev/null \
    | cut -d' ' -f1 \
    | git -C "$repo_root" cat-file --batch-check='%(objectname) %(objecttype) %(objectsize)' 2>/dev/null || true)

  if [[ -n "$batch_check_output" ]]; then
    local cat_count
    cat_count=$(printf '%s\\n' "$batch_check_output" | grep -c . 2>/dev/null || echo 0)
    log_value "Objects reachable from refs" "$cat_count"

    # Type breakdown from cat-file (grep -c always prints a number, even 0;
    # suppress exit code 1 from no-match so || echo 0 doesn't double up)
    local commits trees blobs tags
    commits=$(printf '%s\\n' "$batch_check_output" 2>/dev/null | grep -c 'commit$' || true)
    trees=$(printf '%s\\n' "$batch_check_output" 2>/dev/null | grep -c 'tree$' || true)
    blobs=$(printf '%s\\n' "$batch_check_output" 2>/dev/null | grep -c 'blob$' || true)
    tags=$(printf '%s\\n' "$batch_check_output" 2>/dev/null | grep -c 'tag$' || true)

    log_value "  commits" "$commits"
    log_value "  trees" "$trees"
    log_value "  blobs" "$blobs"
    log_value "  tags" "$tags"

    # Total size of all objects
    local total_size
    total_size=$(printf '%s\\n' "$batch_check_output" | awk '{sum+=$3} END {print sum}')
    log_value "Total object size" "$(numfmt --to=iec "$total_size" 2>/dev/null || echo "${total_size}B")"

    # Write objects context
    printf 'object_count\t%s\n' "$cat_count" >> "$work/context.tsv"
    printf 'object_size_total\t%s\n' "$total_size" >> "$work/context.tsv"
    printf 'object_type_commits\t%s\n' "$commits" >> "$work/context.tsv"
    printf 'object_type_trees\t%s\n' "$trees" >> "$work/context.tsv"
    printf 'object_type_blobs\t%s\n' "$blobs" >> "$work/context.tsv"
    printf 'object_type_tags\t%s\n' "$tags" >> "$work/context.tsv"
  fi

  # Check for large blobs (potential secrets or embedded files)
  local large_blobs
  large_blobs=$(printf '%s\\n' "$batch_check_output" 2>/dev/null | awk '$3 > 1000000 {print $1, $2, $3}' | sort -k3 -rn | head -10 || true)
  if [[ -n "$large_blobs" ]]; then
    log_dim "  Large blobs (>1MB):"
    printf '%s\\n' "$large_blobs" | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(echo "$line" | awk '{printf "%s %s (%s bytes)", $1, $2, $3}')"
    done
  fi
}

# ─── 5. Identify unreachable/dangling objects ────────────────────────────────
_git_dangling() {
  local repo_root="$1" work="$2"

  report_check_header "Unreachable / dangling objects"

  local dangling_file="$work/dangling.tsv"
  : > "$dangling_file"

  # git fsck --unreachable finds objects not reachable from any ref
  local fsck_output
  fsck_output=$(git -C "$repo_root" fsck --unreachable --no-reflogs --full 2>&1 || true)

  if [[ -z "$fsck_output" ]]; then
    log_value "Unreachable objects" "none detected"
    check_result_none "Unreachable objects"
    return
  fi

  # Parse dangling/unreachable lines
  local unreachable_count=0
  local unreachable_hashes=""
  while IFS= read -r line; do
    # Match: "dangling commit <hash>", "dangling blob <hash>", "unreachable commit <hash>", etc.
    if [[ "$line" =~ ^(dangling|unreachable)\ (commit|tree|blob|tag)\ ([0-9a-f]+) ]]; then
      local obj_type="${BASH_REMATCH[2]}"
      local obj_hash="${BASH_REMATCH[3]}"
      printf '%s\t%s\t%s\n' "$obj_hash" "$obj_type" "$line" >> "$dangling_file"
      unreachable_count=$((unreachable_count + 1))
      unreachable_hashes="$unreachable_hashes $obj_hash"
    fi
  done <<< "$fsck_output"

  log_value "Unreachable objects" "$unreachable_count"

  if (( unreachable_count > 0 )); then
    # Type breakdown (column 2 of TSV = type)
    local dangling_commits dangling_trees dangling_blobs dangling_tags
    dangling_commits=$(awk -F'\t' '$2=="commit"' "$dangling_file" 2>/dev/null | wc -l || echo 0)
    dangling_trees=$(awk -F'\t' '$2=="tree"' "$dangling_file" 2>/dev/null | wc -l || echo 0)
    dangling_blobs=$(awk -F'\t' '$2=="blob"' "$dangling_file" 2>/dev/null | wc -l || echo 0)
    dangling_tags=$(awk -F'\t' '$2=="tag"' "$dangling_file" 2>/dev/null | wc -l || echo 0)

    log_value "  dangling commits" "$dangling_commits"
    log_value "  dangling trees" "$dangling_trees"
    log_value "  dangling blobs" "$dangling_blobs"
    log_value "  dangling tags" "$dangling_tags"

    # Show sample
    log_dim "  Sample unreachable objects (first 10):"
    head -10 "$dangling_file" | while IFS=$'\t' read -r hash type line; do
      log_dim "    $type $(echo "$hash" | cut -c1-7) — $(echo "$line" | cut -c1-80)"
    done

    # Dangling blobs — extract content for juicy scan
    local dangling_blob_hashes
    dangling_blob_hashes=$(awk -F'\t' '$2=="blob"{print $1}' "$dangling_file" 2>/dev/null || true)
    if [[ -n "$dangling_blob_hashes" ]]; then
      log_dim "  Extracting dangling blob content for analysis..."
      local blob_dir="$work/dangling_blobs"
      mkdir -p "$blob_dir"
      while IFS= read -r blob_hash; do
        [[ -z "$blob_hash" ]] && continue
        local blob_out="$blob_dir/${blob_hash:0:7}.blob"
        git -C "$repo_root" cat-file -p "$blob_hash" > "$blob_out" 2>/dev/null || true
        if [[ -s "$blob_out" ]]; then
          log_dim "    Extracted: ${blob_hash:0:7} ($(size_h "$blob_out"))"
        fi
      done <<< "$dangling_blob_hashes"
    fi

    # Scan extracted dangling blobs with juicy engine
    if declare -F juicy_scan >/dev/null 2>&1; then
      if [[ -d "$blob_dir" ]]; then
        local blob_file
        for blob_file in "$blob_dir"/*.blob; do
          [[ -f "$blob_file" ]] || continue
          juicy_scan "$blob_file" "git_dangling"
        done
      fi
    fi

    # Rule: high number of unreachable objects may indicate anti-forensics
    if declare -F RULE_GIT_UNREACHABLE_COUNT >/dev/null 2>&1; then
      local ctx="$work/context.tsv"
      local count
      count=$(grep -c . "$dangling_file" 2>/dev/null || echo 0)
      if RULE_GIT_UNREACHABLE_COUNT "$count"; then
        finding_detailed \
          "POTENTIAL" \
          "$CATEGORY_ANTI_FORENSICS" \
          "High count of unreachable Git objects" \
          "$repo_root" \
          "$count Git objects are not reachable from any ref or reflog. This may indicate objects were deliberately removed from history (git filter-branch, git rebase, orphaned commits) or that the repository has a large volume of abandoned development artifacts." \
          "MEDIUM" \
          --evidence "Unreachable objects: $count" \
          --evidence "Breakdown: commits=$dangling_commits, trees=$dangling_trees, blobs=$dangling_blobs, tags=$dangling_tags" \
          --recommend "Examine each unreachable object's content" \
          --recommend "Check reflog for recently removed commits" \
          --recommend "Look for evidence of history rewriting (filter-branch, rebase)" \
          --recommend "Correlate unreachable commits with known branch activity"
      fi
    fi
  else
    check_result_none "Unreachable objects"
  fi
}

# ─── 6. Reconstruct commits/trees/blobs ──────────────────────────────────────
_git_reconstruct() {
  local repo_root="$1" work="$2"

  report_check_header "Commit / tree / blob reconstruction"

  local commits_file="$work/commits.tsv"
  if [[ ! -s "$commits_file" ]]; then
    check_result_none "Commit reconstruction (no commits)"
    return
  fi

  # Reconstruct: pick top N commits and show their tree contents
  local reconstruct_dir="$work/reconstructed"
  mkdir -p "$reconstruct_dir"

  local top_commits
  top_commits=$(head -20 "$commits_file" 2>/dev/null | cut -f1 || true)

  if [[ -z "$top_commits" ]]; then
    check_result_none "Commit reconstruction"
    return
  fi

  local reconstructed_count=0
  while IFS= read -r commit_hash; do
    [[ -z "$commit_hash" ]] && continue
    local short="${commit_hash:0:7}"
    local tree_hash
    tree_hash=$(git -C "$repo_root" rev-parse "${commit_hash}^{tree}" 2>/dev/null || true)

    if [[ -z "$tree_hash" ]]; then
      continue
    fi

    # Extract tree listing for this commit
    local tree_listing="$reconstruct_dir/tree_${short}.tsv"
    git -C "$repo_root" ls-tree -r --long "$tree_hash" > "$tree_listing" 2>/dev/null || true

    if [[ -s "$tree_listing" ]]; then
      local file_count
      file_count=$(wc -l < "$tree_listing")
      log_dim "  Commit $short — tree $tree_hash — $file_count entries"
      (( reconstructed_count++ ))

      # Store for content extraction
      printf '%s\t%s\t%s\n' "$commit_hash" "$short" "$tree_listing" >> "$work/reconstructed_trees.tsv"
    fi
  done <<< "$top_commits"

  log_value "Reconstructed commits" "$reconstructed_count"

  if (( reconstructed_count == 0 )); then
    check_result_none "Commit tree reconstruction"
  fi
}

# ─── 7. Recover historical/deleted files ─────────────────────────────────────
_git_recover_deleted() {
  local repo_root="$1" work="$2"

  report_check_header "Deleted / historical file recovery"

  local commits_file="$work/commits.tsv"
  if [[ ! -s "$commits_file" ]]; then
    check_result_none "File recovery (no commits)"
    return
  fi

  local recovery_dir="$work/recovered_files"
  mkdir -p "$recovery_dir"

  local deleted_count=0
  local recovered_count=0
  local recovered_files=""

  # Compare successive commits to find deleted files
  local commit_list
  commit_list=$(cut -f1 "$commits_file" 2>/dev/null | tac || true)

  if [[ -z "$commit_list" ]]; then
    check_result_none "File recovery"
    return
  fi

  # Take pairs of consecutive commits and diff
  local prev_hash=""
  while IFS= read -r hash; do
    [[ -z "$hash" ]] && continue
    if [[ -n "$prev_hash" ]]; then
      # Find files deleted between prev_hash and hash
      local deleted_files
      deleted_files=$(git -C "$repo_root" diff --name-only --diff-filter=D "$prev_hash" "$hash" 2>/dev/null || true)

      if [[ -n "$deleted_files" ]]; then
        local short_prev="${prev_hash:0:7}"
        local short_curr="${hash:0:7}"
        log_dim "  Deleted between $short_prev → $short_curr:"

        while IFS= read -r deleted_file; do
          [[ -z "$deleted_file" ]] && continue
          log_dim "    $deleted_file"

          # Recover the file content from prev_hash
          local recovered_file="$recovery_dir/${short_prev}_${deleted_file//\//_}"
          # Use git show to get the file content at prev_hash
          git -C "$repo_root" show "${prev_hash}:${deleted_file}" > "$recovered_file" 2>/dev/null || true

          if [[ -s "$recovered_file" ]]; then
            local fsize
            fsize=$(size_bytes "$recovered_file")
            log_dim "      Recovered: $(size_h "$recovered_file") ($fsize bytes)"
            recovered_count=$((recovered_count + 1))
            recovered_files="$recovered_files $recovered_file"
          else
            log_dim "      Failed to recover"
          fi

          deleted_count=$((deleted_count + 1))
        done <<< "$deleted_files"
      fi
    fi
    prev_hash="$hash"
  done <<< "$commit_list"

  # Also check for files that existed in early commits but not in HEAD
  local head_hash
  head_hash=$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || true)
  if [[ -n "$head_hash" ]]; then
    local first_commit
    first_commit=$(head -1 "$commits_file" | cut -f1 || true)
    if [[ -n "$first_commit" ]] && [[ "$first_commit" != "$head_hash" ]]; then
      local lifetime_deleted
      lifetime_deleted=$(git -C "$repo_root" diff --name-only --diff-filter=D "$first_commit" "$head_hash" 2>/dev/null || true)
      if [[ -n "$lifetime_deleted" ]]; then
        log_dim "  Files deleted over entire history (first commit → HEAD):"
        while IFS= read -r file; do
          [[ -z "$file" ]] && continue
          log_dim "    $file"
          deleted_count=$((deleted_count + 1))

          # Try to recover from first commit
          local recovered_file="$recovery_dir/epoch_${file//\//_}"
          git -C "$repo_root" show "${first_commit}:${file}" > "$recovered_file" 2>/dev/null || true
          if [[ -s "$recovered_file" ]]; then
            log_dim "      Recovered from first commit ($(size_h "$recovered_file"))"
            recovered_count=$((recovered_count + 1))
            recovered_files="$recovered_files $recovered_file"
          fi
        done <<< "$lifetime_deleted"
      fi
    fi
  fi

  log_value "Deleted file instances found" "$deleted_count"
  log_value "Files successfully recovered" "$recovered_count"

  if (( recovered_count > 0 )); then
    log_dim "  Recovered files saved to: $recovery_dir"
    # Store context
    printf 'recovered_file_count\t%s\n' "$recovered_count" >> "$work/context.tsv"
    printf 'recovered_files\t%s\n' "$(echo "$recovered_files" | tr ' ' '\n' | head -20 | tr '\n' '|' | sed 's/|$//')" >> "$work/context.tsv"

    # Run juicy scan on recovered files
    if declare -F juicy_scan >/dev/null 2>&1; then
      local recovered_file
      for recovered_file in "$recovery_dir"/*; do
        [[ -f "$recovered_file" ]] || continue
        juicy_scan "$recovered_file" "git_recovered"
      done
    fi

    # Detect git bundle files — flag for analyst to extract and re-analyze
    if declare -F report_check_header >/dev/null 2>&1 && declare -F finding_detailed >/dev/null 2>&1; then
      local bundle_re='^# v[0-9]+ git bundle'
      for recovered_file in "$recovery_dir"/*; do
        [[ -f "$recovered_file" ]] || continue
        local first_line
        first_line=$(head -1 "$recovered_file" 2>/dev/null || true)
        if [[ "$first_line" =~ $bundle_re ]]; then
          finding_detailed \
            "INTERESTING" "$CATEGORY_HIDDEN_DATA" \
            "Git bundle recovered from history — extract and re-analyze" \
            "$recovered_file" \
            "A git bundle file was recovered from repository history. Git bundles contain embedded git objects (commits, trees, blobs) that are not visible in the bundle file's raw content. The bundle must be extracted and analyzed separately to access its contents." \
            "MEDIUM" \
            --evidence "Bundle header: ${first_line:0:80}" \
            --evidence "File size: $(size_h "$recovered_file")" \
            --recommend "Extract the bundle: git clone $recovered_file /tmp/extracted/" \
            --recommend "Run MetaPEAS again on the extracted repository to analyze its contents" \
            --recommend "Check the bundle for branches: git bundle list-heads $recovered_file" \
            --recommend "Investigate why the bundle was committed and then deleted"
        fi
      done
    fi
  else
    check_result_none "Deleted file recovery"
  fi
}

# ─── 8. Extract textual/binary-readable content ──────────────────────────────
_git_extract_content() {
  local repo_root="$1" work="$2"

  report_check_header "Content extraction from objects"

  local commits_file="$work/commits.tsv"
  if [[ ! -s "$commits_file" ]]; then
    check_result_none "Content extraction (no commits)"
    return
  fi

  # Extract commit messages for juicy scan
  local msg_dir="$work/commit_messages"
  mkdir -p "$msg_dir"

  local msg_count=0
  while IFS=$'\t' read -r hash short author date msg parents; do
    [[ -z "$hash" ]] && continue
    local msg_file="$msg_dir/${short}.msg"
    echo "$msg" > "$msg_file"
    (( msg_count++ ))
  done < "$commits_file"

  log_value "Commit messages extracted" "$msg_count"

  # Run juicy scan on extracted commit messages
  if declare -F juicy_scan >/dev/null 2>&1; then
    if [[ -d "$msg_dir" ]]; then
      local msg_file
      for msg_file in "$msg_dir"/*.msg; do
        [[ -f "$msg_file" ]] || continue
        juicy_scan "$msg_file" "git_commit_msg"
      done
    fi
  fi

  # Extract suspicious commit messages (force push, rebase, reset, filter-branch)
  local suspicious_msgs
  suspicious_msgs=$(grep -iE '(force|rebase|reset|filter-branch|amend|squash|blob|secret|password|key|token|credential|뒷문|삭제| hiding|clean)' "$msg_dir"/*.msg 2>/dev/null || true)

  if [[ -n "$suspicious_msgs" ]]; then
    log_dim "  Suspicious commit messages:"
    printf '%s\\n' "$suspicious_msgs" | while IFS= read -r line; do
      [[ -n "$line" ]] && log_dim "    $(basename "$line" .msg): $(cat "$line")"
    done
  fi

  # Extract blob content for juicy scan (textual blobs only)
  local blob_dir="$work/extracted_blobs"
  mkdir -p "$blob_dir"

  local blob_count=0
  local text_blob_count=0

  # Get blobs from cat-file batch output
  local cat_output
  cat_output=$(git -C "$repo_root" rev-list --all --objects 2>/dev/null | git -C "$repo_root" cat-file --batch-check='%(objectname) %(objecttype) %(objectsize)' 2>/dev/null | grep 'blob$' || true)

  if [[ -n "$cat_output" ]]; then
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      local blob_hash blob_size
      blob_hash=$(echo "$line" | awk '{print $1}')
      blob_size=$(echo "$line" | awk '{print $3}')
      local short="${blob_hash:0:7}"

      # Only extract reasonable-sized textual blobs
      if (( blob_size > 0 && blob_size < 10000000 )); then
        local blob_out="$blob_dir/${short}.blob"
        git -C "$repo_root" cat-file -p "$blob_hash" > "$blob_out" 2>/dev/null || true

        if [[ -s "$blob_out" ]]; then
          (( blob_count++ ))
          # Check if it's textual
          if file "$blob_out" 2>/dev/null | grep -qiE 'text|ASCII|UTF|JSON|XML|CSV|log'; then
            (( text_blob_count++ ))
          fi
        fi
      fi
    done <<< "$cat_output"

    log_value "Blobs extracted" "$blob_count"
    log_value "Textual blobs" "$text_blob_count"
  fi

  # Store context
  printf 'commit_message_count\t%s\n' "$msg_count" >> "$work/context.tsv"
  printf 'extracted_blob_count\t%s\n' "$blob_count" >> "$work/context.tsv"
  printf 'text_blob_count\t%s\n' "$text_blob_count" >> "$work/context.tsv"
}

# ─── 10. Correlate findings with Git metadata ────────────────────────────────
_git_correlate() {
  local repo_root="$1" work="$2"

  report_check_header "Git metadata correlation"

  local context_file="$work/context.tsv"
  if [[ ! -s "$context_file" ]]; then
    return
  fi

  # Add correlation records for key Git metadata
  local repo_name
  repo_name=$(basename "$repo_root")

  local head_branch
  head_branch=$(cat "$work/git_head" 2>/dev/null || echo "detached")

  local commit_count author_count
  commit_count=$(grep '^commit_count' "$context_file" 2>/dev/null | cut -f2 || echo 0)
  author_count=$(grep '^author_count' "$context_file" 2>/dev/null | cut -f2 || echo 0)

  correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
    "git" "REPOSITORY" "Git repository analyzed: $repo_name (HEAD: $head_branch, $commit_count commits, $author_count authors)" ""

  # Correlate ref activity
  local refs_file="$work/refs.tsv"
  if [[ -s "$refs_file" ]]; then
    local branch_count tag_count
    branch_count=$(grep -c 'refs/heads/' "$refs_file" 2>/dev/null || echo 0)
    tag_count=$(grep -c 'refs/tags/' "$refs_file" 2>/dev/null || echo 0)
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "git" "REFS" "$branch_count branches, $tag_count tags in repository $repo_name" ""
  fi

  # Correlate dangling objects
  local dangling_file="$work/dangling.tsv"
  if [[ -s "$dangling_file" ]]; then
    local dangling_count
    dangling_count=$(wc -l < "$dangling_file" 2>/dev/null || echo 0)
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "git" "DANGLING" "$dangling_count unreachable/dangling objects found in $repo_name" ""
  fi

  # Correlate recovered files
  local recovered_context
  recovered_context=$(grep '^recovered_file_count' "$context_file" 2>/dev/null | cut -f2 || echo 0)
  if (( recovered_context > 0 )); then
    correlate_event_record "$(date -u '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '0000-00-00 00:00:00')" \
      "git" "RECOVERED" "$recovered_context deleted files recovered from Git history" ""
  fi
}

# ─── 11. Save recovered artifacts ─────────────────────────────────────────────
_git_save_artifacts() {
  local work="$1"

  report_check_header "Artifact persistence"

  # Persist recovered files if --output was given
  local recovery_dir="$work/recovered_files"
  if [[ -d "$recovery_dir" ]] && [[ -n "$(find "$recovery_dir" -mindepth 1 2>/dev/null | head -1)" ]]; then
    _persist_extracted "$recovery_dir" "git_recovered_files"
  fi

  # Persist dangling blob extractions
  local dangling_dir="$work/dangling_blobs"
  if [[ -d "$dangling_dir" ]] && [[ -n "$(find "$dangling_dir" -mindepth 1 2>/dev/null | head -1)" ]]; then
    _persist_extracted "$dangling_dir" "git_dangling_blobs"
  fi

  # Persist extracted blobs
  local extracted_dir="$work/extracted_blobs"
  if [[ -d "$extracted_dir" ]] && [[ -n "$(find "$extracted_dir" -mindepth 1 2>/dev/null | head -1)" ]]; then
    _persist_extracted "$extracted_dir" "git_extracted_blobs"
  fi
}

# ─── 12. Produce prioritized findings ─────────────────────────────────────────
_git_priority_findings() {
  local work="$1"

  report_check_header "Git forensics priority assessment"

  local context_file="$work/context.tsv"
  if [[ ! -s "$context_file" ]]; then
    return
  fi

  local commit_count dangling_count recovered_count
  commit_count=$(grep '^commit_count' "$context_file" 2>/dev/null | cut -f2 || echo 0)
  dangling_count=$(wc -l < "$work/dangling.tsv" 2>/dev/null || true)
  dangling_count=${dangling_count:-0}
  recovered_count=$(grep '^recovered_file_count' "$context_file" 2>/dev/null | cut -f2 || echo 0)

  log_value "Commits analyzed" "$commit_count"
  log_value "Dangling objects" "$dangling_count"
  log_value "Recovered files" "$recovered_count"

  # High priority: dangling blobs that contain secrets
  if (( dangling_count > 0 )); then
    log_arrow "Dangling objects present — examine for secrets, credentials, or evidence of history tampering"
  fi

  # High priority: large number of unreachable objects
  if (( dangling_count > 50 )); then
    log_arrow "Large number of unreachable objects ($dangling_count) — possible history rewriting or abandoned development"
  fi

  # Interesting: recovered deleted files
  if (( recovered_count > 0 )); then
    log_arrow "$recovered_count deleted files recovered — review for sensitive content that was removed from history"
  fi

  # Interesting: commit messages with suspicious keywords
  local msg_dir="$work/commit_messages"
  if [[ -d "$msg_dir" ]]; then
    local suspicious_msgs
    suspicious_msgs=$(grep -ciE '(force|rebase|reset|filter-branch|secret|password|key|token|credential)' "$msg_dir"/*.msg 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}')
    suspicious_msgs=${suspicious_msgs:-0}
    if (( suspicious_msgs > 0 )); then
      log_arrow "$suspicious_msgs commit messages contain keywords associated with history manipulation or secrets"
    fi
  fi

  # Interesting: large blobs that may contain embedded data
  local blob_extracted_dir="$work/extracted_blobs"
  if [[ -d "$blob_extracted_dir" ]]; then
    local extracted_count
    extracted_count=$(find "$blob_extracted_dir" -type f 2>/dev/null | wc -l || true)
    extracted_count=${extracted_count:-0}
    if (( extracted_count > 50 )); then
      log_arrow "$extracted_count blob objects extracted — scan for embedded secrets, credentials, or hidden data"
    fi
  fi

  # Check for .gitignore'd sensitive files that were committed
  local repo_root
  repo_root=$(cat "$work/git_root" 2>/dev/null || echo "")
  if [[ -n "$repo_root" ]] && [[ -f "$repo_root/.gitignore" ]]; then
    log_dim "  .gitignore present — check if any gitignored patterns were committed anyway"
  fi
}
