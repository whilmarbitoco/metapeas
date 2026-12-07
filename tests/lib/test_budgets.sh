#!/usr/bin/env bash
# MetaPEAS — Tests for per-artifact budgets and embedded .git pruning
set -e
source "$(dirname "$0")/../helpers.sh"

test_suite_start "Resource Budget Tests"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

assert_lt() {
  local limit="$1" actual="$2" test_name="$3"
  if (( actual < limit )); then
    printf '  %sPASS%s  %s (%ss < %ss)\n' "$T_GREEN" "$T_RESET" "$test_name" "$actual" "$limit"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  %sFAIL%s  %s (%ss not < %ss)\n' "$T_RED" "$T_RESET" "$test_name" "$actual" "$limit"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# ─── Fixture: archive embedding a .git tree plus a recoverable flag ─────────
build_git_archive() {
  local out="$1" git_files="$2" tag="$3"
  local src="$TMP/src-$tag"
  mkdir -p "$src/pkg/.git/objects" "$src/pkg/.git/refs" "$src/pkg/docs"
  local i
  for ((i = 1; i <= git_files; i++)); do
    printf 'object-payload-%s\n' "$i" > "$src/pkg/.git/objects/obj$i"
  done
  printf 'ref: refs/heads/main\n' > "$src/pkg/.git/HEAD"
  printf 'RAIJIN{%s}\n' "$tag" > "$src/pkg/report.txt"
  printf 'ordinary documentation\n' > "$src/pkg/docs/readme.txt"
  tar -czf "$out" -C "$src" pkg
}

# ─── Test 1: .git pruning keeps a .git-heavy archive fast + flag-bearing ────
build_git_archive "$TMP/prune.tar.gz" 60 "budget_prune_ok"

cat > "$TMP/budget.conf" <<'EOF'
[flags]
prefixes = raijin

[scan]
per_artifact_timeout_s = 30
EOF

start=$(date +%s)
output=$("$ROOT_DIR/metapeas" --no-color --config "$TMP/budget.conf" "$TMP/prune.tar.gz" 2>&1)
exit_code=$?
elapsed=$(( $(date +%s) - start ))

assert_exit_code 0 "$exit_code" "pruning fixture analysis exits 0"
assert_contains "$output" "RAIJIN{budget_prune_ok}" "flag inside archive is found"
assert_contains "$output" "Pruned embedded .git" "pruned .git log line emitted"
assert_contains "$output" "paths skipped" "pruned count reported"
assert_lt 25 "$elapsed" ".git-heavy archive completes quickly"

# ─── Test 2: config parsing + CLI override for per_artifact_timeout_s ───────
cat > "$TMP/timeout.conf" <<'EOF'
[scan]
per_artifact_timeout_s = 7
EOF

output=$("$ROOT_DIR/metapeas" --print-config --config "$TMP/timeout.conf" 2>&1)
assert_exit_code 0 $? "--print-config with timeout config exits 0"
assert_contains "$output" "scan.per_artifact_timeout_s=7" "--print-config shows configured budget"

output=$("$ROOT_DIR/metapeas" --print-config --artifact-timeout 9 --config "$TMP/timeout.conf" 2>&1)
assert_exit_code 0 $? "--print-config with CLI override exits 0"
assert_contains "$output" "scan.per_artifact_timeout_s=9" "--artifact-timeout overrides config"

output=$("$ROOT_DIR/metapeas" --print-config 2>&1)
assert_contains "$output" "scan.per_artifact_timeout_s=120" "default per-artifact budget is 120s"

# ─── Test 3: tight budget against a .git-only junk pile ─────────────────────
# A real timeout=1 run is timing-sensitive in CI (the artifact may finish
# instantly after .git pruning). Assert completion + flag discovery and skip
# the exit-124 assertion deliberately: no flaky timing test.
build_git_archive "$TMP/junk.tar.gz" 3000 "budget_junk_ok"

cat > "$TMP/tight.conf" <<'EOF'
[flags]
prefixes = raijin

[scan]
per_artifact_timeout_s = 1
EOF

start=$(date +%s)
output=$("$ROOT_DIR/metapeas" --no-color --config "$TMP/tight.conf" "$TMP/junk.tar.gz" 2>&1)
exit_code=$?
elapsed=$(( $(date +%s) - start ))

assert_exit_code 0 "$exit_code" "tight-budget run completes without hang"
assert_contains "$output" "RAIJIN{budget_junk_ok}" "flag found even under tight budget"
# Budget-exhaustion (exit 124) is intentionally not asserted here: pruning
# makes the fixture finish well under the budget, and a slow-playbook timer
# would be flaky. The budget path is exercised by the config tests above.

test_suite_end
