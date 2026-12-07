# MetaPEAS — Final Implementation Plan

**Status:** Draft for approval · **Date:** 2026-12-07
**Baseline:** `fd0d5c0` (metapeas.conf support, Tier-1 flag detection, DFIR playbooks)
**Decision recorded here:** Python analysis core (`metapeas-core`), Bash retained
as transitional shell. Rust deferred — reconsider only for a future single-binary
distribution or a profiled hot path (carver/strings engine).

---

## 1. Problem statement (evidence-based)

MetaPEAS passed identification on the Raijin corpora but produced no usable
triage leads on the KIDLAT set (14 artifacts, 0 candidate tokens, 0 findings of
value) and only decoy/fragment hits on the older export set. Root causes,
verified against code (`lib/detect.sh`, `lib/juicy.sh`, `playbooks/log.sh`)
and re-runs:

1. **Extension-first routing.** `detect.sh:92` maps `*.img|*.raw` → `disk`
   before content is considered. The disk playbook scans only TSK-recovered
   files; with TSK absent it scans nothing. Text fixtures named like images
   bypass every text check.
2. **Decode gates tuned for toy payloads.** `_juicy_base64_flags()` caps
   tokens at 300 chars, decodes without UTF-16LE handling, and reports only
   if the decoded layer *directly* contains a brace-flag. Real payloads
   (PowerShell `-enc`, nested base64 configs) fail all three silently.
3. **No correlation layer.** Findings are isolated regex hits; co-occurring
   anchors (encoded PS command + hex key + external IP) are never chained
   into one actionable lead.
4. **Silent degradation.** Missing parsers (TSK, tshark, exiftool, binwalk)
   downgrade playbooks to strings-only, flagged only after the summary.
5. **No resource budgets.** Recursive extraction over archives embedding a
   `.git/` tree hangs indefinitely (Thunder Ledger, >120 s).
6. **Config drift.** Shipped `metapeas.conf` has `raijin` but not `kidlat`.

## 2. Goals / non-goals

**Goals**
- Competent, honest triage on real-world artifacts: every artifact gets a
  base strings/decode scan regardless of routing; coverage is explicit.
- Structured findings: one normalized event model consumed by text, JSON,
  and correlation outputs alike.
- No silent empties: "0 findings" must be distinguishable from
  "0 checks ran" in every report.
- Bounded execution: per-artifact time/size/file budgets, always enforced.
- Regression protection: both Raijin corpora become fixtures with
  lead-level assertions in `tests/eval/`.

**Non-goals**
- Solving challenges. No crypto/protocol solver engines (AES/XOR derivation,
  1-Wire, packet CRCs, frame differencing). MetaPEAS surfaces and chains
  anchors; analysts (or challenge solve scripts) do derivations.
- Rewriting all Bash playbooks up front. Migration is per-playbook behind
  stable interfaces.
- Single-binary distribution in this plan's horizon.

## 3. Target architecture

```
metapeas (bash CLI, transitional shell)
  ├─ arg parsing, config discovery (metapeas.conf), doctor   [stays bash]
  ├─ identification → Python core                            [new]
  │     ├─ content-first classifier (magic + printable ratio + entropy)
  │     ├─ universal scan: streaming strings (ascii + utf16le)
  │     ├─ recursive decode loop (b64 incl. unpadded + PS -enc/UTF-16LE,
  │     │    hex, url, rot13/rotN) → rescan decoded layers, depth ≤ 3
  │     └─ pattern groups (existing juicy regexes, ported) + kidlat/raijin
  ├─ playbooks (Python modules, migrated one at a time behind CLI contract)
  │     ├─ log/text        ├─ pcap (dpkt/scapy; tshark optional enrichment)
  │     ├─ archive         ├─ document (oletools)
  │     ├─ windows (dissect/evtx)   ├─ disk (dissect; TSK optional)
  │     ├─ memory (volatility3 in-process)   └─ image/audio metadata
  ├─ correlation engine: chain rules over the event store
  └─ report renderers: text (existing format), JSON, event JSONL
```

**Event model (single source of truth).** Every module emits events:

```json
{"ts": "2026-12-07T05:00:00Z", "artifact": "path", "offset": 1234,
 "module": "juicy.decode", "kind": "ps_encoded_command",
 "severity": "HIGH", "summary": "PowerShell -enc, decoded layer 1",
 "evidence": {"decoded": "...", "provenance": ["b64@0x3f0", "utf16le"]},
 "tags": ["execution", "obfuscation"]}
```

Text/JSON reports and correlation consume the store; no module formats its
own prose findings. Bash findings bridge into the same schema during
migration (shim converts `finding_detailed` output → events).

**Dependencies.** Python ≥3.11, managed with `uv` (`pyproject.toml`),
pinned. Core deps: `dissect.target`, `python-evtx` (or dissect.evtx),
`dpkt`, `oletools`, `pefile`, `Pillow`, `cryptography`, `volatility3`.
Distribution: Docker image + pipx; `bin/install-deps.sh` becomes a thin
wrapper. Optional system tools (TSK, tshark) become enrichments, never
requirements — absence is reported in the coverage matrix, not footnoted.

## 4. Phased plan

### P0 — Stop the silent failures (Bash, days)
- Content-first identification: magic + printable-ratio override extension
  (text-like `.img`/`.raw` → text path *in addition to* disk attempts).
- Universal base scan: strings + juicy on every artifact, independent of
  playbook routing; playbooks add depth only.
- Reduced-coverage banner at report top: playbook × status matrix
  (available / degraded / skipped) via existing `--doctor` data.
- Fallback: when a parser tool is missing, run the base scan on raw bytes
  instead of skipping the module.
- Fix log-playbook grep pattern warnings (`? at start of expression`).
- Ship `kidlat` in `metapeas.conf` prefixes.
- **Acceptance:** Baha/Sunog fixtures produce findings referencing the
  scheduled task, PS command line, cache key, and slack key material;
  reports state coverage explicitly. Existing lib tests green.

### P1 — Recursive decode engine (Python module, first core increment)
- New `metapeas_core/decode.py`: streaming token extraction (no 300-char
  cap; count/length budgets instead), padded + unpadded b64, UTF-16LE,
  hex, URL, ROT13/N; loop decode→rescan with juicy groups to depth 3;
  provenance chain recorded per finding.
- PowerShell `-enc`/`-EncodedCommand` detector → decoded-script finding.
- Bash `_juicy_base64_flags` delegates to the module when present,
  falls back to current behavior when absent (back-compat during migration).
- **Acceptance:** Baha copy yields decoded-script finding containing
  `TideCheck` config + C2 URL; nested-b64 fixture decodes to layer 2;
  tokens >300 chars handled; old base64 smoke fixtures still pass.

### P2 — Correlation layer
- Chain rules over the event store (initial set):
  encoded-PS + key-material → "exfil chain" HIGH; scheduled-task name +
  command line co-occurrence → persistence; netscan/IP + beacon config →
  C2 statement; macro document + URLs → download chain.
- Dedupe: same token via flags + generic groups collapses to one finding
  (highest severity label wins).
- **Acceptance:** Baha emits one chained exfil finding citing all three
  anchors; Dead Air still reports both contradictory candidates *with*
  their distinguishing case/station context (selection remains manual).

### P3 — Robustness budgets
- Per-artifact wall-clock, extracted-size, and file-count budgets enforced
  in Python (subprocess replaced by in-process limits + timeouts);
  embedded `.git/` directories pruned from recursion; archive depth/size
  guards surfaced as findings, not hangs.
- Streaming strings scan (no full-file loads); caps by bytes scanned.
- **Acceptance:** Thunder Ledger archive completes <60 s with an explicit
  "budget exhausted, N files skipped" finding; Blind Carbon <30 s.

### P4 — Python playbook migration (one at a time, contract preserved)
Order by value/risk: **log/text → archive → pcap → document → windows →
disk → memory → image/audio.** Each migration:
- same CLI flags in, same event schema out; Bash shim during transition;
- parser library per §3; external tools demoted to enrichment;
- fixture tests with real files (no mocks, per project testing rules).
- **Acceptance per playbook:** corpus fixtures pass lead assertions;
  `tests/eval/` green; no regression in `tests/lib/*` equivalents.

### P5 — Packaging & evidence hygiene
- Docker image + pipx install path; `install-deps.sh` deprecated wrapper.
- `--doctor` verifies the Python environment and per-playbook coverage.
- Case output: hashed artifact manifest + findings JSONL + report,
  written atomically; `--output` semantics preserved.
- Version bump 0.3.0; changelog; README rewritten around the event model.

## 5. Testing strategy

- **Unit:** real tiny fixtures per module (project rule: no `@patch`/mocks;
  constructor-injected fakes only where unavoidable).
- **Eval corpus (`tests/eval/`, new):** harness (from
  `ctf-challenge-evaluation` skill, adapted for `handout/` layout) runs
  MetaPEAS per primary artifact with pinned cwd, per-artifact timeout,
  full output saved. Assertions are *lead-level*, e.g.:
  - `baha` → findings mention decoded PS script, `TideCheck`, cache key
  - `sunog` → hex key material surfaced from slack region
  - `87-dead-air` (export) → both candidates + case/station context
  - `58-thunder-ledger` (export) → completes within budget, skip finding
  - `99-2nd-shift` (export) → format template reported as template
- Corpora are external fixtures (paths via env, not vendored binaries);
  eval script skips cleanly when absent, with the skip printed.
- Token classification follows the skill taxonomy: verified-final /
  contradictory-candidates / decoy / template / fragment. Eval asserts
  classification, never "solved."

## 6. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Python migration stalls mid-way, two half-systems | Per-playbook contract + Bash fallback until each module's eval is green; version stays usable at every phase boundary |
| `dissect` API churn | Pin versions; isolate parser imports behind thin adapters per playbook |
| Performance on multi-GB images | Streaming everywhere; TSK/dissect for filesystem structure, brute strings only as fallback with byte caps |
| False-positive growth from universal scan | Severity calibration in eval corpus; dedupe (P2); anchors require context rules, not bare regex |
| Contributor/maintainer bandwidth | Phases independently shippable; P0+P1 alone deliver most user-visible value |

## 7. Decision log

- **Python over Rust (2026-12-07):** DFIR parser ecosystem, Volatility 3
  nativity, cryptography maturity, and solo-maintainer iteration speed.
  Rust revisited only if (a) single-binary distribution becomes a goal, or
  (b) profiling shows a hot path (carving) dominating runtime.
- **Triage, not solver:** preserved from project philosophy. Recommendations
  may name the next manual step; the tool does not execute derivations.
- **Config:** `metapeas.conf` auto-discovery (cwd) retained; prefixes now
  include `kidlat` alongside `raijin`.
- **Back-compat:** CLI flags, exit codes, and report sections preserved;
  `--quiet` remains display-only and is never used by the eval harness.

## 8. Milestones

| Milestone | Phase | Exit criteria |
|---|---|---|
| M1 | P0 | No silent-empty reports on either corpus; coverage banner live |
| M2 | P1 | Baha decoded end-to-end (layer 2 config + C2 + key surfaced) |
| M3 | P2 | Chained findings on Baha/Dead Air fixtures; dedupe verified |
| M4 | P3 | Thunder Ledger/Blind Carbon within budget |
| M5 | P4 | Log + archive + pcap playbooks on Python core, eval green |
| M6 | P5 | 0.3.0 released, Docker/pipx install, eval corpus in CI |
