# MetaPEAS — Tier 1 Implementation Proposal

*Based on findings.md gaps. Target: 1-2 hours, immediate flag-detection improvement.*

---

## Fix 1: Expand Flag Prefix Regex

**File:** `lib/juicy.sh`, line 287

**Current:**
```bash
JUICY_GROUP_RE[flags]='\b(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g)\{[A-Za-z0-9_\-./+=]{1,512}\}'
```

**Proposed:**
```bash
JUICY_GROUP_RE[flags]='\b(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|uiuctf|nahamcon|defcamp|dadsec|backdoor|mayhem|zero|0x|hack|risec|shell|run|cube|glacier|pbctf|ractf|actf|nctf|hsctf|zer0pts|codegate|defcon|cybersecurity|security|infosec|capture|flag)[A-Za-z0-9_/\-+=]{0,512}\}'
```

Wait — that's redundant since `\w*ctf` already covers `picoctf`, `uiuctf`, etc. The real gap is the **prefix before the brace** for standalone prefixes like `neo`, `gigem`, `pico`, `key{`, `token{`.

**Better proposed:**
```bash
JUICY_GROUP_RE[flags]='\b(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|uiuctf|nahamcon|defcamp|dadsec|backdoor|mayhem|zero|0x|hack|risec|shell|run|cube|glacier|pbctf|ractf|actf|nctf|hsctf|zer0pts|codegate|defcon|key|token|KEY|TOKEN)\{[^}]{1,512}\}'
```

**Also** update line 63 (scatter regex) to match:
```bash
scatter_re='(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|uiuctf|nahamcon|defcamp|dadsec|backdoor|mayhem|zero|0x|hack|risec|shell|run|cube|glacier|pbctf|ractf|actf|nctf|hsctf|zer0pts|codegate|defcon|key|token|KEY|TOKEN)\{[^}]{1,512}\}'
```

---

## Fix 2: Relax Content Character Class

**File:** `lib/juicy.sh`, lines 287, 63

**Change:** `[A-Za-z0-9_\-./+=]{1,512}` → `[^}]{1,512}`

This catches flags with `%`, `&`, `@`, `!`, `~`, `^`, `*`, `(`, `)`, `|`, `\`, `:`, `;`, `"`, `'`, `<`, `>`, `,`, `?`, `/`, and spaces.

---

## Fix 3: Add Sentence-Context Flag Detection

**File:** `lib/juicy.sh` — add new function `_juicy_sentence_flags()`

```bash
# Sentence-context flag detection: flags preceded by natural language.
# Catches: "Your flag is: flag{...}", "Here is your flag: flag{...}", etc.
_juicy_sentence_flags() {
  local f="$1" module="$2" cache="$3"
  local pattern='(?i)(?:your flag is|here is your flag|the flag is|congratulations|you got|well done|the answer is|try|hint[:\s]*the flag is|flag[:\s]*)[:\s]*\b(?:flag|ctf|h4g|\w*ctf|pwn|thm|htb|chtb|umh4g|neo|gigem|pico|key|token|KEY|TOKEN)\{[^}]{1,512}\}'

  grep -aoiPe "$pattern" "$cache" 2>/dev/null | head -n 50 | sort -u | while IFS= read -r hit; do
    [[ -n "$hit" ]] || continue
    # Reuse existing finding_detailed pattern
    finding_detailed \
      "HIGH" "$CATEGORY_HIDDEN_DATA" \
      "Juicy strings: sentence-context flag" \
      "$f" \
      "A flag embedded in natural language context ('Your flag is: ...') was not caught by the inline regex." \
      "HIGH" \
      --evidence "Matched: ${hit:0:200}" \
      --recommend "Submit the flag and check for additional context clues"
    ttp_annotate "$LAST_FID" "T1027" 2>/dev/null
  done
}
```

**Call it** from `juicy_scan()` after the standard flag scan (after line ~1606).

---

## Fix 4: Move Deep Obfuscation to Quick Mode

**File:** `lib/juicy.sh`, line 1404-1405

**Current:**
```bash
# Only run deep obfuscation scans in deep mode or when explicitly enabled
[[ "$MODE" == "deep" || "${JUICY_DEEP_OBFUSCATION:-0}" == "1" ]] || return 0
```

**Proposed:** Remove the mode gate entirely — these passes are cheap and critical for CTF:
```bash
# Obfuscation passes always-on for CTF; gated by JUICY_DEEP_OBFUSCATION=0 to disable
[[ "${JUICY_DEEP_OBFUSCATION:-1}" == "0" ]] || return 0
```

This flips the default: obfuscation scans are ON by default, opt-out instead of opt-in.

The passes affected:
1. `_juicy_deep_scatter` — non-consecutive deep scatter
2. `_juicy_ws_strip_scan` — whitespace-stripped full-file scan
3. `_juicy_ctrl_strip_scan` — control-character-stripped scan
4. `_juicy_reverse_scan` — reversal detection
5. `_juicy_sep_strip_scan` — separator-stripped base64/hex scan
6. `_juicy_tag_strip_scan` — tag-stripped scan
7. `_juicy_rotn_scan` — ROT-N beyond ROT13
8. `_juicy_hex_scan` — hex-encoded content scan

---

## Implementation Order

1. Fix 2 first (char class) — single-line change, immediate impact
2. Fix 1 second (prefix list) — regex update, test for false positives
3. Fix 4 third (mode gate) — flip default, verify no performance regression
4. Fix 3 last (sentence context) — new function, test carefully

---

## Testing Checklist

- Run `metapeas --quick` against known CTF artifacts with whitespace-separated flags
- Run against reversed flags (`}tset{galf`)
- Run against sentence-context flags (`Your flag is: flag{...}`)
- Run against URL-encoded flags (`flag%7Btest%7D`)
- Verify no performance regression vs current quick mode
- Check for false positives on normal text that contains "flag" or "key" words

---

## Next: Tier 2 (after Tier 1 validation)

- Auto-run `zsteg -a` on PNGs in quick mode
- Auto-try `steghide extract -p ""` on JPEGs
- Auto-run `binwalk -e` on archives (bounded)
- Add polyglot detection
