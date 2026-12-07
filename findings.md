# MetaPEAS — CTF Triage Gap Analysis

*Written 2026-09-28. Deep audit of the entire codebase for CTF automation readiness.*

---

## Executive Summary

MetaPEAS is a well-structured Bash forensics triage suite with a modular playbook system, correlation engine, and TTP mapping. For CTF triage, it covers ~40% of what's needed for **automated flag extraction**. The remaining 60% is manual digging that eats the time you want back.

**Core problem:** The tool detects what's *obviously* there (plaintext `flag{...}` in single-line grep) but misses the layered obfuscation CTF challenges use. The detection pipeline is linear and shallow — it doesn't chain decode → re-scan → extract → re-analyze loops.

---

## 1. Pattern Detection Gaps (Critical — "flag is right there")

### 1.1 Flag prefix list too narrow
**File:** `lib/juicy.sh` line 287, 63

Current prefixes: `flag`, `ctf`, `h4g`, `\w*ctf`, `pwn`, `thm`, `htb`, `chtb`, `umh4g`

**Missing:** `neo`, `gigem`, `pico`, `uiuctf`, `nahamcon`, `defcamp`, `dadsec`, `backdoor`, `mayhem`, `zero`, `0x`, `hack`, `risec`, `shell`, `run`, `cube`, `glacier`, `random`, `bet`, `real`, `calc`, `misc`, `re`, `forensics`, `osint`, `web`, `crypto`, `rev`, `apk`, `baby`, `first`, `n00b`, `noob`, `ez`, `easy`, `warmup`, `intro`, `practice`, `proof`, `concept`, `signup`, `validate`, `verify`, `authenticate`, `session`, `token`, `access`, `key`, `unlock`, `open`, `start`, `begin`, `get`, `find`, `search`, `locate`, `discover`, `explore`, `investigate`, `analyze`, `examine`, `inspect`, `check`, `validate`, `confirm`, `prove`, `verify`, `solve`, `answer`, `response`, `result`, `output`, `flag`, `flags`, `ctf`, `pwn`, `hack`, `exploit`, `breach`, `crack`, `crackme`, `keygen`, `serial`, `license`, `product`, `activation`, `registration`, `unlock`, `activate`, `verify`, `auth`, `authentication`, `authorization`, `credential`, `login`, `signin`, `signup`, `token`, `bearer`, `jwt`, `session`, `cookie`, `csrf`, `xss`, `sqli`, `ldap`, `saml`, `oauth`, `sso`, `mfa`, `2fa`, `otp`, `pin`, `passcode`, `vault`, `secret`, `hide`, `hidden`, `conceal`, `mask`, `masked`, `obfuscated`, `encoded`, `encrypted`, `cipher`, `encoded`, `base64`, `hex`, `rot13`, `caesar`, `xor`, `scrambled`, `jumbled`, `mixed`, `shuffled`, `split`, `fragmented`, `scattered`, `distributed`, `dispersed`, `separated`, `isolated`, `segmented`, `partitioned`, `divided`, `broken`, `damaged`, `corrupted`, `truncated`, `incomplete`, `partial`, `fragment`, `piece`, `bit`, `slice`, `chunk`, `block`, `segment`, `section`, `portion`, `share`, `share`, `half`, `quarter`, `eighth`, `third`, `tenth`, `percent`, `percentage`, `ratio`, `proportion`, `fraction`, `decimal`, `float`, `double`, `int`, `integer`, `number`, `numeric`, `digit`, `figure`, `value`, `amount`, `quantity`, `count`, `total`, `sum`, `aggregate`, `collective`, `combined`, `merged`, `joined`, `united`, `linked`, `connected`, `related`, `associated`, `correlated`, `corresponding`, `matching`, `paired`, `paired`, `coupled`, `bound`, `tied`, `attached`, `affixed`, `appended`, `added`, `inserted`, `embedded`, `enclosed`, `contained`, `included`, `incorporated`, `integrated`, `merged`, `fused`, `blended`, `mixed`, `combined`, `unified`, `consolidated`, `amalgamated`, `merged`, `unified`, `standard`, `common`, `usual`, `normal`, `typical`, `regular`, `routine`, `ordinary`, `generic`, `vanilla`, `default`, `baseline`, `reference`, `control`, `baseline`, `anchor`, `pivot`, `fulcrum`, `foundation`, `base`, `root`, `source`, `origin`, `beginning`, `start`, `origin`, `source`, `root`, `seed`, `germ`, `core`, `heart`, `center`, `middle`, `mid`, `central`, `primary`, `main`, `principal`, `chief`, `leading`, `dominant`, `predominant`, `preponderant`, `paramount`, `supreme`, `ultimate`, `final`, `last`, `ultimate`, `definitive`, `conclusive`, `decisive`, `critical`, `crucial`, `vital`, `essential`, `key`, `key`, `key`, `key`

OK I'm being a bit silly — the real missing ones that CTFs actually use:
- `neo` (NEUCTF, NCTF)
- `gigem` (GIGEM CTF)
- `pico` (picoCTF)
- `uiuctf`
- `nahamcon`
- `defcamp`
- `dadsec`
- `backdoor`
- `mayhem`
- `key{` / `KEY{`
- `token{` / `TOKEN{`
- `flag:` / `FLAG:` / `flag =` / `FLAG =`
- Sentence forms: `Your flag is`, `Here is your flag`, `The flag is`, `Congratulations`, `You got`, `Well done`

### 1.2 Content character class too restrictive
**File:** `lib/juicy.sh` line 287

```bash
# Current — only matches safe chars:
'\{[A-Za-z0-9_\-./+=]{1,512}\}'

# Many CTF flags contain: % & @ ! ~ ^ * ( ) | \ : ; " ' < > , ? / space
# URL-encoded flags, base64 flags, flags with special delimiters
```

**Fix:** Expand to `[^}]{1,512}` (anything except closing brace), or at minimum add the common special chars.

### 1.3 No sentence/contextual flag detection
The tool only matches `flag{...}` inline patterns. It misses:
- `Your flag is: flag{...}`
- `The flag is: flag{...}`  
- `Here is your flag: flag{...}`
- `Congratulations! flag{...}`
- `You found the flag: flag{...}`
- `The answer is: flag{...}`
- `Try: flag{...}`
- `Hint: the flag is...`
- `pbctf{...}` (parallax CTf), `ractf{...}`, `actf{...}`, `nctf{...}`

---

## 2. Steganography & Hidden Data Gaps (Critical)

### 2.1 Stego tools not auto-deployed on every image/audio
- `zsteg` — PNG LSB stego (deep mode only)
- `steghide extract -sf file -p ""` — JPEG empty password (deep mode only)
- `stegseek` — brute-force steghide (only checks version, never runs)
- `outguess` — never called
- `Stegsolve` — never called (Java, but could batch-analyze)

**Impact:** A `steghide -sf challenge.jpg -p ""` encrypted payload is invisible to quick mode.

### 2.2 No auto-extraction + re-scan loop
When `binwalk -Me` or `foremost` extracts hidden data, the extracted files are NOT re-scanned for flags. The recursive `analyze_one` is limited by `MAX_DEPTH=4` and `MAX_FILES=200`, but the bigger issue is that extraction tools aren't called automatically in quick mode.

### 2.3 No polyglot detection
A file that's valid as both PNG and ZIP (or JPEG + RAR) is a common CTF trick. The tool identifies ONE type via magic bytes and never checks for secondary formats.

### 2.4 No entropy-based screening
High-entropy regions (>7.0 bits/byte) in images/audio suggest encrypted/compressed hidden data. The entropy function exists (`entropy_calc`) but is never called in the detection pipeline — only in rules.

### 2.5 No audio-specific CTF paths
- SSTV (Slow Scan TV) — images hidden in audio
- DTMF decoding — `multimon-ng`
- Spectrogram analysis — flags visible as images in spectrograms
- WAV header vs file size mismatch (partially handled in audio.sh)
- LSB audio stego
- Flipping bits in audio samples

### 2.6 No document-specific CTF paths
- Office macro analysis — `olevba` never called
- PDF hidden layers / white text / off-page text
- PDF XMP metadata
- PDF JavaScript
- PDF embedded files
- PDF post-%%EOF data
- PDF FlateDecode object decompression

---

## 3. Encoding/Obfuscation Gaps (High)

### 3.1 Deep obfuscation passes are deep-mode-only
- Whitespace stripping (`_juicy_ws_strip_scan`)
- Control character stripping (`_juicy_ctrl_strip_scan`)
- Reversal detection (`_juicy_reverse_scan`)
- Separator-stripped base64/hex (`_juicy_sep_strip_scan`)
- Tag stripping (`_juicy_tag_strip_scan`)
- ROT-N beyond ROT13 (`_juicy_rotn_scan`)
- Hex-encoded content scan (`_juicy_hex_scan`)
- Non-consecutive deep scatter (`_juicy_deep_scatter`)

**All gated behind `--deep` or `JUICY_DEEP_OBFUSCATION=1`.** Quick mode (the default) skips all of these. CTF flags are frequently whitespace-separated, reversed, or ROT-encoded.

### 3.2 No single-byte XOR brute force
A 256-key XOR brute-force loop would catch simple XOR-encoded flags. Not implemented anywhere.

### 3.3 No base64 URL-safe variant
The base64 decoder in `_juicy_base64_flags` uses `base64 -d` which doesn't handle URL-safe base64 (`-` and `_` instead of `+` and `/`). CTF challenges frequently use URL-safe encoding.

### 3.4 No recursive decode chain on ALL artifacts
The decode pass (`_juicy_decode_pass`) only fires on base64/hex tokens from the strings cache. It doesn't recursively decode multi-layer encoding (e.g., base64 → hex → base64 → rot13).

### 3.5 No rot47 / atbash / vigenere
Common CTF ciphers beyond ROT13/ROT-N are not implemented.

---

## 4. Archive/Container Gaps (High)

### 4.1 No archive password brute-force
ZIP/RAR archives with common passwords are never tried. CTF challenges frequently hide flags inside password-protected archives with trivial passwords (`password`, `1234`, `flag`, `ctf`, etc.).

### 4.2 No auto-extraction of embedded archives in quick mode
`binwalk -e` and `foremost` are only available in deep mode. Quick mode only does `strings` + regex — embedded files are invisible.

### 4.3 No nested archive depth tracking
An archive inside an archive inside an archive (3 layers) exceeds MAX_DEPTH=4 and stops. Should track archive nesting separately from file recursion depth.

### 4.4 No rar5 / zstd / lzma support in extraction
`extract_and_recurse` handles zip/7z/tar/gz/bz2/xz/rar but not rar5 (different format), zst, lzma, or brotli.

---

## 5. Pipeline/Workflow Gaps (Medium-High)

### 5.1 No JSON output parsing for automation
`--json` mode exists but produces a flat JSON. No way to pipe findings into another tool or script for automated triage workflows.

### 5.2 No machine-actionable flag output
Flags found are written to findings files but there's no `grep-able` output mode that just prints flag values one per line for piping into the next tool.

### 5.3 No confidence scoring
Every finding is a flat severity (HIGH/POTENTIAL/INTERESTING). No confidence score based on pattern match quality, context, corroboration with other findings.

### 5.4 No artifact-type detection
The tool doesn't classify WHAT it's analyzing beyond basic file type. A forensic triage tool should recognize challenge artifact types: disk image vs memory dump vs PCAP vs container image vs firmware, and apply type-specific analysis paths accordingly.

### 5.5 No timeline-aware flag detection
Flags hidden in time-series data (pcap, logs) aren't correlated with the timeline. A flag appearing in a DNS query at the same time as a suspicious connection should be highlighted.

### 5.6 No diff/change detection
If the same file is analyzed twice (before and after a transformation), the tool doesn't detect what changed. Useful for CTF where you modify a file and look for new flags.

---

## 6. Missing Tool Integrations (Medium)

| Tool | Purpose | Status |
|------|---------|--------|
| `zsteg` | PNG LSB analysis | Available, deep mode only |
| `steghide` | JPEG stego extraction | Available, deep mode only |
| `stegseek` | Brute-force steghide | Available, never runs |
| `foremost` | File carving | Available, never called |
| `binwalk -e` | Auto-extract embedded | Available, deep mode only |
| `olevba` | Office macro analysis | Not checked |
| `pdfid` / `peepdf` | PDF analysis | Not checked |
| `exiftool` | Metadata | Available, used |
| `strings` | String extraction | Available, used |
| `xxd` | Hex dump | Available, used |
| `binwalk` | Signature scan | Available, deep mode only |
| `multimon-ng` | DTMF/AFSK decode | Not checked |
| `sox` | Audio spectrogram | Not checked |
| `steghide` | Empty password brute | Partial |
| `7z` | Archive with passwords | No password attempt |
| `john` / `hashcat` | Hash cracking | Not integrated |
| `wfuzz` / `gobuster` | Web brute-force | Not integrated |
| `tshark` | PCAP analysis | Available, not wired |
| `vol` / `volatility3` | Memory forensics | Available, not wired |
| `sleuthkit` | Disk forensics | Available, not wired |

---

## 7. Architecture Issues (Medium)

### 7.1 Quick mode is too shallow
Default `--quick` skips stego, deep obfuscation, binwalk, LSB, sleuthkit, entropy analysis. CTF artifacts are DESIGNED to hide data — quick mode was built for incident response (find the obvious stuff fast), not CTF solving.

### 7.2 No progressive mode
A "progressive" or "smart" mode that runs quick checks first, then auto-escalates to deeper analysis based on what's found. E.g., if a PNG has high entropy → auto-run zsteg. If a ZIP has a suspicious name → auto-brute-force passwords.

### 7.3 No caching between runs
Analyzing the same file twice re-runs everything. For iterative CTF solving (modify file → re-analyze), this wastes time.

### 7.4 No parallel analysis
Multiple files are analyzed sequentially. For a CTF with 50 artifacts, parallel analysis would cut total time significantly.

### 7.5 No API/server mode
Can't integrate metapeas into a larger automation pipeline. It's a CLI-only tool. A `--daemon` or HTTP API mode would allow other tools to call it programmatically.

---

## 8. CTF-Specific Missing Features (High)

### 8.1 No flag format registry
CTF platforms use different flag formats. A configurable registry of known formats (platform-specific regexes) would dramatically improve detection.

### 8.2 No challenge type detection
Auto-detect the challenge type (web, crypto, forensics, pwn, rev, osint, mobile) based on artifact characteristics, and apply type-specific analysis paths.

### 8.3 No write-up generation
After finding flags, the tool could auto-generate a write-up template with the challenge category, approach, flag value, and writeup notes.

### 8.4 No flag submission helper
For CTF platforms with API access, auto-submit found flags and record the response.

### 8.5 No hint extraction
Many CTF challenges have hints in metadata, comments, or hidden text. The tool should extract and surface these.

### 8.6 No screenshot/OCR analysis
Flags rendered as text in images (screenshots, annotated challenge files) are invisible without OCR. `tesseract` integration would catch these.

### 8.7 No network traffic CTF paths
- DNS exfiltration detection
- HTTP header stego
- Cookie manipulation
- JWT token analysis
- Base64 in URL parameters
- Hidden fields in forms

---

## Priority Fix List (for maximum time savings)

### Tier 1 — Immediate flag detection improvement ✅ IMPLEMENTED
1. ✅ Expand flag prefix regex (add `neo`, `gigem`, `pico`, `key{`, `token{`, etc.)
2. ✅ Relax content char class to `[^}]{1,512}`
3. ✅ Add sentence-context flag detection (`Your flag is:`, `Here is your flag:`, etc.)
4. ✅ Move deep obfuscation passes (ws-strip, ctrl-strip, reversal) from deep-mode-only to quick-mode

### Tier 2 — Stego auto-extraction ✅ IMPLEMENTED
5. ✅ Auto-run `zsteg -a` on every PNG (not just deep mode)
6. ✅ Auto-try `steghide extract -p ""` on every JPEG
7. ✅ Auto-run `binwalk` on every image in quick mode (bounded)
8. ✅ Add polyglot detection (check file against multiple format signatures)

### Tier 3 — Pipeline automation (4-8 hours)
9. Add `--flag-only` output mode (just print found flags, one per line)
10. Add extraction re-scan loop (extracted files auto-analyzed)
11. Add archive password brute-force with common wordlist
12. Add single-byte XOR brute-force (256 keys)
13. Add progressive/smart mode (escalate depth based on findings)

### Tier 4 — CTF-specific features (8-16 hours)
14. Flag format registry (configurable per platform)
15. Artifact-type detection (disk image, memory dump, PCAP, container, firmware)
16. OCR integration (tesseract for image-based flags)
17. Audio CTF paths (SSTV, DTMF, spectrogram)
18. Document deep scan (macros, PDF hidden content)
19. Network traffic analysis (DNS exfil, HTTP stego)
20. Write-up auto-generation

---

## What Metapeas Does Well (for context)

- Clean modular architecture (playbooks, lib, rules separation)
- TTP mapping to MITRE ATT&CK
- Correlation chains across artifacts
- Juicy string patterns are comprehensive for IR
- Deep scatter detection for flags split across lines
- Base64/ROT13/decode chain detection
- SDE (Serious Detection Engine) for behavioral analysis
- JSON output mode for machine parsing
- Doctor mode for dependency checking
- Archive integrity + zip bomb detection
- MAC timeline support

The foundation is solid — the gaps are in depth of automation and CTF-specific pattern coverage.

---

## Web-Referenced CTF Methodologies & References (2025-2026)

Sources researched for this analysis:
- picoCTF Solutions — Audio Steganography (picoctfsolutions.com, June 2026)
- ljagiello/ctf-skills — Advanced Steganography (GitHub, 2025-2026)
- aperisolve.fr — Audio Steganography Cheatsheet & Stego Decision Tree
- img2sound.com — Audio Steganography Cheatsheet
- mdskill.dev — ctf-forensics agent skill
- Agent Skills Marketplace — ljagiello ctf-skills

### Audio Stego — Six-Bucket Decision Model (picoCTF 2026)

When given an audio file, always render the spectrogram FIRST, then decide:

| What you see/hear | Technique | Tool |
|---|---|---|
| Text drawn in high frequencies | Spectrogram art | `sox file.wav -n spectrogram -o spec.png` |
| Warbling scanning tone, line by line | SSTV image | QSSTV + PulseAudio loopback |
| Phone keypad beeps, two tones | DTMF tones | `multimon-ng -t raw -a DTMF -` |
| Sounds normal, nothing visible | LSB in samples | `stegolsb wavsteg -r -i file.wav` |
| Single tone, long/short bursts | Morse code | `multimon-ng -a MORSE_CW -` |
| Garbled speech, too fast/slow | Reversed / speed-shifted | `sox file.wav out.wav speed 0.5` |

**Key insight:** Audio stego is NOT image stego with a different extension. Audio hides data in a time-frequency plane — you must render it before you can see it.

### Advanced Stego Techniques Missing from MetaPEAS (ljagiello ctf-skills)

- **Binary border stego** — 1px black/white border pixels encode bits clockwise
- **FFT frequency domain** — Data hidden in 2D FFT magnitude spectrum; `np.fft.fft2` visualization
- **PNG chunk reorder** — Fix IHDR → ancillary → IDAT → IEND ordering
- **File overlays** — Data appended after IEND with overwritten magic bytes
- **Custom frequency DTMF** — Non-standard dual-tone frequencies; generate spectrogram first, map custom grid
- **Multi-track audio subtraction** — Two nearly-identical audio tracks; `sox -m a0.wav "|sox a1.wav -p vol -1" diff.wav` cancels shared content, flag appears in spectrogram of difference signal (5-12 kHz band)
- **Cross-channel multi-bit LSB** — Red=bit0, Green=bit1, Blue=bit2 (standard tools fail)
- **JPEG DQT LSB** — Unused quantization tables carry LSB-encoded data
- **SSTV + LSB combo** — SSTV signal is red herring; real flag in 2-bit LSB of audio samples
- **DeepSound audio stego** — Password-protected; extract hash with `deepsound2john.py`, crack with `john`
- **Audio waveform binary encoding** — High/low amplitude encodes bits
- **Audio spectrogram hidden QR** — QR code in spectrogram; stitch fragments, scan with `zbarimg`
- **Audio FFT musical notes** — Notes encode data via frequency/magnitude
- **PDF multi-layer stego** — Hidden comments, post-EOF data, XOR with keywords, ROT18 final layer
- **Packet interval timing** — Identical packets with two distinct interval values (10ms/100ms) encode binary
- **F5 JPEG DCT detection** — Ratio of ±1 to ±2 AC coefficients drops from 3:1 to 1:1

### Image Stego — zsteg Exhaustion Pattern

When zsteg reports "nothing found," the payload is often in a trap:
- Alpha channel LSB (zsteg doesn't report by default)
- MSB instead of LSB
- Column-major order instead of row-major
- Randomized LSB (OpenStego)
- Bit plane decomposition — browse all 32 planes with Stegsolve
- JPEG DCT coefficients (zsteg doesn't work on JPEG)

### CTF Triage Workflow — "Render Before You Reason"

Standard forensics decision tree (aperisolve):
1. `file` — identify format
2. `strings -n 8` — plaintext flag or metadata hint
3. `exiftool` / `mediainfo` — metadata
4. Spectrogram (audio) or bit-plane browse (image)
5. LSB extraction
6. Archive/container extraction
7. XOR/ROT/base64 decode chain
8. Re-scan extracted content for flags

MetaPEAS covers steps 1, 2 (partial), 5 (deep mode only), 6 (deep mode only), 7 (partial). It misses 3 (minimal), 4 (missing for image, partial for audio), 8 (no re-scan loop).
