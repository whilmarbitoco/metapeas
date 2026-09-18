# MetaPEAS

MetaPEAS is a methodology-driven digital forensics and incident-response triage CLI. It identifies common evidence types, performs a standardized first-pass examination, surfaces potentially significant findings, and recommends the next investigative action.

Developed by **Whilmar Bitoco**.

It is deliberately an orchestration tool: established utilities do the low-level parsing while MetaPEAS decides what to examine and how findings should be presented.

## Install

```bash
sudo ./bin/install.sh
```

To install optional analysis tools afterwards:

```bash
./bin/install-deps.sh
```

Or all at once during install (apt/pipx/gem):

```bash
sudo ./bin/install.sh --with-deps
```

Or manually:

```bash
sudo install -m 0755 metapeas /usr/local/bin/metapeas
sudo cp -r lib playbooks rules /usr/local/share/metapeas/
```

The simplest development invocation is:

```bash
./metapeas evidence.dd
```

## Usage

```bash
metapeas <artifact>
metapeas --quick <artifact>
metapeas --deep <artifact>
metapeas --json --output ./report <artifact>
metapeas --no-recurse <artifact>
```

## Options

| Flag | Description |
|------|-------------|
| `--quick` | Quick first-pass checks — **default**; skips expensive analysis (binwalk, stego) |
| `--deep` | Enable all checks including expensive analysis |
| `--json` | Emit machine-readable JSON report |
| `--quiet` | Show findings and summary only |
| `--output DIR` | Store extracted artifacts and report data in DIR |
| `--max-depth N` | Recursive analysis depth (default: 4) |
| `--max-size MB` | Max extracted file size (default: 100) |
| `--max-files N` | Max recursively analyzed artifacts (default: 200) |
| `--no-recurse` | Disable recursive analysis |
|| `--no-color` | Disable terminal colors |

## Health check (--doctor)

MetaPEAS ships an installation self-check mode:

```bash
metapeas --doctor              # quick read-only check (default)
metapeas --doctor --check      # explicit read-only
metapeas --doctor --deps       # dependency check only
metapeas --doctor --modules    # module health only
metapeas --doctor --full       # everything
metapeas --doctor --yes        # skip confirmations
metapeas --doctor --update     # check for updates
metapeas --doctor --repair     # detect and offer to fix problems
metapeas --doctor --install-prefix /usr/local
```

`--doctor --check` is completely read-only; it never modifies the system. Every
repair or install action asks for confirmation first (unless `--yes` is used).

Exit codes: 0 all clear · 2 missing/broken hard dependency · 3 optional warnings ·
4 installation integrity problem · 5 update available.

### What it checks

- Current MetaPEAS version and whether an update is available (git tags, best-effort)
- Required tools: installed, missing, or broken
- Optional tools grouped by category, with the modules they enable
- All MetaPEAS modules: playbook presence and optional-tool coverage
- Installation integrity: executable, lib/playbooks/rules directories, permissions
- System requirements: OS, architecture, bash, PATH, disk space, sudo
- Network availability only when needed for update checks

## Supported playbooks

- **Disk images / filesystems** — partition analysis, GPT integrity validation, overlapping/hidden partition detection, filesystem metadata extraction, bodyfile generation, MAC timeline + timestomping detection, deleted data recovery (TSK + signature carving via foremost), slack space examination, encryption container detection (BitLocker, LUKS, VeraCrypt, TrueCrypt), NTFS (MFT, $LogFile, USN, ADS, timestamps, Recycle Bin), disk wiping/ransomware artifact detection, unallocated space carving
- **Windows artifacts** — Prefetch, Amcache, Shimcache, Event Logs (EVTX), Registry (Run keys, services), LNK, Jump Lists, Browser history, SRUM
- **Linux filesystem** — auth logs, cron, systemd, SSH, shell history, persistence mechanisms
- **Text / system logs** — syslog, Apache/Nginx, JSON/CSV logs, SSH brute-force, sudo abuse, suspicious curl/wget, service tampering, sensitive file access
- **PCAP / PCAPNG** — protocol hierarchy, DNS tunneling detection, HTTP analysis, TLS beaconing, SMB lateral movement, credential extraction
- **Images and steganography** — metadata, structure validation, appended data, PNG chunks, LSB analysis, steghide/stegseek
- **Audio** — container analysis, embedded data, signal patterns, format-specific checks
- **Video** — stream enumeration, subtitle extraction, attachment detection, frame analysis
- **Archives** — integrity verification, zip bomb detection, path traversal, encryption detection, recursive extraction
- **Documents** — PDF JavaScript/auto-open, Office VBA/OLE/DDE, external relationships, metadata
- **Memory dumps** — Volatility 3 integration (processes, network, malfind, DLLs, registry, cmdscan)
- **Executables** — PE/ELF analysis, section entropy, import analysis, packing detection, signature verification
- **Databases** — SQLite header/integrity validation, schema enumeration, sensitive credential table discovery, WAL state

## Recommended dependencies

**Core:** `file`, `sha256sum`, `find`, `awk`, `grep`, `sed`, `stat`, `xxd`, `dd`

**Disk:** `mmls`, `fsstat`, `fls`, `fdisk`, `sgdisk`, `tsk_recover`, `istat`, `icat`, `blkls`, `blkcat`, `dstat`, `foremost`, `ewfmount`, `img_stat`

**Network:** `tshark`, `capinfos`

**Images:** `exiftool`, `binwalk`, `pngcheck`, `zsteg`, `steghide`, `stegseek`, `foremost`

**Audio/video:** `ffprobe`, `ffmpeg`

**Archives:** `unzip`, `7z`, `tar`, `unrar`

**Documents:** `pdfinfo`, `pdftotext`, `oletools` (`oleid`)

**Memory:** Volatility 3 (`vol`)

**Executables:** `objdump`, `strings`

**Databases:** `strings`/`od` (built-in); `sqlite3` optional for manual export/verification

**Logs / EVTX:** `evtx_dump` (Rust EVTX parser), `jq` (JSON log filtering)

## Philosophy

MetaPEAS uses the pipeline:

```
IDENTIFY → VALIDATE → EXAMINE → ANALYZE → CORRELATE → ASSESS → RECOMMEND → RECURSE → REPORT
```

It uses conservative language such as **potential**, rather than treating every anomaly as proof of malicious activity.

## Testing

```bash
# Run all tests
./tests/smoke.sh

# Run library unit tests
./tests/lib/test_common.sh
./tests/lib/test_findings.sh
./tests/lib/test_detect.sh
./tests/lib/test_recurse.sh
```

Fixtures (PCAP, disk images, video, DOCX, SQLite) are generated automatically in a temp directory. `python3`, `ffmpeg`, and `file` are required by the test fixtures.

## Safety and evidence handling

MetaPEAS is a triage tool. It should be run against forensic copies whenever possible. It does not modify evidence intentionally, but extraction is performed into a separate output directory. For legal/forensic work, preserve original evidence and document hashes, acquisition details and any deviations from procedure.
