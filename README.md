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
| `--config PATH` | Load configuration from PATH instead of auto-discovery |
| `--print-config` | Print the effective configuration and exit |

## Configuration (metapeas.conf)

MetaPEAS reads an optional INI-like `metapeas.conf`. The file is parsed as
data only — it is never sourced or executed. Lines starting with `#` and blank
lines are ignored; values keep inline `#` characters. Keys are namespaced by
section; unknown sections/keys are ignored.

### Discovery order

The first match wins:

1. `--config PATH`
2. `$METAPEAS_CONFIG`
3. `./metapeas.conf` in the current working directory
4. `<install-root>/metapeas.conf`

A missing file named by `--config` or `$METAPEAS_CONFIG` is an error; if no
file is found, built-in defaults are used silently.

### Precedence

Built-in defaults < config file < CLI flags. Any CLI flag overrides the
corresponding config value.

Inspect the effective values (including CLI overrides) with:

```bash
metapeas --print-config
metapeas --print-config --config /path/to/metapeas.conf
```

### Keys and defaults

`[flags]`

| Key | Description | Default |
|-----|-------------|---------|
| `prefixes` | Comma-separated extra flag prefixes appended to the built-in flag regex (each must match `[A-Za-z0-9_]+`; invalid entries are skipped with a warning) | empty |
| `pattern` | Full PCRE overriding the built-in `[flags]` group regex | empty (built-in) |
| `generic_pattern` | Full PCRE overriding the generic brace-token regex | empty (built-in) |

`[scan]`

| Key | Description | Default |
|-----|-------------|---------|
| `mode` | `quick` or `deep` | `quick` |
| `max_depth` | Recursive analysis depth | `4` |
| `max_size_mb` | Max extracted file size in MB | `100` |
| `max_files` | Max recursively analyzed artifacts | `200` |
| `juice_max_mb` | Max bytes scanned for juicy patterns per artifact | `512` |
| `recurse` | Recursive analysis | `true` |
| `juicy` | Juicy string/flag/credential scan | `true` |
| `sde` | Sensitive-data extraction | `true` |
| `quiet` | Show findings and summary only | `false` |
| `json` | Emit machine-readable JSON report | `false` |
| `no_color` | Disable terminal colors (env `NO_COLOR` wins when set) | `false` |

Booleans accept `true`/`false`, `1`/`0`, and `yes`/`no` (case-insensitive).

### Example

The shipped config adds the `raijin` CTF flag prefix:

```ini
[flags]
prefixes = raijin

[scan]
mode = deep
max_depth = 4
recurse = true
```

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
- **Text / system logs** — syslog, Apache/Nginx, JSON/CSV logs, SSH brute-force, sudo abuse, suspicious curl/wget, service tampering, sensitive file access, status-code anomaly detection, command injection / XSS / SQLi / traversal signatures, known exploit paths, suspicious downloads, and scanner user-agent detection in web access logs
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

**Memory:** Volatility 3 (`vol`, installed with the `full` extra via `bin/install-volatility3.sh`, called automatically by `bin/install-deps.sh`)

**Executables:** `objdump`, `strings`

**Databases:** `strings`/`od` (built-in); `sqlite3` optional for manual export/verification

**Logs / EVTX:** `evtx_dump` (Rust EVTX parser), `jq` (JSON log filtering)

## Philosophy

MetaPEAS uses the pipeline:

```
IDENTIFY → VALIDATE → EXAMINE → ANALYZE → CORRELATE → ASSESS → RECOMMEND → RECURSE → REPORT
```

It uses conservative language such as **potential**, rather than treating every anomaly as proof of malicious activity.

## Python core (metapeas_core)

Analysis logic is migrating from Bash to a stdlib-only Python package
(`metapeas_core/`, Python ≥3.9, no third-party dependencies):

- `decode.py` — recursive decode engine: base64 (incl. long/unpadded
  tokens), hex, UTF-16LE (PowerShell `-enc`), depth ≤3 re-scan; emits
  JSONL hits that the juicy scan turns into findings and correlates
  (e.g. encoded command + key material/C2 → exfil-chain finding).
- `pcapscan.py` — classic-pcap parser used when `tshark` is absent:
  DNS label-exfiltration decode, HTTP credential/flag extraction.

Bash remains the CLI shell and delegates when `python3` is present;
without it, the original Bash passes still run. `bin/install.sh` copies
the package next to `lib/`; `metapeas_core_dir()` resolves both layouts.
Packaging: `pyproject.toml` (project `metapeas-core`) or the included
`Dockerfile` (`docker build -t metapeas .`).

## Testing

```bash
# Run all tests
./tests/smoke.sh

# Run library unit tests
./tests/lib/test_common.sh
./tests/lib/test_findings.sh
./tests/lib/test_detect.sh
./tests/lib/test_recurse.sh
./tests/lib/test_config.sh
./tests/lib/test_routing.sh
./tests/lib/test_decode_engine.sh
./tests/lib/test_correlate_chain.sh
./tests/lib/test_budgets.sh
./tests/lib/test_pcap_python.sh
./tests/test_logs.sh
```

Fixtures (PCAP, disk images, video, DOCX, SQLite) are generated automatically in a temp directory. `python3`, `ffmpeg`, and `file` are required by the test fixtures.

## Safety and evidence handling

MetaPEAS is a triage tool. It should be run against forensic copies whenever possible. It does not modify evidence intentionally, but extraction is performed into a separate output directory. For legal/forensic work, preserve original evidence and document hashes, acquisition details and any deviations from procedure.
