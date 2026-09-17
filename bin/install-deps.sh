#!/usr/bin/env bash
# MetaPEAS — Dependency Installer
# Attempts to install every tool used by the playbooks. Runs apt, pipx, and
# gem installs; never aborts on a single failing package. Print a final list
# of anything still missing.
set -uo pipefail

APT_PKGS=(
  tshark wireshark-common sleuthkit foremost testdisk photorec
  p7zip-full unrar-free ffmpeg mediainfo poppler-utils
  exiftool binwalk steghide
  ntfs-3g e2fsprogs gdisk qemu-utils testdisk
  file unzip tar util-linux xz-utils bzip2 gzip
  jq libxml2-utils gcc make python3-pip pipx ruby ruby-dev
  libewf-tools
)

have() { command -v "$1" >/dev/null 2>&1; }

APT_CMD=(apt-get)
if (( EUID != 0 )); then
  if ! have sudo; then
    echo "error: need root (or sudo) to install dependencies"
    exit 2
  fi
  APT_CMD=(sudo -E env DEBIAN_FRONTEND=noninteractive apt-get)
else
  APT_CMD=(env DEBIAN_FRONTEND=noninteractive apt-get)
fi

echo "=== Installing apt packages ==="
echo "wireshark-common wireshark-common/install-setuid boolean false" | "${APT_CMD[@]}" debconf-set-selections 2>/dev/null || true
"${APT_CMD[@]}" update -qq 2>/dev/null || true
if "${APT_CMD[@]}" install -y -qq "${APT_PKGS[@]}" 2>/dev/null; then
  echo "apt install succeeded"
else
  echo "apt bulk install failed; retrying one-by-one"
  local_failed=()
  for pkg in "${APT_PKGS[@]}"; do
    if ! "${APT_CMD[@]}" install -y -qq "$pkg" 2>/dev/null; then
      local_failed+=("$pkg")
    fi
  done
  if (( ${#local_failed[@]} > 0 )); then
    echo "apt packages that could not be installed: ${local_failed[*]}"
  fi
fi

echo "=== Ensuring pipx ==="
if ! have pipx && have pip3; then
  pip3 install --user --quiet pipx 2>/dev/null || true
fi

echo "=== Installing Python tools via pipx ==="
for spec in "volatility3:vol" "oletools:oleid"; do
  pkg="${spec%%:*}"; bin="${spec##*:}"
  if have "$bin"; then
    echo "$bin already present"
  elif have pipx; then
    pipx install "$pkg" >/dev/null 2>&1 && echo "$bin installed via pipx" || echo "pipx install $pkg FAILED"
  else
    echo "pipx unavailable; cannot install $pkg"
  fi
done

# Volatility plugin deps: pycryptodome (hashdump/lsadump/cachedump) and
# yara-x (yarascan/malfind). Without these, `vol -h` reports plugins that
# could not be loaded and those checks silently produce no output.
if have vol && have pipx; then
  if pipx runpip volatility3 install pycryptodome yara-x >/dev/null 2>&1; then
    echo "volatility3 optional modules (pycryptodome, yara-x) present"
  else
    echo "WARNING: could not install volatility3 optional modules (pycryptodome, yara-x)"
  fi
fi

echo "=== Installing zsteg via gem ==="
if have zsteg; then
  echo "zsteg already present"
elif have gem; then
  gem install --user-install zsteg >/dev/null 2>&1 && echo "zsteg installed via gem" || echo "gem install zsteg FAILED"
else
  echo "ruby/gem unavailable; cannot install zsteg"
fi

echo ""
echo "=== Installing evtx_dump (Rust EVTX parser) ==="
if have evtx_dump; then
  echo "evtx_dump already present"
elif have wget; then
  EVTX_DUMP_URL="https://github.com/omerbenamram/evtx/releases/download/v0.8.2/evtx_dump-v0.8.2-x86_64-unknown-linux-gnu"
  if wget -qO /usr/local/bin/evtx_dump "$EVTX_DUMP_URL" 2>/dev/null && chmod +x /usr/local/bin/evtx_dump; then
    echo "evtx_dump installed"
  else
    echo "evtx_dump install FAILED"
  fi
else
  echo "wget missing; cannot auto-install evtx_dump"
fi
echo ""
echo "=== Still missing (checked against playbook requirements) ==="
MISSING=0
for tool in binwalk exiftool tshark capinfos fls mmls fsstat istat icat tsk_recover \
            sgdisk fdisk oleid unrar 7z pngcheck zsteg steghide stegseek \
            foremost blkls blkcat dstat ewfmount img_stat photorec jq; do
  if ! have "$tool"; then
    printf '  - %s\n' "$tool"
    MISSING=1
  fi
done

# volatility3 ships as `vol` (pipx), `volatility3`, or `volatility` depending
# on distribution. Any one of them satisfies the memory playbook.
if ! have vol && ! have volatility3 && ! have volatility; then
  printf '  - volatility3 (no vol/volatility3/volatility binary found)\n'
  MISSING=1
else
  vol_name="volatility3"
  have vol && vol_name="vol"
  have volatility3 && vol_name="volatility3"
  echo "memory analysis: ${vol_name} present"
fi

if (( MISSING == 0 )); then
  echo "All required tools are present."
fi

echo ""
echo "Note: stegseek may require the Kali-specific repo (apt-get install stegseek)."