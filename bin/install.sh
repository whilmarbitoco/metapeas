#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
prefix="${1:-/usr/local}"

echo "Installing MetaPEAS to $prefix..."

# Create directories
install -d "$prefix/bin"
install -d "$prefix/share/metapeas/lib"
install -d "$prefix/share/metapeas/playbooks"
install -d "$prefix/share/metapeas/rules"

# Install main script
install -m 0755 "$ROOT/metapeas" "$prefix/bin/metapeas"

# Install libraries
install -m 0644 "$ROOT/lib/"*.sh "$prefix/share/metapeas/lib/"

# Install banner
install -m 0644 "$ROOT/banner.sh" "$prefix/share/metapeas/banner.sh"

# Install playbooks
install -m 0644 "$ROOT/playbooks/"*.sh "$prefix/share/metapeas/playbooks/"

# Install rules
install -m 0644 "$ROOT/rules/"* "$prefix/share/metapeas/rules/" 2>/dev/null || true

# Fix ROOT path in installed launcher
python3 - "$prefix/bin/metapeas" "$prefix/share/metapeas" <<'PY'
import sys
path = sys.argv[1]
share = sys.argv[2]
content = open(path).read()
old_root = 'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"'
new_root = f'ROOT="{share}"'
content = content.replace(old_root, new_root)
open(path, 'w').write(content)
PY

echo "Installed MetaPEAS $prefix/bin/metapeas"
echo "Installed resources to $prefix/share/metapeas/"
echo ""
echo "Verify installation:"
echo "  $prefix/bin/metapeas --version"
echo "  $prefix/bin/metapeas --help"
