#!/usr/bin/env bash
# MetaPEAS — Volatility 3 Installer
# Installs Volatility 3 with the `full` extra (pipx preferred, pip fallback)
# and verifies that a working vol/volatility3/volatility binary exists.
# Never requires root.
set -uo pipefail

CANDIDATES=(vol volatility3 volatility)
VOL_FOUND_NAME=""
VOL_FOUND_VERSION=""

have() { command -v "$1" >/dev/null 2>&1; }

# Make sure user-local installs are reachable in this shell.
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) PATH="$HOME/.local/bin:$PATH"; export PATH ;;
esac

run_with_timeout() {
  if have timeout; then
    timeout 10 "$@"
  else
    "$@"
  fi
}

probe_candidate() {
  local name="$1" bin out
  have "$name" || return 1
  bin="$(command -v "$name")" || return 1

  if out="$(run_with_timeout "$bin" --version 2>&1)" && [[ -n "$out" ]]; then
    VOL_FOUND_NAME="$name"
    VOL_FOUND_VERSION="$(printf '%s\n' "$out" | head -1)"
    return 0
  fi
  if out="$(run_with_timeout "$bin" -h 2>&1)" && [[ -n "$out" ]]; then
    VOL_FOUND_NAME="$name"
    VOL_FOUND_VERSION="$(printf '%s\n' "$out" | head -1)"
    return 0
  fi
  return 1
}

validate_volatility() {
  local name
  VOL_FOUND_NAME=""
  VOL_FOUND_VERSION=""
  for name in "${CANDIDATES[@]}"; do
    if probe_candidate "$name"; then
      return 0
    fi
  done
  return 1
}

echo "=== Volatility 3 ==="

if validate_volatility; then
  echo "volatility3 already available: ${VOL_FOUND_NAME} (${VOL_FOUND_VERSION})"
  exit 0
fi

installed=0

if ! have pipx; then
  echo "pipx not found; attempting to install pipx"
  if have pip3; then
    pip3 install --user --quiet pipx >/dev/null 2>&1 || true
  elif have python3 && python3 -m pip --version >/dev/null 2>&1; then
    python3 -m pip install --user --quiet pipx >/dev/null 2>&1 || true
  fi
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$HOME/.local/bin:$PATH"; export PATH ;;
  esac
fi

if have pipx; then
  echo "Installing volatility3[full] via pipx"
  if pipx install 'volatility3[full]' >/dev/null 2>&1; then
    echo "volatility3[full] installed via pipx"
    installed=1
  else
    echo "pipx install volatility3[full] FAILED; trying pip fallback"
  fi
else
  echo "pipx unavailable; trying pip fallback"
fi

if (( ! installed )); then
  echo "Installing volatility3[full] via pip"
  pip_ok=0
  if have python3 && python3 -m pip --version >/dev/null 2>&1; then
    if python3 -m pip install --user --quiet 'volatility3[full]'; then
      pip_ok=1
    fi
  elif have pip3; then
    if pip3 install --user --quiet 'volatility3[full]'; then
      pip_ok=1
    fi
  fi
  if (( pip_ok )); then
    echo "volatility3[full] installed via pip"
  else
    echo "pip install volatility3[full] FAILED"
  fi
fi

# Refresh PATH again in case pip/pipx placed binaries in ~/.local/bin.
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) PATH="$HOME/.local/bin:$PATH"; export PATH ;;
esac

if validate_volatility; then
  echo "volatility3 installed: ${VOL_FOUND_NAME} (${VOL_FOUND_VERSION})"
  exit 0
fi

echo "FAILED: no working Volatility 3 binary (vol/volatility3/volatility) found after install"
exit 1
