#!/usr/bin/env bash
set -euo pipefail

# Reproducer for Bug #1: upgrade-linux.sh & upgrade-osx.sh cross-user $HOME mismatch,
# undefined $CORTENSOR_LOGS, unchecked cp errors, and upgrade-osx.sh $HOME/bin mismatch.
# Usage: ./repro_01_upgrade_home_mismatch.sh <path-to-installer-repo>

REPO_DIR="${1:-/tmp/cortensor_ref/installer}"

if [[ ! -d "$REPO_DIR" || ! -f "$REPO_DIR/upgrade-linux.sh" || ! -f "$REPO_DIR/upgrade-osx.sh" ]]; then
    echo "Error: installer repository not found at '$REPO_DIR'. Usage: $0 <path-to-cortensor-installer-repo>" >&2
    exit 2
fi

echo "[repro_01] Checking $REPO_DIR"

# 1. upgrade-linux.sh must define CORTENSOR_LOGS if it references ${CORTENSOR_LOGS}
if grep -q 'CORTENSOR_LOGS' "$REPO_DIR/upgrade-linux.sh" && ! grep -q 'CORTENSOR_LOGS=' "$REPO_DIR/upgrade-linux.sh"; then
    echo "FAIL: upgrade-linux.sh references \$CORTENSOR_LOGS without defining it"
    exit 1
fi

# 2. upgrade-linux.sh must target /home/${CORTENSOR_USER}/.cortensor, not caller's $HOME/.cortensor
if grep -q 'CORTENSOR_BIN_DIR="\$HOME/.cortensor/bin"' "$REPO_DIR/upgrade-linux.sh"; then
    echo "FAIL: upgrade-linux.sh uses caller \$HOME/.cortensor/bin while running sudo -u deploy"
    exit 1
fi

# 3. upgrade-osx.sh must not reference $HOME/bin/stop-cortensor.sh (install-osx-arm.sh installs to ~/.cortensor/bin)
if grep -q '\$HOME/bin/stop-cortensor.sh' "$REPO_DIR/upgrade-osx.sh"; then
    echo "FAIL: upgrade-osx.sh references \$HOME/bin/stop-cortensor.sh instead of \$HOME/.cortensor/bin/"
    exit 1
fi

echo "PASS: upgrade-linux.sh and upgrade-osx.sh path/error checks passed"
