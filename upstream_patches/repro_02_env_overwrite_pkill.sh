#!/usr/bin/env bash
set -euo pipefail

# Reproducer for Bug #2: install-linux.sh & install-osx-arm.sh unconditionally overwrite .env,
# install-linux.sh uses unquoted cd $DIR, and upgrade-*.sh use unsafe pkill -f.
# Usage: ./repro_02_env_overwrite_pkill.sh <path-to-installer-repo>

REPO_DIR="${1:-/tmp/cortensor_ref/installer}"

if [[ ! -d "$REPO_DIR" || ! -f "$REPO_DIR/install-linux.sh" || ! -f "$REPO_DIR/install-osx-arm.sh" ]]; then
    echo "Error: installer repository not found at '$REPO_DIR'. Usage: $0 <path-to-cortensor-installer-repo>" >&2
    exit 2
fi

echo "[repro_02] Checking $REPO_DIR"

# 1. install-linux.sh must not unconditionally overwrite existing .env
if ! grep -q '\[ ! -f "\${CORTENSOR_HOME}/.env" \]' "$REPO_DIR/install-linux.sh"; then
    echo "FAIL: install-linux.sh unconditionally overwrites existing .env"
    exit 1
fi

# 2. install-osx-arm.sh must not unconditionally overwrite existing ~/.cortensor/.env
if ! grep -q '\[ ! -f ~/.cortensor/.env \]' "$REPO_DIR/install-osx-arm.sh"; then
    echo "FAIL: install-osx-arm.sh unconditionally overwrites existing ~/.cortensor/.env"
    exit 1
fi

# 3. upgrade-linux.sh & upgrade-osx.sh must not use pkill -f (matches parent paths/shells)
if grep -q 'pkill -f cortensord' "$REPO_DIR/upgrade-linux.sh" || grep -q 'pkill -f cortensord' "$REPO_DIR/upgrade-osx.sh"; then
    echo "FAIL: upgrade scripts use pkill -f instead of exact process match pkill -x"
    exit 1
fi

# 4. install-linux.sh must quote "$DIR"
if grep -q '^cd \$DIR$' "$REPO_DIR/install-linux.sh"; then
    echo "FAIL: install-linux.sh uses unquoted cd \$DIR"
    exit 1
fi

echo "PASS: installer .env preservation, quoted \$DIR, and safe pkill checks passed"
