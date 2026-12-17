#!/usr/bin/env bash
# Install the open-source MCP reference servers the test environment runs for real.
# Versions are pinned (testenv/servers/package-lock.json and the hash-locked
# testenv/servers/requirements.txt). Everything goes into testenv/.servers/ (git-ignored).
# Needs: node >= 20 with npm, and python >= 3.10 (uses uv when available, else venv + pip).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="${TESTENV_SERVERS_DIR:-$here/.servers}"
mkdir -p "$dest/node"

if command -v npm >/dev/null 2>&1; then
  cp "$here/servers/package.json" "$here/servers/package-lock.json" "$dest/node/"
  (cd "$dest/node" && npm ci --no-audit --no-fund --ignore-scripts --loglevel=error)
else
  echo "npm not found: skipping the Node reference servers" >&2
fi

py="${PYTHON:-python3}"
if command -v uv >/dev/null 2>&1; then
  uv venv -q --allow-existing --python "$py" "$dest/py"
  uv pip install -q --python "$dest/py/bin/python" --require-hashes -r "$here/servers/requirements.txt"
else
  "$py" -m venv "$dest/py"
  "$dest/py/bin/pip" install -q --require-hashes -r "$here/servers/requirements.txt"
fi
echo "reference servers installed in $dest"
