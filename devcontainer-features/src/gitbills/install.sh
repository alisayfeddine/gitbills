#!/bin/sh
# Devcontainer feature: install the gitbills CLI for every user of the container, from the tagged GitHub source of
# fitzss/gitbills. Nothing is installed by name from the npm or PyPI registry, where the name is not published yet.
# VERSION 0.12.0 (or v0.12.0) installs tag v0.12.0 and nothing else, with no fallback; only VERSION=latest follows main.
# npm when Node is present (no dependencies, no install scripts run), else pipx or pip. Nothing is piped into a shell.
set -eu

VERSION="${VERSION:-0.12.0}"
case "$VERSION" in
  latest) REF="main" ;;
  v[0-9]*) REF="$VERSION" ;;
  [0-9]*) REF="v$VERSION" ;;
  *) REF="" ;;
esac
case "$REF" in
  ''|*[!A-Za-z0-9._-]*) echo "gitbills feature: invalid version '$VERSION' (use 0.12.0, v0.12.0 or latest)" >&2; exit 1 ;;
esac
NPM_SPEC="github:fitzss/gitbills#$REF"
PIP_SPEC="git+https://github.com/fitzss/gitbills@$REF"

if command -v npm >/dev/null 2>&1; then
  npm install --global --no-fund --no-audit --ignore-scripts "$NPM_SPEC"
elif command -v pipx >/dev/null 2>&1; then
  PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "$PIP_SPEC"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m pip install --no-cache-dir "$PIP_SPEC" \
    || python3 -m pip install --no-cache-dir --break-system-packages "$PIP_SPEC"
else
  echo "gitbills feature: needs Node (npm) or Python 3.10+; add ghcr.io/devcontainers/features/node before it" >&2
  exit 1
fi

INSTALLED="$(gitbills --version)"
if [ "$REF" != "main" ] && [ "v$INSTALLED" != "$REF" ]; then
  echo "gitbills feature: asked for $REF but installed $INSTALLED" >&2
  exit 1
fi
echo "gitbills $INSTALLED installed from github.com/fitzss/gitbills ($REF)"
