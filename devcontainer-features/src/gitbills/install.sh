#!/bin/sh
# Devcontainer feature: install the gitbills CLI for every user of the container. npm when Node is present (the
# package has no dependencies), else pipx or pip. Packages come from the npm and PyPI registries or from the tagged
# GitHub source; nothing downloaded is ever piped into a shell.
set -eu

VERSION="${VERSION:-latest}"
case "$VERSION" in
  *[!A-Za-z0-9._-]*|'') echo "gitbills feature: invalid version '$VERSION'" >&2; exit 1 ;;
esac
case "$VERSION" in
  latest) NPM_SPEC="gitbills"; PIP_SPEC="gitbills" ;;
  v*) NPM_SPEC="github:fitzss/gitbills#$VERSION"; PIP_SPEC="git+https://github.com/fitzss/gitbills@$VERSION" ;;
  *) NPM_SPEC="gitbills@$VERSION"; PIP_SPEC="gitbills==$VERSION" ;;
esac
GIT_SPEC_NPM="github:fitzss/gitbills"
GIT_SPEC_PIP="git+https://github.com/fitzss/gitbills"

if command -v npm >/dev/null 2>&1; then
  npm install --global --no-fund --no-audit "$NPM_SPEC" || npm install --global --no-fund --no-audit "$GIT_SPEC_NPM"
elif command -v pipx >/dev/null 2>&1; then
  PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "$PIP_SPEC" \
    || PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "$GIT_SPEC_PIP"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m pip install --no-cache-dir "$PIP_SPEC" \
    || python3 -m pip install --no-cache-dir --break-system-packages "$PIP_SPEC" \
    || python3 -m pip install --no-cache-dir --break-system-packages "$GIT_SPEC_PIP"
else
  echo "gitbills feature: needs Node (npm) or Python 3.10+; add ghcr.io/devcontainers/features/node before it" >&2
  exit 1
fi

gitbills --version
