#!/bin/bash
# update.sh — Pulls the latest guardrails and re-installs
# Run this from a git clone of the opsentry repository: ./update.sh
# Homebrew and pip installs are not git checkouts; they are updated with their
# package manager (brew upgrade opsentry / pip install --upgrade opsentry).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ""
echo "Updating OpSentry..."
echo ""

# A Homebrew install lives in the Cellar's libexec, which is not a git checkout
# of this repository (on Apple Silicon it sits inside Homebrew's own git repo,
# so "is this inside a work tree" is not enough). Only update with git when the
# checkout's top level is this repository's root.
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
GIT_TOP="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
case "$SCRIPT_DIR" in
  */Cellar/opsentry/*) GIT_TOP="" ;;
esac
if [ -z "$GIT_TOP" ] || [ "$(cd "$GIT_TOP" && pwd -P)" != "$REPO_ROOT" ]; then
  case "$SCRIPT_DIR" in
    */Cellar/opsentry/*)
      echo "This is a Homebrew install. Update it with:" >&2
      echo "  brew upgrade opsentry && opsentry install" >&2
      ;;
    *)
      echo "$SCRIPT_DIR is not a git checkout of opsentry, so it cannot be updated with git pull." >&2
      echo "  pip install:      pip install --upgrade opsentry && opsentry install" >&2
      echo "  Homebrew install: brew upgrade opsentry && opsentry install" >&2
      echo "  git clone:        run ./update.sh from the clone" >&2
      ;;
  esac
  exit 1
fi

# Pull latest from repo
echo "[1/2] Pulling latest changes..."
git -C "$SCRIPT_DIR" pull --ff-only

# Re-run installer
echo "[2/2] Re-installing..."
bash "$SCRIPT_DIR/install.sh"
