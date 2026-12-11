#!/usr/bin/env bash
# Fetch the pinned SigmaHQ/sigma commit used for coverage and regression numbers.
# Usage: scripts/fetch_sigmahq.sh [target-dir]   (default: .sigmahq)
set -euo pipefail
SIGMAHQ_COMMIT="${SIGMAHQ_COMMIT:-97a340da810a1dc0a0f937caf462c912a9923528}"  # master @ 2026-12-10
DEST="${1:-.sigmahq}"
if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$SIGMAHQ_COMMIT" ]; then
  echo "SigmaHQ $SIGMAHQ_COMMIT already in $DEST"; exit 0
fi
rm -rf "$DEST"
git init -q "$DEST"
git -C "$DEST" fetch -q --depth 1 https://github.com/SigmaHQ/sigma.git "$SIGMAHQ_COMMIT"
git -C "$DEST" -c advice.detachedHead=false checkout -q FETCH_HEAD
test "$(git -C "$DEST" rev-parse HEAD)" = "$SIGMAHQ_COMMIT"
echo "SigmaHQ $SIGMAHQ_COMMIT checked out in $DEST"
