#!/bin/sh
# dev.sh — build pages-kit, then start the editor dev server (one command).
#
# Usage: editor/dev.sh   (from anywhere; paths resolve relative to this file)
#
# Re-run `rm -rf editor/node_modules` then this script if editor dependencies change.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# pages-kit: install once, always rebuild dist (the editor links it via file: dep).
cd "$ROOT/pages-kit"
[ -d node_modules ] || npm install --no-audit --no-fund
npm run build

# editor: install once, then serve.
cd "$ROOT/editor"
[ -d node_modules ] || npm install --no-audit --no-fund
exec npm run dev