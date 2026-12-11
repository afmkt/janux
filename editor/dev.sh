#!/bin/sh
# dev.sh — start the editor dev server (one command).
#
# Usage: editor/editor/dev.sh   (from anywhere; paths resolve relative to this file)
#
# Re-run `rm -rf node_modules` then this script if editor dependencies change.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# Install once, then serve. pages-kit compiles from source through vite — no
# separate build; run `npm run build:kit` when you need the CLI's dist.
cd "$ROOT"
[ -d node_modules ] || npm install --no-audit --no-fund
exec npm run dev