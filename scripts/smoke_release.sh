#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

OUT="/tmp/mlrc-release-smoke"
DRY="/tmp/mlrc-release-dryrun"
rm -rf "$OUT" "$DRY"

python3 -m py_compile mlrc.py
python3 mlrc.py --version
python3 mlrc.py --dry-run --profile quick --output "$DRY"
python3 mlrc.py --case-id release-smoke --profile quick --output "$OUT" --command-timeout 2 --zip

CASE_DIR="$(find "$OUT" -maxdepth 1 -type d -name 'release-smoke-*' | sort | tail -1)"

test -f "$CASE_DIR/summary.json"
test -f "$CASE_DIR/report.html"
test -f "$CASE_DIR/manifest.json"
test -f "$CASE_DIR/command_transcript.json"
test -f "$CASE_DIR.zip"

./scripts/smoke_chain.sh
./scripts/smoke_icon.sh
./scripts/build_macos_app.sh

test -d MLRC.app
test -f MLRC.app/Contents/Resources/MLRC.icns
test -f README.md
test -f CHANGELOG.md
test -f RELEASE_NOTES.md
test -f VERSION

printf 'Release smoke check passed.\n'
