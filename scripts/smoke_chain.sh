#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

OUT="/tmp/mlrc-chain-smoke"
rm -rf "$OUT"

python3 mlrc.py \
  --case-id chain-smoke \
  --output "$OUT" \
  --skip-files \
  --skip-security-hints \
  --command-timeout 2 \
  --zip

CASE_DIR="$(find "$OUT" -maxdepth 1 -type d -name 'chain-smoke-*' | sort | tail -1)"

test -f "$CASE_DIR/manifest.json"
test -f "$CASE_DIR/manifest.txt"
test -f "$CASE_DIR/command_transcript.json"
test -f "$CASE_DIR/command_transcript.txt"
test -f "$CASE_DIR/summary.json"
test -f "$CASE_DIR/report.html"
test -f "$CASE_DIR.zip"

python3 - "$CASE_DIR" <<'PY'
import json
import sys
from pathlib import Path

case_dir = Path(sys.argv[1])
summary = json.loads((case_dir / "summary.json").read_text())
manifest = json.loads((case_dir / "manifest.json").read_text())
assert summary.get("chain_of_custody"), "summary.json missing chain_of_custody"
assert any(entry.get("sha256") for entry in manifest.get("evidence", [])), "manifest has no SHA256 evidence entries"
assert summary["chain_of_custody"].get("zip_sha256"), "summary missing ZIP SHA256"
assert "Chain of Custody / Evidence Integrity" in (case_dir / "report.html").read_text()
PY

printf 'Chain-of-custody smoke check passed: %s\n' "$CASE_DIR"
