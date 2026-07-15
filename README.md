# macOS Live Response Collector (MLRC)

MSAA
Copyright © 2026 Liquidsky Network Security.
All Rights Reserved.

This software is proprietary and confidential.
Unauthorized copying, modification, redistribution, or reverse engineering is prohibited except as expressly permitted by the applicable license agreement.
-------------

Simple live-response collection for macOS incident response.

MLRC captures volatile and high-value macOS triage artifacts into a timestamped evidence folder with JSON, HTML, ZIP, command transcript, and chain-of-custody manifest output.

Version: `0.1.0`

## Screenshot

_Add screenshot of MLRC.app here._

## What MLRC Does

- Collects live response artifacts before reboot
- Runs from CLI or a native macOS GUI
- Creates a client-ready HTML report
- Writes structured JSON output
- Creates ZIP evidence packages
- Records command transcripts
- Hashes evidence with SHA256
- Produces chain-of-custody manifests
- Parses browser history and TCC metadata into normalized findings

## Who It Is For

- Incident responders
- DFIR consultants
- MSSPs
- Enterprise security teams
- Defensive security professionals

## Quick Start CLI

```bash
python3 mlrc.py --case-id CASE-001 --profile standard --zip
```

Useful commands:

```bash
python3 mlrc.py --version
python3 mlrc.py --dry-run --profile quick --output /tmp/mlrc-dryrun
python3 mlrc.py --case-id full-case --profile full --include-logs --zip
sudo python3 mlrc.py --case-id privileged-case --profile standard --zip
```

## Quick Start GUI

```bash
./scripts/build_macos_app.sh
open MLRC.app
```

The GUI includes profile selection, module toggles, export options, chain-of-custody controls, dry-run validation, and report/open-output buttons.

## Permissions

Run as an authorized user. For best collection results, grant Full Disk Access to the Terminal or app used to run MLRC. Use `sudo` for CLI collection when appropriate and authorized.

MLRC does not bypass macOS privacy controls. If protected files cannot be read, MLRC records the error and continues.

## Collection Profiles

- `quick`: processes, network, launch services, users, installed apps
- `standard`: broad collection excluding Unified Logs by default
- `full`: broad collection including Unified Logs

```bash
python3 mlrc.py --profile quick
python3 mlrc.py --profile standard
python3 mlrc.py --profile full
```

Existing module switches remain available, including `--skip-commands`, `--skip-files`, `--skip-security-hints`, and `--include-logs`.

## Output Files

Each run creates a timestamped case folder:

```text
mlrc-output/
  CASE-001-YYYYMMDDTHHMMSSZ/
    commands/
    files/
    browser_findings.json
    tcc_findings.json
    command_transcript.json
    command_transcript.txt
    manifest.json
    manifest.txt
    report.html
    summary.json
    mlrc-manifest.json
```

When `--zip` is used, a ZIP evidence package is written beside the case folder.

## Chain of Custody

MLRC writes `manifest.json` and `manifest.txt` by default. The manifest records case metadata, collection timing, selected modules, preflight details, evidence files, SHA256 hashes, errors, and a deterministic `case_sha256`.

Verify a file hash on macOS:

```bash
shasum -a 256 path/to/evidence-file
```

If ZIP export is enabled, MLRC hashes the final ZIP after creation and records the ZIP hash in the case folder manifest, `summary.json`, and `export_hashes.json`.

## What MLRC Does Not Collect

MLRC does not intentionally collect:

- Keychain secrets
- Browser saved passwords
- Browser cookies
- Private SSH keys
- API tokens
- Password manager vaults
- iCloud tokens
- Session tokens

## Application Icon

The icon source lives in `resources/icon/`.

Regenerate the icon:

```bash
./scripts/generate_icon.sh
```

The build script bundles `resources/icon/MLRC.icns` into `MLRC.app/Contents/Resources/MLRC.icns` and sets `CFBundleIconFile`.

## Build

```bash
./scripts/generate_icon.sh
./scripts/build_macos_app.sh
open MLRC.app
```

## Smoke Tests

```bash
./scripts/smoke_chain.sh
./scripts/smoke_icon.sh
./scripts/smoke_release.sh
```

## Known Limitations

- MLRC is a triage collector, not a full enterprise forensic platform.
- Some artifacts require Full Disk Access or root privileges.
- Severity scoring is heuristic.
- The app is not yet signed or notarized.
- Unified Logs can be large and slow.

## Roadmap

- Signed and notarized app build
- Collection profile files
- More normalized artifact parsers
- Encrypted ZIP export
- Redaction modes
- Deployment package support

## Authorized Use

MLRC is intended for authorized incident response, forensic triage, and defensive security work only.
