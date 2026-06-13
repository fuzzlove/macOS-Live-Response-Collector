# MLRC v0.1.0 Release Notes

macOS Live Response Collector (MLRC) is a simple live-response collection tool for macOS incident response and forensic triage.

MLRC is intended for consultants, MSSPs, incident responders, enterprise security teams, and defensive security professionals who need a fast way to capture volatile and high-value macOS evidence before reboot.

## Included in v0.1.0

- Native macOS GUI launcher
- CLI mode
- Quick, standard, and full collection profiles
- JSON, HTML, and ZIP exports
- Chain-of-custody manifest
- SHA256 evidence hashing
- Command transcript logging
- Process, open file, launch service, network, DNS, shell history, browser artifact, installed app, security tool hint, TCC metadata, user account, and USB collection

## Recommended Permissions

Run from an account authorized for incident response. For best results, grant Full Disk Access to the terminal or app being used. Use the CLI with `sudo` when appropriate and authorized.

## Safety Boundaries

MLRC does not bypass macOS privacy controls. MLRC does not intentionally collect Keychain secrets, browser saved passwords, browser cookies, private SSH keys, API tokens, password manager vaults, iCloud tokens, or session tokens.

## Known Limitations

- MLRC is a triage collector, not a full enterprise forensic platform.
- Some protected files may be unavailable without Full Disk Access or root privileges.
- Severity scoring is heuristic and intended for triage.
- The app is not yet signed or notarized.

## Authorized Use

MLRC is intended for authorized incident response, forensic triage, and defensive security work only.
