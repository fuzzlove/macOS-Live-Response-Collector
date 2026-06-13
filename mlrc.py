#!/usr/bin/env python3
"""macOS Live Response Collector.

Dependency-free MVP collector for incident response triage on macOS.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import html
import json
import os
import platform
import pwd
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any


UTC = dt.timezone.utc
VERSION_FILE = Path(__file__).with_name("VERSION")
MLRC_VERSION = VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else "0.1.0"
SUPPORTED_HASH_ALGORITHMS = {"sha256": hashlib.sha256}
MAX_BROWSER_FINDINGS = 500


COMMANDS: list[dict[str, Any]] = [
    {"name": "processes_ps", "module": "processes", "argv": ["ps", "auxww"]},
    {"name": "process_tree", "module": "processes", "argv": ["ps", "-axo", "pid,ppid,user,stat,lstart,command"]},
    {"name": "open_files_lsof", "module": "open_files", "argv": ["lsof", "-nP"]},
    {"name": "network_netstat", "module": "network", "argv": ["netstat", "-anv"]},
    {"name": "network_routes", "module": "network", "argv": ["netstat", "-rn"]},
    {"name": "network_lsof", "module": "network", "argv": ["lsof", "-nP", "-i"]},
    {"name": "arp_cache", "module": "network", "argv": ["arp", "-a"]},
    {"name": "dns_resolvers", "module": "dns", "argv": ["scutil", "--dns"]},
    {"name": "dns_cache", "module": "dns", "argv": ["dscacheutil", "-cachedump", "-entries", "Host"]},
    {"name": "launchctl_system", "module": "launch_services", "argv": ["launchctl", "print", "system"]},
    {"name": "installed_apps", "module": "installed_apps", "argv": ["system_profiler", "SPApplicationsDataType", "-json"]},
    {"name": "usb_devices", "module": "usb", "argv": ["system_profiler", "SPUSBDataType", "-json"]},
    {"name": "usb_ioreg", "module": "usb", "argv": ["ioreg", "-p", "IOUSB", "-l", "-w", "0"]},
    {"name": "system_extensions", "module": "security_tools", "argv": ["systemextensionsctl", "list"]},
    {"name": "profiles", "module": "security_tools", "argv": ["profiles", "show", "-type", "configuration"]},
    {"name": "local_users", "module": "users", "argv": ["dscl", ".", "list", "/Users", "UniqueID"]},
    {"name": "admin_group", "module": "users", "argv": ["dscl", ".", "read", "/Groups/admin"]},
    {"name": "login_items", "module": "launch_services", "argv": ["osascript", "-e", 'tell application "System Events" to get the name of every login item']},
]

PROFILE_MODULES = {
    "quick": {"processes", "network", "launch_services", "users", "installed_apps"},
    "standard": {"processes", "open_files", "network", "dns", "launch_services", "installed_apps", "usb", "security_tools", "users", "shell_history", "browser_artifacts", "tcc"},
    "full": {"processes", "open_files", "network", "dns", "launch_services", "installed_apps", "usb", "security_tools", "users", "shell_history", "browser_artifacts", "tcc", "unified_logs"},
}

LAUNCH_PATHS = [
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/System/Library/LaunchAgents",
    "/System/Library/LaunchDaemons",
]

SHELL_HISTORY_NAMES = [
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".history",
    ".fish_history",
    ".python_history",
    ".sqlite_history",
    ".mysql_history",
]

BROWSER_ARTIFACTS = [
    "Library/Safari/History.db",
    "Library/Safari/Downloads.plist",
    "Library/Application Support/Google/Chrome/Default/History",
    "Library/Application Support/Google/Chrome/Default/Preferences",
    "Library/Application Support/Chromium/Default/History",
    "Library/Application Support/Microsoft Edge/Default/History",
]

FIREFOX_PROFILE_ARTIFACTS = [
    "places.sqlite",
    "permissions.sqlite",
    "formhistory.sqlite",
    "favicons.sqlite",
    "prefs.js",
    "extensions.json",
    "handlers.json",
]

TCC_PATHS = [
    "/Library/Application Support/com.apple.TCC/TCC.db",
    "Library/Application Support/com.apple.TCC/TCC.db",
]

SECURITY_TOOL_HINTS = [
    "CrowdStrike",
    "Falcon",
    "SentinelOne",
    "Carbon Black",
    "Defender",
    "Microsoft Defender",
    "Jamf",
    "Kandji",
    "Mosyle",
    "Santa",
    "osquery",
    "Objective-See",
    "Little Snitch",
    "LuLu",
    "KnockKnock",
    "BlockBlock",
]


def utc_now() -> dt.datetime:
    return dt.datetime.now(UTC)


def iso_now() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def slug(value: str) -> str:
    allowed = []
    for char in value.strip():
        if char.isalnum() or char in ("-", "_", "."):
            allowed.append(char)
        else:
            allowed.append("-")
    result = "".join(allowed).strip("-")
    return result or "case"


def hash_file(path: Path, algorithm: str = "sha256") -> str:
    if algorithm not in SUPPORTED_HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    digest = SUPPORTED_HASH_ALGORITHMS[algorithm]()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    return hash_file(path, "sha256")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


def write_json(path: Path, data: Any) -> None:
    write_text(path, json.dumps(data, indent=2, sort_keys=True, default=str) + "\n")


def run_command(case_dir: Path, item: dict[str, Any], timeout: int) -> tuple[dict[str, Any], dict[str, Any]]:
    name = item["name"]
    argv = item["argv"]
    started = iso_now()
    monotonic_started = time.monotonic()
    stdout_path = case_dir / "commands" / f"{name}.stdout.txt"
    stderr_path = case_dir / "commands" / f"{name}.stderr.txt"

    result: dict[str, Any] = {
        "name": name,
        "argv": argv,
        "started_at": started,
        "stdout": str(stdout_path.relative_to(case_dir)),
        "stderr": str(stderr_path.relative_to(case_dir)),
    }
    transcript: dict[str, Any] = {
        "timestamp": started,
        "module": name,
        "argv": argv,
        "timeout": timeout,
        "stdout_path": str(stdout_path.relative_to(case_dir)),
        "stderr_path": str(stderr_path.relative_to(case_dir)),
    }

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            errors="replace",
        )
        write_text(stdout_path, completed.stdout)
        write_text(stderr_path, completed.stderr)
        duration = round(time.monotonic() - monotonic_started, 3)
        result.update(
            {
                "finished_at": iso_now(),
                "returncode": completed.returncode,
                "stdout_bytes": stdout_path.stat().st_size,
                "stderr_bytes": stderr_path.stat().st_size,
                "duration_seconds": duration,
            }
        )
        transcript.update({"exit_code": completed.returncode, "duration_seconds": duration, "error": None})
    except FileNotFoundError as exc:
        write_text(stdout_path, "")
        write_text(stderr_path, str(exc))
        duration = round(time.monotonic() - monotonic_started, 3)
        result.update({"finished_at": iso_now(), "error": "not_found", "returncode": None, "duration_seconds": duration})
        transcript.update({"exit_code": None, "duration_seconds": duration, "error": str(exc)})
    except subprocess.TimeoutExpired as exc:
        write_text(stdout_path, exc.stdout or "")
        write_text(stderr_path, (exc.stderr or "") + f"\nTimed out after {timeout}s\n")
        duration = round(time.monotonic() - monotonic_started, 3)
        result.update({"finished_at": iso_now(), "error": "timeout", "returncode": None, "duration_seconds": duration})
        transcript.update({"exit_code": None, "duration_seconds": duration, "error": f"Timed out after {timeout}s"})
    except Exception as exc:  # Collection should keep going.
        write_text(stdout_path, "")
        write_text(stderr_path, repr(exc))
        duration = round(time.monotonic() - monotonic_started, 3)
        result.update({"finished_at": iso_now(), "error": type(exc).__name__, "returncode": None, "duration_seconds": duration})
        transcript.update({"exit_code": None, "duration_seconds": duration, "error": f"{type(exc).__name__}: {exc}"})

    return result, transcript


def copy_one_file(source: Path, destination: Path) -> tuple[int, str]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    try:
        shutil.copystat(source, destination)
    except OSError:
        pass
    return destination.stat().st_size, sha256_file(destination)


def copy_path(source: Path, destination_root: Path, case_dir: Path) -> dict[str, Any]:
    item: dict[str, Any] = {"source": str(source), "started_at": iso_now()}
    try:
        if not source.exists():
            item.update({"status": "missing", "finished_at": iso_now()})
            return item

        safe_relative = str(source).lstrip("/").replace("/", "__")
        destination = destination_root / safe_relative
        destination.parent.mkdir(parents=True, exist_ok=True)

        if source.is_dir():
            copied_files = 0
            errors: list[str] = []
            for child in source.rglob("*"):
                if not child.is_file():
                    continue
                relative = child.relative_to(source)
                target = destination / relative
                try:
                    copy_one_file(child, target)
                    copied_files += 1
                except Exception as exc:
                    if len(errors) < 20:
                        errors.append(f"{child}: {type(exc).__name__}: {exc}")
            item.update(
                {
                    "status": "copied_directory_with_errors" if errors else "copied_directory",
                    "destination": str(destination.relative_to(case_dir)),
                    "file_count": copied_files,
                    "error_count": len(errors),
                    "errors": errors,
                }
            )
        else:
            size, digest = copy_one_file(source, destination)
            item.update(
                {
                    "status": "copied_file",
                    "destination": str(destination.relative_to(case_dir)),
                    "size": size,
                    "sha256": digest,
                }
            )
    except Exception as exc:
        item.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})

    item["finished_at"] = iso_now()
    return item


def user_homes() -> list[Path]:
    homes: list[Path] = []
    for entry in pwd.getpwall():
        home = Path(entry.pw_dir)
        if home.exists() and str(home).startswith("/Users/"):
            homes.append(home)
    return sorted(set(homes))


def collect_file_artifacts(case_dir: Path, modules: set[str]) -> list[dict[str, Any]]:
    files_root = case_dir / "files"
    artifacts: list[dict[str, Any]] = []

    if "launch_services" in modules:
        for launch_path in LAUNCH_PATHS:
            artifacts.append(copy_path(Path(launch_path), files_root / "launch_services", case_dir))

    for home in user_homes():
        if "shell_history" in modules:
            for name in SHELL_HISTORY_NAMES:
                artifacts.append(copy_path(home / name, files_root / "shell_history", case_dir))
        if "browser_artifacts" in modules:
            for relative in BROWSER_ARTIFACTS:
                artifacts.append(copy_path(home / relative, files_root / "browser_artifacts", case_dir))
            firefox_profiles = home / "Library/Application Support/Firefox/Profiles"
            if firefox_profiles.exists():
                for profile in firefox_profiles.iterdir():
                    if not profile.is_dir():
                        continue
                    for filename in FIREFOX_PROFILE_ARTIFACTS:
                        artifacts.append(copy_path(profile / filename, files_root / "browser_artifacts", case_dir))
        if "tcc" in modules:
            for relative in TCC_PATHS:
                if not relative.startswith("/"):
                    artifacts.append(copy_path(home / relative, files_root / "tcc", case_dir))

    if "tcc" in modules:
        for absolute in TCC_PATHS:
            if absolute.startswith("/"):
                artifacts.append(copy_path(Path(absolute), files_root / "tcc", case_dir))

    return artifacts


def collect_security_tool_hints(case_dir: Path) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    search_roots = [
        Path("/Applications"),
        Path("/Library/Extensions"),
        Path("/Library/SystemExtensions"),
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
        Path("/usr/local/bin"),
        Path("/opt"),
    ]

    for root in search_roots:
        if not root.exists():
            continue
        try:
            candidates = list(root.iterdir())
        except Exception:
            candidates = []
        for candidate in candidates:
            candidate_name = candidate.name.lower()
            for hint in SECURITY_TOOL_HINTS:
                if hint.lower() in candidate_name:
                    findings.append({"hint": hint, "path": str(candidate)})

    data = {"generated_at": iso_now(), "findings": findings}
    write_json(case_dir / "security_tool_hints.json", data)
    return data


def sqlite_rows(db_path: Path, query: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    uri = f"file:{db_path}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        return list(connection.execute(query, params))
    finally:
        connection.close()


def sqlite_columns(db_path: Path, table: str) -> set[str]:
    rows = sqlite_rows(db_path, f"PRAGMA table_info({table})")
    return {row["name"] for row in rows}


def chrome_time(value: Any) -> str | None:
    try:
        timestamp = int(value)
        if timestamp <= 0:
            return None
        epoch = dt.datetime(1601, 1, 1, tzinfo=UTC)
        return (epoch + dt.timedelta(microseconds=timestamp)).isoformat().replace("+00:00", "Z")
    except Exception:
        return None


def safari_time(value: Any) -> str | None:
    try:
        timestamp = float(value)
        if timestamp <= 0:
            return None
        epoch = dt.datetime(2001, 1, 1, tzinfo=UTC)
        return (epoch + dt.timedelta(seconds=timestamp)).isoformat().replace("+00:00", "Z")
    except Exception:
        return None


def unix_time(value: Any) -> str | None:
    try:
        timestamp = int(value)
        if timestamp <= 0:
            return None
        if timestamp > 10_000_000_000:
            timestamp = timestamp // 1_000_000
        return dt.datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")
    except Exception:
        return None


def severity_label(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "informational"


def browser_severity(url: str, title: str | None, visit_count: int | None) -> tuple[int, list[str]]:
    text = f"{url} {title or ''}".lower()
    score = 10
    reasons: list[str] = []
    risky_terms = {
        "pastebin": 25,
        "raw.githubusercontent.com": 25,
        "transfer.sh": 30,
        "mega.nz": 20,
        "anonfiles": 30,
        "ngrok": 25,
        "trycloudflare": 25,
        "powershell": 20,
        "reverse shell": 35,
        "payload": 20,
        "c2": 20,
        "malware": 35,
        "exploit": 25,
        ".dmg": 15,
        ".pkg": 15,
        ".zip": 10,
        ".sh": 20,
        ".py": 10,
    }
    for term, weight in risky_terms.items():
        if term in text:
            score += weight
            reasons.append(f"matched:{term}")
    if visit_count and visit_count >= 20:
        score += 5
        reasons.append("frequent_visit")
    return min(score, 100), reasons


def tcc_severity(service: str, client: str, allowed: bool | None) -> tuple[int, list[str]]:
    score = 15
    reasons: list[str] = []
    sensitive_services = {
        "kTCCServiceSystemPolicyAllFiles": 70,
        "kTCCServiceSystemPolicyDesktopFolder": 45,
        "kTCCServiceSystemPolicyDocumentsFolder": 45,
        "kTCCServiceSystemPolicyDownloadsFolder": 40,
        "kTCCServiceAccessibility": 65,
        "kTCCServicePostEvent": 60,
        "kTCCServiceListenEvent": 55,
        "kTCCServiceScreenCapture": 55,
        "kTCCServiceCamera": 45,
        "kTCCServiceMicrophone": 45,
        "kTCCServiceAppleEvents": 50,
        "kTCCServiceEndpointSecurityClient": 70,
    }
    if service in sensitive_services:
        score = sensitive_services[service]
        reasons.append("sensitive_service")
    if allowed is False:
        score = max(5, score - 25)
        reasons.append("not_allowed")
    lowered_client = client.lower()
    if any(term in lowered_client for term in ("terminal", "osascript", "python", "bash", "zsh", "sh")) and allowed:
        score += 15
        reasons.append("script_or_terminal_client")
    return min(score, 100), reasons


def parse_chrome_history(db_path: Path, source_name: str) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        rows = sqlite_rows(
            db_path,
            """
            SELECT urls.url, urls.title, urls.visit_count, urls.typed_count, urls.last_visit_time
            FROM urls
            ORDER BY urls.last_visit_time DESC
            LIMIT ?
            """,
            (MAX_BROWSER_FINDINGS,),
        )
        for row in rows:
            score, reasons = browser_severity(row["url"] or "", row["title"], row["visit_count"])
            findings.append(
                {
                    "browser": source_name,
                    "source_db": str(db_path),
                    "url": row["url"],
                    "title": row["title"],
                    "visit_count": row["visit_count"],
                    "typed_count": row["typed_count"],
                    "last_visit_time": chrome_time(row["last_visit_time"]),
                    "severity_score": score,
                    "severity": severity_label(score),
                    "severity_reasons": reasons,
                }
            )
    except Exception as exc:
        errors.append(f"{db_path}: {type(exc).__name__}: {exc}")
    return findings, errors


def parse_safari_history(db_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        rows = sqlite_rows(
            db_path,
            """
            SELECT history_items.url, history_visits.title, history_items.visit_count, MAX(history_visits.visit_time) AS last_visit_time
            FROM history_items
            LEFT JOIN history_visits ON history_items.id = history_visits.history_item
            GROUP BY history_items.id
            ORDER BY last_visit_time DESC
            LIMIT ?
            """,
            (MAX_BROWSER_FINDINGS,),
        )
        for row in rows:
            score, reasons = browser_severity(row["url"] or "", row["title"], row["visit_count"])
            findings.append(
                {
                    "browser": "Safari",
                    "source_db": str(db_path),
                    "url": row["url"],
                    "title": row["title"],
                    "visit_count": row["visit_count"],
                    "typed_count": None,
                    "last_visit_time": safari_time(row["last_visit_time"]),
                    "severity_score": score,
                    "severity": severity_label(score),
                    "severity_reasons": reasons,
                }
            )
    except Exception as exc:
        errors.append(f"{db_path}: {type(exc).__name__}: {exc}")
    return findings, errors


def parse_firefox_history(db_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        rows = sqlite_rows(
            db_path,
            """
            SELECT url, title, visit_count, typed, last_visit_date
            FROM moz_places
            ORDER BY last_visit_date DESC
            LIMIT ?
            """,
            (MAX_BROWSER_FINDINGS,),
        )
        for row in rows:
            score, reasons = browser_severity(row["url"] or "", row["title"], row["visit_count"])
            findings.append(
                {
                    "browser": "Firefox",
                    "source_db": str(db_path),
                    "url": row["url"],
                    "title": row["title"],
                    "visit_count": row["visit_count"],
                    "typed_count": row["typed"],
                    "last_visit_time": unix_time(row["last_visit_date"]),
                    "severity_score": score,
                    "severity": severity_label(score),
                    "severity_reasons": reasons,
                }
            )
    except Exception as exc:
        errors.append(f"{db_path}: {type(exc).__name__}: {exc}")
    return findings, errors


def normalize_browser_findings(case_dir: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    root = case_dir / "files" / "browser_artifacts"
    if root.exists():
        for db_path in sorted(path for path in root.rglob("*") if path.is_file()):
            name = db_path.name
            path_text = str(db_path)
            if name == "History.db" or name.endswith("__History.db"):
                parsed, parse_errors = parse_safari_history(db_path)
            elif name == "History" or name.endswith("__History"):
                source = "Chrome"
                if "Microsoft Edge" in path_text:
                    source = "Microsoft Edge"
                elif "Chromium" in path_text:
                    source = "Chromium"
                parsed, parse_errors = parse_chrome_history(db_path, source)
            elif name == "places.sqlite" or name.endswith("__places.sqlite"):
                parsed, parse_errors = parse_firefox_history(db_path)
            else:
                continue
            findings.extend(parsed)
            errors.extend(parse_errors)

    findings.sort(key=lambda item: (item.get("severity_score") or 0, item.get("last_visit_time") or ""), reverse=True)
    data = {"generated_at": iso_now(), "findings": findings, "errors": errors}
    write_json(case_dir / "browser_findings.json", data)
    return data


def normalize_tcc_findings(case_dir: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    root = case_dir / "files" / "tcc"
    if root.exists():
        for db_path in sorted(path for path in root.rglob("*") if path.name == "TCC.db" or path.name.endswith("__TCC.db")):
            try:
                columns = sqlite_columns(db_path, "access")
                decision_expr = "NULL"
                if "auth_value" in columns:
                    decision_expr = "auth_value"
                elif "allowed" in columns:
                    decision_expr = "allowed"
                select_fields = [
                    "service",
                    "client",
                    "client_type" if "client_type" in columns else "NULL AS client_type",
                    f"{decision_expr} AS decision",
                    "auth_reason" if "auth_reason" in columns else "NULL AS auth_reason",
                    "auth_version" if "auth_version" in columns else "NULL AS auth_version",
                    "prompt_count" if "prompt_count" in columns else "NULL AS prompt_count",
                    "last_modified" if "last_modified" in columns else "NULL AS last_modified",
                    "indirect_object_identifier" if "indirect_object_identifier" in columns else "NULL AS indirect_object_identifier",
                    "flags" if "flags" in columns else "NULL AS flags",
                ]
                rows = sqlite_rows(
                    db_path,
                    f"SELECT {', '.join(select_fields)} FROM access ORDER BY service, client",
                )
                for row in rows:
                    decision = row["decision"]
                    allowed = None
                    if decision is not None:
                        allowed = int(decision) in (1, 2, 3)
                    score, reasons = tcc_severity(row["service"] or "", row["client"] or "", allowed)
                    findings.append(
                        {
                            "source_db": str(db_path),
                            "service": row["service"],
                            "client": row["client"],
                            "client_type": row["client_type"],
                            "decision": decision,
                            "allowed": allowed,
                            "auth_reason": row["auth_reason"],
                            "auth_version": row["auth_version"],
                            "prompt_count": row["prompt_count"],
                            "last_modified": unix_time(row["last_modified"]),
                            "indirect_object_identifier": row["indirect_object_identifier"],
                            "flags": row["flags"],
                            "severity_score": score,
                            "severity": severity_label(score),
                            "severity_reasons": reasons,
                        }
                    )
            except Exception as exc:
                errors.append(f"{db_path}: {type(exc).__name__}: {exc}")

    findings.sort(key=lambda item: (item.get("severity_score") or 0, item.get("service") or ""), reverse=True)
    data = {"generated_at": iso_now(), "findings": findings, "errors": errors}
    write_json(case_dir / "tcc_findings.json", data)
    return data


def collect_unified_logs(case_dir: Path, hours: int, timeout: int) -> tuple[dict[str, Any], dict[str, Any]]:
    predicate = "eventMessage CONTAINS[c] \"error\" OR eventMessage CONTAINS[c] \"fail\" OR eventMessage CONTAINS[c] \"malware\" OR eventMessage CONTAINS[c] \"deny\""
    item = {
        "name": "unified_logs",
        "argv": [
            "log",
            "show",
            "--style",
            "json",
            "--last",
            f"{hours}h",
            "--predicate",
            predicate,
        ],
    }
    return run_command(case_dir, item, timeout)


def hardware_model() -> str | None:
    try:
        completed = subprocess.run(
            ["sysctl", "-n", "hw.model"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        model = completed.stdout.strip()
        return model or None
    except Exception:
        return None


def full_disk_access_status() -> dict[str, Any]:
    protected_probe = Path.home() / "Library/Mail"
    try:
        if protected_probe.exists():
            list(protected_probe.iterdir())
            return {"status": "probe_readable", "warning": None}
        return {"status": "probe_missing", "warning": "Full Disk Access could not be determined from this host."}
    except PermissionError as exc:
        return {
            "status": "likely_missing",
            "warning": f"Protected path was not readable: {protected_probe}: {exc}",
        }
    except Exception as exc:
        return {"status": "unknown", "warning": f"Full Disk Access probe failed: {type(exc).__name__}: {exc}"}


def resolve_modules(args: argparse.Namespace) -> set[str]:
    modules = set(PROFILE_MODULES[args.profile])
    if args.include_logs:
        modules.add("unified_logs")
    if args.skip_commands:
        modules -= {"processes", "open_files", "network", "dns", "installed_apps", "usb", "security_tools", "users"}
        modules.discard("unified_logs")
    if args.skip_files:
        modules -= {"launch_services", "shell_history", "browser_artifacts", "tcc"}
    if args.skip_security_hints:
        modules.discard("security_tool_hints")
    elif args.profile in {"standard", "full"}:
        modules.add("security_tool_hints")
    return modules


def add_check(checks: list[dict[str, Any]], status: str, name: str, message: str) -> None:
    checks.append({"status": status, "name": name, "message": message})


def preflight_checks(output_root: Path) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else None
    add_check(checks, "PASS", "macOS version", platform.mac_ver()[0] or platform.platform())
    add_check(checks, "PASS", "Python path", sys.executable)
    add_check(checks, "PASS", "Current user", getpass.getuser())
    add_check(checks, "PASS", "Effective UID", str(effective_uid))
    add_check(checks, "PASS" if effective_uid == 0 else "WARN", "Root privileges", "running as root" if effective_uid == 0 else "not running as root; protected artifacts may be unavailable")

    try:
        output_root.mkdir(parents=True, exist_ok=True)
        probe = output_root / ".mlrc_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add_check(checks, "PASS", "Output folder writable", str(output_root))
    except Exception as exc:
        add_check(checks, "FAIL", "Output folder writable", f"{output_root}: {type(exc).__name__}: {exc}")

    try:
        usage = shutil.disk_usage(output_root if output_root.exists() else output_root.parent)
        free_gb = usage.free / (1024**3)
        status = "PASS" if free_gb >= 1 else "WARN"
        add_check(checks, status, "Disk space", f"{free_gb:.2f} GB free")
    except Exception as exc:
        add_check(checks, "WARN", "Disk space", f"could not determine free space: {exc}")

    for command in ("log", "lsof", "netstat", "dscl", "system_profiler"):
        path = shutil.which(command)
        add_check(checks, "PASS" if path else "WARN", f"Command available: {command}", path or "missing; related module may be incomplete")

    fda = full_disk_access_status()
    status = "PASS" if fda.get("status") == "probe_readable" else "WARN"
    add_check(checks, status, "Full Disk Access", fda.get("warning") or fda.get("status", "unknown"))
    return checks


def print_preflight(checks: list[dict[str, Any]]) -> None:
    print("Preflight checks:")
    for check in checks:
        print(f"  [{check['status']}] {check['name']}: {check['message']}")


def has_fatal_preflight(checks: list[dict[str, Any]]) -> bool:
    return any(check.get("status") == "FAIL" for check in checks)


def print_dry_run(args: argparse.Namespace, output_root: Path, modules: set[str], checks: list[dict[str, Any]]) -> None:
    print(f"MLRC {MLRC_VERSION} dry run")
    print_preflight(checks)
    print(f"Selected profile: {args.profile}")
    print(f"Selected modules: {', '.join(sorted(modules))}")
    print(f"Output folder: {output_root}")
    print(f"Exports: json=True html={not args.no_html} zip={args.zip} manifest={not args.no_manifest}")
    print("Commands that would run:")
    for command in COMMANDS:
        if command.get("module") in modules:
            print("  " + " ".join(command["argv"]))
    if "unified_logs" in modules:
        print("  log show --style json --last ...")


def host_metadata(case_id: str) -> dict[str, Any]:
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else None
    return {
        "case_id": case_id,
        "collected_at": iso_now(),
        "collector": "MLRC",
        "collector_version": MLRC_VERSION,
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "operator_user": getpass.getuser(),
        "effective_uid": effective_uid,
        "running_as_root": effective_uid == 0,
        "platform": platform.platform(),
        "macos_version": platform.mac_ver()[0],
        "hardware_model": hardware_model(),
        "python_version": platform.python_version(),
    }


def file_timestamp(value: float | None) -> str | None:
    if value is None:
        return None
    return dt.datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def classify_evidence_file(relative_path: str) -> tuple[str, str]:
    if relative_path.startswith("commands/"):
        module = Path(relative_path).name.split(".")[0]
        return module, "raw_command_output"
    if relative_path.startswith("files/launch_services/"):
        return "launch_services", "copied_artifact"
    if relative_path.startswith("files/shell_history/"):
        return "shell_history", "copied_artifact"
    if relative_path.startswith("files/browser_artifacts/"):
        return "browser_artifacts", "copied_artifact"
    if relative_path.startswith("files/tcc/"):
        return "tcc_permissions", "copied_artifact"
    if relative_path in {"security_tool_hints.json"}:
        return "security_tool_hints", "metadata"
    if relative_path in {"browser_findings.json"}:
        return "browser_findings", "metadata"
    if relative_path in {"tcc_findings.json"}:
        return "tcc_findings", "metadata"
    if relative_path.startswith("command_transcript."):
        return "command_transcript", "metadata"
    if relative_path in {"summary.json", "report.html", "mlrc-manifest.json", "manifest.json", "manifest.txt", "export_hashes.json"}:
        return "case_metadata", "metadata" if relative_path != "report.html" else "generated_report"
    return "unknown", "metadata"


def build_evidence_entry(case_dir: Path, path: Path, algorithm: str) -> dict[str, Any]:
    relative_path = str(path.relative_to(case_dir))
    module, evidence_type = classify_evidence_file(relative_path)
    entry: dict[str, Any] = {
        "relative_path": relative_path,
        "absolute_path": str(path.resolve()),
        "module": module,
        "type": evidence_type,
        "hash_algorithm": algorithm,
        "errors": [],
    }
    try:
        stat = path.stat()
        entry.update(
            {
                "size_bytes": stat.st_size,
                "created_at": file_timestamp(getattr(stat, "st_birthtime", None)),
                "modified_at": file_timestamp(stat.st_mtime),
            }
        )
    except Exception as exc:
        entry["errors"].append(f"stat_error: {type(exc).__name__}: {exc}")
    try:
        entry[algorithm] = hash_file(path, algorithm)
    except Exception as exc:
        entry["errors"].append(f"hash_error: {type(exc).__name__}: {exc}")
        entry[algorithm] = None
    return entry


def scan_evidence_files(case_dir: Path, algorithm: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(case_dir.rglob("*")):
        if path.is_file():
            entries.append(build_evidence_entry(case_dir, path, algorithm))
    return entries


def deterministic_case_hash(entries: list[dict[str, Any]], algorithm: str) -> str:
    digest = SUPPORTED_HASH_ALGORITHMS[algorithm]()
    for entry in sorted(entries, key=lambda item: item.get("relative_path", "")):
        stable = {
            "relative_path": entry.get("relative_path"),
            "size_bytes": entry.get("size_bytes"),
            algorithm: entry.get(algorithm),
            "module": entry.get("module"),
            "type": entry.get("type"),
            "errors": entry.get("errors", []),
        }
        digest.update(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def collect_errors(summary: dict[str, Any], evidence_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for command in summary.get("commands", []):
        if command.get("error") or command.get("returncode") not in (0, None):
            errors.append({"module": command.get("name"), "type": "command", "error": command.get("error") or f"returncode={command.get('returncode')}"})
    for artifact in summary.get("file_artifacts", []):
        if artifact.get("status") in {"error", "copied_directory_with_errors"}:
            errors.append({"module": "file_artifacts", "type": "artifact", "source": artifact.get("source"), "error": artifact.get("error") or artifact.get("errors")})
    for module_name in ("browser_findings", "tcc_findings"):
        for error in summary.get(module_name, {}).get("errors", []):
            errors.append({"module": module_name, "type": "normalization", "error": error})
    for entry in evidence_entries:
        if entry.get("errors"):
            errors.append({"module": entry.get("module"), "type": "evidence_hash", "path": entry.get("relative_path"), "error": entry.get("errors")})
    return errors


def selected_modules(args: argparse.Namespace) -> dict[str, bool]:
    modules = resolve_modules(args)
    return {
        "profile": args.profile,
        "live_commands": not args.skip_commands,
        "processes": "processes" in modules,
        "open_files": "open_files" in modules,
        "network": "network" in modules,
        "dns": "dns" in modules,
        "launch_services": "launch_services" in modules,
        "shell_history": "shell_history" in modules,
        "browser_artifacts": "browser_artifacts" in modules,
        "installed_apps": "installed_apps" in modules,
        "security_tools": "security_tools" in modules,
        "tcc": "tcc" in modules,
        "users": "users" in modules,
        "usb": "usb" in modules,
        "security_tool_hints": "security_tool_hints" in modules,
        "unified_logs": "unified_logs" in modules,
        "chain_of_custody_manifest": not args.no_manifest,
    }


def enabled_exports(args: argparse.Namespace) -> dict[str, bool]:
    return {
        "json": True,
        "html": not args.no_html,
        "zip": args.zip,
        "manifest": not args.no_manifest,
        "command_transcript": not args.no_manifest,
    }


def build_manifest(
    case_dir: Path,
    summary: dict[str, Any],
    args: argparse.Namespace,
    evidence_entries: list[dict[str, Any]],
    collection_started_at: str,
    collection_finished_at: str,
    zip_path: Path | None = None,
    zip_sha256: str | None = None,
    export_hashes_path: Path | None = None,
) -> dict[str, Any]:
    total_bytes = sum(entry.get("size_bytes") or 0 for entry in evidence_entries)
    total_findings = (
        len(summary.get("security_tool_hints", {}).get("findings", []))
        + len(summary.get("browser_findings", {}).get("findings", []))
        + len(summary.get("tcc_findings", {}).get("findings", []))
    )
    errors = collect_errors(summary, evidence_entries)
    metadata = summary["metadata"]
    manifest = {
        "manifest_version": "1.0",
        "mlrc_version": MLRC_VERSION,
        "case_id": metadata["case_id"],
        "collection_start_time": collection_started_at,
        "collection_end_time": collection_finished_at,
        "hostname": metadata.get("hostname"),
        "macos_version": metadata.get("macos_version"),
        "hardware_model": metadata.get("hardware_model"),
        "current_user": metadata.get("operator_user"),
        "effective_uid": metadata.get("effective_uid"),
        "running_as_root": metadata.get("running_as_root"),
        "output_folder_path": str(case_dir),
        "selected_modules": selected_modules(args),
        "enabled_export_formats": enabled_exports(args),
        "command_timeout": args.command_timeout,
        "unified_logs_enabled": args.include_logs and not args.skip_commands,
        "full_disk_access": full_disk_access_status(),
        "hash_algorithm": args.hash_algorithm,
        "total_files_collected": len(evidence_entries),
        "total_bytes_collected": total_bytes,
        "total_findings": total_findings,
        "total_errors": len(errors),
        "case_sha256": deterministic_case_hash(evidence_entries, args.hash_algorithm),
        "zip_archive": {
            "path": str(zip_path) if zip_path else None,
            "sha256": zip_sha256,
            "note": "ZIP hashes are written after ZIP creation. The ZIP contains the pre-ZIP manifest; final ZIP hash metadata is stored in the case folder manifest and export_hashes.json."
            if zip_path
            else None,
        },
        "export_hashes_path": str(export_hashes_path) if export_hashes_path else None,
        "evidence": evidence_entries,
        "errors": errors,
        "forensic_safety": {
            "original_artifacts_modified": False,
            "source_permissions_changed": False,
            "original_files_deleted": False,
            "privacy_controls_bypassed": False,
            "unreadable_files_recorded_as_errors": True,
        },
    }
    return manifest


def render_manifest_text(manifest: dict[str, Any]) -> str:
    lines = [
        "MLRC Chain-of-Custody Manifest",
        "=" * 32,
        f"MLRC version: {manifest.get('mlrc_version')}",
        f"Case ID: {manifest.get('case_id')}",
        f"Collection start: {manifest.get('collection_start_time')}",
        f"Collection end: {manifest.get('collection_end_time')}",
        f"Hostname: {manifest.get('hostname')}",
        f"macOS version: {manifest.get('macos_version')}",
        f"Hardware model: {manifest.get('hardware_model')}",
        f"Current user: {manifest.get('current_user')}",
        f"Effective UID: {manifest.get('effective_uid')}",
        f"Running as root: {manifest.get('running_as_root')}",
        f"Output folder: {manifest.get('output_folder_path')}",
        f"Hash algorithm: {manifest.get('hash_algorithm')}",
        f"Case SHA256: {manifest.get('case_sha256')}",
        f"ZIP SHA256: {manifest.get('zip_archive', {}).get('sha256')}",
        f"Total files collected: {manifest.get('total_files_collected')}",
        f"Total findings: {manifest.get('total_findings')}",
        f"Total errors: {manifest.get('total_errors')}",
        "",
        "Selected modules:",
    ]
    for key, value in manifest.get("selected_modules", {}).items():
        lines.append(f"  {key}: {value}")
    lines.extend(["", "Evidence files:"])
    for entry in manifest.get("evidence", []):
        lines.append(
            f"  {entry.get('relative_path')} | {entry.get('module')} | {entry.get('size_bytes')} bytes | "
            f"{entry.get('hash_algorithm')}={entry.get(entry.get('hash_algorithm', 'sha256'))} | modified={entry.get('modified_at')}"
        )
        for error in entry.get("errors", []):
            lines.append(f"    ERROR: {error}")
    if manifest.get("errors"):
        lines.extend(["", "Collection errors:"])
        for error in manifest["errors"]:
            lines.append(f"  {json.dumps(error, sort_keys=True, default=str)}")
    return "\n".join(lines) + "\n"


def render_transcript_text(transcript: list[dict[str, Any]]) -> str:
    lines = ["MLRC Command Transcript", "=" * 23]
    for item in transcript:
        lines.extend(
            [
                "",
                f"Timestamp: {item.get('timestamp')}",
                f"Module: {item.get('module')}",
                f"Command: {json.dumps(item.get('argv', []))}",
                f"Timeout: {item.get('timeout')}",
                f"Exit code: {item.get('exit_code')}",
                f"Duration seconds: {item.get('duration_seconds')}",
                f"Stdout: {item.get('stdout_path')}",
                f"Stderr: {item.get('stderr_path')}",
                f"Error: {item.get('error')}",
            ]
        )
    return "\n".join(lines) + "\n"


def render_html(summary: dict[str, Any]) -> str:
    commands = summary.get("commands", [])
    artifacts = summary.get("file_artifacts", [])
    browser_findings = summary.get("browser_findings", {}).get("findings", [])
    tcc_findings = summary.get("tcc_findings", {}).get("findings", [])
    chain = summary.get("chain_of_custody", {})
    manifest = summary.get("_manifest", {})
    evidence_entries = manifest.get("evidence", [])
    failed_commands = [c for c in commands if c.get("returncode") not in (0, None) or c.get("error")]
    failed_artifacts = [a for a in artifacts if a.get("status") == "error"]
    all_findings = browser_findings + tcc_findings + summary.get("security_tool_hints", {}).get("findings", [])
    severity_order = ["critical", "high", "medium", "low", "informational"]
    finding_severities = [item.get("severity", "informational") for item in all_findings]
    highest_severity = next((sev for sev in severity_order if sev in finding_severities), "informational")
    errors = manifest.get("errors", [])
    preflight_rows = "\n".join(
        "<tr>"
        f"<td><span class=\"badge {html.escape(check.get('status', '').lower())}\">{html.escape(check.get('status', ''))}</span></td>"
        f"<td>{html.escape(check.get('name', ''))}</td>"
        f"<td>{html.escape(check.get('message', ''))}</td>"
        "</tr>"
        for check in summary.get("preflight", [])
    )
    severity_counts = {sev: finding_severities.count(sev) for sev in severity_order}
    severity_rows = "\n".join(
        "<tr>"
        f"<td><span class=\"badge {sev}\">{sev.title()}</span></td>"
        f"<td>{severity_counts[sev]}</td>"
        "</tr>"
        for sev in severity_order
    )
    error_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('module', '')))}</td>"
        f"<td>{html.escape(str(item.get('type', '')))}</td>"
        f"<td>{html.escape(str(item.get('error', '')))}</td>"
        "</tr>"
        for item in errors
    )

    command_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(c.get('name', ''))}</td>"
        f"<td>{html.escape(str(c.get('returncode')))}</td>"
        f"<td>{html.escape(c.get('stdout', ''))}</td>"
        f"<td>{html.escape(c.get('stderr', ''))}</td>"
        "</tr>"
        for c in commands
    )

    artifact_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(a.get('source', ''))}</td>"
        f"<td>{html.escape(a.get('status', ''))}</td>"
        f"<td>{html.escape(a.get('destination', ''))}</td>"
        f"<td>{html.escape(a.get('error', ''))}</td>"
        "</tr>"
        for a in artifacts
        if a.get("status") != "missing"
    )
    evidence_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(entry.get('relative_path', ''))}</td>"
        f"<td>{html.escape(entry.get('module', ''))}</td>"
        f"<td>{html.escape(str(entry.get('size_bytes', '')))}</td>"
        f"<td><code>{html.escape(str(entry.get('sha256') or ''))}</code></td>"
        f"<td>{html.escape(str(entry.get('modified_at') or ''))}</td>"
        "</tr>"
        for entry in evidence_entries
    )
    browser_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(str(item.get('severity_score', '')))}</td>"
        f"<td>{html.escape(str(item.get('browser', '')))}</td>"
        f"<td>{html.escape(str(item.get('last_visit_time') or ''))}</td>"
        f"<td>{html.escape(str(item.get('visit_count') or ''))}</td>"
        f"<td>{html.escape(str(item.get('title') or ''))}</td>"
        f"<td>{html.escape(str(item.get('url') or ''))}</td>"
        f"<td>{html.escape(', '.join(item.get('severity_reasons') or []))}</td>"
        "</tr>"
        for item in browser_findings[:200]
    )
    tcc_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(str(item.get('severity_score', '')))}</td>"
        f"<td>{html.escape(str(item.get('service') or ''))}</td>"
        f"<td>{html.escape(str(item.get('client') or ''))}</td>"
        f"<td>{html.escape(str(item.get('allowed')))}</td>"
        f"<td>{html.escape(str(item.get('last_modified') or ''))}</td>"
        f"<td>{html.escape(', '.join(item.get('severity_reasons') or []))}</td>"
        "</tr>"
        for item in tcc_findings[:300]
    )
    manifest_names = ", ".join(chain.get("manifest_files", [])) if chain else ""
    zip_path = manifest.get("zip_archive", {}).get("path") or ""

    meta = summary["metadata"]
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>MLRC Report - {html.escape(meta['case_id'])}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem; color: #17202a; background: #fff; }}
    h1, h2 {{ margin-bottom: .35rem; }}
    h2 {{ border-bottom: 1px solid #d8dee4; padding-bottom: .3rem; margin-top: 2rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; margin: 1rem 0 2rem; }}
    .metric {{ border: 1px solid #d8dee4; border-radius: 8px; padding: 1rem; }}
    .metric strong {{ display: block; font-size: 1.8rem; }}
    .integrity {{ border: 1px solid #8c959f; border-radius: 8px; padding: 1rem; margin: 1rem 0 2rem; background: #f6f8fa; }}
    .finding-note {{ color: #57606a; margin-top: -.5rem; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; }}
    th, td {{ border: 1px solid #d8dee4; padding: .5rem; text-align: left; vertical-align: top; font-size: .92rem; }}
    th {{ background: #f6f8fa; position: sticky; top: 0; }}
    code {{ background: #f6f8fa; padding: .1rem .25rem; border-radius: 4px; }}
    .badge {{ display: inline-block; border-radius: 999px; padding: .15rem .5rem; font-weight: 700; font-size: .78rem; }}
    .critical, .fail {{ background: #3b0d0c; color: #fff; }}
    .high {{ background: #7a2e0e; color: #fff; }}
    .medium, .warn {{ background: #8a6d12; color: #fff; }}
    .low {{ background: #dbeafe; color: #1e3a8a; }}
    .informational, .pass {{ background: #e5e7eb; color: #111827; }}
    @media print {{ body {{ margin: .5in; }} th {{ position: static; }} }}
  </style>
</head>
<body>
  <h1>MLRC Report</h1>
  <p>macOS Live Response Collector v{html.escape(MLRC_VERSION)}</p>

  <h2>Executive Summary</h2>
  <div class="grid">
    <div class="metric"><strong>{html.escape(str(meta['case_id']))}</strong> case ID</div>
    <div class="metric"><strong>{html.escape(str(meta['hostname']))}</strong> hostname</div>
    <div class="metric"><strong>{html.escape(str(meta.get('macos_version', '')))}</strong> macOS</div>
    <div class="metric"><strong>{html.escape(str(manifest.get('collection_start_time', meta.get('collected_at', ''))))}</strong> start</div>
    <div class="metric"><strong>{html.escape(str(manifest.get('collection_end_time', summary.get('finished_at', ''))))}</strong> end</div>
    <div class="metric"><strong>{len(summary.get('selected_modules', []))}</strong> modules run</div>
    <div class="metric"><strong>{html.escape(str(chain.get('evidence_file_count', 0)))}</strong> evidence files</div>
    <div class="metric"><strong>{html.escape(str(chain.get('error_count', 0)))}</strong> errors</div>
    <div class="metric"><strong><span class="badge {highest_severity}">{highest_severity.title()}</span></strong> highest severity</div>
  </div>
  <p><strong>ZIP path:</strong> {html.escape(str(zip_path))}</p>

  <h2>Collection Metadata</h2>
  <table><tbody>
    <tr><th>Collector</th><td>MLRC {html.escape(MLRC_VERSION)}</td></tr>
    <tr><th>Operator</th><td>{html.escape(str(meta.get('operator_user', '')))}</td></tr>
    <tr><th>Effective UID</th><td>{html.escape(str(meta.get('effective_uid', '')))}</td></tr>
    <tr><th>Running as root</th><td>{html.escape(str(meta.get('running_as_root', False)))}</td></tr>
    <tr><th>Profile</th><td>{html.escape(str(summary.get('profile', 'standard')))}</td></tr>
    <tr><th>Modules</th><td>{html.escape(', '.join(summary.get('selected_modules', [])))}</td></tr>
  </tbody></table>

  <h2>Preflight Checks</h2>
  <table><thead><tr><th>Status</th><th>Check</th><th>Result</th></tr></thead><tbody>{preflight_rows}</tbody></table>

  <h2>Severity Summary</h2>
  <table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>{severity_rows}</tbody></table>

  <h2>Key Findings</h2>

  <h3>Browser Findings</h3>
  <p class="finding-note">Normalized from copied browser history databases. Severity is heuristic and highlights potentially interesting activity for triage.</p>
  <table>
    <thead><tr><th>Severity</th><th>Score</th><th>Browser</th><th>Last Visit</th><th>Visits</th><th>Title</th><th>URL</th><th>Reasons</th></tr></thead>
    <tbody>{browser_rows}</tbody>
  </table>

  <h3>TCC Findings</h3>
  <p class="finding-note">Normalized from copied TCC permission databases. Higher scores indicate sensitive services or scriptable clients with granted access.</p>
  <table>
    <thead><tr><th>Severity</th><th>Score</th><th>Service</th><th>Client</th><th>Allowed</th><th>Modified</th><th>Reasons</th></tr></thead>
    <tbody>{tcc_rows}</tbody>
  </table>

  <h2>Artifact Summary</h2>
  <div class="grid">
    <div class="metric"><strong>{len(commands)}</strong> commands run</div>
    <div class="metric"><strong>{len(failed_commands)}</strong> command issues</div>
    <div class="metric"><strong>{len([a for a in artifacts if a.get('status', '').startswith('copied')])}</strong> artifacts copied</div>
    <div class="metric"><strong>{len(failed_artifacts)}</strong> artifact errors</div>
    <div class="metric"><strong>{len(browser_findings)}</strong> browser findings</div>
    <div class="metric"><strong>{len(tcc_findings)}</strong> TCC findings</div>
  </div>

  <h2>Module Results</h2>
  <table>
    <thead><tr><th>Name</th><th>Return Code</th><th>Stdout</th><th>Stderr</th></tr></thead>
    <tbody>{command_rows}</tbody>
  </table>

  <section class="integrity">
    <h2>Chain of Custody / Evidence Integrity</h2>
    <p>MLRC records SHA256 hashes for collected evidence files so exported evidence can be checked for integrity after transfer or review.</p>
    <p><strong>Case SHA256:</strong> <code>{html.escape(str(chain.get('case_sha256') or ''))}</code><br>
    <strong>ZIP SHA256:</strong> <code>{html.escape(str(chain.get('zip_sha256') or ''))}</code><br>
    <strong>Manifest files:</strong> {html.escape(manifest_names)}</p>
  </section>

  <h2>Errors and Permission Denials</h2>
  <table><thead><tr><th>Module</th><th>Type</th><th>Error</th></tr></thead><tbody>{error_rows}</tbody></table>

  <h2>Appendix</h2>
  <p>MLRC is intended for authorized incident response, forensic triage, and defensive security work only.</p>
  <p>Safety boundaries: MLRC does not intentionally collect Keychain secrets, browser saved passwords, browser cookies, private SSH keys, API tokens, password manager vaults, iCloud tokens, or session tokens. MLRC does not bypass macOS privacy controls.</p>

  <h2>Evidence Integrity Files</h2>
  <table>
    <thead><tr><th>Relative Path</th><th>Module</th><th>Size</th><th>SHA256</th><th>Modified</th></tr></thead>
    <tbody>{evidence_rows}</tbody>
  </table>

  <h2>Copied Artifacts</h2>
  <table>
    <thead><tr><th>Source</th><th>Status</th><th>Destination</th><th>Error</th></tr></thead>
    <tbody>{artifact_rows}</tbody>
  </table>
</body>
</html>
"""


def create_zip_archive(case_dir: Path) -> Path:
    archive = case_dir.with_suffix(".zip")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, strict_timestamps=False) as zip_handle:
        for path in case_dir.rglob("*"):
            if path.is_file():
                zip_handle.write(path, path.relative_to(case_dir))
    return archive


def write_manifest_files(case_dir: Path, manifest: dict[str, Any]) -> None:
    write_json(case_dir / "manifest.json", manifest)
    write_text(case_dir / "manifest.txt", render_manifest_text(manifest))


def chain_summary(manifest: dict[str, Any], command_count: int, zip_sha256: str | None = None) -> dict[str, Any]:
    return {
        "manifest_path": "manifest.json",
        "manifest_files": ["manifest.json", "manifest.txt"],
        "case_sha256": manifest.get("case_sha256"),
        "zip_sha256": zip_sha256,
        "evidence_file_count": manifest.get("total_files_collected", 0),
        "command_count": command_count,
        "error_count": manifest.get("total_errors", 0),
    }


def public_summary(summary: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in summary.items() if not key.startswith("_")}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="macOS Live Response Collector")
    parser.add_argument("--version", action="version", version=f"MLRC {MLRC_VERSION}")
    parser.add_argument("--case-id", default=socket.gethostname(), help="Case identifier used in output names")
    parser.add_argument("--output", default="mlrc-output", help="Directory for case output")
    parser.add_argument("--profile", choices=sorted(PROFILE_MODULES), default="standard", help="Collection profile")
    parser.add_argument("--dry-run", action="store_true", help="Run preflight and show planned collection without collecting evidence")
    parser.add_argument("--zip", action="store_true", help="Create a ZIP archive after collection")
    parser.add_argument("--include-logs", action="store_true", help="Collect a filtered Unified Log export")
    parser.add_argument("--log-hours", type=int, default=4, help="Unified Log lookback window in hours")
    parser.add_argument("--command-timeout", type=int, default=60, help="Per-command timeout in seconds")
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    parser.add_argument("--skip-commands", action="store_true", help="Skip live command collection")
    parser.add_argument("--skip-files", action="store_true", help="Skip file artifact collection")
    parser.add_argument("--skip-security-hints", action="store_true", help="Skip common security tool detection")
    parser.add_argument("--no-manifest", action="store_true", help="Skip chain-of-custody manifest generation")
    parser.add_argument(
        "--hash-algorithm",
        default="sha256",
        choices=sorted(SUPPORTED_HASH_ALGORITHMS),
        help="Evidence hash algorithm. Currently only sha256 is supported.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    collection_started_at = iso_now()
    timestamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    case_id = slug(args.case_id)
    output_root = Path(args.output).expanduser().resolve()
    modules = resolve_modules(args)
    checks = preflight_checks(output_root)
    if args.dry_run:
        print_dry_run(args, output_root, modules, checks)
        return 1 if has_fatal_preflight(checks) else 0
    print_preflight(checks)
    if has_fatal_preflight(checks):
        print("Fatal preflight failure. Collection did not start.", file=sys.stderr)
        return 2

    case_dir = output_root / f"{case_id}-{timestamp}"
    case_dir.mkdir(parents=True, exist_ok=False)
    command_transcript: list[dict[str, Any]] = []

    summary: dict[str, Any] = {
        "metadata": host_metadata(case_id),
        "commands": [],
        "file_artifacts": [],
        "security_tool_hints": {},
        "browser_findings": {"generated_at": None, "findings": [], "errors": []},
        "tcc_findings": {"generated_at": None, "findings": [], "errors": []},
        "preflight": checks,
        "profile": args.profile,
        "selected_modules": sorted(modules),
        "chain_of_custody": {},
    }

    if not args.skip_commands:
        for command in COMMANDS:
            if command.get("module") not in modules:
                continue
            command_result, transcript_entry = run_command(case_dir, command, args.command_timeout)
            summary["commands"].append(command_result)
            command_transcript.append(transcript_entry)

    if "unified_logs" in modules and not args.skip_commands:
        command_result, transcript_entry = collect_unified_logs(case_dir, args.log_hours, max(args.command_timeout, 120))
        summary["commands"].append(command_result)
        command_transcript.append(transcript_entry)

    if not args.skip_files:
        summary["file_artifacts"] = collect_file_artifacts(case_dir, modules)
        if "browser_artifacts" in modules:
            summary["browser_findings"] = normalize_browser_findings(case_dir)
        if "tcc" in modules:
            summary["tcc_findings"] = normalize_tcc_findings(case_dir)
    if "security_tool_hints" in modules:
        summary["security_tool_hints"] = collect_security_tool_hints(case_dir)
    collection_finished_at = iso_now()
    summary["finished_at"] = collection_finished_at

    if not args.no_manifest:
        print("Building chain-of-custody manifest...")
        write_json(case_dir / "command_transcript.json", command_transcript)
        write_text(case_dir / "command_transcript.txt", render_transcript_text(command_transcript))

    write_json(case_dir / "summary.json", public_summary(summary))

    manifest: dict[str, Any] | None = None
    if not args.no_manifest:
        print("Hashing evidence files...")
        evidence_entries = scan_evidence_files(case_dir, args.hash_algorithm)
        manifest = build_manifest(case_dir, summary, args, evidence_entries, collection_started_at, collection_finished_at)
        summary["_manifest"] = manifest
        summary["chain_of_custody"] = chain_summary(manifest, len(command_transcript))
        write_json(case_dir / "summary.json", public_summary(summary))
        write_manifest_files(case_dir, manifest)
        write_json(
            case_dir / "mlrc-manifest.json",
            {
                "case_dir": str(case_dir),
                "generated_at": iso_now(),
                "summary_json": "summary.json",
                "html_report": None if args.no_html else "report.html",
                "manifest_json": "manifest.json",
                "manifest_txt": "manifest.txt",
                "command_transcript_json": "command_transcript.json",
                "command_transcript_txt": "command_transcript.txt",
                "options": {
                    "include_logs": args.include_logs,
                    "log_hours": args.log_hours,
                    "command_timeout": args.command_timeout,
                    "zip": args.zip,
                    "skip_commands": args.skip_commands,
                    "skip_files": args.skip_files,
                    "skip_security_hints": args.skip_security_hints,
                    "hash_algorithm": args.hash_algorithm,
                },
            },
        )
    else:
        write_json(
            case_dir / "mlrc-manifest.json",
            {
                "case_dir": str(case_dir),
                "generated_at": iso_now(),
                "summary_json": "summary.json",
                "html_report": None if args.no_html else "report.html",
                "manifest_json": None,
                "manifest_txt": None,
            },
        )

    if not args.no_html:
        write_text(case_dir / "report.html", render_html(summary))
        if manifest is not None:
            if not args.zip:
                print("Finalizing evidence package...")
            evidence_entries = scan_evidence_files(case_dir, args.hash_algorithm)
            manifest = build_manifest(case_dir, summary, args, evidence_entries, collection_started_at, collection_finished_at)
            summary["_manifest"] = manifest
            summary["chain_of_custody"] = chain_summary(manifest, len(command_transcript))
            write_manifest_files(case_dir, manifest)
            write_json(case_dir / "summary.json", public_summary(summary))
            write_text(case_dir / "report.html", render_html(summary))

    archive = None
    zip_sha256 = None
    if args.zip:
        print("Finalizing evidence package...")
        archive = create_zip_archive(case_dir)
        zip_sha256 = sha256_file(archive)
        if manifest is not None:
            export_hashes = {
                "generated_at": iso_now(),
                "zip_archive": str(archive),
                "zip_sha256": zip_sha256,
                "note": "The ZIP archive contains the manifest generated immediately before ZIP creation. The final ZIP hash is recorded in the case folder manifest, summary, and this export_hashes.json file after ZIP creation to avoid a recursive hash loop.",
            }
            export_hashes_path = case_dir / "export_hashes.json"
            write_json(export_hashes_path, export_hashes)
            evidence_entries = scan_evidence_files(case_dir, args.hash_algorithm)
            manifest = build_manifest(
                case_dir,
                summary,
                args,
                evidence_entries,
                collection_started_at,
                collection_finished_at,
                archive,
                zip_sha256,
                export_hashes_path,
            )
            summary["_manifest"] = manifest
            summary["chain_of_custody"] = chain_summary(manifest, len(command_transcript), zip_sha256)
            write_manifest_files(case_dir, manifest)
            write_json(case_dir / "summary.json", public_summary(summary))
            if not args.no_html:
                write_text(case_dir / "report.html", render_html(summary))

    print(f"Case directory: {case_dir}")
    if not args.no_html:
        print(f"HTML report: {case_dir / 'report.html'}")
    if manifest is not None:
        print(f"Manifest JSON: {case_dir / 'manifest.json'}")
        print(f"Manifest TXT: {case_dir / 'manifest.txt'}")
        print(f"Case SHA256: {manifest.get('case_sha256')}")
    if zip_sha256:
        print(f"ZIP SHA256: {zip_sha256}")
    if archive:
        print(f"ZIP archive: {archive}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
