"""Shared configuration, device map, archive retention, and legacy cache migration."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import time
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
REPO_DIR = ROOT_DIR.parent
STATIC_DIR = ROOT_DIR / "static"
DATA_DIR = ROOT_DIR / "data"
ARCHIVES_DIR = DATA_DIR / "archives"

DEFAULT_ROUTER_API = os.environ.get("ROUTER_API", "http://192.168.1.1:8789")
DEFAULT_ROUTER_NAME = os.environ.get("ROUTER_NAME", "DD-WRT Router")
DEFAULT_WAN_IFACE = os.environ.get("WAN_IFACE", "").strip()
DEFAULT_TOKEN_FILE = os.environ.get(
    "ROUTER_TOKEN_FILE", str(Path.home() / ".ddwrt" / "nflogd.token")
)


def env_non_negative_int(name: str, default: int) -> int:
    """Parse a non-negative integer environment variable with fallback."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(int(raw), 0)
    except ValueError:
        return default


DEFAULT_RETAIN_DAYS = env_non_negative_int("RETAIN_DAYS", 30)
DEFAULT_MAX_ARCHIVES = env_non_negative_int("MAX_ARCHIVES", 0)

RANGE_SECONDS = {
    "15m": 900,
    "1h": 3600,
    "6h": 6 * 3600,
    "24h": 24 * 3600,
    "7d": 7 * 24 * 3600,
    "all": None,
}

MANAGED_ARCHIVE_RE = re.compile(r"^(dns|fw-drop|fw-accept|syslog)-(\d{8})-(\d{6})\.log\.gz$")

LEGACY_TOP_LEVEL_FILES = (
    "dnsmasq.conf",
    "dnsmasq.leases",
    "iptables.txt",
    "wan_iface.txt",
    "dns.log",
    "dns.log.prev",
    "fw-drop.log",
    "fw-drop.log.prev",
    "fw-accept.log",
    "fw-accept.log.prev",
    "messages",
    "messages.0",
)


def parse_device_map(dnsmasq_conf: str = "", leases_text: str = "") -> dict[str, str]:
    """Build IP -> hostname map from dnsmasq.conf dhcp-host entries and leases."""
    devices: dict[str, str] = {
        "192.168.1.1": "router",
        "127.0.0.1": "router",
    }

    # Dynamic leases first (static reservations override if both exist)
    for raw in leases_text.splitlines():
        parts = raw.strip().split()
        if len(parts) >= 4:
            ip, host = parts[2], parts[3]
            if host and host != "*":
                devices[ip] = host

    # Static dhcp-host=id:*,<mac>[,<mac>...],<ip>,<hostname>
    for raw in dnsmasq_conf.splitlines():
        line = raw.strip()
        if not line.startswith("dhcp-host="):
            continue
        body = line.split("=", 1)[1].split("#", 1)[0].strip()
        tokens = [t.strip() for t in body.split(",") if t.strip()]
        found_ip = None
        found_name = None
        for tok in tokens:
            if tok.startswith("id:") or ":" in tok:
                continue
            try:
                ipaddress.ip_address(tok)
                found_ip = tok
            except ValueError:
                if not tok.endswith(("m", "h", "d")) or not tok[:-1].isdigit():
                    found_name = tok
        if found_ip and found_name:
            devices[found_ip] = found_name

    return devices


def parse_archive_entry(name: str) -> tuple[str, int] | None:
    """Return (prefix, unix_ts) for a managed DNS/firewall archive filename, or None."""
    m = MANAGED_ARCHIVE_RE.match(name)
    if not m:
        return None
    try:
        dt = datetime.strptime(f"{m.group(2)}-{m.group(3)}", "%Y%m%d-%H%M%S")
    except ValueError:
        return None
    return m.group(1), int(dt.timestamp())


def select_archives_to_download(
    remote_names: list,
    archives_dir: Path,
    retain_days: int = DEFAULT_RETAIN_DAYS,
    max_archives: int = DEFAULT_MAX_ARCHIVES,
    now_ts: int | None = None,
) -> list[str]:
    """Select missing remote archives that satisfy retain_days and max_archives limits."""
    now = int(time.time()) if now_ts is None else int(now_ts)
    cutoff = now - retain_days * 86400 if retain_days > 0 else None

    remote_set: set[str] = set()
    by_prefix: dict[str, dict[str, int]] = {}

    if archives_dir.is_dir():
        for entry in archives_dir.iterdir():
            if not entry.is_file():
                continue
            parsed = parse_archive_entry(entry.name)
            if parsed is None:
                continue
            prefix, ts = parsed
            if cutoff is not None and ts < cutoff:
                continue
            by_prefix.setdefault(prefix, {})[entry.name] = ts

    for name in remote_names or []:
        if not isinstance(name, str):
            continue
        base_name = Path(name).name
        parsed = parse_archive_entry(base_name)
        if parsed is None:
            continue
        prefix, ts = parsed
        if cutoff is not None and ts < cutoff:
            continue
        remote_set.add(base_name)
        by_prefix.setdefault(prefix, {})[base_name] = ts

    to_download: list[str] = []
    for items in by_prefix.values():
        ordered = sorted(items.items(), key=lambda pair: (pair[1], pair[0]))
        if max_archives > 0 and len(ordered) > max_archives:
            ordered = ordered[-max_archives:]
        for base_name, _ in ordered:
            if base_name in remote_set and not (archives_dir / base_name).exists():
                to_download.append(base_name)

    return sorted(to_download)


def prune_local_archives(
    archives_dir: Path,
    retain_days: int = DEFAULT_RETAIN_DAYS,
    max_archives: int = DEFAULT_MAX_ARCHIVES,
    now_ts: int | None = None,
) -> list[str]:
    """Prune expired or excess managed archives per prefix while preserving unrelated files."""
    if not archives_dir.is_dir():
        return []
    now = int(time.time()) if now_ts is None else int(now_ts)
    cutoff = now - retain_days * 86400 if retain_days > 0 else None

    deleted: list[str] = []
    survivors: dict[str, list[tuple[int, Path]]] = {}
    for entry in archives_dir.iterdir():
        if not entry.is_file():
            continue
        parsed = parse_archive_entry(entry.name)
        if parsed is None:
            continue
        prefix, ts = parsed
        if cutoff is not None and ts < cutoff:
            entry.unlink(missing_ok=True)
            deleted.append(entry.name)
        else:
            survivors.setdefault(prefix, []).append((ts, entry))

    if max_archives > 0:
        for items in survivors.values():
            items.sort(key=lambda pair: (pair[0], pair[1].name))
            if len(items) > max_archives:
                for _, entry in items[:-max_archives]:
                    entry.unlink(missing_ok=True)
                    deleted.append(entry.name)

    return sorted(deleted)


def default_legacy_data_dirs() -> list[Path]:
    """Return default legacy dashboard data directories."""
    return [
        REPO_DIR / "dns-dashboard" / "data",
        REPO_DIR / "firewall-dashboard" / "data",
    ]


def import_legacy_data(
    target_data_dir: Path,
    legacy_dirs: list[Path] | None = None,
    force: bool = False,
) -> dict:
    """Non-destructively copy cached logs and archives from legacy data directories.

    Originals in legacy directories are never modified or deleted, and existing files in
    target_data_dir are never overwritten. A `.legacy_imported` marker avoids re-importing
    archives that were intentionally pruned later unless force=True.
    """
    target_data_dir.mkdir(parents=True, exist_ok=True)
    target_archives = target_data_dir / "archives"
    target_archives.mkdir(parents=True, exist_ok=True)
    marker = target_data_dir / ".legacy_imported"

    if marker.exists() and not force:
        return {
            "status": "already_imported",
            "copied_files": [],
            "copied_archives": [],
            "skipped_existing": [],
        }

    src_dirs = legacy_dirs if legacy_dirs is not None else default_legacy_data_dirs()
    copied_files: list[str] = []
    copied_archives: list[str] = []
    skipped_existing: list[str] = []

    for src_dir in src_dirs:
        if not src_dir.is_dir():
            continue

        for fname in LEGACY_TOP_LEVEL_FILES:
            src_file = src_dir / fname
            if not src_file.is_file():
                continue
            dst_file = target_data_dir / fname
            if dst_file.exists():
                skipped_existing.append(fname)
                continue
            shutil.copy2(src_file, dst_file)
            copied_files.append(fname)

        src_archives = src_dir / "archives"
        if src_archives.is_dir():
            for entry in sorted(src_archives.iterdir()):
                if not entry.is_file():
                    continue
                if parse_archive_entry(entry.name) is None:
                    continue
                dst_arch = target_archives / entry.name
                if dst_arch.exists():
                    skipped_existing.append(f"archives/{entry.name}")
                    continue
                shutil.copy2(entry, dst_arch)
                copied_archives.append(entry.name)

    marker.write_text(f"imported_at={int(time.time())}\n", encoding="utf-8")
    return {
        "status": "ok",
        "copied_files": copied_files,
        "copied_archives": copied_archives,
        "skipped_existing": skipped_existing,
    }
