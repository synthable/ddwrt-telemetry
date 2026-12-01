#!/usr/bin/env python3
"""Unified local HTTP/SSE server for DD-WRT DNS & Perimeter Firewall telemetry."""

from __future__ import annotations

import argparse
import csv
import io
import json
import mimetypes
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from common import (
    DATA_DIR,
    DEFAULT_MAX_ARCHIVES,
    DEFAULT_RETAIN_DAYS,
    DEFAULT_ROUTER_API,
    DEFAULT_ROUTER_NAME,
    DEFAULT_TOKEN_FILE,
    DEFAULT_WAN_IFACE,
    RANGE_SECONDS,
    STATIC_DIR,
    import_legacy_data,
    parse_device_map,
    prune_local_archives,
    select_archives_to_download,
)
from demo import generate_demo_data
from dns_parser import DnsQuery, load_all_dns_logs
from firewall_parser import (
    FirewallEvent,
    load_all_firewall_logs,
    parse_lines as parse_fw_lines,
)


class UnifiedStore:
    def __init__(
        self,
        api_url: str = DEFAULT_ROUTER_API,
        token_file: str = DEFAULT_TOKEN_FILE,
        router_name: str = DEFAULT_ROUTER_NAME,
        demo: bool = False,
        retain_days: int = DEFAULT_RETAIN_DAYS,
        max_archives: int = DEFAULT_MAX_ARCHIVES,
        data_dir: Path | None = None,
        wan_iface: str = DEFAULT_WAN_IFACE,
        legacy_dirs: list[Path] | None = None,
        auto_import_legacy: bool = True,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.token_file = Path(token_file)
        self.router_name = router_name
        self.demo = demo
        self.retain_days = max(int(retain_days), 0)
        self.max_archives = max(int(max_archives), 0)
        self.data_dir = Path(data_dir) if data_dir is not None else DATA_DIR
        self.archives_dir = self.data_dir / "archives"
        self._wan_iface_override = wan_iface.strip()
        self.wan_iface = self._wan_iface_override or self._read_persisted_wan_iface() or "wan"
        self.legacy_dirs = legacy_dirs
        self.auto_import_legacy = auto_import_legacy

        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self.queries: list[DnsQuery] = []
        self.events: list[FirewallEvent] = []
        self._seen_fw: set[str] = set()
        self._fw_sse_seq: int = 0
        self._pending_sse_fw: list[tuple[int, FirewallEvent]] = []
        self.devices: dict[str, str] = {}
        self.counters: dict[str, dict] = {}
        self.dns_sources: list[str] = []
        self.fw_sources: list[str] = []
        self.sources: list[str] = []
        self.last_import: dict | None = None
        self.last_sync_ts: int | None = None
        self.last_sync_error: str | None = None
        self.syncing: bool = False
        self.stream_connected: bool = False
        self._tail_state: dict[str, tuple[int, int]] = {}  # key -> (offset, inode)
        self._stop_event = threading.Event()
        self._dns_dirty = False

        if self.demo:
            self._load_demo_data()
        else:
            if self.auto_import_legacy:
                self.last_import = import_legacy_data(
                    self.data_dir,
                    legacy_dirs=self.legacy_dirs,
                )
                if not self._wan_iface_override:
                    self.wan_iface = self._read_persisted_wan_iface() or self.wan_iface
            self.reload_local()

    def _load_demo_data(self) -> None:
        now_ts = int(time.time())
        queries, events, devices, counters = generate_demo_data(now_ts)
        with self._lock:
            self.queries = queries
            self.events = events
            self._seen_fw = {e.dedup_key for e in events}
            self.devices = devices
            self.counters = counters
            self.dns_sources = ["demo-synthetic"]
            self.fw_sources = ["demo-synthetic"]
            self.sources = ["demo-synthetic"]
            self.last_sync_ts = now_ts
            self.last_sync_error = None
            self.stream_connected = False

    def _token(self) -> str:
        if not self.token_file.exists():
            raise RuntimeError(f"Token file not found: {self.token_file}")
        return self.token_file.read_text(encoding="utf-8").strip()

    def _http_get(self, path: str, timeout: int = 15) -> tuple[bytes, dict[str, str]]:
        req = urllib.request.Request(
            f"{self.api_url}{path}",
            headers={"Authorization": f"Bearer {self._token()}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.read(), headers

    def _read_persisted_wan_iface(self) -> str:
        path = self.data_dir / "wan_iface.txt"
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8", errors="replace").strip()

    def _load_device_map(self) -> dict[str, str]:
        conf_path = self.data_dir / "dnsmasq.conf"
        leases_path = self.data_dir / "dnsmasq.leases"
        return parse_device_map(
            conf_path.read_text(encoding="utf-8", errors="replace") if conf_path.exists() else "",
            leases_path.read_text(encoding="utf-8", errors="replace") if leases_path.exists() else "",
        )

    def reload_dns_local(self) -> None:
        """Reload only DNS queries and device map without touching live firewall state."""
        if self.demo:
            return
        with self._reload_lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.archives_dir.mkdir(parents=True, exist_ok=True)
            devices = self._load_device_map()
            queries, dns_sources = load_all_dns_logs(self.data_dir, devices)
            with self._lock:
                self.devices = devices
                self.queries = queries
                self.dns_sources = dns_sources
                self.sources = list(dict.fromkeys([*dns_sources, *self.fw_sources]))

    def reload_local(self) -> None:
        if self.demo:
            return
        with self._reload_lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.archives_dir.mkdir(parents=True, exist_ok=True)
            with self._lock:
                fw_gen = self._fw_sse_seq
                wan_iface = self.wan_iface
            devices = self._load_device_map()
            queries, dns_sources = load_all_dns_logs(self.data_dir, devices)
            events, counters, fw_sources = load_all_firewall_logs(
                self.data_dir, devices, wan_iface=wan_iface
            )
            combined = list(dict.fromkeys([*dns_sources, *fw_sources]))
            with self._lock:
                seen_fw = {e.dedup_key for e in events}
                merged = False
                for seq, ev in self._pending_sse_fw:
                    if seq > fw_gen and ev.dedup_key not in seen_fw:
                        seen_fw.add(ev.dedup_key)
                        events.append(ev)
                        merged = True
                if merged:
                    events.sort(key=lambda e: (e.ts, float(e.ktime)))
                self.devices = devices
                self.queries = queries
                self.events = events
                self._seen_fw = seen_fw
                self._pending_sse_fw = []
                self.counters = counters
                self.dns_sources = dns_sources
                self.fw_sources = fw_sources
                self.sources = combined

    def _pull_tail_file(
        self, remote_key: str, local_name: str, max_bytes: int = 1_500_000
    ) -> int:
        off, ino = self._tail_state.get(remote_key, (0, 0))
        q = urllib.parse.urlencode(
            {"file": remote_key, "offset": off, "inode": ino, "max_bytes": max_bytes}
        )
        body, hdrs = self._http_get(f"/api/tail?{q}", timeout=20)
        next_off = int(hdrs.get("x-next-offset", "0") or 0)
        new_ino = int(hdrs.get("x-file-inode", "0") or 0)
        rotated = hdrs.get("x-rotated") == "1"

        local_path = self.data_dir / local_name
        if off == 0 or rotated or not local_path.exists():
            local_path.write_bytes(body)
        elif body:
            with local_path.open("ab") as fh:
                fh.write(body)

        self._tail_state[remote_key] = (next_off, new_ino)
        return len(body)

    def sync_from_router(self) -> dict:
        if self.demo:
            with self._lock:
                self.last_sync_ts = int(time.time())
                self.last_sync_error = None
            return {"status": "ok", "transport": "demo"}

        with self._lock:
            if self.syncing:
                return {"status": "busy"}
            self.syncing = True

        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.archives_dir.mkdir(parents=True, exist_ok=True)

            meta_bytes, _ = self._http_get("/api/meta", timeout=15)
            meta = json.loads(meta_bytes.decode("utf-8", errors="replace"))

            if meta.get("iptables"):
                (self.data_dir / "iptables.txt").write_text(meta["iptables"], encoding="utf-8")
            if meta.get("dnsmasq_conf"):
                (self.data_dir / "dnsmasq.conf").write_text(
                    meta["dnsmasq_conf"], encoding="utf-8"
                )
            if meta.get("leases"):
                (self.data_dir / "dnsmasq.leases").write_text(meta["leases"], encoding="utf-8")
            detected_wan = str(meta.get("wan_iface") or "").strip()
            if detected_wan:
                (self.data_dir / "wan_iface.txt").write_text(
                    detected_wan + "\n", encoding="utf-8"
                )
                if not self._wan_iface_override:
                    self.wan_iface = detected_wan

            now_ts = int(time.time())
            new_archives = 0
            for base_name in select_archives_to_download(
                meta.get("archives") or [],
                self.archives_dir,
                retain_days=self.retain_days,
                max_archives=self.max_archives,
                now_ts=now_ts,
            ):
                dst = self.archives_dir / base_name
                q = urllib.parse.urlencode({"name": base_name})
                gz_bytes, _ = self._http_get(f"/api/archive?{q}", timeout=25)
                dst.write_bytes(gz_bytes)
                new_archives += 1

            pruned = prune_local_archives(
                self.archives_dir,
                retain_days=self.retain_days,
                max_archives=self.max_archives,
                now_ts=now_ts,
            )

            self._pull_tail_file("dns", "dns.log", max_bytes=2_000_000)
            prev_bytes, _ = self._http_get("/api/tail?file=dns_prev&offset=0", timeout=15)
            prev_path = self.data_dir / "dns.log.prev"
            if prev_bytes:
                prev_path.write_bytes(prev_bytes)
            elif prev_path.exists():
                prev_path.unlink()

            self._pull_tail_file("drop", "fw-drop.log")
            self._pull_tail_file("accept", "fw-accept.log", max_bytes=1_000_000)

            self.reload_local()
            with self._lock:
                self.last_sync_ts = int(time.time())
                self.last_sync_error = None
                return {
                    "status": "ok",
                    "transport": "http+sse",
                    "last_sync_ts": self.last_sync_ts,
                    "total_queries": len(self.queries),
                    "total_events": len(self.events),
                    "new_archives": new_archives,
                    "pruned_archives": len(pruned),
                    "sources": self.sources,
                    "dns_sources": self.dns_sources,
                    "fw_sources": self.fw_sources,
                }
        except Exception as exc:
            with self._lock:
                self.last_sync_error = str(exc)
            return {"status": "error", "error": str(exc)}
        finally:
            with self._lock:
                self.syncing = False

    def start_background_stream(self) -> None:
        if self.demo:
            return
        t_sse = threading.Thread(target=self._sse_loop, daemon=True)
        t_sse.start()
        t_reload = threading.Thread(target=self._dns_reload_debounce_loop, daemon=True)
        t_reload.start()

    def _dns_reload_debounce_loop(self) -> None:
        while not self._stop_event.wait(1.0):
            if self._dns_dirty:
                self._dns_dirty = False
                self.reload_dns_local()
                with self._lock:
                    self.last_sync_ts = int(time.time())

    def _sse_loop(self) -> None:
        first = True
        while not self._stop_event.is_set():
            if not first:
                self.sync_from_router()
            first = False

            try:
                req = urllib.request.Request(
                    f"{self.api_url}/api/stream?types=dns,drop,accept",
                    headers={"Authorization": f"Bearer {self._token()}"},
                )
                with urllib.request.urlopen(req, timeout=35) as resp:
                    with self._lock:
                        self.stream_connected = True
                        self.last_sync_error = None
                    cur_event = ""
                    for raw_line in resp:
                        if self._stop_event.is_set():
                            break
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event: "):
                            cur_event = line[7:].strip()
                        elif line.startswith("data: "):
                            payload = line[6:]
                            self._ingest_sse_line(cur_event, payload)
            except Exception as exc:
                with self._lock:
                    self.stream_connected = False
                    self.last_sync_error = f"SSE reconnecting: {exc}"
                self._stop_event.wait(3.0)

    def _ingest_sse_line(self, event_kind: str, payload: str) -> None:
        line_bytes = payload + "\n"
        if event_kind == "dns":
            with (self.data_dir / "dns.log").open("a", encoding="utf-8") as fh:
                fh.write(line_bytes)
            off, ino = self._tail_state.get("dns", (0, 0))
            self._tail_state["dns"] = (off + len(line_bytes.encode("utf-8")), ino)
            self._dns_dirty = True
            return

        if event_kind in ("accept", "drop"):
            local_name = "fw-accept.log" if event_kind == "accept" else "fw-drop.log"
            with (self.data_dir / local_name).open("a", encoding="utf-8") as fh:
                fh.write(line_bytes)
            off, ino = self._tail_state.get(event_kind, (0, 0))
            self._tail_state[event_kind] = (off + len(line_bytes.encode("utf-8")), ino)

            with self._lock:
                parsed = parse_fw_lines([payload], self.devices, wan_iface=self.wan_iface)
                for ev in parsed:
                    if ev.dedup_key not in self._seen_fw:
                        self._seen_fw.add(ev.dedup_key)
                        self.events.append(ev)
                        self._fw_sse_seq += 1
                        self._pending_sse_fw.append((self._fw_sse_seq, ev))
                if len(self._pending_sse_fw) > 5000:
                    self._pending_sse_fw = self._pending_sse_fw[-2000:]
                if len(self.events) > 25000:
                    self.events = self.events[-20000:]
                    self._seen_fw = {e.dedup_key for e in self.events}
                self.last_sync_ts = int(time.time())

    def stop(self) -> None:
        self._stop_event.set()

    def _transport_label(self, stream_connected: bool) -> str:
        if self.demo:
            return "Demo Mode"
        return "SSE Live" if stream_connected else "HTTP"

    def query_dns(self, params: dict[str, list[str]]) -> dict:
        range_key = params.get("range", ["all"])[0]
        client_filter = params.get("client", [""])[0].strip()
        status_filter = params.get("status", ["all"])[0].strip().lower()
        qtype_filter = params.get("qtype", ["all"])[0].strip().upper()
        search_text = params.get("q", [""])[0].strip().lower()
        hide_ptr = params.get("hide_ptr", ["0"])[0] in ("1", "true", "yes")
        limit = min(max(int(params.get("limit", ["150"])[0]), 10), 1000)
        offset = max(int(params.get("offset", ["0"])[0]), 0)

        with self._lock:
            all_q = list(self.queries)
            all_fw = list(self.events)
            devices_map = dict(self.devices)
            last_sync_ts = self.last_sync_ts
            last_sync_error = self.last_sync_error
            dns_sources = list(self.dns_sources)
            all_sources = list(self.sources)
            stream_connected = self.stream_connected
            wan_iface = self.wan_iface

        now_ts = int(time.time())
        max_ts = all_q[-1].ts if all_q else now_ts
        anchor_ts = max(now_ts, max_ts)
        range_seconds = RANGE_SECONDS.get(range_key, None)

        base_q: list[DnsQuery] = []
        for q in all_q:
            if range_seconds is not None and q.ts < anchor_ts - range_seconds:
                continue
            if hide_ptr and q.qtype == "PTR":
                continue
            base_q.append(q)

        dev_stats: dict[str, dict] = {}
        for q in base_q:
            ds = dev_stats.get(q.client_ip)
            if ds is None:
                ds = {
                    "ip": q.client_ip,
                    "name": q.client_name,
                    "total": 0,
                    "blocked": 0,
                    "cached": 0,
                    "nxdomain": 0,
                    "allowed": 0,
                    "last_seen": q.ts,
                }
                dev_stats[q.client_ip] = ds
            ds["total"] += 1
            ds[q.status] = ds.get(q.status, 0) + 1
            if q.ts > ds["last_seen"]:
                ds["last_seen"] = q.ts

        for ip, name in devices_map.items():
            if ip == "127.0.0.1":
                continue
            if ip not in dev_stats:
                dev_stats[ip] = {
                    "ip": ip,
                    "name": name,
                    "total": 0,
                    "blocked": 0,
                    "cached": 0,
                    "nxdomain": 0,
                    "allowed": 0,
                    "last_seen": 0,
                }

        device_list = sorted(
            dev_stats.values(), key=lambda d: (-d["total"], d["name"].lower())
        )

        filtered: list[DnsQuery] = []
        for q in base_q:
            if client_filter and q.client_ip != client_filter and q.client_name != client_filter:
                continue
            if status_filter not in ("", "all") and q.status != status_filter:
                continue
            if qtype_filter not in ("", "ALL") and q.qtype.upper() != qtype_filter:
                continue
            if search_text:
                hay = f"{q.domain} {q.client_name} {q.client_ip} {' '.join(q.answers)}".lower()
                if search_text not in hay:
                    continue
            filtered.append(q)

        total = len(filtered)
        status_counts = Counter(q.status for q in filtered)
        qtype_counts = Counter(q.qtype for q in filtered)
        top_domains = Counter(q.domain for q in filtered).most_common(15)
        top_blocked = Counter(q.domain for q in filtered if q.status == "blocked").most_common(15)
        top_nxdomain = Counter(q.domain for q in filtered if q.status == "nxdomain").most_common(10)

        timeline = self._build_dns_timeline(filtered)
        span_min = max((filtered[-1].ts - filtered[0].ts) / 60.0, 1.0) if len(filtered) >= 2 else 1.0

        rev = list(reversed(filtered))
        page_rows = [q.to_dict() for q in rev[offset : offset + limit]]

        return {
            "meta": {
                "router_name": self.router_name,
                "router_host": "demo" if self.demo else self.api_url.replace("http://", ""),
                "wan_iface": wan_iface,
                "ip_scope": "IPv4 iptables",
                "transport": self._transport_label(stream_connected),
                "stream_connected": stream_connected,
                "last_sync_ts": last_sync_ts,
                "last_sync_error": last_sync_error,
                "sources": dns_sources,
                "all_sources": all_sources,
                "total_stored": len(all_q),
                "dns_stored": len(all_q),
                "fw_stored": len(all_fw),
                "earliest_ts": all_q[0].ts if all_q else None,
                "latest_ts": all_q[-1].ts if all_q else None,
            },
            "summary": {
                "total": total,
                "allowed": status_counts.get("allowed", 0),
                "cached": status_counts.get("cached", 0),
                "blocked": status_counts.get("blocked", 0),
                "nxdomain": status_counts.get("nxdomain", 0),
                "qpm": round(total / span_min, 1) if total else 0.0,
                "active_clients": sum(1 for d in device_list if d["total"] > 0),
            },
            "devices": device_list,
            "qtypes": [{"type": k, "count": v} for k, v in qtype_counts.most_common(12)],
            "top_domains": [{"domain": d, "count": c} for d, c in top_domains],
            "top_blocked": [{"domain": d, "count": c} for d, c in top_blocked],
            "top_nxdomain": [{"domain": d, "count": c} for d, c in top_nxdomain],
            "timeline": timeline,
            "queries": {
                "total": total,
                "offset": offset,
                "limit": limit,
                "rows": page_rows,
            },
        }

    @staticmethod
    def _build_dns_timeline(filtered: list[DnsQuery]) -> list[dict]:
        if not filtered:
            return []
        t_min, t_max = filtered[0].ts, filtered[-1].ts
        span = max(t_max - t_min, 60)
        step = 60 if span <= 1800 else (300 if span <= 6 * 3600 else (1800 if span <= 36 * 3600 else 3600))
        start, end = (t_min // step) * step, (t_max // step) * step
        buckets: dict[int, dict] = {}
        cur = start
        while cur <= end and len(buckets) < 96:
            buckets[cur] = {
                "ts": cur,
                "label": datetime.fromtimestamp(cur).strftime("%m/%d %H:%M" if span > 86400 else "%H:%M"),
                "allowed": 0, "cached": 0, "blocked": 0, "nxdomain": 0,
            }
            cur += step
        for q in filtered:
            b = (q.ts // step) * step
            if b not in buckets:
                buckets[b] = {
                    "ts": b,
                    "label": datetime.fromtimestamp(b).strftime("%m/%d %H:%M" if span > 86400 else "%H:%M"),
                    "allowed": 0, "cached": 0, "blocked": 0, "nxdomain": 0,
                }
            buckets[b][q.status] = buckets[b].get(q.status, 0) + 1
        return [buckets[k] for k in sorted(buckets)]

    def query_firewall(self, params: dict[str, list[str]]) -> dict:
        verdict_filter = params.get("verdict", ["blocked"])[0].strip().lower()
        range_key = params.get("range", ["all"])[0]
        src_filter = params.get("src", [""])[0].strip()
        cat_filter = params.get("category", ["all"])[0].strip().lower()
        proto_filter = params.get("proto", ["all"])[0].strip().upper()
        port_filter = params.get("port", [""])[0].strip()
        search_text = params.get("q", [""])[0].strip().lower()
        hide_stale = params.get("hide_stale", ["0"])[0] in ("1", "true", "yes")
        limit = min(max(int(params.get("limit", ["120"])[0]), 10), 1000)
        offset = max(int(params.get("offset", ["0"])[0]), 0)

        with self._lock:
            all_ev = list(self.events)
            all_q = list(self.queries)
            counters = dict(self.counters)
            last_sync_ts = self.last_sync_ts
            last_sync_error = self.last_sync_error
            fw_sources = list(self.fw_sources)
            all_sources = list(self.sources)
            stream_connected = self.stream_connected
            wan_iface = self.wan_iface

        verdict_totals = Counter(e.verdict for e in all_ev)
        now_ts = int(time.time())
        max_ts = all_ev[-1].ts if all_ev else now_ts
        anchor_ts = max(now_ts, max_ts)
        range_seconds = RANGE_SECONDS.get(range_key, None)

        filtered: list[FirewallEvent] = []
        for ev in all_ev:
            if verdict_filter in ("blocked", "allowed") and ev.verdict != verdict_filter:
                continue
            if range_seconds is not None and ev.ts < anchor_ts - range_seconds:
                continue
            if hide_stale and ev.category == "stale":
                continue
            if src_filter and ev.src_ip != src_filter and ev.src_name != src_filter:
                continue
            if cat_filter not in ("", "all") and ev.category != cat_filter:
                continue
            if proto_filter not in ("", "ALL") and ev.proto.upper() != proto_filter:
                continue
            if port_filter:
                if port_filter.isdigit():
                    if ev.dpt != int(port_filter):
                        continue
                else:
                    if ev.service.lower() != port_filter.lower() and ev.proto.lower() != port_filter.lower():
                        continue
            if search_text:
                hay = (
                    f"{ev.src_ip} {ev.src_name} {ev.dst_ip} {ev.dst_name} {ev.proto} "
                    f"{ev.dpt or ''} {ev.spt or ''} {ev.service} {ev.action} {ev.category} "
                    f"{' '.join(ev.flags)} {ev.in_iface} {ev.out_iface}"
                ).lower()
                if search_text not in hay:
                    continue
            filtered.append(ev)

        total = len(filtered)
        cat_counts = Counter(ev.category for ev in filtered)
        proto_counts = Counter(ev.proto for ev in filtered)

        src_map: dict[str, dict] = {}
        for ev in filtered:
            if not ev.src_ip:
                continue
            rec = src_map.get(ev.src_ip)
            if rec is None:
                rec = {
                    "ip": ev.src_ip, "name": ev.src_name, "count": 0,
                    "probes": 0, "stale": 0, "ports": set(), "protos": set(), "last_seen": ev.ts,
                }
                src_map[ev.src_ip] = rec
            rec["count"] += 1
            if ev.category == "probe":
                rec["probes"] += 1
            if ev.category == "stale":
                rec["stale"] += 1
            if ev.dpt is not None:
                rec["ports"].add(ev.dpt)
            rec["protos"].add(ev.proto)
            if ev.ts > rec["last_seen"]:
                rec["last_seen"] = ev.ts

        top_sources = [
            {
                "ip": r["ip"], "name": r["name"], "count": r["count"],
                "probes": r["probes"], "stale": r["stale"],
                "unique_ports": len(r["ports"]), "protos": sorted(r["protos"]),
                "last_seen": r["last_seen"],
            }
            for r in sorted(src_map.values(), key=lambda x: (-x["count"], x["ip"]))[:15]
        ]

        port_counts: Counter[tuple[str, str, str]] = Counter()
        for ev in filtered:
            key = (str(ev.dpt), ev.service, ev.proto) if ev.dpt is not None else (ev.proto, ev.service, ev.proto)
            port_counts[key] += 1

        top_ports = [
            {"port": p, "service": svc, "proto": pr, "count": c}
            for (p, svc, pr), c in port_counts.most_common(15)
        ]

        span_min = max((filtered[-1].ts - filtered[0].ts) / 60.0, 1.0) if len(filtered) >= 2 else 1.0
        timeline = self._build_fw_timeline(filtered)
        rev = list(reversed(filtered))
        page_rows = [e.to_dict() for e in rev[offset : offset + limit]]

        return {
            "meta": {
                "router_name": self.router_name,
                "router_host": "demo" if self.demo else self.api_url.replace("http://", ""),
                "wan_iface": wan_iface,
                "ip_scope": "IPv4 iptables",
                "transport": self._transport_label(stream_connected),
                "stream_connected": stream_connected,
                "last_sync_ts": last_sync_ts,
                "last_sync_error": last_sync_error,
                "sources": fw_sources,
                "all_sources": all_sources,
                "total_stored": len(all_ev),
                "dns_stored": len(all_q),
                "fw_stored": len(all_ev),
                "blocked_stored": verdict_totals.get("blocked", 0),
                "allowed_stored": verdict_totals.get("allowed", 0),
                "earliest_ts": filtered[0].ts if filtered else None,
                "latest_ts": filtered[-1].ts if filtered else None,
            },
            "kernel_counters": list(counters.values()),
            "summary": {
                "total": total,
                "probe": cat_counts.get("probe", 0),
                "ping": cat_counts.get("ping", 0),
                "stale": cat_counts.get("stale", 0),
                "other": cat_counts.get("other", 0),
                "outbound": cat_counts.get("outbound", 0),
                "local": cat_counts.get("local", 0),
                "unique_sources": len(src_map),
                "unique_targets": len(port_counts),
                "epm": round(total / span_min, 2) if total else 0.0,
            },
            "top_sources": top_sources,
            "top_ports": top_ports,
            "protos": [{"proto": k, "count": v} for k, v in proto_counts.most_common(10)],
            "timeline": timeline,
            "events": {
                "total": total,
                "offset": offset,
                "limit": limit,
                "rows": page_rows,
            },
        }

    @staticmethod
    def _build_fw_timeline(filtered: list[FirewallEvent]) -> list[dict]:
        if not filtered:
            return []
        t_min, t_max = filtered[0].ts, filtered[-1].ts
        span = max(t_max - t_min, 60)
        step = 60 if span <= 1800 else (300 if span <= 6 * 3600 else (1800 if span <= 36 * 3600 else 3600))
        start, end = (t_min // step) * step, (t_max // step) * step
        buckets: dict[int, dict] = {}
        cur = start
        while cur <= end and len(buckets) < 96:
            buckets[cur] = {
                "ts": cur,
                "label": datetime.fromtimestamp(cur).strftime("%m/%d %H:%M" if span > 86400 else "%H:%M"),
                "probe": 0, "ping": 0, "other": 0, "stale": 0, "outbound": 0, "local": 0,
            }
            cur += step
        for ev in filtered:
            b = (ev.ts // step) * step
            if b not in buckets:
                buckets[b] = {
                    "ts": b,
                    "label": datetime.fromtimestamp(b).strftime("%m/%d %H:%M" if span > 86400 else "%H:%M"),
                    "probe": 0, "ping": 0, "other": 0, "stale": 0, "outbound": 0, "local": 0,
                }
            buckets[b][ev.category] = buckets[b].get(ev.category, 0) + 1
        return [buckets[k] for k in sorted(buckets)]

    def export_dns_csv(self, params: dict[str, list[str]]) -> str:
        p = dict(params)
        p["limit"] = ["1000"]
        p["offset"] = ["0"]
        data = self.query_dns(p)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp", "device", "client_ip", "type", "domain", "status", "upstream", "answers"])
        for row in data["queries"]["rows"]:
            writer.writerow([
                row["ts_iso"], row["client_name"], row["client_ip"], row["qtype"],
                row["domain"], row["status"], row["upstream"], "; ".join(row["answers"]),
            ])
        return buf.getvalue()

    def export_firewall_csv(self, params: dict[str, list[str]]) -> str:
        p = dict(params)
        p["limit"] = ["1000"]
        p["offset"] = ["0"]
        data = self.query_firewall(p)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "timestamp", "verdict", "action", "category", "in_iface", "out_iface", "proto",
            "src_ip", "src_name", "spt", "dst_ip", "dpt", "service", "flags", "length", "ttl",
        ])
        for r in data["events"]["rows"]:
            writer.writerow([
                r["ts_iso"], r["verdict"], r["action"], r["category"], r["in_iface"], r["out_iface"],
                r["proto"], r["src_ip"], r["src_name"], r["spt"] or "", r["dst_ip"], r["dpt"] or "",
                r["service"], " ".join(r["flags"]), r["length"] or "", r["ttl"] or "",
            ])
        return buf.getvalue()


def make_handler(store: UnifiedStore) -> type[BaseHTTPRequestHandler]:
    static_root = STATIC_DIR.resolve()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, obj: dict, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_csv(self, content: str, filename: str) -> None:
            csv_bytes = content.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self.end_headers()
            self.wfile.write(csv_bytes)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            params = parse_qs(parsed.query)

            if path == "/api/dns":
                self._send_json(store.query_dns(params))
                return
            if path == "/api/firewall":
                self._send_json(store.query_firewall(params))
                return
            if path == "/api/export/dns.csv":
                self._send_csv(store.export_dns_csv(params), "router-dns-queries.csv")
                return
            if path == "/api/export/firewall.csv":
                self._send_csv(store.export_firewall_csv(params), "router-firewall-logs.csv")
                return

            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (static_root / rel).resolve()
            if not target.is_relative_to(static_root) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            ctype, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            if urlparse(self.path).path == "/api/sync":
                res = store.sync_from_router()
                code = HTTPStatus.OK if res.get("status") != "error" else HTTPStatus.BAD_GATEWAY
                self._send_json(res, status=code)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

    return Handler


def _non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return parsed


def main() -> None:
    ap = argparse.ArgumentParser(description="DD-WRT Unified DNS + Firewall Telemetry Dashboard (HTTP/SSE)")
    ap.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8787, help="HTTP port (default: 8787)")
    ap.add_argument("--api", default=DEFAULT_ROUTER_API, help="Router nflogd HTTP API URL")
    ap.add_argument("--token-file", default=DEFAULT_TOKEN_FILE, help="Bearer token file path")
    ap.add_argument(
        "--router-name",
        default=DEFAULT_ROUTER_NAME,
        help="Router display name (default: ROUTER_NAME env var or 'DD-WRT Router')",
    )
    ap.add_argument(
        "--wan-iface",
        default=DEFAULT_WAN_IFACE,
        help="WAN interface name for outbound/counter matching (default: router /api/meta or 'wan'; env: WAN_IFACE)",
    )
    ap.add_argument(
        "--retain-days",
        type=_non_negative_int,
        default=DEFAULT_RETAIN_DAYS,
        help="Prune managed local archives older than N days (0 disables; env: RETAIN_DAYS, default: 30)",
    )
    ap.add_argument(
        "--max-archives",
        type=_non_negative_int,
        default=DEFAULT_MAX_ARCHIVES,
        help="Keep at most N newest managed local archives per prefix (0 disables; env: MAX_ARCHIVES, default: 0)",
    )
    ap.add_argument(
        "--data-dir",
        default="",
        help="Local cache directory (default: dashboard/data)",
    )
    ap.add_argument(
        "--import-legacy-dir",
        action="append",
        default=[],
        help="Legacy data directory to import non-destructively (repeatable)",
    )
    ap.add_argument("--no-legacy-import", action="store_true", help="Disable legacy cache import")
    ap.add_argument("--no-initial-sync", action="store_true", help="Skip initial sync on startup")
    ap.add_argument("--demo", action="store_true", help="Run with synthetic demo data (no router required)")
    args = ap.parse_args()

    legacy_dirs = [Path(p) for p in args.import_legacy_dir] if args.import_legacy_dir else None
    store = UnifiedStore(
        args.api,
        args.token_file,
        router_name=args.router_name,
        demo=args.demo,
        retain_days=args.retain_days,
        max_archives=args.max_archives,
        data_dir=Path(args.data_dir) if args.data_dir else None,
        wan_iface=args.wan_iface,
        legacy_dirs=legacy_dirs,
        auto_import_legacy=not args.no_legacy_import,
    )
    if args.demo:
        print(
            f"[demo] Loaded {len(store.queries)} DNS queries and {len(store.events)} firewall events in memory",
            flush=True,
        )
    else:
        if store.last_import and store.last_import.get("status") == "ok":
            cf = len(store.last_import.get("copied_files", []))
            ca = len(store.last_import.get("copied_archives", []))
            if cf or ca:
                print(
                    f"[import] Non-destructively imported {cf} file(s) and {ca} archive(s) from legacy cache",
                    flush=True,
                )
        if not args.no_initial_sync:
            print(f"[sync] Pulling telemetry via HTTP from {args.api} ...", flush=True)
            res = store.sync_from_router()
            if res.get("status") == "ok":
                print(
                    f"[sync] Loaded {res['total_queries']} DNS queries and {res['total_events']} firewall events",
                    flush=True,
                )
            else:
                print(f"[sync] Initial sync warning: {res.get('error')}", flush=True)
        store.start_background_stream()

    server = ThreadingHTTPServer((args.bind, args.port), make_handler(store))
    mode_label = "demo mode" if args.demo else "live SSE active"
    print(
        f"[ready] Unified Dashboard running at http://{args.bind}:{args.port} ({mode_label})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[stop] Shutting down.", flush=True)
        store.stop()
        server.server_close()


if __name__ == "__main__":
    main()
