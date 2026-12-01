#!/usr/bin/env python3
"""Unit and HTTP integration tests for unified dashboard sync, retention, migration, and API."""

import gzip
import http.client
import json
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import common
import server


class UnifiedServerSyncAndRetentionTests(unittest.TestCase):
    def _make_store(
        self,
        tmp_dir: Path,
        retain_days: int = 30,
        max_archives: int = 0,
        auto_import_legacy: bool = False,
        legacy_dirs: list[Path] | None = None,
    ) -> server.UnifiedStore:
        token = tmp_dir / "nflogd.token"
        token.write_text("test-token\n", encoding="utf-8")
        return server.UnifiedStore(
            api_url="http://127.0.0.1:8789",
            token_file=str(token),
            router_name="TestRouter",
            demo=False,
            retain_days=retain_days,
            max_archives=max_archives,
            data_dir=tmp_dir / "data",
            legacy_dirs=legacy_dirs,
            auto_import_legacy=auto_import_legacy,
        )

    def test_first_sync_tolerates_null_and_empty_archives(self) -> None:
        dns_log = (
            "Nov 22 03:00:01 dnsmasq[1234]: query[A] api.github.com from 192.168.1.10\n"
            "Nov 22 03:00:01 dnsmasq[1234]: forwarded api.github.com to 94.140.14.14\n"
            "Nov 22 03:00:01 dnsmasq[1234]: reply api.github.com is 140.82.114.6\n"
        ).encode("utf-8")
        drop_log = (
            "Nov 22 03:00:01 router kern.info kernel: [10.000000] DROP "
            "IN=wan OUT= SRC=198.51.100.20 DST=203.0.113.10 LEN=60 TTL=54 "
            "ID=1001 PROTO=TCP SPT=51234 DPT=3389 SYN\n"
        ).encode("utf-8")
        accept_log = (
            "Nov 22 03:00:02 router kern.info kernel: [11.000000] ACCEPT "
            "IN=br0 OUT=wan SRC=192.168.1.10 DST=140.82.114.6 LEN=60 TTL=63 "
            "ID=1002 PROTO=TCP SPT=52000 DPT=443 SYN\n"
        ).encode("utf-8")

        for archives_value in (None, []):
            with self.subTest(archives=archives_value):
                with tempfile.TemporaryDirectory() as td:
                    store = self._make_store(Path(td))
                    meta_payload = json.dumps(
                        {
                            "iptables": "",
                            "dnsmasq_conf": "dhcp-host=aa:bb:cc:dd:ee:ff,workstation,192.168.1.10\n",
                            "leases": "",
                            "wan_iface": "eth0",
                            "archives": archives_value,
                        }
                    ).encode("utf-8")

                    def fake_http_get(path: str, timeout: int = 15):
                        if path == "/api/meta":
                            return meta_payload, {}
                        if path.startswith("/api/tail?file=dns&"):
                            return dns_log, {"x-next-offset": str(len(dns_log)), "x-file-inode": "101"}
                        if path.startswith("/api/tail?file=dns_prev"):
                            return b"", {"x-next-offset": "0", "x-file-inode": "0"}
                        if path.startswith("/api/tail?file=drop&"):
                            return drop_log, {"x-next-offset": str(len(drop_log)), "x-file-inode": "201"}
                        if path.startswith("/api/tail?file=accept&"):
                            return accept_log, {"x-next-offset": str(len(accept_log)), "x-file-inode": "202"}
                        raise AssertionError(f"Unexpected HTTP path: {path}")

                    with mock.patch.object(store, "_http_get", side_effect=fake_http_get):
                        res = store.sync_from_router()

                    self.assertEqual(res["status"], "ok")
                    self.assertEqual(res["new_archives"], 0)
                    self.assertEqual(res["total_queries"], 1)
                    self.assertEqual(res["total_events"], 2)
                    self.assertEqual(store.wan_iface, "eth0")
                    self.assertEqual(store.queries[0].client_name, "workstation")
                    self.assertEqual({e.verdict for e in store.events}, {"blocked", "allowed"})

    def test_prune_local_archives_per_prefix_and_preserves_unrelated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            archives_dir = Path(td) / "archives"
            archives_dir.mkdir(parents=True)

            now = datetime(2026, 11, 22, 12, 0, 0)
            old_dns = f"dns-{(now - timedelta(days=45)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            mid_dns = f"dns-{(now - timedelta(days=10)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            new_dns = f"dns-{(now - timedelta(days=1)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            expired_drop = f"fw-drop-{(now - timedelta(days=40)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            new_drop = f"fw-drop-{(now - timedelta(days=1)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            new_accept = f"fw-accept-{(now - timedelta(days=2)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            new_syslog = f"syslog-{(now - timedelta(days=2)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            unrelated = "custom-export.csv"
            subdir = archives_dir / "dns-20200101-000000.log.gz"
            subdir.mkdir()

            for fname in (
                old_dns, mid_dns, new_dns, expired_drop, new_drop, new_accept, new_syslog, unrelated
            ):
                (archives_dir / fname).write_bytes(b"data")

            deleted = common.prune_local_archives(
                archives_dir,
                retain_days=30,
                max_archives=1,
                now_ts=int(now.timestamp()),
            )

            self.assertEqual(deleted, sorted([old_dns, mid_dns, expired_drop]))
            self.assertTrue((archives_dir / new_dns).exists())
            self.assertTrue((archives_dir / new_drop).exists())
            self.assertTrue((archives_dir / new_accept).exists())
            self.assertTrue((archives_dir / new_syslog).exists())
            self.assertTrue((archives_dir / unrelated).exists())
            self.assertTrue(subdir.is_dir())

    def test_sync_skips_expired_and_applies_max_archives_across_all_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td), retain_days=7, max_archives=1)
            now = datetime.now()
            expired_dns = f"dns-{(now - timedelta(days=20)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            older_drop = f"fw-drop-{(now - timedelta(days=2)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            newer_drop = f"fw-drop-{(now - timedelta(days=1)).strftime('%Y%m%d-%H%M%S')}.log.gz"
            newer_dns = f"dns-{(now - timedelta(days=1)).strftime('%Y%m%d-%H%M%S')}.log.gz"

            dns_gz = gzip.compress(
                b"Nov 21 03:00:01 dnsmasq[1234]: query[A] latest.example.com from 192.168.1.10\n"
                b"Nov 21 03:00:01 dnsmasq[1234]: reply latest.example.com is 198.51.100.2\n"
            )
            fw_gz = gzip.compress(
                b"Nov 21 03:00:01 router kern.info kernel: [1.0] DROP "
                b"IN=wan OUT= SRC=198.51.100.30 DST=203.0.113.10 LEN=40 TTL=55 "
                b"ID=101 PROTO=TCP SPT=40000 DPT=22 SYN\n"
            )
            meta_payload = json.dumps(
                {
                    "iptables": "",
                    "dnsmasq_conf": "",
                    "leases": "",
                    "archives": [expired_dns, older_drop, newer_drop, newer_dns],
                }
            ).encode("utf-8")

            requested_archives: list[str] = []

            def fake_http_get(path: str, timeout: int = 15):
                if path == "/api/meta":
                    return meta_payload, {}
                if path.startswith("/api/archive?"):
                    requested_archives.append(path)
                    if "dns-" in path:
                        return dns_gz, {}
                    return fw_gz, {}
                if path.startswith("/api/tail?"):
                    return b"", {"x-next-offset": "0", "x-file-inode": "1"}
                raise AssertionError(f"Unexpected HTTP path: {path}")

            with mock.patch.object(store, "_http_get", side_effect=fake_http_get):
                res1 = store.sync_from_router()
                res2 = store.sync_from_router()

            self.assertEqual(res1["status"], "ok")
            self.assertEqual(res1["new_archives"], 2)
            self.assertEqual(res2["new_archives"], 0)
            self.assertEqual(
                sorted(requested_archives),
                sorted([f"/api/archive?name={newer_dns}", f"/api/archive?name={newer_drop}"]),
            )
            self.assertFalse((store.archives_dir / expired_dns).exists())
            self.assertFalse((store.archives_dir / older_drop).exists())
            self.assertTrue((store.archives_dir / newer_dns).exists())
            self.assertTrue((store.archives_dir / newer_drop).exists())

    def test_legacy_cache_import_is_non_destructive_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            legacy_dns = root / "dns-dashboard" / "data"
            legacy_fw = root / "firewall-dashboard" / "data"
            (legacy_dns / "archives").mkdir(parents=True)
            (legacy_fw / "archives").mkdir(parents=True)

            dns_arch_name = "dns-20261120-035500.log.gz"
            fw_arch_name = "fw-drop-20261120-035500.log.gz"
            dns_arch_bytes = gzip.compress(
                b"Nov 20 03:00:01 dnsmasq[1234]: query[A] old.example.com from 192.168.1.10\n"
                b"Nov 20 03:00:01 dnsmasq[1234]: reply old.example.com is 198.51.100.5\n"
            )
            fw_arch_bytes = gzip.compress(
                b"Nov 20 03:00:02 router kern.info kernel: [1795162802.0] DROP "
                b"IN=wan OUT= SRC=198.51.100.9 DST=203.0.113.10 LEN=60 TTL=54 ID=1 PROTO=TCP SPT=5000 DPT=22 SYN\n"
            )
            (legacy_dns / "archives" / dns_arch_name).write_bytes(dns_arch_bytes)
            (legacy_dns / "dnsmasq.conf").write_text(
                "dhcp-host=aa:bb:cc:dd:ee:ff,workstation,192.168.1.10\n", encoding="utf-8"
            )
            (legacy_fw / "archives" / fw_arch_name).write_bytes(fw_arch_bytes)
            (legacy_fw / "wan_iface.txt").write_text("eth0\n", encoding="utf-8")

            target_dir = root / "unified-data"
            target_dir.mkdir(parents=True)
            # Pre-existing file in target must NOT be overwritten
            (target_dir / "wan_iface.txt").write_text("ppp0\n", encoding="utf-8")

            res1 = common.import_legacy_data(target_dir, legacy_dirs=[legacy_dns, legacy_fw])
            self.assertEqual(res1["status"], "ok")
            self.assertIn(dns_arch_name, res1["copied_archives"])
            self.assertIn(fw_arch_name, res1["copied_archives"])
            self.assertIn("wan_iface.txt", res1["skipped_existing"])
            self.assertEqual((target_dir / "wan_iface.txt").read_text(encoding="utf-8"), "ppp0\n")

            # Originals remain completely untouched
            self.assertEqual((legacy_dns / "archives" / dns_arch_name).read_bytes(), dns_arch_bytes)
            self.assertEqual((legacy_fw / "archives" / fw_arch_name).read_bytes(), fw_arch_bytes)

            # Deleting an imported archive later should NOT cause re-import on restart
            (target_dir / "archives" / dns_arch_name).unlink()
            res2 = common.import_legacy_data(target_dir, legacy_dirs=[legacy_dns, legacy_fw])
            self.assertEqual(res2["status"], "already_imported")
            self.assertFalse((target_dir / "archives" / dns_arch_name).exists())

            # UnifiedStore respects the pruning (does not re-import) and loads remaining data
            store = server.UnifiedStore(
                demo=False,
                data_dir=target_dir,
                legacy_dirs=[legacy_dns, legacy_fw],
                auto_import_legacy=True,
            )
            self.assertEqual(store.wan_iface, "ppp0")
            self.assertEqual(len(store.queries), 0)
            self.assertEqual(len(store.events), 1)

            # Fresh target_dir auto-imports both DNS and Firewall archives on startup
            fresh_dir = root / "unified-fresh"
            store2 = server.UnifiedStore(
                demo=False,
                data_dir=fresh_dir,
                legacy_dirs=[legacy_dns, legacy_fw],
                auto_import_legacy=True,
            )
            self.assertEqual(store2.wan_iface, "eth0")
            self.assertEqual(len(store2.queries), 1)
            self.assertEqual(store2.queries[0].domain, "old.example.com")
            self.assertEqual(len(store2.events), 1)

    def test_dns_reload_preserves_live_firewall_events(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td))
            fw_line = (
                "Nov 22 03:00:02 router kern.info kernel: [1795354802.100000] ACCEPT "
                "IN=br0 OUT=wan SRC=192.168.1.10 DST=140.82.114.6 LEN=60 TTL=63 "
                "ID=2001 PROTO=TCP SPT=52001 DPT=443 SYN"
            )
            store._ingest_sse_line("accept", fw_line)
            self.assertEqual(len(store.events), 1)

            store._ingest_sse_line(
                "dns",
                "Nov 22 03:00:03 dnsmasq[1234]: query[A] example.org from 192.168.1.10",
            )
            store._ingest_sse_line(
                "dns",
                "Nov 22 03:00:03 dnsmasq[1234]: reply example.org is 93.184.216.34",
            )

            with mock.patch.object(
                server,
                "load_all_firewall_logs",
                side_effect=AssertionError("DNS reload must not reload firewall logs"),
            ):
                store.reload_dns_local()

            self.assertEqual(len(store.queries), 1)
            self.assertEqual(store.queries[0].domain, "example.org")
            self.assertEqual(len(store.events), 1)
            self.assertEqual(store.events[0].dst_ip, "140.82.114.6")

    def test_full_reload_merges_intervening_firewall_sse_events(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td))
            initial_drop = (
                "Nov 22 03:00:01 router kern.info kernel: [1795354801.000000] DROP "
                "IN=wan OUT= SRC=198.51.100.20 DST=203.0.113.10 LEN=60 TTL=54 "
                "ID=1001 PROTO=TCP SPT=51234 DPT=3389 SYN\n"
            )
            (store.data_dir / "fw-drop.log").write_text(initial_drop, encoding="utf-8")
            store.reload_local()
            self.assertEqual(len(store.events), 1)

            intervening_accept = (
                "Nov 22 03:00:05 router kern.info kernel: [1795354805.250000] ACCEPT "
                "IN=br0 OUT=wan SRC=192.168.1.10 DST=140.82.114.6 LEN=60 TTL=63 "
                "ID=2002 PROTO=TCP SPT=52002 DPT=443 SYN"
            )
            real_loader = server.load_all_firewall_logs
            injected = False

            def racy_loader(data_dir: Path, devices: dict[str, str], wan_iface: str = "wan"):
                nonlocal injected
                result = real_loader(data_dir, devices, wan_iface=wan_iface)
                if not injected:
                    injected = True
                    # Simulate live SSE firewall event arriving after disk snapshot read,
                    # before reload_local acquires self._lock to replace self.events.
                    store._ingest_sse_line("accept", intervening_accept)
                return result

            with mock.patch.object(server, "load_all_firewall_logs", side_effect=racy_loader):
                store.reload_local()

            self.assertTrue(injected)
            self.assertEqual(len(store.events), 2)
            self.assertEqual([e.action for e in store.events], ["DROP", "ACCEPT"])
            self.assertEqual(store.events[1].dst_ip, "140.82.114.6")

            # Subsequent reload deduplicates the now-on-disk event cleanly
            store.reload_local()
            self.assertEqual(len(store.events), 2)


class _DummyServer:
    server_name = "localhost"
    server_port = 8787


class UnifiedHttpIntegrationTests(unittest.TestCase):
    @staticmethod
    def _dispatch(handler_cls, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        client_sock, server_sock = socket.socketpair()
        try:
            def run_handler() -> None:
                try:
                    handler_cls(server_sock, ("127.0.0.1", 0), _DummyServer())
                finally:
                    server_sock.close()

            t = threading.Thread(target=run_handler, daemon=True)
            t.start()

            req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            client_sock.sendall(req.encode("ascii"))

            class _SockResp(http.client.HTTPResponse):
                pass

            resp = _SockResp(client_sock)
            resp.begin()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
            resp.close()
            t.join(timeout=2)
            return status, headers, body
        finally:
            client_sock.close()

    def test_demo_http_endpoints_and_path_traversal_guard(self) -> None:
        store = server.UnifiedStore(demo=True, router_name="IntegrationRouter")
        handler_cls = server.make_handler(store)

        for path in ("/", "/styles.css", "/app.js"):
            status, _hdrs, body = self._dispatch(handler_cls, "GET", path)
            self.assertEqual(status, 200)
            self.assertGreater(len(body), 100)

        status, _hdrs, body = self._dispatch(handler_cls, "GET", "/api/dns")
        self.assertEqual(status, 200)
        dns_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(dns_payload["meta"]["router_name"], "IntegrationRouter")
        self.assertGreater(dns_payload["summary"]["total"], 0)
        self.assertIn("queries", dns_payload)

        status, _hdrs, body = self._dispatch(handler_cls, "GET", "/api/firewall?verdict=all")
        self.assertEqual(status, 200)
        fw_payload = json.loads(body.decode("utf-8"))
        self.assertGreater(fw_payload["summary"]["total"], 0)
        self.assertIn("kernel_counters", fw_payload)
        self.assertIn("events", fw_payload)

        status, _hdrs, body = self._dispatch(handler_cls, "GET", "/api/export/dns.csv")
        self.assertEqual(status, 200)
        self.assertTrue(body.decode("utf-8").startswith("timestamp,device,client_ip,type,domain"))

        status, _hdrs, body = self._dispatch(handler_cls, "GET", "/api/export/firewall.csv")
        self.assertEqual(status, 200)
        self.assertTrue(body.decode("utf-8").startswith("timestamp,verdict,action,category,in_iface"))

        status, _hdrs, body = self._dispatch(handler_cls, "POST", "/api/sync")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["status"], "ok")

        # Path traversal must be rejected with 404
        status, _hdrs, _body = self._dispatch(handler_cls, "GET", "/../server.py")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
