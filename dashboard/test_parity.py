#!/usr/bin/env python3
"""Side-by-side parity tests comparing legacy DNS/Firewall servers against UnifiedStore."""

from __future__ import annotations

import gzip
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

from server import UnifiedStore

REPO_DIR = Path(__file__).resolve().parent.parent

FIXTURE_CONF = """
dhcp-host=id:*,02:00:00:00:00:10,192.168.1.10,workstation
dhcp-host=id:*,02:00:00:00:00:35,192.168.1.35,smart-tv
""".strip()

FIXTURE_LEASES = """
1795409793 02:00:00:00:00:22 192.168.1.22 phone 01:02:00:00:00:00:22 11
""".strip()

FIXTURE_DNS_ARCHIVE = """
Nov 21 23:40:01 dnsmasq[3630]: query[A] archived.example.com from 192.168.1.10
Nov 21 23:40:01 dnsmasq[3630]: forwarded archived.example.com to 94.140.14.14
Nov 21 23:40:01 dnsmasq[3630]: reply archived.example.com is 198.51.100.10
""".strip()

FIXTURE_DNS_LIVE = """
Nov 22 00:10:01 dnsmasq[3630]: query[A] api.github.com from 192.168.1.10
Nov 22 00:10:01 dnsmasq[3630]: forwarded api.github.com to 94.140.14.14
Nov 22 00:10:01 dnsmasq[3630]: reply api.github.com is 140.82.114.6
Nov 22 00:10:05 dnsmasq[3630]: query[A] ads.doubleclick.net from 192.168.1.35
Nov 22 00:10:05 dnsmasq[3630]: reply ads.doubleclick.net is 0.0.0.0
Nov 22 00:10:08 dnsmasq[3630]: query[PTR] 6.114.82.140.in-addr.arpa from 192.168.1.10
Nov 22 00:10:08 dnsmasq[3630]: cached 140.82.114.6 is NXDOMAIN
Nov 22 00:10:12 dnsmasq[3630]: query[AAAA] cloudflare.com from 192.168.1.22
Nov 22 00:10:12 dnsmasq[3630]: cached cloudflare.com is 2606:4700::6810:85e5
""".strip()

FIXTURE_FW_ARCHIVE = """
Nov 21 23:41:00.100 router kern.warn kernel: [1795334460.100000] DROP IN=wan OUT= SRC=198.51.100.14 DST=203.0.113.10 LEN=60 TTL=54 ID=100 PROTO=TCP SPT=50001 DPT=22 SYN
""".strip()

FIXTURE_FW_DROP = """
Nov 22 00:11:00.250 router kern.warn kernel: [1795336260.250000] DROP IN=wan OUT= SRC=198.51.100.14 DST=203.0.113.10 LEN=60 TTL=54 ID=101 PROTO=TCP SPT=50002 DPT=3389 SYN
Nov 22 00:11:05.500 router kern.warn kernel: [1795336265.500000] DROP IN=wan OUT= SRC=140.82.114.6 DST=203.0.113.10 LEN=94 TTL=52 ID=0 PROTO=UDP SPT=443 DPT=41234 LEN=74
Nov 22 00:11:10.000 router kern.warn kernel: [1795336270.000000] DROP IN=wan OUT= SRC=192.0.2.194 DST=203.0.113.10 LEN=48 TTL=232 ID=200 PROTO=ICMP TYPE=8 CODE=0
""".strip()

FIXTURE_FW_ACCEPT = """
Nov 22 00:11:15.100 router kern.info kernel: [1795336275.100000] ACCEPT IN=br0 OUT=wan SRC=192.168.1.10 DST=140.82.114.6 LEN=60 TTL=63 ID=300 PROTO=TCP SPT=52000 DPT=443 SYN
Nov 22 00:11:20.200 router kern.info kernel: [1795336280.200000] ACCEPT IN=br0 OUT= SRC=192.168.1.22 DST=192.168.1.1 LEN=68 TTL=64 ID=301 PROTO=UDP SPT=53100 DPT=53 LEN=48
""".strip()

FIXTURE_IPTABLES = """
Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
  309 14352 DROP       tcp  --  wan    *       0.0.0.0/0            0.0.0.0/0            tcp dpt:2222
 1949  103K DROP       tcp  --  wan    *       0.0.0.0/0            0.0.0.0/0            tcp dpt:22
 3625  193K logdrop    all  --  wan    *       0.0.0.0/0            0.0.0.0/0            -m psd --psd-weight-threshold 15
 5118  239K logdrop    all  --  *      *       0.0.0.0/0            0.0.0.0/0            state INVALID
 1980 85164 logdrop    icmp --  wan    *       0.0.0.0/0            0.0.0.0/0
Chain tarpit (5 references)
 129K 6519K DROP       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0
""".strip()


def _load_legacy_server(legacy_dir: Path, unique_name: str):
    """Import a legacy server.py cleanly with its sibling parser.py isolated from sys.modules."""
    saved_parser = sys.modules.pop("parser", None)
    saved_path = list(sys.path)
    try:
        sys.path.insert(0, str(legacy_dir))
        p_spec = importlib.util.spec_from_file_location("parser", legacy_dir / "parser.py")
        p_mod = importlib.util.module_from_spec(p_spec)
        assert p_spec and p_spec.loader
        sys.modules["parser"] = p_mod
        p_spec.loader.exec_module(p_mod)

        s_spec = importlib.util.spec_from_file_location(unique_name, legacy_dir / "server.py")
        s_mod = importlib.util.module_from_spec(s_spec)
        assert s_spec and s_spec.loader
        s_spec.loader.exec_module(s_mod)
        return s_mod
    finally:
        sys.modules.pop("parser", None)
        if saved_parser is not None:
            sys.modules["parser"] = saved_parser
        sys.path[:] = saved_path


def _populate_fixture_dir(data_dir: Path) -> None:
    (data_dir / "archives").mkdir(parents=True, exist_ok=True)
    (data_dir / "dnsmasq.conf").write_text(FIXTURE_CONF, encoding="utf-8")
    (data_dir / "dnsmasq.leases").write_text(FIXTURE_LEASES, encoding="utf-8")
    (data_dir / "iptables.txt").write_text(FIXTURE_IPTABLES, encoding="utf-8")
    (data_dir / "archives" / "dns-20261121-235500.log.gz").write_bytes(
        gzip.compress((FIXTURE_DNS_ARCHIVE + "\n").encode("utf-8"))
    )
    (data_dir / "dns.log").write_text(FIXTURE_DNS_LIVE + "\n", encoding="utf-8")
    (data_dir / "archives" / "fw-drop-20261121-235500.log.gz").write_bytes(
        gzip.compress((FIXTURE_FW_ARCHIVE + "\n").encode("utf-8"))
    )
    (data_dir / "fw-drop.log").write_text(FIXTURE_FW_DROP + "\n", encoding="utf-8")
    (data_dir / "fw-accept.log").write_text(FIXTURE_FW_ACCEPT + "\n", encoding="utf-8")


class SideBySideParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.legacy_dns_mod = _load_legacy_server(REPO_DIR / "dns-dashboard", "legacy_dns_server")
        cls.legacy_fw_mod = _load_legacy_server(REPO_DIR / "firewall-dashboard", "legacy_fw_server")

    def test_dns_and_firewall_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dns_dir = root / "legacy_dns"
            fw_dir = root / "legacy_fw"
            uni_dir = root / "unified"
            for d in (dns_dir, fw_dir, uni_dir):
                _populate_fixture_dir(d)

            legacy_dns = self.legacy_dns_mod.DashboardStore(data_dir=dns_dir, router_name="ParityRouter")
            legacy_fw = self.legacy_fw_mod.FirewallStore(data_dir=fw_dir, router_name="ParityRouter")
            unified = UnifiedStore(
                data_dir=uni_dir,
                router_name="ParityRouter",
                auto_import_legacy=False,
            )

            # Intentional unified meta additions on /api/dns and /api/firewall
            dns_intentional_meta_keys = {"wan_iface", "ip_scope", "dns_stored", "fw_stored", "all_sources"}
            fw_intentional_meta_keys = {"dns_stored", "fw_stored", "all_sources"}

            dns_param_cases = [
                {"range": ["all"]},
                {"range": ["all"], "hide_ptr": ["1"]},
                {"range": ["all"], "client": ["192.168.1.10"]},
                {"range": ["all"], "status": ["blocked"]},
                {"range": ["all"], "qtype": ["AAAA"]},
                {"range": ["all"], "q": ["github"]},
                {"range": ["all"], "limit": ["10"], "offset": ["1"]},
            ]
            for params in dns_param_cases:
                with self.subTest(dns_params=params):
                    exp = legacy_dns.query_view(params)
                    got = unified.query_dns(params)
                    got_meta_trimmed = {
                        k: v for k, v in got["meta"].items() if k not in dns_intentional_meta_keys
                    }
                    self.assertEqual(got_meta_trimmed, exp["meta"])
                    for key in (
                        "summary", "devices", "qtypes", "top_domains",
                        "top_blocked", "top_nxdomain", "timeline", "queries",
                    ):
                        self.assertEqual(got[key], exp[key], msg=f"DNS mismatch on {key}")
                    self.assertEqual(unified.export_dns_csv(params), legacy_dns.export_csv(params))

            fw_param_cases = [
                {"verdict": ["blocked"], "range": ["all"]},
                {"verdict": ["allowed"], "range": ["all"]},
                {"verdict": ["all"], "range": ["all"]},
                {"verdict": ["blocked"], "range": ["all"], "hide_stale": ["1"]},
                {"verdict": ["blocked"], "range": ["all"], "src": ["198.51.100.14"]},
                {"verdict": ["blocked"], "range": ["all"], "category": ["probe"]},
                {"verdict": ["all"], "range": ["all"], "proto": ["TCP"]},
                {"verdict": ["all"], "range": ["all"], "port": ["443"]},
                {"verdict": ["all"], "range": ["all"], "q": ["workstation"]},
                {"verdict": ["all"], "range": ["all"], "limit": ["10"], "offset": ["1"]},
            ]
            for params in fw_param_cases:
                with self.subTest(fw_params=params):
                    exp = legacy_fw.query_view(params)
                    got = unified.query_firewall(params)
                    got_meta_trimmed = {
                        k: v for k, v in got["meta"].items() if k not in fw_intentional_meta_keys
                    }
                    self.assertEqual(got_meta_trimmed, exp["meta"])
                    for key in (
                        "kernel_counters", "summary", "top_sources",
                        "top_ports", "protos", "timeline", "events",
                    ):
                        self.assertEqual(got[key], exp[key], msg=f"FW mismatch on {key}")
                    self.assertEqual(unified.export_firewall_csv(params), legacy_fw.export_csv(params))


if __name__ == "__main__":
    unittest.main()
