"""Unit tests for unified DNS & Firewall log parsers and shared device map."""

import unittest

from common import parse_device_map
from dns_parser import parse_lines as parse_dns_lines
from dns_parser import ptr_domain_to_ip
from firewall_parser import parse_iptables_counters
from firewall_parser import parse_lines as parse_fw_lines

SAMPLE_CONF = """
dhcp-host=id:*,02:00:00:00:00:52,192.168.1.52,smart-tv
dhcp-host=id:*,02:00:00:00:00:60,02:00:00:00:00:61,02:00:00:00:00:62,192.168.1.60,laptop
"""

SAMPLE_LEASES = """
1795409793 02:00:00:00:00:19 192.168.1.119 phone 01:02:00:00:00:00:19 11
"""

SAMPLE_DNS_LOGS = """
Nov 21 23:43:12 dnsmasq[3630]: query[A] cloudflare.com from 192.168.1.1
Nov 21 23:43:12 dnsmasq[3630]: forwarded cloudflare.com to 94.140.14.14
Nov 21 23:43:12 dnsmasq[3630]: query[AAAA] cloudflare.com from 192.168.1.1
Nov 21 23:43:12 dnsmasq[3630]: forwarded cloudflare.com to 94.140.14.14
Nov 21 23:43:12 dnsmasq[3630]: reply cloudflare.com is 104.16.133.229
Nov 21 23:43:12 dnsmasq[3630]: reply cloudflare.com is 2606:4700::6810:84e5
Nov 21 23:43:12 dnsmasq[3630]: query[PTR] 229.133.16.104.in-addr.arpa from 192.168.1.1
Nov 21 23:43:12 dnsmasq[3630]: forwarded 229.133.16.104.in-addr.arpa to 94.140.14.14
Nov 21 23:43:12 dnsmasq[3630]: reply 104.16.133.229 is NXDOMAIN
Nov 21 23:43:16 dnsmasq[3630]: query[A] play.googleapis.com from 192.168.1.60
Nov 21 23:43:16 dnsmasq[3630]: cached play.googleapis.com is 172.217.118.4
Nov 21 23:43:20 dnsmasq[3630]: query[A] ads.doubleclick.net from 192.168.1.52
Nov 21 23:43:20 dnsmasq[3630]: forwarded ads.doubleclick.net to 94.140.14.14
Nov 21 23:43:20 dnsmasq[3630]: reply ads.doubleclick.net is 0.0.0.0
Nov 21 23:43:25 dnsmasq[3630]: query[AAAA] metrics.example.com from 192.168.1.119
Nov 21 23:43:25 dnsmasq[3630]: cached metrics.example.com is ::
Nov 21 23:43:26 dnsmasq[3630]: query[HTTPS] api.example.org from 192.168.1.60
Nov 21 23:43:26 dnsmasq[3630]: query[A] api.example.org from 192.168.1.60
Nov 21 23:43:26 dnsmasq[3630]: cached api.example.org is 203.0.113.47
Nov 21 23:43:26 dnsmasq[3630]: cached api.example.org is <HTTPS>
""".strip().splitlines()

SAMPLE_FW_LINES = """
Nov 21 23:44:27.030 router kern.warn kernel: [593152.396081] DROP IN=wan OUT= MAC=aa:bb SRC=198.51.100.94 DST=203.0.113.10 LEN=68 TOS=0x00 PREC=0x40 TTL=242 ID=54321 PROTO=4 MARK=0x100000
Nov 21 23:46:23.889 router kern.warn kernel: [593269.243374] DROP IN=wan OUT= MAC=aa:bb SRC=198.51.100.4 DST=203.0.113.10 LEN=94 TOS=0x00 PREC=0x40 TTL=52 ID=0 DF PROTO=UDP SPT=443 DPT=37409 LEN=74 MARK=0x100000
Nov 21 23:47:13.400 router kern.warn kernel: [593318.774480] DROP IN=wan OUT= MAC=aa:bb SRC=192.0.2.59 DST=203.0.113.10 LEN=42 TOS=0x00 PREC=0x40 TTL=51 ID=52312 DF PROTO=UDP SPT=31395 DPT=11211 LEN=22 MARK=0x100000
Nov 21 23:57:36.750 router kern.warn kernel: [593942.116116] DROP IN=wan OUT= MAC=aa:bb SRC=192.0.2.89 DST=203.0.113.10 LEN=564 TOS=0x00 PREC=0x20 TTL=37 ID=30199 DF PROTO=47 MARK=0x100000
Nov 21 23:59:17.700 router kern.warn kernel: [594043.070817] DROP IN=wan OUT= MAC=aa:bb SRC=198.51.100.127 DST=203.0.113.10 LEN=40 TOS=0x00 PREC=0x20 TTL=240 ID=0 DF PROTO=TCP SPT=443 DPT=44690 SEQ=986344344 ACK=0 WINDOW=0 RES=0x00 RST URGP=0
Nov 21 23:10:08.310 router kern.warn kernel: [591093.678070] DROP IN=wan OUT= MAC=aa:bb SRC=192.0.2.194 DST=192.168.1.1 LEN=48 TOS=0x00 PREC=0x40 TTL=232 ID=54321 PROTO=ICMP TYPE=8 CODE=0 ID=20983 SEQ=99 MARK=0x100000
Nov 22 00:23:57.987 router kern.info kernel: [1795335837.987176] ACCEPT IN=br0 OUT=wan SRC=192.168.1.60 DST=203.0.113.44 LEN=1228 TTL=63 ID=0 PROTO=UDP SPT=53088 DPT=443 LEN=1208
Nov 21 23:16:34.627 router authpriv.notice dropbear[3391]: Pubkey auth succeeded for 'root'
""".strip().splitlines()

SAMPLE_IPTABLES = """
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


class TestUnifiedParsers(unittest.TestCase):
    def test_device_map(self) -> None:
        devs = parse_device_map(SAMPLE_CONF, SAMPLE_LEASES)
        self.assertEqual(devs["192.168.1.60"], "laptop")
        self.assertEqual(devs["192.168.1.52"], "smart-tv")
        self.assertEqual(devs["192.168.1.119"], "phone")
        self.assertEqual(devs["192.168.1.1"], "router")

    def test_ptr_conversion(self) -> None:
        self.assertEqual(ptr_domain_to_ip("229.133.16.104.in-addr.arpa"), "104.16.133.229")
        self.assertEqual(
            ptr_domain_to_ip("5.e.4.8.0.1.8.6.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.6.0.6.2.ip6.arpa"),
            "2606:4700::6810:84e5",
        )

    def test_parse_dns_queries_and_statuses(self) -> None:
        devs = parse_device_map(SAMPLE_CONF, SAMPLE_LEASES)
        qs = parse_dns_lines(SAMPLE_DNS_LOGS, devs, ref_year=2026, ref_month=11)
        self.assertEqual(len(qs), 8)

        self.assertEqual(qs[0].qtype, "A")
        self.assertEqual(qs[0].answers, ["104.16.133.229"])
        self.assertEqual(qs[0].status, "allowed")

        self.assertEqual(qs[1].qtype, "AAAA")
        self.assertEqual(qs[1].answers, ["2606:4700::6810:84e5"])
        self.assertEqual(qs[1].status, "allowed")

        self.assertEqual(qs[2].qtype, "PTR")
        self.assertEqual(qs[2].status, "nxdomain")

        self.assertEqual(qs[3].client_name, "laptop")
        self.assertEqual(qs[3].status, "cached")
        self.assertTrue(qs[3].cached)

        self.assertEqual(qs[4].client_name, "smart-tv")
        self.assertEqual(qs[4].status, "blocked")

        self.assertEqual(qs[5].client_name, "phone")
        self.assertEqual(qs[5].status, "blocked")
        self.assertTrue(qs[5].cached)

        self.assertEqual(qs[6].qtype, "HTTPS")
        self.assertEqual(qs[6].answers, ["<HTTPS>"])
        self.assertEqual(qs[7].qtype, "A")
        self.assertEqual(qs[7].answers, ["203.0.113.47"])

    def test_parse_and_classify_firewall(self) -> None:
        evs = parse_fw_lines(SAMPLE_FW_LINES, {"192.168.1.60": "laptop"}, ref_year=2026, ref_month=11)
        self.assertEqual(len(evs), 7)

        self.assertEqual(evs[0].proto, "IP-in-IP")
        self.assertEqual(evs[0].category, "probe")
        self.assertEqual(evs[1].proto, "UDP")
        self.assertEqual(evs[1].category, "stale")
        self.assertEqual(evs[2].dpt, 11211)
        self.assertEqual(evs[2].service, "Memcached")
        self.assertEqual(evs[2].category, "probe")
        self.assertEqual(evs[3].proto, "GRE")
        self.assertEqual(evs[3].category, "probe")
        self.assertEqual(evs[4].category, "stale")
        self.assertIn("RST", evs[4].flags)
        self.assertEqual(evs[5].category, "ping")
        self.assertEqual(evs[5].service, "Echo Req (Ping)")
        self.assertEqual(evs[6].verdict, "allowed")
        self.assertEqual(evs[6].category, "outbound")
        self.assertEqual(evs[6].src_name, "laptop")
        self.assertEqual(evs[6].ts, 1795335837)

    def test_iptables_counters_and_non_wan_iface(self) -> None:
        c = parse_iptables_counters(SAMPLE_IPTABLES)
        self.assertEqual(c["wan_ssh_22"]["pkts"], 1949)
        self.assertTrue(c["wan_ssh_22"]["available"])
        self.assertEqual(c["wan_ssh_2222"]["pkts"], 309)
        self.assertEqual(c["wan_psd"]["pkts"], 3625)
        self.assertEqual(c["wan_icmp"]["pkts"], 1980)
        self.assertEqual(c["invalid_drop"]["pkts"], 5118)
        self.assertEqual(c["tarpit_tcp"]["pkts"], 129000)

        for iface in ("eth0", "vlan2", "ppp0"):
            with self.subTest(wan_iface=iface):
                lines = [
                    f"Nov 22 00:23:57.987 router kern.info kernel: [1795335837.987176] ACCEPT IN=br0 OUT={iface} SRC=192.168.1.60 DST=203.0.113.44 LEN=60 TTL=63 ID=1 PROTO=TCP SPT=53088 DPT=443 SYN",
                    "Nov 22 00:23:58.987 router kern.info kernel: [1795335838.987176] ACCEPT IN=br0 OUT= SRC=192.168.1.60 DST=192.168.1.1 LEN=60 TTL=64 ID=2 PROTO=TCP SPT=53089 DPT=2222 SYN",
                ]
                evs = parse_fw_lines(lines, {"192.168.1.60": "laptop"}, wan_iface=iface)
                self.assertEqual(len(evs), 2)
                self.assertEqual(evs[0].category, "outbound")
                self.assertEqual(evs[1].category, "local")

        non_wan_iptables = """
Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 DROP       tcp  --  ppp0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:22
  420 21840 logdrop    icmp --  ppp0   *       0.0.0.0/0            0.0.0.0/0
""".strip()
        counters = parse_iptables_counters(non_wan_iptables, wan_iface="ppp0")
        self.assertTrue(counters["wan_ssh_22"]["available"])
        self.assertEqual(counters["wan_ssh_22"]["pkts"], 0)
        self.assertTrue(counters["wan_icmp"]["available"])
        self.assertEqual(counters["wan_icmp"]["pkts"], 420)
        self.assertFalse(counters["wan_ssh_2222"]["available"])
        self.assertIsNone(counters["wan_ssh_2222"]["pkts"])

        empty = parse_iptables_counters("", wan_iface="eth0")
        self.assertTrue(all(not item["available"] and item["pkts"] is None for item in empty.values()))


if __name__ == "__main__":
    unittest.main()
