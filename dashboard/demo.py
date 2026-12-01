"""Unified synthetic demo data generator for DNS + Firewall telemetry."""

from __future__ import annotations

import random
import time
from datetime import datetime

from dns_parser import DnsQuery
from firewall_parser import FirewallEvent


def generate_demo_data(
    now_ts: int | None = None,
) -> tuple[list[DnsQuery], list[FirewallEvent], dict[str, str], dict[str, dict]]:
    """Generate ~450 DNS queries & ~320 firewall events spanning ~6 hours across shared LAN devices."""
    rng = random.Random(42)
    end_ts = int(time.time()) if now_ts is None else now_ts
    span_sec = 6 * 3600
    start_ts = end_ts - span_sec

    devices = {
        "192.168.1.1": "router",
        "192.168.1.10": "workstation",
        "192.168.1.22": "phone",
        "192.168.1.35": "smart-tv",
        "192.168.1.48": "smart-speaker",
        "192.168.1.64": "tablet",
    }
    device_weights = [
        ("192.168.1.10", 0.30),
        ("192.168.1.22", 0.24),
        ("192.168.1.35", 0.18),
        ("192.168.1.64", 0.12),
        ("192.168.1.48", 0.10),
        ("192.168.1.1", 0.06),
    ]
    dev_ips = [d[0] for d in device_weights]
    dev_probs = [d[1] for d in device_weights]

    allowed_domains = [
        ("api.github.com", "140.82.114.6", "2606:50c0:8000::154"),
        ("cloudflare.com", "104.16.133.229", "2606:4700::6810:85e5"),
        ("cdn.jsdelivr.net", "104.16.85.20", "2606:4700::6810:5514"),
        ("www.wikipedia.org", "198.35.26.96", "2620:0:863:ed1a::1"),
        ("play.googleapis.com", "142.250.191.238", "2607:f8b0:4005:812::200e"),
        ("gateway.icloud.com", "17.248.192.44", "2620:149:a44:200::8"),
        ("s3.amazonaws.com", "52.217.139.8", "2600:1fa0:4000::12"),
        ("stream.media.example.net", "198.51.100.42", "2001:db8:10::42"),
        ("time.cloudflare.com", "162.159.200.1", "2606:4700:f1::1"),
        ("updates.cdn.example.org", "203.0.113.88", "2001:db8:20::88"),
        ("news.ycombinator.com", "209.216.230.207", "2001:db8:30::207"),
        ("registry.npmjs.org", "104.16.25.34", "2606:4700::6810:1922"),
        ("connectivitycheck.gstatic.com", "142.250.189.227", "2607:f8b0:4005:80b::2003"),
        ("push.services.mozilla.com", "34.149.100.209", "2001:db8:40::209"),
    ]

    blocked_domains = [
        "ads.doubleclick.net",
        "pagead2.googlesyndication.com",
        "app-measurement.com",
        "metrics.smart-tv.example",
        "telemetry.vendor.example",
        "pixel.adnetwork.example",
        "analytics.smetrics.example",
        "events.data.tracker.example",
        "adservice.google.com",
        "beacon.tracking.example",
    ]

    nxdomain_domains = [
        "wpad.lan",
        "printer-legacy.local",
        "old-nas.home.arpa",
        "10.113.0.203.in-addr.arpa",
        "42.100.51.198.in-addr.arpa",
        "229.133.16.104.in-addr.arpa",
    ]

    ptr_domains = [
        ("1.1.168.192.in-addr.arpa", "router.lan"),
        ("10.1.168.192.in-addr.arpa", "workstation.lan"),
        ("22.1.168.192.in-addr.arpa", "phone.lan"),
        ("1.1.1.1.in-addr.arpa", "one.one.one.one"),
    ]

    upstreams = ["94.140.14.14", "94.140.15.15"]
    queries: list[DnsQuery] = []

    for _ in range(450):
        u = rng.random()
        if u < 0.45:
            ts = end_ts - rng.randint(0, 7200)
        else:
            ts = rng.randint(start_ts, end_ts)
        ts_iso = datetime.fromtimestamp(ts).isoformat()

        client_ip = rng.choices(dev_ips, weights=dev_probs, k=1)[0]
        client_name = devices[client_ip]

        roll = rng.random()
        if roll < 0.23:
            domain = rng.choice(blocked_domains)
            qtype = rng.choices(["A", "AAAA", "HTTPS"], weights=[0.6, 0.3, 0.1], k=1)[0]
            cached = rng.random() < 0.35
            ans = "::" if qtype == "AAAA" else "0.0.0.0"
            queries.append(
                DnsQuery(
                    ts=ts,
                    ts_iso=ts_iso,
                    client_ip=client_ip,
                    client_name=client_name,
                    qtype=qtype,
                    domain=domain,
                    status="blocked",
                    cached=cached,
                    upstream="cache" if cached else rng.choice(upstreams),
                    answers=[ans],
                )
            )
        elif roll < 0.30:
            domain = rng.choice(nxdomain_domains)
            qtype = "PTR" if domain.endswith(".in-addr.arpa") else rng.choice(["A", "AAAA"])
            queries.append(
                DnsQuery(
                    ts=ts,
                    ts_iso=ts_iso,
                    client_ip=client_ip,
                    client_name=client_name,
                    qtype=qtype,
                    domain=domain,
                    status="nxdomain",
                    cached=False,
                    upstream=rng.choice(upstreams),
                    answers=["NXDOMAIN"],
                )
            )
        elif roll < 0.36:
            domain, target = rng.choice(ptr_domains)
            cached = rng.random() < 0.65
            queries.append(
                DnsQuery(
                    ts=ts,
                    ts_iso=ts_iso,
                    client_ip=client_ip,
                    client_name=client_name,
                    qtype="PTR",
                    domain=domain,
                    status="cached" if cached else "allowed",
                    cached=cached,
                    upstream="cache" if cached else rng.choice(upstreams),
                    answers=[target],
                )
            )
        else:
            domain, v4, v6 = rng.choice(allowed_domains)
            qtype = rng.choices(["A", "AAAA", "HTTPS"], weights=[0.52, 0.30, 0.18], k=1)[0]
            cached = rng.random() < 0.48
            ans = v4 if qtype == "A" else (v6 if qtype == "AAAA" else "<HTTPS>")
            queries.append(
                DnsQuery(
                    ts=ts,
                    ts_iso=ts_iso,
                    client_ip=client_ip,
                    client_name=client_name,
                    qtype=qtype,
                    domain=domain,
                    status="cached" if cached else "allowed",
                    cached=cached,
                    upstream="cache" if cached else rng.choice(upstreams),
                    answers=[ans],
                )
            )

    queries.sort(key=lambda q: q.ts)

    wan_ip = "203.0.113.10"
    multi_scanners = ["198.51.100.14", "192.0.2.44", "198.51.100.77"]
    wan_peers = [
        "198.51.100.23",
        "198.51.100.51",
        "198.51.100.99",
        "192.0.2.18",
        "192.0.2.72",
        "192.0.2.105",
        "192.0.2.194",
        "203.0.113.45",
        "203.0.113.82",
        "203.0.113.120",
    ]
    cdn_peers = [
        "104.16.133.229",
        "140.82.114.6",
        "142.250.191.238",
        "17.248.192.44",
        "52.217.139.8",
        "162.159.200.1",
        "198.51.100.200",
        "94.140.14.14",
    ]

    probe_templates = [
        ("UDP", "17", 161, "SNMP", [], 68),
        ("UDP", "17", 5060, "SIP", [], 420),
        ("UDP", "17", 11211, "Memcached", [], 42),
        ("UDP", "17", 623, "IPMI", [], 56),
        ("TCP", "6", 3389, "RDP", ["SYN"], 60),
        ("TCP", "6", 22, "SSH", ["SYN"], 60),
        ("TCP", "6", 23, "Telnet", ["SYN"], 44),
        ("TCP", "6", 445, "SMB", ["SYN"], 52),
        ("TCP", "6", 8080, "HTTP-Alt", ["SYN"], 60),
        ("GRE", "47", None, "GRE", [], 564),
        ("IP-in-IP", "4", None, "IP-in-IP", [], 68),
    ]

    outbound_templates = [
        ("TCP", "6", 443, "HTTPS", ["SYN"], 60),
        ("UDP", "17", 443, "HTTPS", [], 1228),
        ("TCP", "6", 853, "DoT", ["SYN"], 60),
        ("UDP", "17", 53, "DNS", [], 74),
        ("UDP", "17", 123, "NTP", [], 76),
        ("TCP", "6", 5223, "APNs", ["SYN"], 60),
        ("UDP", "17", 51820, "WireGuard", [], 176),
        ("TCP", "6", 80, "HTTP", ["SYN"], 60),
    ]

    local_templates = [
        ("UDP", "17", 53, "DNS", [], 68),
        ("UDP", "17", 5353, "mDNS", [], 112),
        ("UDP", "17", 67, "DHCP", [], 328),
        ("TCP", "6", 22, "SSH", ["SYN"], 60),
    ]

    lan_ips = [ip for ip in devices if ip != "192.168.1.1"]
    events: list[FirewallEvent] = []
    seq = 0

    def pick_ts() -> tuple[int, str, str]:
        nonlocal seq
        seq += 1
        if rng.random() < 0.42:
            ts = end_ts - rng.randint(0, 7200)
        else:
            ts = rng.randint(start_ts, end_ts)
        ktime = f"{ts}.{rng.randint(100000, 999999)}"
        return ts, datetime.fromtimestamp(ts).isoformat(), ktime

    # 200 Blocked WAN events
    for _ in range(200):
        ts, ts_iso, ktime = pick_ts()
        roll = rng.random()
        if roll < 0.56:
            proto, proto_raw, dpt, svc, flags, length = rng.choice(probe_templates)
            src_ip = rng.choice(multi_scanners) if rng.random() < 0.45 else rng.choice(wan_peers)
            spt = rng.randint(10000, 62000) if proto in ("TCP", "UDP") else None
            action = "PORTSCAN" if (src_ip in multi_scanners and rng.random() < 0.18) else "DROP"
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action=action,
                    verdict="blocked",
                    category="probe",
                    in_iface="wan",
                    out_iface="",
                    src_ip=src_ip,
                    src_name="",
                    dst_ip=wan_ip,
                    dst_name="",
                    proto=proto,
                    proto_raw=proto_raw,
                    spt=spt,
                    dpt=dpt,
                    service=svc,
                    length=length,
                    ttl=rng.choice([37, 51, 54, 118, 240, 242]),
                    flags=list(flags),
                    icmp_type="",
                    dedup_key=f"demo|{seq}|{action}|{src_ip}|{dpt}",
                )
            )
        elif roll < 0.72:
            src_ip = rng.choice(wan_peers)
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action="DROP",
                    verdict="blocked",
                    category="ping",
                    in_iface="wan",
                    out_iface="",
                    src_ip=src_ip,
                    src_name="",
                    dst_ip=wan_ip,
                    dst_name="",
                    proto="ICMP",
                    proto_raw="1",
                    spt=None,
                    dpt=None,
                    service="Echo Req (Ping)",
                    length=48,
                    ttl=rng.choice([52, 117, 232]),
                    flags=[],
                    icmp_type="Echo Req (Ping)",
                    dedup_key=f"demo|{seq}|ICMP|{src_ip}",
                )
            )
        elif roll < 0.93:
            src_ip = rng.choice(cdn_peers)
            if rng.random() < 0.55:
                proto, proto_raw, flags, svc, length = "UDP", "17", [], "Late HTTPS return", 94
            else:
                proto, proto_raw, flags, svc, length = (
                    "TCP",
                    "6",
                    rng.choice([["RST"], ["RST", "ACK"], ["FIN", "ACK"]]),
                    "Late HTTPS teardown",
                    40,
                )
            dpt = rng.randint(32768, 61000)
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action="DROP",
                    verdict="blocked",
                    category="stale",
                    in_iface="wan",
                    out_iface="",
                    src_ip=src_ip,
                    src_name="",
                    dst_ip=wan_ip,
                    dst_name="",
                    proto=proto,
                    proto_raw=proto_raw,
                    spt=443,
                    dpt=dpt,
                    service=svc,
                    length=length,
                    ttl=rng.choice([52, 56, 240]),
                    flags=flags,
                    icmp_type="",
                    dedup_key=f"demo|{seq}|stale|{src_ip}|{dpt}",
                )
            )
        else:
            src_ip = rng.choice(wan_peers)
            dpt = rng.randint(15000, 49000)
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action="DROP",
                    verdict="blocked",
                    category="other",
                    in_iface="wan",
                    out_iface="",
                    src_ip=src_ip,
                    src_name="",
                    dst_ip=wan_ip,
                    dst_name="",
                    proto="UDP",
                    proto_raw="17",
                    spt=rng.randint(10000, 60000),
                    dpt=dpt,
                    service=f"udp/{dpt}",
                    length=rng.randint(52, 180),
                    ttl=rng.choice([49, 114, 236]),
                    flags=[],
                    icmp_type="",
                    dedup_key=f"demo|{seq}|other|{src_ip}|{dpt}",
                )
            )

    # 120 Allowed NFLOG outbound & local flows
    for _ in range(120):
        ts, ts_iso, ktime = pick_ts()
        if rng.random() < 0.78:
            src_ip = rng.choice(lan_ips)
            dst_ip = rng.choice(cdn_peers)
            proto, proto_raw, dpt, svc, flags, length = rng.choice(outbound_templates)
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action="ACCEPT",
                    verdict="allowed",
                    category="outbound",
                    in_iface="br0",
                    out_iface="wan",
                    src_ip=src_ip,
                    src_name=devices[src_ip],
                    dst_ip=dst_ip,
                    dst_name="",
                    proto=proto,
                    proto_raw=proto_raw,
                    spt=rng.randint(40000, 64000),
                    dpt=dpt,
                    service=svc,
                    length=length,
                    ttl=63,
                    flags=list(flags),
                    icmp_type="",
                    dedup_key=f"demo|{seq}|ACCEPT|out|{src_ip}|{dst_ip}|{dpt}",
                )
            )
        else:
            src_ip = rng.choice(lan_ips)
            dst_ip = "192.168.1.1"
            proto, proto_raw, dpt, svc, flags, length = rng.choice(local_templates)
            events.append(
                FirewallEvent(
                    ts=ts,
                    ts_iso=ts_iso,
                    ktime=ktime,
                    action="ACCEPT",
                    verdict="allowed",
                    category="local",
                    in_iface="br0",
                    out_iface="",
                    src_ip=src_ip,
                    src_name=devices[src_ip],
                    dst_ip=dst_ip,
                    dst_name=devices[dst_ip],
                    proto=proto,
                    proto_raw=proto_raw,
                    spt=rng.randint(35000, 62000),
                    dpt=dpt,
                    service=svc,
                    length=length,
                    ttl=64,
                    flags=list(flags),
                    icmp_type="",
                    dedup_key=f"demo|{seq}|ACCEPT|loc|{src_ip}|{dst_ip}|{dpt}",
                )
            )

    events.sort(key=lambda e: (e.ts, float(e.ktime)))

    counters = {
        "wan_ssh_22": {"label": "WAN SSH :22", "pkts": 1842, "bytes": "98K", "available": True},
        "wan_ssh_2222": {"label": "WAN SSH :2222", "pkts": 276, "bytes": "14K", "available": True},
        "wan_psd": {"label": "Port-Scan (psd)", "pkts": 3190, "bytes": "168K", "available": True},
        "wan_icmp": {"label": "WAN ICMP Drop", "pkts": 1412, "bytes": "62K", "available": True},
        "invalid_drop": {"label": "Invalid State", "pkts": 4380, "bytes": "204K", "available": True},
        "tarpit_tcp": {"label": "Silent TCP Drop", "pkts": 94200, "bytes": "4820K", "available": True},
    }
    return queries, events, devices, counters
