"""
Generate larger and more realistic sample datasets for initialization.

Outputs (both repo root and etl/):
  - sample_conn.log  (Zeek JSON lines)
  - sample_dns.log   (Zeek JSON lines)
  - sample_nmap.xml  (Nmap XML)

Design goals:
  1) Keep parser-compatible fields for existing ETL scripts.
  2) Increase scale (default: tens of thousands of records).
  3) Introduce realistic mixed behaviors: normal traffic + scans + brute force +
     lateral movement + exfiltration + DNS tunnel patterns.
  4) Use online-enriched feeds when available:
     - data/external_feeds/ipsum.txt (malicious IPs)
     - data/external_feeds/cisa_kev.csv (real-world CVEs)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import os
import random
import shutil
import string
from xml.sax.saxutils import escape


REPO_ROOT = os.path.dirname(os.path.dirname(__file__))
ETL_DIR = os.path.dirname(__file__)
FEED_DIR = os.path.join(REPO_ROOT, "data", "external_feeds")
IOC_DIR = os.path.join(ETL_DIR, "ioc_data")


def _safe_read_lines(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [x.strip() for x in f if x.strip()]


def load_malicious_ips(limit: int = 5000) -> list[str]:
    ips: set[str] = set()

    # Online feed (downloaded externally): https://github.com/stamparm/ipsum
    ipsum_path = os.path.join(FEED_DIR, "ipsum.txt")
    for line in _safe_read_lines(ipsum_path):
        if line.startswith("#"):
            continue
        ip = line.split()[0]
        try:
            obj = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if obj.version == 4 and not (obj.is_private or obj.is_loopback or obj.is_multicast):
            ips.add(ip)
        if len(ips) >= limit:
            break

    # Local IOC fallback / supplement
    for line in _safe_read_lines(os.path.join(IOC_DIR, "malicious_ips.txt")):
        if line.startswith("#"):
            continue
        ip = line.split()[0]
        try:
            ipaddress.ip_address(ip)
            ips.add(ip)
        except ValueError:
            continue

    if not ips:
        # Hard fallback
        ips.update(
            {
                "45.9.148.35",
                "185.220.101.45",
                "91.219.236.222",
                "103.27.109.181",
                "198.51.100.199",
            }
        )

    return sorted(ips)[:limit]


def load_malicious_domains(limit: int = 2000) -> list[str]:
    domains: set[str] = set()

    for line in _safe_read_lines(os.path.join(IOC_DIR, "malicious_domains.txt")):
        if line.startswith("#"):
            continue
        # Support IOC rows like: domain,source,tag,risk
        d = line.split(",")[0].strip().lower()
        if (
            "." in d
            and len(d) < 255
            and all(ch.isalnum() or ch in ".-" for ch in d)
            and ".." not in d
            and not d.startswith(".")
            and not d.endswith(".")
        ):
            domains.add(d)
        if len(domains) >= limit:
            break

    if not domains:
        domains.update({"malware-c2.ru", "evil-domain.cn", "bad-update.net"})

    return sorted(domains)[:limit]


def load_kev_cves(limit: int = 3000) -> list[str]:
    cves: list[str] = []
    kev_path = os.path.join(FEED_DIR, "cisa_kev.csv")
    if os.path.exists(kev_path):
        with open(kev_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                cve = (row.get("cveID") or row.get("cveId") or "").strip().upper()
                if cve.startswith("CVE-"):
                    cves.append(cve)
                if len(cves) >= limit:
                    break

    if not cves:
        cves = [
            "CVE-2021-44228",
            "CVE-2021-41773",
            "CVE-2017-0144",
            "CVE-2023-34362",
            "CVE-2024-3094",
        ]
    return cves


def build_internal_hosts(count: int, rng: random.Random) -> list[str]:
    # Mix office/DC/DMZ-style private network segments
    subnets = [
        ipaddress.ip_network("192.168.10.0/24"),
        ipaddress.ip_network("192.168.20.0/24"),
        ipaddress.ip_network("10.10.0.0/24"),
        ipaddress.ip_network("10.10.1.0/24"),
        ipaddress.ip_network("172.16.5.0/24"),
    ]
    all_hosts: list[str] = []
    for net in subnets:
        all_hosts.extend([str(h) for h in net.hosts()])
    rng.shuffle(all_hosts)
    return all_hosts[:count]


def build_benign_domains() -> list[str]:
    base = [
        "google.com",
        "github.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "cloudflare.com",
        "youtube.com",
        "wikipedia.org",
        "openai.com",
        "baidu.com",
        "qq.com",
        "taobao.com",
        "jd.com",
        "aliyun.com",
        "huawei.com",
        "bilibili.com",
        "stackoverflow.com",
        "ubuntu.com",
        "kubernetes.io",
        "docker.com",
        "nginx.org",
        "pypi.org",
        "npmjs.com",
        "mozilla.org",
    ]
    sub = ["www", "cdn", "api", "auth", "assets", "download", "mail", "img", "static", "edge"]
    out = set(base)
    for d in base:
        for s in sub:
            out.add(f"{s}.{d}")
    return sorted(out)


def random_public_ipv4(rng: random.Random) -> str:
    while True:
        ip = ipaddress.IPv4Address(rng.randint(1, 2**32 - 2))
        if not (ip.is_private or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved):
            return str(ip)


def _weighted_choice(rng: random.Random, items: list[tuple[object, int]]) -> object:
    values = [x[0] for x in items]
    weights = [x[1] for x in items]
    return rng.choices(values, weights=weights, k=1)[0]


def gen_conn_log(path: str, total: int, internal_hosts: list[str], malicious_ips: list[str], rng: random.Random) -> None:
    common_ports = [22, 53, 80, 110, 143, 443, 445, 3389, 3306, 5432, 6379, 8080]
    ext_resolvers = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    compromised = set(rng.sample(internal_hosts, k=max(8, len(internal_hosts) // 40)))
    scan_attackers = malicious_ips[: min(200, len(malicious_ips))]
    now = dt.datetime.now()
    ts = now - dt.timedelta(days=2)
    seq = 1

    with open(path, "w", encoding="utf-8") as f:
        for _ in range(total):
            mode = _weighted_choice(
                rng,
                [
                    ("normal", 68),
                    ("web", 12),
                    ("scan", 8),
                    ("bruteforce", 5),
                    ("lateral", 4),
                    ("exfil", 3),
                ],
            )

            ts += dt.timedelta(milliseconds=rng.randint(40, 2500))
            uid = f"C{seq:010d}"
            seq += 1

            if mode == "normal":
                src = rng.choice(internal_hosts)
                dst = rng.choice(internal_hosts)
                dport = rng.choice(common_ports)
                proto = _weighted_choice(rng, [("tcp", 88), ("udp", 12)])
                state = _weighted_choice(rng, [("SF", 75), ("S1", 8), ("S0", 7), ("REJ", 6), ("RSTO", 4)])
                ob = rng.randint(300, 80_000)
                rb = rng.randint(300, 220_000)
                dur = round(rng.uniform(0.02, 45.0), 3)
            elif mode == "web":
                src = rng.choice(internal_hosts)
                dst = random_public_ipv4(rng)
                dport = _weighted_choice(rng, [(443, 82), (80, 14), (8080, 4)])
                proto = "tcp"
                state = _weighted_choice(rng, [("SF", 87), ("S1", 6), ("RSTO", 4), ("REJ", 3)])
                ob = rng.randint(1_000, 300_000)
                rb = rng.randint(5_000, 2_200_000)
                dur = round(rng.uniform(0.1, 120.0), 3)
            elif mode == "scan":
                src = rng.choice(scan_attackers) if scan_attackers else random_public_ipv4(rng)
                dst = rng.choice(internal_hosts)
                dport = rng.randint(1, 65535)
                proto = "tcp"
                state = _weighted_choice(rng, [("S0", 58), ("REJ", 24), ("RSTOS0", 10), ("RSTR", 8)])
                ob = rng.randint(0, 180)
                rb = rng.randint(0, 320)
                dur = round(rng.uniform(0.001, 2.2), 3)
            elif mode == "bruteforce":
                src = rng.choice(scan_attackers) if scan_attackers else random_public_ipv4(rng)
                dst = rng.choice(list(compromised))
                dport = _weighted_choice(rng, [(22, 70), (3389, 20), (445, 10)])
                proto = "tcp"
                state = _weighted_choice(rng, [("REJ", 45), ("S0", 34), ("RSTO", 12), ("SF", 9)])
                ob = rng.randint(40, 5000)
                rb = rng.randint(0, 6000)
                dur = round(rng.uniform(0.01, 8.0), 3)
            elif mode == "lateral":
                src = rng.choice(list(compromised))
                dst = rng.choice(internal_hosts)
                dport = _weighted_choice(rng, [(445, 46), (3389, 26), (135, 16), (5985, 12)])
                proto = "tcp"
                state = _weighted_choice(rng, [("SF", 62), ("S1", 18), ("RSTO", 12), ("REJ", 8)])
                ob = rng.randint(2_000, 500_000)
                rb = rng.randint(2_000, 850_000)
                dur = round(rng.uniform(0.2, 380.0), 3)
            else:  # exfil
                src = rng.choice(list(compromised))
                dst = rng.choice(scan_attackers) if scan_attackers else random_public_ipv4(rng)
                dport = _weighted_choice(rng, [(443, 70), (53, 16), (8080, 8), (9001, 6)])
                proto = _weighted_choice(rng, [("tcp", 88), ("udp", 12)])
                state = _weighted_choice(rng, [("SF", 78), ("S1", 10), ("RSTO", 7), ("S0", 5)])
                ob = rng.randint(300_000, 12_000_000)
                rb = rng.randint(3_000, 200_000)
                dur = round(rng.uniform(20.0, 2400.0), 3)

            rec = {
                "ts": round(ts.timestamp(), 6),
                "uid": uid,
                "id.orig_h": src,
                "id.orig_p": rng.randint(1024, 65535),
                "id.resp_h": dst,
                "id.resp_p": dport,
                "proto": proto,
                "service": "dns" if dport == 53 else ("ssl" if dport == 443 else "-"),
                "duration": dur,
                "orig_bytes": ob,
                "resp_bytes": rb,
                "conn_state": state,
            }
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _random_domain_label(rng: random.Random, min_len: int = 6, max_len: int = 18) -> str:
    chars = string.ascii_lowercase + string.digits
    n = rng.randint(min_len, max_len)
    return "".join(rng.choice(chars) for _ in range(n))


def gen_dns_log(
    path: str,
    total: int,
    internal_hosts: list[str],
    benign_domains: list[str],
    malicious_domains: list[str],
    malicious_ips: list[str],
    rng: random.Random,
) -> None:
    resolvers = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    suspicious_clients = set(rng.sample(internal_hosts, k=max(10, len(internal_hosts) // 35)))
    top_mal_ips = malicious_ips[:1000] if malicious_ips else []
    now = dt.datetime.now() - dt.timedelta(days=2)
    seq = 1

    with open(path, "w", encoding="utf-8") as f:
        for _ in range(total):
            mode = _weighted_choice(rng, [("benign", 76), ("mal", 17), ("tunnel", 7)])
            now += dt.timedelta(milliseconds=rng.randint(60, 1800))

            src = rng.choice(internal_hosts)
            if mode == "benign":
                domain = rng.choice(benign_domains)
                qtype = _weighted_choice(rng, [("A", 72), ("AAAA", 12), ("CNAME", 10), ("TXT", 6)])
                ans_ip = random_public_ipv4(rng)
                answers = [ans_ip] if qtype in {"A", "CNAME", "TXT"} else [f"2001:4860:4860::{rng.randint(1, 9999)}"]
            elif mode == "mal":
                src = rng.choice(list(suspicious_clients))
                domain = rng.choice(malicious_domains) if malicious_domains else f"{_random_domain_label(rng)}.badc2.net"
                qtype = _weighted_choice(rng, [("A", 74), ("TXT", 18), ("CNAME", 8)])
                if top_mal_ips:
                    answers = [rng.choice(top_mal_ips)]
                else:
                    answers = [random_public_ipv4(rng)]
            else:  # tunnel
                src = rng.choice(list(suspicious_clients))
                base = rng.choice(malicious_domains) if malicious_domains else "exfil-gw.net"
                chunks = [(_random_domain_label(rng, 12, 24)) for _ in range(rng.randint(2, 4))]
                domain = ".".join(chunks + [base])
                qtype = _weighted_choice(rng, [("TXT", 68), ("A", 25), ("CNAME", 7)])
                answers = [rng.choice(top_mal_ips)] if top_mal_ips else [random_public_ipv4(rng)]

            rec = {
                "ts": round(now.timestamp(), 6),
                "uid": f"D{seq:010d}",
                "id.orig_h": src,
                "id.resp_h": rng.choice(resolvers),
                "query": domain,
                "qtype_name": qtype,
                "answers": answers,
                "rcode_name": "NOERROR",
            }
            seq += 1
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def gen_nmap_xml(path: str, host_count: int, internal_hosts: list[str], kev_cves: list[str], rng: random.Random) -> None:
    # Port -> (service name, sample versions)
    services = {
        21: ("ftp", ["vsftpd 3.0.3", "ProFTPD 1.3.7"]),
        22: ("ssh", ["OpenSSH 7.4", "OpenSSH 8.9", "Dropbear sshd"]),
        25: ("smtp", ["Postfix smtpd", "Exim 4.95"]),
        53: ("domain", ["BIND 9.16", "dnsmasq 2.85"]),
        80: ("http", ["nginx 1.24.0", "Apache httpd 2.4.57", "IIS 10.0"]),
        110: ("pop3", ["Dovecot pop3d", "Courier pop3d"]),
        135: ("msrpc", ["Microsoft Windows RPC"]),
        139: ("netbios-ssn", ["Samba smbd 4.17"]),
        143: ("imap", ["Dovecot imapd"]),
        389: ("ldap", ["OpenLDAP 2.4", "AD LDAP"]),
        443: ("https", ["nginx 1.24.0", "Apache httpd 2.4.57", "IIS 10.0"]),
        445: ("microsoft-ds", ["Samba smbd 4.17", "Windows Server SMB"]),
        3306: ("mysql", ["MySQL 5.7", "MySQL 8.0", "MariaDB 10.5"]),
        3389: ("ms-wbt-server", ["Microsoft Terminal Services"]),
        5432: ("postgresql", ["PostgreSQL 14", "PostgreSQL 15"]),
        6379: ("redis", ["Redis 6.2", "Redis 7.0"]),
        8080: ("http-proxy", ["nginx 1.24.0", "Apache Tomcat 9.0"]),
        9200: ("elasticsearch", ["Elasticsearch 7.17", "Elasticsearch 8.11"]),
    }
    candidate_ports = sorted(services.keys())

    vulnerable_hosts = set(rng.sample(internal_hosts, k=max(20, min(host_count // 6, len(internal_hosts)))))
    selected_hosts = internal_hosts[:host_count]
    host_blocks: list[str] = []

    for ip in selected_hosts:
        up = rng.random() > 0.02
        state = "up" if up else "down"
        open_port_count = rng.randint(2, 12) if up else rng.randint(0, 2)
        open_ports = sorted(rng.sample(candidate_ports, k=min(open_port_count, len(candidate_ports))))

        port_entries = []
        for p in open_ports:
            svc_name, versions = services[p]
            svc_ver = rng.choice(versions)
            pstate = _weighted_choice(rng, [("open", 82), ("filtered", 10), ("closed", 8)])

            scripts = []
            if ip in vulnerable_hosts and p in {21, 80, 443, 445, 8080, 9200} and kev_cves:
                # 1~2 CVE script entries per vulnerable service
                for _ in range(rng.randint(1, 2)):
                    cve = rng.choice(kev_cves)
                    sid = f"vuln-{cve.lower()}"
                    out = f"VULNERABLE: {cve} detected via banner and script fingerprint"
                    scripts.append(f'          <script id="{escape(sid)}" output="{escape(out)}"/>')

            script_xml = ("\n" + "\n".join(scripts)) if scripts else ""
            port_entries.append(
                (
                    f'        <port protocol="tcp" portid="{p}">\n'
                    f'          <state state="{pstate}"/>\n'
                    f'          <service name="{escape(svc_name)}" version="{escape(svc_ver)}"/>{script_xml}\n'
                    f"        </port>"
                )
            )

        host_xml = (
            "  <host>\n"
            f'    <status state="{state}"/>\n'
            f'    <address addr="{ip}" addrtype="ipv4"/>\n'
            "    <ports>\n"
            + ("\n".join(port_entries) if port_entries else "")
            + "\n    </ports>\n"
            "  </host>"
        )
        host_blocks.append(host_xml)

    xml = '<?xml version="1.0"?>\n<nmaprun>\n' + "\n".join(host_blocks) + "\n</nmaprun>\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(xml)


def generate_samples(
    conn_count: int,
    dns_count: int,
    nmap_hosts: int,
    internal_host_count: int,
    seed: int,
) -> dict[str, int]:
    rng = random.Random(seed)

    malicious_ips = load_malicious_ips(limit=5000)
    malicious_domains = load_malicious_domains(limit=2000)
    kev_cves = load_kev_cves(limit=3000)
    internal_hosts = build_internal_hosts(internal_host_count, rng)
    benign_domains = build_benign_domains()

    root_conn = os.path.join(REPO_ROOT, "sample_conn.log")
    root_dns = os.path.join(REPO_ROOT, "sample_dns.log")
    root_nmap = os.path.join(REPO_ROOT, "sample_nmap.xml")

    gen_conn_log(root_conn, conn_count, internal_hosts, malicious_ips, rng)
    gen_dns_log(root_dns, dns_count, internal_hosts, benign_domains, malicious_domains, malicious_ips, rng)
    gen_nmap_xml(root_nmap, nmap_hosts, internal_hosts, kev_cves, rng)

    # Sync etl/ copies used by some workflows
    shutil.copy2(root_conn, os.path.join(ETL_DIR, "sample_conn.log"))
    shutil.copy2(root_dns, os.path.join(ETL_DIR, "sample_dns.log"))
    shutil.copy2(root_nmap, os.path.join(ETL_DIR, "sample_nmap.xml"))

    return {
        "internal_hosts": len(internal_hosts),
        "malicious_ips": len(malicious_ips),
        "malicious_domains": len(malicious_domains),
        "kev_cves": len(kev_cves),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate larger realistic sample data.")
    parser.add_argument("--conn", type=int, default=50000, help="Number of conn.log records")
    parser.add_argument("--dns", type=int, default=20000, help="Number of dns.log records")
    parser.add_argument("--nmap-hosts", type=int, default=600, help="Number of hosts in nmap XML")
    parser.add_argument("--internal-hosts", type=int, default=1000, help="Internal host inventory size")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    args = parser.parse_args()

    stats = generate_samples(
        conn_count=args.conn,
        dns_count=args.dns,
        nmap_hosts=args.nmap_hosts,
        internal_host_count=args.internal_hosts,
        seed=args.seed,
    )

    print("Generated enriched sample files:")
    print(f"  - {os.path.join(REPO_ROOT, 'sample_conn.log')}  ({args.conn} lines)")
    print(f"  - {os.path.join(REPO_ROOT, 'sample_dns.log')}   ({args.dns} lines)")
    print(f"  - {os.path.join(REPO_ROOT, 'sample_nmap.xml')}  ({args.nmap_hosts} hosts)")
    print(f"Feed coverage: {stats}")


if __name__ == "__main__":
    main()
