#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
Universal Multi-Platform Hybrid Engine (Enterprise Geo-Checked Edition)
Repository: Erfan4700/iran-routing-rules
Platforms: Mihomo (.mrs) | Sing-box (.srs / .json) | V2Ray (.dat) | Surge/Surfboard (.list)
Features:
  - Ultra-Fast Direct-DNS Geo-Cross Check (dnspython + Retries + Trusted Fallback)
  - Recursive v2fly include: Resolver & Safe AST Parser for bootmortis custom_domains.py
  - Direct Cloud APIs (ArvanCloud, Sotoon, Derak, IranServer, ParsPack)
  - Comprehensive IR Sources (ITO, IWMF, Enamad, CF-Web, Mirava, Aleskxyz, IR-ISP-Blocker, Hiddify Apps)
  - Strict Public-Only CIDR Collapser & Zero Overlap
  - SHA-256 Checksum Generation & Detailed Geo-Check Telemetry
================================================================================
"""

import ast
import os
import re
import sys
import csv
import io
import json
import shutil
import bisect
import hashlib
import socket
import threading
import subprocess
import ipaddress
import urllib.request
from typing import Set, List, Tuple, Optional, Dict
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# --- BOOTSTRAP TLDEXTRACT (MOZILLA PSL) & DNSPYTHON ---
try:
    import tldextract
except ImportError:
    print("[*] Installing 'tldextract' for Mozilla PSL parsing...", flush=True)
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "tldextract", "--quiet"])
        import tldextract
    except Exception as e:
        print(f"[!] Warning: Could not auto-install tldextract ({e}).", flush=True)
        tldextract = None

try:
    import dns.resolver
    import dns.exception
except ImportError:
    print("[*] Installing 'dnspython' for reliable direct DNS Geo-Cross Check...", flush=True)
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "dnspython", "--quiet"])
        import dns.resolver
        import dns.exception
    except Exception as e:
        print(f"[!] Warning: Could not auto-install dnspython ({e}). Falling back to system DNS.", flush=True)
        dns = None

EXTRACTOR = tldextract.TLDExtract(cache_dir=str(Path(__file__).resolve().parent / ".tld_cache")) if tldextract else None

# --- DIRECTORY CONFIGURATION ---
BASE_DIR = Path(__file__).resolve().parent
TEXT_DIR = BASE_DIR / "output_text"
MRS_DIR = BASE_DIR / "output_mrs"
BASELINE_DIR = BASE_DIR / "data" / "baseline"

V2RAY_GEOSITE_DIR = TEXT_DIR / "v2ray_geosite"
V2RAY_GEOIP_DIR = TEXT_DIR / "v2ray_geoip" / "data"

for p in [TEXT_DIR, MRS_DIR, BASELINE_DIR, V2RAY_GEOSITE_DIR, V2RAY_GEOIP_DIR]:
    p.mkdir(parents=True, exist_ok=True)

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
HEADERS = {"User-Agent": USER_AGENT}

# ==============================================================================
# 0. ZERO-TRUST CRITICAL INFRASTRUCTURE WHITELIST & SAFETY EXCLUSIONS
# ==============================================================================
UNBREAK_WHITELIST = {
    # PSPs & Payment Gateways
    "behpardakht.com", "sepehrpay.com", "zarinpal.com", "zarin.link",
    "payping.net", "rayanpay.com", "sb24.com",
    # Core Banking, Crypto & Platforms
    "blubank.com", "nobitex.net", "wallex.net", "abantether.com", "ramzinex.com", "exir.io",
    "divarcdn.com", "torob.com", "digikala.com", "digikalacloud.com",
    "snapp.cab", "snapp.tech", "snappcloud.io", "snapp.tax", "snapp.supply",
    "tapsi.cab", "tap33.me", "taximaxim.com", "kavenegar.com", "ghasedak.me",
    "raychat.io", "bale.ai", "eitaa.com", "farsitel.com", "neshan.org",
    "rajman.org", "cedarmaps.com", "aparat.com", "telewebion.com", "filimo.com",
    "varzesh3.com", "qmehr724.com"
}

# Domains that must NEVER be direct (Proxy-required, broken, or international CDNs)
SAFETY_EXCLUDE_EXACT = {
    "eset.com", "github.com", "github.io", "githubusercontent.com", "glitch.me",
    "googleapis.com", "gvt1.com", "radiojavan.com", "ubuntu.com", "wordpress.com",
    "animelist.ir", "gamepass.ir", "waze.com"
}
SAFETY_EXCLUDE_SUFFIXES = ("google.com", "ooklaserver.net", "cloudflare.com")


def is_whitelisted(domain: str) -> bool:
    domain = domain.lower()
    return any(domain == safe or domain.endswith("." + safe) for safe in UNBREAK_WHITELIST)


def is_ir_domain(domain: str) -> bool:
    return domain == "ir" or domain.endswith(".ir")


# ==============================================================================
# UTILITIES: CONCURRENT FETCHING & BASELINE RESILIENCE
# ==============================================================================
def fetch_single(url: str, timeout: int = 40, min_len: int = 20) -> str:
    try:
        cmd = ["curl", "-sSL", "--compressed", "--max-time", str(timeout), "-A", USER_AGENT, url]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        if len(res.stdout.strip()) >= min_len:
            return res.stdout
    except Exception:
        pass

    try:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content = resp.read().decode("utf-8", errors="ignore")
            if len(content.strip()) >= min_len:
                return content
    except Exception:
        pass
    return ""


def fetch_data(urls, timeout: int = 40, min_len: int = 20) -> str:
    if isinstance(urls, str):
        urls = [urls]
    for url in urls:
        res = fetch_single(url, timeout, min_len)
        if res:
            return res
    return ""


def fetch_parallel(urls: List[str], max_workers: int = 10) -> dict:
    results = {}
    unique_urls = list(dict.fromkeys(urls))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_url = {executor.submit(fetch_single, url): url for url in unique_urls}
        for future in as_completed(future_to_url):
            url = future_to_url[future]
            try:
                results[url] = future.result()
            except Exception:
                results[url] = ""
    return results


def fetch_aleskxyz_domains() -> str:
    content = fetch_single(
        "https://github.com/aleskxyz/iran-domains/releases/latest/download/domains.txt",
        timeout=45,
        min_len=100,
    )
    if content:
        return content

    try:
        api_url = "https://api.github.com/repos/aleskxyz/iran-domains/releases/latest"
        headers = dict(HEADERS)
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(api_url, headers=headers)
        with urllib.request.urlopen(req, timeout=25) as resp:
            meta = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for asset in meta.get("assets", []):
            if asset.get("name") == "domains.txt" and asset.get("browser_download_url"):
                dl = fetch_single(asset["browser_download_url"], timeout=45, min_len=100)
                if dl:
                    return dl
    except Exception:
        pass
    return ""


def load_baseline(name: str) -> Set[str]:
    path = BASELINE_DIR / f"{name}.txt"
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip() and not line.startswith("#")}
    return set()


def save_baseline(name: str, items: Set[str]) -> None:
    path = BASELINE_DIR / f"{name}.txt"
    with open(path, "w", encoding="utf-8") as f:
        for item in sorted(items):
            f.write(f"{item}\n")


# ==============================================================================
# GEO-CROSS CHECK & FAST IP-INTERVAL MATCHER (BISECT + DIRECT DNS)
# ==============================================================================
class IranIPMatcher:
    def __init__(self, v4_networks: List[ipaddress.IPv4Network], v6_networks: List[ipaddress.IPv6Network]):
        self.v4_intervals = sorted([(int(net.network_address), int(net.broadcast_address)) for net in v4_networks])
        self.v4_starts = [start for start, _ in self.v4_intervals]

        self.v6_intervals = sorted([(int(net.network_address), int(net.broadcast_address)) for net in v6_networks])
        self.v6_starts = [start for start, _ in self.v6_intervals]

    def contains(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            ip_int = int(ip_obj)
            if ip_obj.version == 4:
                idx = bisect.bisect_right(self.v4_starts, ip_int) - 1
                if idx >= 0:
                    start, end = self.v4_intervals[idx]
                    return start <= ip_int <= end
            else:
                idx = bisect.bisect_right(self.v6_starts, ip_int) - 1
                if idx >= 0:
                    start, end = self.v6_intervals[idx]
                    return start <= ip_int <= end
        except Exception:
            pass
        return False


DNS_POOL = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4"]
_DNS_TLS = threading.local()


def _get_thread_resolver():
    resolver = getattr(_DNS_TLS, "resolver", None)
    if resolver is None and dns is not None:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.timeout = 2.0
        resolver.lifetime = 3.0
        _DNS_TLS.resolver = resolver
    return resolver


def _is_valid_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global
    except Exception:
        return False


def resolve_domain_status(domain: str) -> Tuple[List[str], str]:
    """
    Returns (public_ips, status) where status in {'OK', 'DEAD', 'TIMEOUT'}.
    Uses direct public DNS via dnspython with resolver rotation and retry to
    prevent systemd-resolved bottlenecks on GitHub Actions runners.
    """
    if dns is None:
        try:
            answers = socket.getaddrinfo(domain, None)
            ips = [sockaddr[0] for _, _, _, _, sockaddr in answers if _is_valid_public_ip(sockaddr[0])]
            return (list(set(ips)), "OK" if ips else "DEAD")
        except socket.timeout:
            return ([], "TIMEOUT")
        except socket.gaierror:
            return ([], "DEAD")
        except Exception:
            return ([], "TIMEOUT")

    resolver = _get_thread_resolver()
    base_idx = hash(domain) % len(DNS_POOL)

    for attempt in range(2):
        ns = DNS_POOL[(base_idx + attempt * 2) % len(DNS_POOL)]
        resolver.nameservers = [ns]
        try:
            ips: List[str] = []
            try:
                ans_a = resolver.resolve(domain, "A")
                ips.extend(r.address for r in ans_a if _is_valid_public_ip(r.address))
            except dns.resolver.NoAnswer:
                pass

            if not ips:
                try:
                    ans_aaaa = resolver.resolve(domain, "AAAA")
                    ips.extend(r.address for r in ans_aaaa if _is_valid_public_ip(r.address))
                except dns.resolver.NoAnswer:
                    pass

            if ips:
                return (list(set(ips)), "OK")
            return ([], "DEAD")

        except dns.resolver.NXDOMAIN:
            return ([], "DEAD")
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception:
            continue

    return ([], "TIMEOUT")


def partition_by_hosting(
    domains: Set[str],
    ip_matcher: IranIPMatcher,
    trusted_direct_domains: Set[str],
    manual_custom_domains: Set[str],
    max_workers: int = 100,
) -> Tuple[Set[str], Set[str], Dict[str, str], Dict[str, int]]:
    domestic_domains = set()
    abroad_domains = set()
    domain_outcomes: Dict[str, str] = {}
    counts = {
        "total_checked": len(domains),
        "domestic": 0,
        "abroad": 0,
        "dead_dropped": 0,
        "timeout_kept_trusted": 0,
        "timeout_dropped": 0,
    }

    total = len(domains)
    processed = 0

    def check_domain(d: str) -> Tuple[str, str]:
        if is_whitelisted(d):
            return d, "DOMESTIC"

        ips, status = resolve_domain_status(d)
        if status == "OK":
            if any(ip_matcher.contains(ip) for ip in ips):
                return d, "DOMESTIC"
            return d, "ABROAD"
        return d, status

    print(
        f"  [*] Executing Direct-DNS Geo-Cross Check for {total} domains "
        f"({max_workers} threads, dnspython={'ON' if dns else 'OFF'})...",
        flush=True,
    )

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(check_domain, d) for d in domains]
        for f in as_completed(futures):
            processed += 1
            if processed % 2500 == 0 or processed == total:
                print(f"      -> Progress: {processed}/{total} domains checked...", flush=True)
            try:
                d, outcome = f.result()
            except Exception:
                continue

            if outcome == "DOMESTIC":
                domestic_domains.add(d)
                domain_outcomes[d] = "DOMESTIC"
                counts["domestic"] += 1
            elif outcome == "ABROAD":
                abroad_domains.add(d)
                domain_outcomes[d] = "ABROAD"
                counts["abroad"] += 1
            elif outcome == "DEAD":
                if d in manual_custom_domains or is_whitelisted(d):
                    domestic_domains.add(d)
                    domain_outcomes[d] = "MANUAL_KEPT"
                else:
                    domain_outcomes[d] = "DEAD"
                    counts["dead_dropped"] += 1
            else:  # TIMEOUT
                if d in trusted_direct_domains or d in manual_custom_domains or is_whitelisted(d):
                    domestic_domains.add(d)
                    domain_outcomes[d] = "TIMEOUT_KEPT"
                    counts["timeout_kept_trusted"] += 1
                else:
                    domain_outcomes[d] = "TIMEOUT_DROPPED"
                    counts["timeout_dropped"] += 1

    print(
        f"  [✓] Geo-Check Summary: Domestic={counts['domestic']}, Abroad={counts['abroad']}, "
        f"Dead(NXDOMAIN)={counts['dead_dropped']}, TimeoutKept(Trusted)={counts['timeout_kept_trusted']}, "
        f"TimeoutDropped={counts['timeout_dropped']}",
        flush=True,
    )
    return domestic_domains, abroad_domains, domain_outcomes, counts


# ==============================================================================
# DOMAIN PURIFICATION, ADBLOCK FILTERING & MOZILLA PSL PRUNING
# ==============================================================================
DOMAIN_REGEX = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
ADBLOCK_PURE_DOMAIN_RE = re.compile(
    r"^\|\|([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\^?(?:\$(?:all|important)(?:,(?:all|important))*)?$"
)


def clean_domain(line: str) -> Optional[str]:
    raw = line.strip().lower()
    if not raw or raw.startswith(("!", "//", "/*", "[", "include:", "keyword:", "regexp:", "@@")):
        return None
    if any(tok in raw for tok in ("##", "#@#", "#?#", "#$#", "#@$#", "$$")):
        return None

    line = raw.split("#")[0].split(";")[0].strip()
    if not line:
        return None

    line = re.sub(r"^(?:domain:|full:|\|\|?)", "", line)
    line = re.sub(r"^(?:domain-suffix|domain),", "", line, flags=re.IGNORECASE)
    if line.startswith(("domain-keyword,", "keyword:", "regexp:")):
        return None

    parts = line.split()
    if not parts:
        return None
    target = (
        parts[1]
        if (len(parts) >= 2 and re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$|^::[0-9a-f]?$", parts[0]))
        else parts[0]
    )
    target = target.split("@")[0].strip()
    target = re.sub(r"^https?://", "", target)
    target = re.sub(r"[\^/:$].*$", "", target)
    target = re.sub(r"^\*\.?", "", target)
    target = re.sub(r"^\+\.?", "", target)
    target = target.strip(".")

    if not target or target.startswith("xn--") or ".." in target or not DOMAIN_REGEX.match(target):
        return None
    if target in SAFETY_EXCLUDE_EXACT or any(target.endswith("." + bad) for bad in SAFETY_EXCLUDE_EXACT):
        return None
    if any(target == sub or target.endswith("." + sub) for sub in SAFETY_EXCLUDE_SUFFIXES):
        return None

    if EXTRACTOR:
        ext = EXTRACTOR(target)
        if not ext.domain or not ext.suffix:
            return None
    else:
        if target in {"ir", "co.ir", "gov.ir", "ac.ir", "org.ir", "com", "net", "org"}:
            return None

    return target


def extract_adblock_domains(content: str) -> Set[str]:
    """
    Safely parses AdBlock / uBlock / Hosts / Clash adlists into global domain blocks.
    Ignores element-hiding rules (##), exception rules (@@), path-specific blocks (/),
    and conditional rules ($domain=..., $third-party) so regular Iranian sites are never broken.
    """
    ads: Set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.strip().lower()
        if not line or line.startswith(("!", "[", "//", "#", "@@")):
            continue
        if any(tok in line for tok in ("##", "#@#", "#?#", "#$#", "#@$#", "$$")):
            continue

        # Strip inline comment after space + !/# (common in hosts files)
        if not line.startswith("||"):
            d = clean_domain(line)
            if d and not is_whitelisted(d):
                ads.add(d)
            continue

        # Pure AdBlock domain block (no path '/', no $third-party, no $domain=)
        rule_part = line.split("!", 1)[0].strip()
        m = ADBLOCK_PURE_DOMAIN_RE.match(rule_part)
        if m:
            d = clean_domain(m.group(1))
            if d and not is_whitelisted(d):
                ads.add(d)
    return ads


def prune_subdomains(domains: Set[str]) -> Set[str]:
    sorted_domains = sorted(domains, key=lambda d: (len(d.split(".")), len(d), d))
    retained_roots = set()

    for domain in sorted_domains:
        if EXTRACTOR:
            ext = EXTRACTOR(domain)
            registered_root = ext.top_domain_under_public_suffix
            if registered_root and registered_root != domain and registered_root in retained_roots:
                continue

            parts = ext.subdomain.split(".") if ext.subdomain else []
            is_redundant = False
            for i in range(len(parts)):
                parent = ".".join(parts[i:] + [ext.domain, ext.suffix])
                if parent in retained_roots:
                    is_redundant = True
                    break
            if not is_redundant:
                retained_roots.add(domain)
        else:
            parts = domain.split(".")
            is_redundant = False
            for i in range(1, len(parts)):
                parent = ".".join(parts[i:])
                if parent in retained_roots:
                    is_redundant = True
                    break
            if not is_redundant:
                retained_roots.add(domain)

    return retained_roots


# ==============================================================================
# SPECIALIZED UPSTREAM PARSERS (V2FLY INCLUDE TREE, BOOTMORTIS AST, ITO, IWMF)
# ==============================================================================
V2FLY_BASE = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"


def fetch_v2fly_cache(seed_categories: List[str], max_depth: int = 6) -> Dict[str, str]:
    cache: Dict[str, str] = {}
    pending = list(dict.fromkeys(seed_categories))
    include_re = re.compile(r"^\s*include:([^\s#@]+)")

    for _ in range(max_depth):
        to_fetch = [cat for cat in pending if cat not in cache]
        if not to_fetch:
            break
        urls = [f"{V2FLY_BASE}{cat}" for cat in to_fetch]
        fetched = fetch_parallel(urls, max_workers=12)
        next_pending: List[str] = []
        for cat, url in zip(to_fetch, urls):
            content = fetched.get(url, "")
            cache[cat] = content
            for line in content.splitlines():
                m = include_re.match(line)
                if m:
                    child = m.group(1).strip()
                    if child and child not in cache:
                        next_pending.append(child)
        pending = list(dict.fromkeys(next_pending))

    return cache


def parse_v2fly_category(
    root_cat: str,
    cache: Dict[str, str],
    skip_categories: Optional[Set[str]] = None,
    collect_ads_only: bool = False,
) -> Tuple[Set[str], Set[str]]:
    """
    Recursively resolves a v2fly category file and its `include:` children.
    Returns (normal_domains, @ads_domains).
    """
    normal_domains: Set[str] = set()
    ads_domains: Set[str] = set()
    visited: Set[str] = set()
    stack = [root_cat]
    skip_categories = skip_categories or set()

    while stack:
        cat = stack.pop()
        if cat in visited or cat in skip_categories:
            continue
        visited.add(cat)

        content = cache.get(cat, "")
        for raw_line in content.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            if line.lower().startswith("include:"):
                tokens = line.split()
                child = tokens[0].split(":", 1)[1].strip()
                attrs = {t.lower() for t in tokens[1:] if t.startswith("@")}
                if not collect_ads_only and "@ads" in attrs:
                    continue
                if child and child not in visited and child not in skip_categories:
                    stack.append(child)
                continue

            if line.lower().startswith(("keyword:", "regexp:")):
                continue

            tokens = line.split()
            attrs = {t.lower() for t in tokens[1:] if t.startswith("@")}
            d = clean_domain(tokens[0])
            if not d:
                continue

            if "@ads" in attrs or collect_ads_only:
                if not is_whitelisted(d):
                    ads_domains.add(d)
            else:
                normal_domains.add(d)

    return normal_domains, ads_domains


def extract_bootmortis_custom_domains(py_text: str) -> Set[str]:
    """
    Safely parses bootmortis/iran-hosted-domains/main/src/data/custom_domains.py
    using AST without executing Python code, skipping negative sets (proxy/remove/ads).
    """
    extracted: Set[str] = set()
    negative_key_re = re.compile(r"(?:^|_)(?:proxy|remove|exclude|ads|block|blacklist)(?:$|_)")

    def collect_strings(node: ast.AST):
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                d = clean_domain(sub.value)
                if d and not is_ir_domain(d):
                    extracted.add(d)

    try:
        tree = ast.parse(py_text)
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                target_names = [t.id.lower() for t in stmt.targets if isinstance(t, ast.Name)]
                if any(negative_key_re.search(name) for name in target_names):
                    continue
                if isinstance(stmt.value, ast.Dict):
                    for k_node, v_node in zip(stmt.value.keys, stmt.value.values):
                        key_name = k_node.value.lower() if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str) else ""
                        if key_name and negative_key_re.search(key_name):
                            continue
                        collect_strings(v_node)
                else:
                    collect_strings(stmt.value)
    except Exception:
        pass

    return extracted


def parse_bootmortis_ito_csv(content: str) -> Tuple[Set[str], List[str]]:
    domains: Set[str] = set()
    ips: List[str] = []
    if not content:
        return domains, ips
    reader = csv.reader(io.StringIO(content))
    for idx, row in enumerate(reader):
        if idx == 0 and row and "domain" in row[0].lower():
            continue
        if len(row) >= 1:
            d = clean_domain(row[0])
            if d and not is_ir_domain(d):
                domains.add(d)
        if len(row) >= 2:
            ip_val = row[1].strip()
            if ip_val and any(ch.isdigit() for ch in ip_val):
                ips.append(ip_val)
    return domains, ips


def parse_chocolate_ito_domains_csv(content: str) -> Tuple[Set[str], List[str]]:
    domains: Set[str] = set()
    ips: List[str] = []
    if not content:
        return domains, ips
    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if not row:
            continue
        d = clean_domain(row[0])
        if d and not is_ir_domain(d):
            domains.add(d)
        for col in row[1:3]:
            val = col.strip()
            if val and ("." in val or ":" in val) and any(ch.isdigit() for ch in val):
                ips.append(val)
    return domains, ips


def parse_chocolate_ito_messengers_csv(content: str) -> Tuple[Set[str], List[str]]:
    domains: Set[str] = set()
    ips: List[str] = []
    if not content:
        return domains, ips
    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if len(row) < 4:
            continue
        for col in row[1:3]:
            val = col.strip()
            if val and ("." in val or ":" in val) and any(ch.isdigit() for ch in val):
                ips.append(val)
        for token in row[3].split(","):
            d = clean_domain(token)
            if d and not is_ir_domain(d):
                domains.add(d)
    return domains, ips


def parse_iwmf_csv(content: str) -> Set[str]:
    domains: Set[str] = set()
    if not content:
        return domains
    reader = csv.DictReader(io.StringIO(content))
    for row in reader:
        for col in ("Website", "PWA"):
            val = (row.get(col) or "").strip()
            if val and val.upper() != "N/A":
                d = clean_domain(val)
                if d and not is_ir_domain(d):
                    domains.add(d)
    return domains


# ==============================================================================
# IP / CIDR COLLAPSER (PUBLIC / GLOBAL SUPERNETTING ONLY)
# ==============================================================================
def collapse_cidrs(raw_cidrs: List[str]) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network]]:
    v4_nets, v6_nets = [], []
    for entry in raw_cidrs:
        entry = entry.split("#")[0].strip()
        if not entry:
            continue
        entry = re.sub(r"^(?:IP-CIDR|IP-CIDR6),", "", entry, flags=re.IGNORECASE)
        entry = entry.split(",")[0].strip()
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if net.prefixlen == 0 or not net.is_global:
                continue
            if net.version == 4:
                v4_nets.append(net)
            else:
                v6_nets.append(net)
        except Exception:
            continue

    collapsed_v4 = sorted(list(ipaddress.collapse_addresses(v4_nets)), key=lambda n: (int(n.network_address), n.prefixlen))
    collapsed_v6 = sorted(list(ipaddress.collapse_addresses(v6_nets)), key=lambda n: (int(n.network_address), n.prefixlen))
    return collapsed_v4, collapsed_v6


# ==============================================================================
# MULTI-PLATFORM EXPORTERS
# ==============================================================================
def export_domain_target(name: str, domains: Set[str]):
    sorted_domains = sorted(domains)
    with open(TEXT_DIR / f"{name}.txt", "w", encoding="utf-8") as f:
        for d in sorted_domains:
            f.write(f"+.{d}\n")
    with open(TEXT_DIR / f"{name}.list", "w", encoding="utf-8") as f:
        for d in sorted_domains:
            f.write(f"DOMAIN-SUFFIX,{d}\n")
    with open(TEXT_DIR / f"{name}.yaml", "w", encoding="utf-8") as f:
        f.write("payload:\n")
        for d in sorted_domains:
            f.write(f"  - '+.{d}'\n")
    data = {"version": 1, "rules": [{"domain_suffix": sorted_domains}]}
    with open(TEXT_DIR / f"{name}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    with open(V2RAY_GEOSITE_DIR / name, "w", encoding="utf-8") as f:
        for d in sorted_domains:
            f.write(f"{d}\n")


def export_ip_target(name: str, cidrs: List[str]):
    with open(TEXT_DIR / f"{name}.txt", "w", encoding="utf-8") as f:
        for c in cidrs:
            f.write(f"{c}\n")
    with open(TEXT_DIR / f"{name}.list", "w", encoding="utf-8") as f:
        for c in cidrs:
            prefix = "IP-CIDR6" if ":" in c else "IP-CIDR"
            f.write(f"{prefix},{c},no-resolve\n")
    with open(TEXT_DIR / f"{name}.yaml", "w", encoding="utf-8") as f:
        f.write("payload:\n")
        for c in cidrs:
            f.write(f"  - '{c}'\n")
    data = {"version": 1, "rules": [{"ip_cidr": cidrs}]}
    with open(TEXT_DIR / f"{name}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    with open(V2RAY_GEOIP_DIR / name, "w", encoding="utf-8") as f:
        for c in cidrs:
            f.write(f"{c}\n")


# ==============================================================================
# COMPILERS & METADATA/CHECKSUM GENERATOR
# ==============================================================================
def compile_to_mrs(mihomo_bin: Optional[str], behavior: str, text_file: Path, mrs_file: Path) -> bool:
    if not mihomo_bin or not text_file.exists() or text_file.stat().st_size == 0:
        return False
    try:
        cmd = [mihomo_bin, "convert-ruleset", behavior, "text", str(text_file), str(mrs_file)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.returncode == 0 and mrs_file.exists() and mrs_file.stat().st_size > 50
    except Exception:
        return False


def compile_to_srs(singbox_bin: Optional[str], json_file: Path, srs_file: Path) -> bool:
    if not singbox_bin or not json_file.exists() or json_file.stat().st_size == 0:
        return False
    try:
        cmd = [singbox_bin, "rule-set", "compile", "--output", str(srs_file), str(json_file)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.returncode == 0 and srs_file.exists() and srs_file.stat().st_size > 50
    except Exception:
        return False


def generate_checksums(target_dir: Path, output_file: Path):
    entries = []
    for file_path in sorted(target_dir.glob("*.*")):
        if file_path.is_file() and file_path.name != output_file.name:
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                while chunk := f.read(8192):
                    h.update(chunk)
            entries.append(f"{h.hexdigest()}  {file_path.name}")
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("\n".join(entries) + "\n")


# ==============================================================================
# MAIN PIPELINE EXECUTION
# ==============================================================================
def main():
    print("=" * 82, flush=True)
    print("🚀 IRAN ROUTING RULES: ENTERPRISE ENGINE (OPTIMIZED & GEO-CHECKED)", flush=True)
    print("=" * 82, flush=True)

    # --------------------------------------------------------------------------
    # 1. IP & ASN PROCESSING (INCLUDING ITO MIRRORS & MULTI-RIR SOURCES)
    # --------------------------------------------------------------------------
    print("\n[+] 1/9: Processing Iranian IP Ranges & ASN Infrastructure...", flush=True)
    ripe_raw = fetch_data([
        "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
        "https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-latest",
    ], timeout=60)

    raw_ip_list: List[str] = []
    asns: Set[str] = set()

    if ripe_raw:
        for line in ripe_raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("|")
            if len(parts) >= 7 and parts[1] == "IR":
                if parts[2] == "ipv4":
                    try:
                        first_ip = ipaddress.IPv4Address(parts[3])
                        last_ip = first_ip + (int(parts[4]) - 1)
                        for cidr in ipaddress.summarize_range(first_ip, last_ip):
                            raw_ip_list.append(str(cidr))
                    except Exception:
                        pass
                elif parts[2] == "ipv6":
                    raw_ip_list.append(f"{parts[3]}/{parts[4]}")
                elif parts[2] == "asn":
                    asns.add(f"IP-ASN,{parts[3]}")

    extra_ip_sources = [
        "https://raw.githubusercontent.com/ygbkm/resources/refs/heads/main/resources/iran-datacenters/ipv4.txt",
        "https://raw.githubusercontent.com/ygbkm/resources/refs/heads/main/resources/iran-datacenters/ipv6.txt",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/ir.list",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ircidr.txt",
        "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ir/ipv4-aggregated.txt",
        "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ir/ipv6-aggregated.txt",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ir.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/text/ir.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/ip2location/IR.txt",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/lists/all-ir.v4",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/lists/all-ir.v6",
        "https://raw.githubusercontent.com/Iman/javid-mask/main/singleton/ansible/files/iranian-ips.txt",
    ]
    for content in fetch_parallel(extra_ip_sources).values():
        for line in content.splitlines():
            d = line.strip()
            if d and not d.startswith("#"):
                raw_ip_list.append(d)

    # Fetch ITO Gov Mirrors once (yields both Messenger/Gov IPs AND domains!)
    ito_urls = [
        "https://raw.githubusercontent.com/bootmortis/ito-gov-mirror/main/out/domains.csv",
        "https://raw.githubusercontent.com/Chocolate4U/ito.gov.ir-Mirror/main/data/Domains.csv",
        "https://raw.githubusercontent.com/Chocolate4U/ito.gov.ir-Mirror/main/data/Messengers.csv",
    ]
    ito_fetched = fetch_parallel(ito_urls)

    ito_bootmortis_domains, ito_bootmortis_ips = parse_bootmortis_ito_csv(ito_fetched.get(ito_urls[0], ""))
    ito_choc_domains, ito_choc_ips = parse_chocolate_ito_domains_csv(ito_fetched.get(ito_urls[1], ""))
    ito_msg_domains, ito_msg_ips = parse_chocolate_ito_messengers_csv(ito_fetched.get(ito_urls[2], ""))

    raw_ip_list.extend(ito_bootmortis_ips)
    raw_ip_list.extend(ito_choc_ips)
    raw_ip_list.extend(ito_msg_ips)
    print(
        f"  [✓] ITO Mirrors IPs integrated: bootmortis={len(ito_bootmortis_ips)}, "
        f"Chocolate4U(Domains+Messengers)={len(ito_choc_ips) + len(ito_msg_ips)}",
        flush=True,
    )

    # Fetch ASNs from Chocolate4U & Kiya6955/IR-ISP-Blocker
    asn_urls = [
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/irasn.txt",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/data/isps.json",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/lists/asns.tsv",
    ]
    asn_fetched = fetch_parallel(asn_urls)

    for line in asn_fetched.get(asn_urls[0], "").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            asns.add(line if line.startswith("IP-ASN,") else f"IP-ASN,{line}")

    if asn_fetched.get(asn_urls[1]):
        try:
            isps_data = json.loads(asn_fetched[asn_urls[1]])
            for isp in isps_data.get("isps", []):
                for asn_num in isp.get("asns", []):
                    if str(asn_num).isdigit():
                        asns.add(f"IP-ASN,{asn_num}")
        except Exception:
            pass

    for line in asn_fetched.get(asn_urls[2], "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        first_col = line.split("\t")[0].lstrip("ASas")
        if first_col.isdigit():
            asns.add(f"IP-ASN,{first_col}")

    if len(raw_ip_list) < 500:
        print("  [!] IP fetch count too low; restoring from baseline snapshot...", flush=True)
        raw_ip_list.extend(load_baseline("iran-ip"))
    else:
        save_baseline("iran-ip", set(raw_ip_list))

    isp_v4, isp_v6 = collapse_cidrs(raw_ip_list)
    isp_cidrs = [str(n) for n in (isp_v4 + isp_v6)]
    export_ip_target("iran-modular-isp", isp_cidrs)

    with open(TEXT_DIR / "iran-asn.txt", "w", encoding="utf-8") as f:
        for asn in sorted(asns):
            f.write(f"{asn}\n")
    with open(TEXT_DIR / "iran-asn.yaml", "w", encoding="utf-8") as f:
        f.write("payload:\n")
        for asn in sorted(asns):
            f.write(f"  - '{asn}'\n")

    print(f"  [✓] Modular: 'iran-modular-isp' ({len(isp_cidrs)} CIDRs)", flush=True)
    print(f"  [✓] Infra:   'iran-asn' ({len(asns)} ASNs)", flush=True)

    # --------------------------------------------------------------------------
    # 2. DOMESTIC CLOUDS & MACRO ALL-IP (DIRECT API + SOTOON + FALLBACKS)
    # --------------------------------------------------------------------------
    print("\n[+] 2/9: Fetching Direct Cloud APIs (Arvan, Sotoon, Derak, IranServer, ParsPack)...", flush=True)
    raw_cloud_cidrs: List[str] = []

    official_cloud_urls = {
        "ArvanCloud": "https://www.arvancloud.ir/fa/ips.txt",
        "Sotoon": "https://edge.sotoon.ir/ip-list.txt",
        "Derak_v4": "https://api.derak.cloud/public/ipv4",
        "Derak_v6": "https://api.derak.cloud/public/ipv6",
        "IranServer": "https://ips.f95.com/ip.txt",
        "ParsPack": "https://parspack.com/cdnips.txt",
    }
    fallback_cloud_urls = [
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/derakcloud.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/iranserver.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/parspack.txt",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/lists/arvancloud.v4",
        "https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/lists/arvancloud.v6",
    ]
    all_cloud_fetched = fetch_parallel(list(official_cloud_urls.values()) + fallback_cloud_urls)

    for label, url in official_cloud_urls.items():
        content = all_cloud_fetched.get(url, "")
        if content:
            lines = [ln for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            raw_cloud_cidrs.extend(lines)
            print(f"  [✓] Official Cloud API ({label}): {len(lines)} lines", flush=True)
        else:
            print(f"  [!] Official Cloud API ({label}) empty/unavailable; using fallback.", flush=True)

    for url in fallback_cloud_urls:
        raw_cloud_cidrs.extend(all_cloud_fetched.get(url, "").splitlines())

    cloud_v4, cloud_v6 = collapse_cidrs(raw_cloud_cidrs)
    all_cloud_cidrs = [str(n) for n in (cloud_v4 + cloud_v6)]
    export_ip_target("iran-modular-cloud", all_cloud_cidrs)

    macro_v4, macro_v6 = collapse_cidrs(raw_ip_list + raw_cloud_cidrs)
    master_all_cidrs = [str(n) for n in (macro_v4 + macro_v6)]
    export_ip_target("iran-all-ip", master_all_cidrs)

    with open(V2RAY_GEOIP_DIR / "ir", "w", encoding="utf-8") as f:
        for c in master_all_cidrs:
            f.write(f"{c}\n")

    ip_matcher = IranIPMatcher(macro_v4, macro_v6)
    print(f"  [✓] Modular: 'iran-modular-cloud' ({len(all_cloud_cidrs)} CIDRs)", flush=True)
    print(f"  [★] MACRO:   'iran-all-ip' ({len(master_all_cidrs)} collapsed public CIDRs)", flush=True)

    # --------------------------------------------------------------------------
    # 3. UNIFIED SECURITY & THREAT INTEL (NO MASTERKIA)
    # --------------------------------------------------------------------------
    print("\n[+] 3/9: Compiling Threat Intelligence...", flush=True)
    DOMESTIC_THREAT_REGEX = re.compile(
        r"(?:^|[.-])(?:shaparak|sana[-_.]?gov|adliran|divar|sadad|"
        r"mellat|melli|tejarat|saderat|pasargad|blubank|keshavarzi|refah|maskan|"
        r"sep[-_.]?(?:ir|pay|epay|shaparak)|shaparak[-_.]?sep|sheba[-_.]?bank)(?:[.-]|$)"
    )

    threat_domain_sources = [
        "https://raw.githubusercontent.com/curbengh/phishing-filter/master/phishing-filter-hosts.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/phishing.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/malware.txt",
    ]
    raw_threat_domains = set()
    for url, content in fetch_parallel(threat_domain_sources).items():
        for line in content.splitlines():
            d = clean_domain(line)
            if d and not is_whitelisted(d):
                if DOMESTIC_THREAT_REGEX.search(d) or "malware" in url:
                    raw_threat_domains.add(d)

    pruned_threats = prune_subdomains(raw_threat_domains)
    export_domain_target("iran-all-security", pruned_threats)

    threat_ip_sources = [
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/phishing-ip.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/malware-ip.txt",
    ]
    raw_threat_ips = []
    for content in fetch_parallel(threat_ip_sources).values():
        raw_threat_ips.extend(content.splitlines())

    t_v4, t_v6 = collapse_cidrs(raw_threat_ips)
    all_threat_cidrs = [str(n) for n in (t_v4 + t_v6)]
    export_ip_target("iran-all-security-ip", all_threat_cidrs)

    print(f"  [★] MACRO: 'iran-all-security' ({len(pruned_threats)} domains)", flush=True)
    print(f"  [★] MACRO: 'iran-all-security-ip' ({len(all_threat_cidrs)} CIDRs)", flush=True)

    # --------------------------------------------------------------------------
    # 4. PERSIAN ADS & TRACKERS (V2FLY RECURSIVE + UBOPA + FARROKHI; NO MASTERKIA)
    # --------------------------------------------------------------------------
    print("\n[+] 4/9: Fetching v2fly Tree & Compiling Macro 'iran-all-ads'...", flush=True)
    v2fly_direct_categories = [
        "category-ir", "category-gov-ir", "category-bank-ir", "category-news-ir",
        "category-tech-ir", "category-media-ir", "category-bourse-ir", "category-forums-ir",
        "category-travel-ir", "category-payment-ir", "category-scholar-ir", "category-shopping-ir",
        "category-education-ir", "category-insurance-ir", "category-social-media-ir",
    ]
    v2fly_cache = fetch_v2fly_cache(v2fly_direct_categories + ["category-ads-ir"])
    print(f"  [✓] v2fly Recursive Tree Cached: {len(v2fly_cache)} category/brand files.", flush=True)

    _, v2fly_ads_root = parse_v2fly_category("category-ads-ir", v2fly_cache, collect_ads_only=True)

    ads_sources = [
        "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/clash_rules_ads.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ads.txt",
        "https://raw.githubusercontent.com/nimasaj/uBOPa/master/uBOPa.txt",
        "https://raw.githubusercontent.com/farrokhi/adblock-iran/master/filter.txt",
        "https://raw.githubusercontent.com/farrokhi/adblock-iran/master/additional-trackers.txt",
    ]
    raw_ads = {"yektanet.com", "sabavision.com", "mediaad.org", "najva.com"} | v2fly_ads_root
    for content in fetch_parallel(ads_sources).values():
        raw_ads.update(extract_adblock_domains(content))

    # Also resolve v2fly direct categories right here so @ads lines go into raw_ads
    v2fly_direct_domains: Set[str] = set()
    v2fly_banking_seeds: Set[str] = set()
    v2fly_gov_seeds: Set[str] = set()
    v2fly_media_seeds: Set[str] = set()

    for cat in v2fly_direct_categories:
        cat_domains, cat_ads = parse_v2fly_category(
            cat,
            v2fly_cache,
            skip_categories={"category-ads-ir"},
            collect_ads_only=False,
        )
        raw_ads.update(cat_ads)
        non_ir_cat = {d for d in cat_domains if not is_ir_domain(d)}
        v2fly_direct_domains.update(non_ir_cat)

        if cat in {"category-bank-ir", "category-payment-ir", "category-bourse-ir", "category-insurance-ir"}:
            v2fly_banking_seeds.update(non_ir_cat)
        elif cat == "category-gov-ir":
            v2fly_gov_seeds.update(non_ir_cat)
        elif cat in {"category-media-ir", "category-news-ir"}:
            v2fly_media_seeds.update(non_ir_cat)

    raw_ads -= pruned_threats
    pruned_ads = prune_subdomains(raw_ads)
    export_domain_target("iran-all-ads", pruned_ads)
    print(f"  [★] MACRO: 'iran-all-ads' ({len(pruned_ads)} domains)", flush=True)

    # --------------------------------------------------------------------------
    # 5. MASTER IRANIAN DIRECT DOMAINS + NEW SOURCES + DIRECT-DNS GEO-CHECK
    # --------------------------------------------------------------------------
    print("\n[+] 5/9: Aggregating & Geo-Checking Pure Non-IR Domestic Domains...", flush=True)
    whitelist_non_ir = {d for d in UNBREAK_WHITELIST if not is_ir_domain(d)}
    raw_candidate_domains = set(whitelist_non_ir)

    # Track curated / trusted sources (protected from silent drop on GitHub Actions DNS timeouts)
    trusted_direct_domains: Set[str] = set(whitelist_non_ir) | v2fly_direct_domains | ito_msg_domains
    manual_custom_domains: Set[str] = set()

    # Baseline: custom-domains.txt
    custom_baseline_path = BASELINE_DIR / "custom-domains.txt"
    if custom_baseline_path.exists():
        with open(custom_baseline_path, "r", encoding="utf-8") as f:
            for line in f:
                d = clean_domain(line)
                if d and not is_ir_domain(d):
                    raw_candidate_domains.add(d)
                    trusted_direct_domains.add(d)
                    manual_custom_domains.add(d)
        print(f"  [✓] Loaded {len(manual_custom_domains)} manual non-ir domain(s) from custom-domains.txt", flush=True)
    else:
        custom_baseline_path.touch()

    raw_candidate_domains.update(v2fly_direct_domains)
    raw_candidate_domains.update(ito_bootmortis_domains)
    raw_candidate_domains.update(ito_choc_domains)
    raw_candidate_domains.update(ito_msg_domains)

    # Curated upstreams (trusted on transient DNS timeout)
    curated_domain_upstreams = [
        "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/clash_rules_other.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ir.txt",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/category-ir.txt",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ir.list",
    ]
    # Bulk upstreams (must pass Geo-Check)
    bulk_domain_upstreams = [
        "https://github.com/ygbkm/clash-rules-iran/releases/latest/download/rules.txt",
        "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/main/src/data/adsl_tci.txt",
        "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt",
        "https://raw.githubusercontent.com/Chocolate4U/iwmf.ir-Mirror/main/data/iwmf.csv",
    ]

    fetched_domains = fetch_parallel(curated_domain_upstreams + bulk_domain_upstreams)

    for url in curated_domain_upstreams:
        for line in fetched_domains.get(url, "").splitlines():
            d = clean_domain(line)
            if d and not is_ir_domain(d):
                raw_candidate_domains.add(d)
                trusted_direct_domains.add(d)

    bootmortis_domains_txt_non_ir: Set[str] = set()
    for url in bulk_domain_upstreams:
        content = fetched_domains.get(url, "")
        if "iwmf.csv" in url:
            iwmf_doms = parse_iwmf_csv(content)
            raw_candidate_domains.update(iwmf_doms)
            print(f"  [✓] IWMF Mirror: Parsed {len(iwmf_doms)} non-ir domains.", flush=True)
            continue

        is_bootmortis_full = url.endswith("/domains.txt")
        for line in content.splitlines():
            d = clean_domain(line)
            if d and not is_ir_domain(d):
                raw_candidate_domains.add(d)
                if is_bootmortis_full:
                    bootmortis_domains_txt_non_ir.add(d)

    if bootmortis_domains_txt_non_ir:
        print(f"  [✓] Bootmortis domains.txt: Ingested {len(bootmortis_domains_txt_non_ir)} non-ir candidate domains.", flush=True)

    # Aleskxyz iran-domains
    print("  [*] Fetching aleskxyz/iran-domains release...", flush=True)
    alesk_raw = fetch_aleskxyz_domains()
    alesk_count = 0
    if alesk_raw:
        for line in alesk_raw.splitlines():
            d = clean_domain(line)
            if d and not is_ir_domain(d):
                raw_candidate_domains.add(d)
                alesk_count += 1
        print(f"  [✓] Aleskxyz: Integrated {alesk_count} non-ir domains.", flush=True)

    # Fixed path: Bootmortis src/data/custom_domains.py (AST-parsed cleanly)
    print("  [*] Fetching Bootmortis src/data/custom_domains.py...", flush=True)
    custom_py_raw = fetch_data(
        "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/main/src/data/custom_domains.py",
        timeout=30,
    )
    if custom_py_raw:
        bm_custom = extract_bootmortis_custom_domains(custom_py_raw)
        raw_candidate_domains.update(bm_custom)
        trusted_direct_domains.update(bm_custom)
        print(f"  [✓] Integrated {len(bm_custom)} tested non-ir domains from src/data/custom_domains.py.", flush=True)

    # Cloudflare Iranian Domains (CF-Web)
    print("  [*] Fetching Cloudflare Iranian Domains (CF-Web)...", flush=True)
    cf_raw = fetch_data("https://raw.githubusercontent.com/hossein-mohseni/CF-Web/main/domains.json", timeout=60)
    cf_count = 0
    if cf_raw:
        try:
            cf_json = json.loads(cf_raw)
            items = cf_json.get("data", []) if isinstance(cf_json, dict) else cf_json
            if isinstance(items, list):
                for entry in items:
                    raw_val = entry.get("domain") if isinstance(entry, dict) else entry
                    if raw_val:
                        d = clean_domain(str(raw_val))
                        if d and not is_ir_domain(d):
                            raw_candidate_domains.add(d)
                            cf_count += 1
            print(f"  [✓] CF-Web: Successfully parsed {cf_count} Cloudflare non-ir domains.", flush=True)
        except Exception as e:
            print(f"  [!] Warning parsing CF-Web JSON: {e}", flush=True)

    # Mirava Package Mirrors
    print("  [*] Fetching Mirava Iranian Package Mirrors Registry...", flush=True)
    mirava_raw = fetch_data("https://raw.githubusercontent.com/MiravaOrg/Mirava/refs/heads/main/mirrors_list.yaml", timeout=30)
    download_seeds: Set[str] = set()
    mirava_count = 0
    if mirava_raw:
        urls = re.findall(r"https?://([a-zA-Z0-9.-]+)", mirava_raw)
        for host in urls:
            d = clean_domain(host)
            if d and not is_ir_domain(d):
                raw_candidate_domains.add(d)
                trusted_direct_domains.add(d)
                download_seeds.add(d)
                mirava_count += 1
        print(f"  [✓] Mirava: Successfully integrated {mirava_count} non-ir mirrors.", flush=True)

    # Enamad Stream
    print("  [*] Fetching & Streaming Enamad Database (~13MB)...", flush=True)
    enamad_raw = fetch_data("https://raw.githubusercontent.com/bootmortis/enamad-mirror/main/out/domains.csv", timeout=90)
    if enamad_raw:
        try:
            reader = csv.reader(io.StringIO(enamad_raw))
            header = next(reader, None)
            domain_idx = 2
            if header:
                for idx, col in enumerate(header):
                    if col.strip().lower() == "domain":
                        domain_idx = idx
                        break
            for row in reader:
                if len(row) > domain_idx:
                    d = clean_domain(row[domain_idx])
                    if d and not is_ir_domain(d):
                        raw_candidate_domains.add(d)
        except Exception as e:
            print(f"  [!] Enamad Parse Warning: {e}", flush=True)

    # Layer 2 Resilience: Only use domain baseline as a true fallback when live upstream ingestion is degraded
    if len(raw_candidate_domains) < 5000:
        baseline_domains = {d for d in load_baseline("iran-domains") if not is_ir_domain(d)}
        print(
            f"  [!] Live domain candidates unexpectedly low ({len(raw_candidate_domains)}); "
            f"restoring {len(baseline_domains)} domains from baseline fallback...",
            flush=True,
        )
        raw_candidate_domains.update(baseline_domains)
        trusted_direct_domains.update(baseline_domains)

    raw_candidate_domains = (raw_candidate_domains - pruned_ads - pruned_threats)
    raw_candidate_domains = {d for d in raw_candidate_domains if not is_ir_domain(d)}
    raw_candidate_domains.update(whitelist_non_ir)

    # Partition via Direct-DNS Geo-Cross Check
    domestic_domains, abroad_domains, domain_outcomes, geo_counts = partition_by_hosting(
        raw_candidate_domains,
        ip_matcher,
        trusted_direct_domains=trusted_direct_domains,
        manual_custom_domains=manual_custom_domains,
        max_workers=100,
    )

    # Diagnostic comparison for bootmortis/domains.txt retention
    bootmortis_cmp = {}
    if bootmortis_domains_txt_non_ir:
        bm_dom = sum(1 for d in bootmortis_domains_txt_non_ir if d in domestic_domains)
        bm_abr = sum(1 for d in bootmortis_domains_txt_non_ir if d in abroad_domains)
        bm_dead = sum(1 for d in bootmortis_domains_txt_non_ir if domain_outcomes.get(d) == "DEAD")
        bm_tout = sum(1 for d in bootmortis_domains_txt_non_ir if domain_outcomes.get(d) == "TIMEOUT_DROPPED")
        bootmortis_cmp = {
            "non_ir_input": len(bootmortis_domains_txt_non_ir),
            "domestic_kept": bm_dom,
            "abroad_isolated": bm_abr,
            "dead_nxdomain": bm_dead,
            "timeout_dropped": bm_tout,
        }
        print(
            f"  [📊] Bootmortis domains.txt Geo-Check Breakdown: "
            f"Input={bm_dom + bm_abr + bm_dead + bm_tout} -> Domestic={bm_dom}, "
            f"Abroad={bm_abr}, Dead={bm_dead}, TimeoutDropped={bm_tout}",
            flush=True,
        )

    domestic_domains.update(whitelist_non_ir)
    if len(domestic_domains) >= 1000:
        save_baseline("iran-domains", domestic_domains)
    else:
        print("  [!] Domestic domain count below safety threshold (1000); skipping baseline overwrite.", flush=True)

    pruned_domestic = prune_subdomains(domestic_domains)
    pruned_abroad = prune_subdomains(abroad_domains)

    export_domain_target("iran-all-domains", pruned_domestic)
    export_domain_target("iran-domains-abroad", pruned_abroad)

    # Include 'ir' TLD in V2Ray/Xray geosite:ir so .ir domains match when using geosite.dat / iran.dat
    with open(V2RAY_GEOSITE_DIR / "ir", "w", encoding="utf-8") as f:
        f.write("ir\n")
        for d in sorted(pruned_domestic):
            f.write(f"{d}\n")

    # Target: iran-all-domains-lite (also strips confirmed foreign-hosted domains)
    ir_lite_raw = fetch_data("https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ir-lite.txt", timeout=30)
    lite_domains = set()
    for line in ir_lite_raw.splitlines():
        d = clean_domain(line)
        if d and not is_ir_domain(d):
            lite_domains.add(d)

    lite_domains = (lite_domains - pruned_ads - pruned_threats - abroad_domains)
    lite_domains = {d for d in lite_domains if not is_ir_domain(d)}
    lite_domains.update(manual_custom_domains)
    lite_domains.update(whitelist_non_ir)

    pruned_lite = prune_subdomains(lite_domains if len(lite_domains) > 100 else pruned_domestic)
    export_domain_target("iran-all-domains-lite", pruned_lite)

    print(f"  [★] MACRO: 'iran-all-domains' ({len(pruned_domestic)} confirmed domestic domains)", flush=True)
    print(f"  [★] MACRO: 'iran-domains-abroad' ({len(pruned_abroad)} foreign-hosted domains isolated)", flush=True)
    print(f"  [★] MACRO: 'iran-all-domains-lite' ({len(pruned_lite)} domains)", flush=True)

    # --------------------------------------------------------------------------
    # 6. MODULAR DISJOINT SUBSETS (DOMESTIC ONLY)
    # --------------------------------------------------------------------------
    print("\n[+] 6/9: Partitioning Domestic Domains into Disjoint Modular Sets...", flush=True)

    MEDIA_PATTERNS = re.compile(
        r"(?:aparat|filimo|namava|filmnet|telewebion|gapfilm|cinematicket|tiwall|tamasha|namasha|"
        r"antenn|lenz|mayaa|irib|seevid|radio|video|music|stream|(?:^|[.-])(?:tv|vod)(?:[.-]|$))"
    )
    BANKING_PATTERNS = re.compile(
        r"(?:bank|shaparak|sadad|mellat|melli|tejarat|saderat|pasargad|blubank|sepah|refah|"
        r"keshavarzi|maskan|postbank|zarinpal|payping|idpay|jibit|nextpay|vandar|zibal|nobitex|"
        r"wallex|bitpin|ramzinex|abantether|exir|bourse|seham|tsetmc|codal|emofid|agah|bimeh|"
        r"azki|qmehr|qbank|(?:^|[.-])(?:sb24|qmb)(?:[.-]|$))"
    )
    GOV_PATTERNS = re.compile(
        r"(?:^|[.-])(?:adliran|sana|mygov|mardom|tamin|dolat|majlis|sabteahval|medu|tax|gov)(?:[.-]|$)"
    )
    GAMING_PATTERNS = re.compile(
        r"(?:gameup|parshub|asiagame|fivem|gamefa|vgmag|zoomg|bazicenter|baziato|bazi|game|"
        r"(?:^|[.-])(?:vmp|csgo|samp)(?:[.-]|$))"
    )
    DOWNLOAD_PATTERNS = re.compile(
        r"(?:soft98|yasdl|downloadha|p30download|asandl|sarzamindownload|p30world|"
        r"shahrsakhtafzar|zoomit|digiato|download|mirror|tarfandestan)"
    )

    banking_domains = set()
    gov_domains = set()
    media_domains = set()
    gaming_domains = set()
    download_domains = set()

    for d in pruned_domestic:
        if BANKING_PATTERNS.search(d) or d in v2fly_banking_seeds:
            banking_domains.add(d)
        elif GOV_PATTERNS.search(d) or d in v2fly_gov_seeds:
            gov_domains.add(d)
        elif MEDIA_PATTERNS.search(d) or d in v2fly_media_seeds:
            media_domains.add(d)
        elif GAMING_PATTERNS.search(d):
            gaming_domains.add(d)
        elif DOWNLOAD_PATTERNS.search(d) or d in download_seeds:
            download_domains.add(d)

    categorized_union = banking_domains | gov_domains | media_domains | gaming_domains | download_domains
    other_domains = pruned_domestic - categorized_union

    export_domain_target("iran-modular-banking", banking_domains)
    export_domain_target("iran-modular-gov", gov_domains)
    export_domain_target("iran-modular-media", media_domains)
    export_domain_target("iran-modular-gaming", gaming_domains)
    export_domain_target("iran-modular-download", download_domains)
    export_domain_target("iran-modular-other", other_domains)

    assert (len(categorized_union) + len(other_domains)) == len(pruned_domestic), "Data integrity check failed!"
    print("  [✓] Disjoint math check passed for all submodules.", flush=True)

    # --------------------------------------------------------------------------
    # 7. DOMESTIC GAMBLING & BETTING
    # --------------------------------------------------------------------------
    print("\n[+] 7/9: Compiling 'iran-modular-gambling'...", flush=True)
    gambling_content = fetch_data("https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/nsfw.txt", timeout=25)
    raw_gambling = {"betcart.com", "takbet.com", "wolfbet.info", "cannonbet.org", "hazarat.org"}
    for line in gambling_content.splitlines():
        d = clean_domain(line)
        if d and not is_whitelisted(d):
            raw_gambling.add(d)

    raw_gambling -= pruned_domestic
    pruned_gambling = prune_subdomains(raw_gambling)
    export_domain_target("iran-modular-gambling", pruned_gambling)
    print(f"  [✓] Modular: 'iran-modular-gambling' ({len(pruned_gambling)} domains)", flush=True)

    # --------------------------------------------------------------------------
    # 8. APP EXCEPTIONS, APPS (WITH HIDDIFY/ANDROID-GFW-APPS) & UNIFIED CLASSICAL
    # --------------------------------------------------------------------------
    print("\n[+] 8/9: Compiling App Rules & Unified Classical Sets...", flush=True)

    EXCEPTIONS_MAP = {
        "metrix.ir": [
            "cab.snapp.passenger", "cab.snapp.driver",
            "com.zoodfood.android", "com.zoodfood.android.play",
            "taxi.tap30.passenger", "taxi.tap30.driver",
            "taxi.tapsi.passenger", "taxi.tapsi.driver",
        ]
    }
    classical_exception_lines = []
    for domain, apps in EXCEPTIONS_MAP.items():
        for app in apps:
            classical_exception_lines.append(f"AND,((DOMAIN-SUFFIX,{domain}),(PROCESS-NAME,{app}))")

    with open(TEXT_DIR / "iran-app-exceptions.txt", "w", encoding="utf-8") as f:
        for r in classical_exception_lines:
            f.write(f"{r}\n")

    compiled_packages = {
        # Telecom & ISPs
        "com.asiatech.android", "com.asiatech.asiatel.android", "ir.asiatech.tmk",
        "com.myirancell", "ir.mci.ecareapp", "ir.rightel.myrightel",
        "com.Shatel.myshatel", "ir.mobinnet.my", "ir.hiweb.app.my",
        "ir.mytci", "com.parsonline.app.my", "com.example.pishgaman_net_app",
        "ir.sabanet.mysabanet", "ir.aspacrm.my.app.mahanet",
        # Taxis, Delivery & Navigation
        "cab.snapp.passenger", "cab.snapp.driver", "com.snapp_box.android", "com.snappbox.bikerapp",
        "taxi.tap30.passenger", "taxi.tap30.driver",
        "com.taxsee.taxsee", "com.alopeyk.customer", "com.alopeyk.courier",
        "neshan.maps", "org.rajman.neshan.traffic.tehran.navigator", "ir.balad",
        # Banking, Neobanks & OTP Tokens
        "com.bmi.bam", "ir.bmi.bam.nativeweb", "com.bmelat.mobile", "com.bpm.mellatdynamicpin", "com.bpm.sekeh",
        "ir.tejaratbank.mobile", "ir.tejaratbank.tata.mobile.android.tejarat", "ir.tejaratbank.totp.mobile.android",
        "com.isc.bsinew", "mob.banking.android.pasargad", "mob.banking.android.sepah",
        "mob.banking.android.resalat", "mob.banking.android.gardesh",
        "com.bki.mobilebanking.android", "com.maskanmobilebank", "com.refahbank.dpi.android", "com.refah.superapp",
        "com.postbank.mb", "com.adpdigital.mbs.ayande", "com.adpdigital.mbs.karafarin", "ir.karafarinbank.digital.mb",
        "com.ada.mbank.parsian", "ir.parsianbank.parsiness", "com.ada.mbank.mehr",
        "com.hafizco.mobilebanksina", "com.farazpardazan.enbank", "ir.shahrbank.key", "com.dara.cityBankOtp",
        "com.samanpr.blu", "com.samanpr.blujr", "ir.blu.banking", "com.dotin.wepod",
        "com.abankefarda", "com.fardabank.farda", "ir.middleeastbank.www.meb_bank",
        "com.tosan.dara.day", "com.tosan.dara.mehriran", "com.tosan.dara.postbank", "com.tosan.dara.sarmayeh",
        "ir.co.isc.mobiletoken", "com.tosan.mobiletoken",
        # Payments, Bills & Car Services
        "com.sibche.aspardproject.app", "ir.hafhashtad.android780", "setare_app.ymz.yma.setareyek",
        "com.mydigipay.app.android", "com.sadadpsp.eva", "com.zarinpal.ewallets",
        "ir.ayantech.ghabzino", "ir.ayantech.pishkhan24", "ir.itoll.mycarapp",
        "ir.stsepehr.hamrahcard", "com.bahamta", "com.jibimo.individuals", "com.tara360.tara.production",
        # Crypto Exchanges
        "market.nobitex", "ir.wallex.app", "io.bitpin.app", "com.ramzinex.ramzinex",
        "com.exir.mobile", "com.tabdeal", "land.tether.tetherland", "com.ompfinex.app",
        "com.bitbarg.app", "ir.aban.th", "com.excoino.excoino", "com.mazdax.exchange",
        # Government, Health & Insurance
        "ir.gov.mygov", "ir.gov.tax.MyTax", "com.tamin.taminhamrah", "ir.medu.shad",
        "com.blackOak.dadgahyar", "com.paziresh24.paziresh24", "ir.hivatec.doctoreto",
        "com.drsainaapp", "com.bimebazar.bimebazar", "com.nar.bimito",
        # E-commerce, App Stores, Streaming & Domestic Messengers
        "com.farsitel.bazaar", "ir.mservices.market", "ir.divar", "com.sheypoor.mobile",
        "com.digikala", "ir.torob", "ir.basalam.app", "ir.basalam.basalam",
        "com.zoodfood.android", "com.okala", "com.snappmarket", "ir.alibaba", "com.mrbilit.app",
        "com.aparat.android", "org.bale.messenger", "ir.eitaa.messenger", "app.rbmain",
        "app.rubino.main", "net.iGap", "mobi.mmdt.ottplus", "ir.nasim",
    }

    GLOBAL_EXCLUDES = {
        "org.telegram.messenger", "com.whatsapp", "com.instagram.android", "com.google.android.youtube",
        "com.waze", "com.freefire.hawk", "com.gamebasics.osm", "com.hcg.cok.cafebazaar", "com.hcg.ctw.cafebazaar",
        "me.gerdoo.browser_plus", "co.bonyan.shecan", "com.anti403.android", "cloud.hoofer.FreeHoofer",
        "com.yussufdeveloper.gamedns", "com.android.ontoolssh", "com.mufumbo.android.recipe.search.restoftheworld",
    }
    WINDOWS_PROCESSES = {"Bale.exe", "Eitaa.exe", "Rubika.exe", "Digikala.exe"}

    # Baseline: custom-apps.txt
    custom_apps_path = BASELINE_DIR / "custom-apps.txt"
    custom_apps_count = 0
    if custom_apps_path.exists():
        with open(custom_apps_path, "r", encoding="utf-8") as f:
            for line in f:
                raw = line.split("#")[0].strip()
                if not raw:
                    continue
                raw = re.sub(r"^(?:PACKAGE-NAME|PROCESS-NAME),", "", raw, flags=re.IGNORECASE).strip()
                if raw.lower().endswith(".exe"):
                    WINDOWS_PROCESSES.add(raw)
                    custom_apps_count += 1
                elif re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_-]+)+$", raw):
                    compiled_packages.add(raw)
                    custom_apps_count += 1
        print(f"  [✓] Loaded {custom_apps_count} custom app(s)/process(es) from custom-apps.txt", flush=True)
    else:
        custom_apps_path.touch()

    app_sources = [
        "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/apps.txt",
        "https://raw.githubusercontent.com/SamadiPour/iran-android-apps/master/packages.json",
        "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/main/apps/apps.txt",
        "https://raw.githubusercontent.com/hiddify/Android-GFW-Apps/master/direct_ir",
    ]
    pkg_re = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$")
    for url, content in fetch_parallel(app_sources).items():
        if not content:
            continue
        if url.endswith(".json"):
            for pkg in re.findall(r'"([a-zA-Z][a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)"', content):
                if pkg not in GLOBAL_EXCLUDES and len(pkg) < 85:
                    compiled_packages.add(pkg)
            continue

        for raw_line in content.splitlines():
            clean_ln = raw_line.split("#", 1)[0].strip()
            if not clean_ln or "://" in clean_ln:
                continue
            clean_ln = re.sub(r"^(?:PACKAGE-NAME|PROCESS-NAME),", "", clean_ln, flags=re.IGNORECASE).strip()
            clean_ln = clean_ln.split(",")[0].strip()
            if pkg_re.match(clean_ln) and clean_ln not in GLOBAL_EXCLUDES and len(clean_ln) < 85:
                compiled_packages.add(clean_ln)

    compiled_packages -= GLOBAL_EXCLUDES
    sorted_packages = sorted(compiled_packages)
    sorted_processes = sorted(WINDOWS_PROCESSES)

    # 1) Mihomo Classical Format
    with open(TEXT_DIR / "iran-all-apps.txt", "w", encoding="utf-8") as f:
        for pkg in sorted_packages:
            f.write(f"PROCESS-NAME,{pkg}\n")
        for proc in sorted_processes:
            f.write(f"PROCESS-NAME,{proc}\n")

    with open(TEXT_DIR / "iran-all-apps.yaml", "w", encoding="utf-8") as f:
        f.write("payload:\n")
        for pkg in sorted_packages:
            f.write(f"  - 'PROCESS-NAME,{pkg}'\n")
        for proc in sorted_processes:
            f.write(f"  - 'PROCESS-NAME,{proc}'\n")

    # 2) Surfboard Compatible Format
    with open(TEXT_DIR / "iran-all-apps-surfboard.list", "w", encoding="utf-8") as f:
        for pkg in sorted_packages:
            f.write(f"PACKAGE-NAME,{pkg}\n")
        for proc in sorted_processes:
            f.write(f"PROCESS-NAME,{proc}\n")

    # 3) Plain Package Names List
    with open(TEXT_DIR / "iran-all-apps-packages.txt", "w", encoding="utf-8") as f:
        for pkg in sorted_packages:
            f.write(f"{pkg}\n")

    # 4) Sing-box Headless Rule JSON
    data_apps = {
        "version": 1,
        "rules": [
            {"package_name": sorted_packages},
            {"process_name": sorted_processes},
        ],
    }
    with open(TEXT_DIR / "iran-all-apps.json", "w", encoding="utf-8") as f:
        json.dump(data_apps, f, indent=2, ensure_ascii=False)

    print(f"  [★] MACRO: 'iran-all-apps' ({len(sorted_packages)} Android packages + {len(sorted_processes)} Windows processes)", flush=True)

    # Unified Classical Outputs
    classical_rules = ["GEOIP,ir", "DOMAIN-SUFFIX,ir"]
    for d in sorted(pruned_domestic):
        classical_rules.append(f"DOMAIN-SUFFIX,{d}")
    for n in master_all_cidrs:
        classical_rules.append(f"IP-CIDR6,{n}" if ":" in n else f"IP-CIDR,{n}")

    with open(TEXT_DIR / "iran-unified.txt", "w", encoding="utf-8") as f:
        for r in classical_rules:
            f.write(f"{r}\n")
    with open(TEXT_DIR / "iran-unified.yaml", "w", encoding="utf-8") as f:
        f.write("payload:\n")
        for r in classical_rules:
            f.write(f"  - '{r}'\n")
    with open(TEXT_DIR / "iran-unified.list", "w", encoding="utf-8") as f:
        for d in sorted(pruned_domestic):
            f.write(f"DOMAIN-SUFFIX,{d}\n")
        for n in master_all_cidrs:
            prefix = "IP-CIDR6" if ":" in n else "IP-CIDR"
            f.write(f"{prefix},{n},no-resolve\n")

    geoip_config = {
        "input": [{"type": "text", "action": "add", "args": {"inputDir": str(V2RAY_GEOIP_DIR.resolve())}}],
        "output": [{"type": "v2rayGeoIPDat", "action": "output", "args": {"outputDir": str(MRS_DIR.resolve()), "outputName": "geoip.dat"}}],
    }
    with open(TEXT_DIR / "v2ray_geoip_config.json", "w", encoding="utf-8") as f:
        json.dump(geoip_config, f, indent=2)

    # --------------------------------------------------------------------------
    # 9. COMPILATION, SHA-256 CHECKSUMS & STATS REPORT
    # --------------------------------------------------------------------------
    print("\n" + "=" * 82, flush=True)
    print("⚙️ 9/9: BINARY COMPILATION (.MRS / .SRS) & CHECKSUM GENERATION", flush=True)
    print("=" * 82, flush=True)

    for f in TEXT_DIR.glob("*.*"):
        if f.is_file():
            shutil.copy(f, MRS_DIR / f.name)

    mihomo_bin = shutil.which("mihomo") or shutil.which("mihomo.exe") or (BASE_DIR / "mihomo")
    if mihomo_bin and os.path.exists(mihomo_bin):
        print(f"[+] Mihomo Core Active: {mihomo_bin}", flush=True)
        domain_targets = [
            "iran-all-domains", "iran-all-domains-lite", "iran-domains-abroad", "iran-all-ads",
            "iran-all-security", "iran-modular-banking", "iran-modular-gov", "iran-modular-media",
            "iran-modular-gaming", "iran-modular-download", "iran-modular-other", "iran-modular-gambling",
        ]
        for target in sorted(domain_targets):
            in_txt = TEXT_DIR / f"{target}.txt"
            out_mrs = MRS_DIR / f"{target}.mrs"
            if in_txt.exists():
                success = compile_to_mrs(str(mihomo_bin), "domain", in_txt, out_mrs)
                print(f"  [{'✓' if success else '✗'}] Mihomo MRS: {target}.mrs", flush=True)

        ip_targets = ["iran-all-ip", "iran-modular-isp", "iran-modular-cloud", "iran-all-security-ip"]
        for target in sorted(ip_targets):
            in_txt = TEXT_DIR / f"{target}.txt"
            out_mrs = MRS_DIR / f"{target}.mrs"
            if in_txt.exists():
                success = compile_to_mrs(str(mihomo_bin), "ipcidr", in_txt, out_mrs)
                print(f"  [{'✓' if success else '✗'}] Mihomo MRS: {target}.mrs", flush=True)

    singbox_bin = shutil.which("sing-box") or shutil.which("sing-box.exe") or (BASE_DIR / "sing-box")
    if singbox_bin and os.path.exists(singbox_bin):
        print(f"\n[+] Sing-box Core Active: {singbox_bin}", flush=True)
        srs_targets = [
            "iran-all-domains", "iran-all-domains-lite", "iran-domains-abroad", "iran-all-ip",
            "iran-all-ads", "iran-all-security", "iran-all-security-ip", "iran-all-apps",
            "iran-modular-banking", "iran-modular-gov", "iran-modular-media", "iran-modular-gaming",
            "iran-modular-download", "iran-modular-other", "iran-modular-isp", "iran-modular-cloud",
            "iran-modular-gambling",
        ]
        for target in sorted(srs_targets):
            in_json = TEXT_DIR / f"{target}.json"
            out_srs = MRS_DIR / f"{target}.srs"
            if in_json.exists():
                success = compile_to_srs(str(singbox_bin), in_json, out_srs)
                print(f"  [{'✓' if success else '✗'}] Sing-box SRS: {target}.srs", flush=True)

    generate_checksums(MRS_DIR, MRS_DIR / "sha256sum.txt")
    generate_checksums(TEXT_DIR, TEXT_DIR / "sha256sum.txt")
    print("\n[✓] Generated sha256sum.txt for all assets.", flush=True)

    stats_report = {
        "domestic_direct_domains": len(pruned_domestic),
        "abroad_hosted_domains": len(pruned_abroad),
        "lite_domains": len(pruned_lite),
        "total_cidrs": len(master_all_cidrs),
        "threats": len(pruned_threats),
        "ads": len(pruned_ads),
        "apps_android": len(sorted_packages),
        "apps_windows": len(sorted_processes),
        "geo_check_telemetry": geo_counts,
        "bootmortis_domains_comparison": bootmortis_cmp,
    }
    with open(BASE_DIR / "release_stats.json", "w", encoding="utf-8") as f:
        json.dump(stats_report, f, indent=2)

    print("\n" + "=" * 82, flush=True)
    print("🏁 PIPELINE COMPLETED: 100% ASSETS RESTORED & GEO-CHECKED.", flush=True)
    print("=" * 82, flush=True)


if __name__ == "__main__":
    main()
