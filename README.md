```
<div align="center">

# 🇮🇷 Iran Universal Routing & Cyber Defense Suite
### Enterprise Automated Multi-Platform RuleSets & Clean Profile Processors for Mihomo, Sing-box, V2Ray/Xray & Surge

[![Automated Build Pipeline](https://img.shields.io/github/actions/workflow/status/Erfan4700/iran-routing-rules/build-iran.yml?branch=main&label=Build%20Pipeline&style=flat-square&logo=github-actions&logoColor=white)](https://github.com/Erfan4700/iran-routing-rules/actions)
[![Direct Release](https://img.shields.io/badge/Release-GitHub%20Direct%20(Zero--Cache)-blue?style=flat-square&logo=github&logoColor=white)](https://github.com/Erfan4700/iran-routing-rules/releases/latest)
[![Edge CDN Active](https://img.shields.io/badge/CDN-jsDelivr%20Purged-orange?style=flat-square&logo=jsdelivr&logoColor=white)](https://fastly.jsdelivr.net/gh/Erfan4700/iran-routing-rules@release/)
[![Engine Architecture](https://img.shields.io/badge/Architecture-Strict%20Non--IR%20Direct%20%2B%20Geo--Check-blueviolet?style=flat-square&logo=checkmarx&logoColor=white)](#-the-strict-non-ir-direct-architecture)
[![Coverage](https://img.shields.io/badge/Coverage-Enamad%20%7C%20CF--Web%20%7C%20IWMF%20%7C%20Mirava%20%7C%20ITO-success?style=flat-square&logo=internet-explorer&logoColor=white)](#-telemetry-sources--upstream-feeds)
[![HaGeZi Integrated](https://img.shields.io/badge/Threat%20Intel-HaGeZi%20MRS%20Native-purple?style=flat-square&logo=adguard&logoColor=white)](https://github.com/Erfan4700/HaGeZi_BlockLists_Compiled_format)
[![Security Specs](https://img.shields.io/badge/Security-Phishing%20%7C%20AdBlock%20%7C%20Zero--Trust-emerald?style=flat-square&logo=shield&logoColor=white)](#-cyber-threat-mitigation--whitelist-integrity)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

An industrial-grade routing engine and cyber defense framework compiled natively into optimized binary and classical text rule-sets across **Mihomo (`.mrs`)**, **Sing-box (`.srs`)**, **V2Ray/Xray (`.dat`)**, and **Surge/Shadowrocket (`.list`)**. Powered by **Strict Non-IR Direct supernetting**, **Direct-DNS Geo-Cross Check (`dnspython`)** partitioning domestic vs. abroad-hosted services (`iran-domains-abroad`), mathematical zero-overlap disjoint sets, Mozilla PSL root pruning, recursive `v2fly` `include:` resolution, direct domestic cloud APIs (**ArvanCloud, Sotoon, Derak, IranServer, ParsPack**), and automated ingestion of **Enamad**, **CF-Web**, **IWMF**, **ITO**, **Mirava**, **Bootmortis**, **IR-ISP-Blocker**, and **Hiddify Android Apps** feeds.

[Architecture](#-the-strict-non-ir-direct-architecture) • [Merge Scripts](#-clash-verge-merge-scripts-javascript-runtime) • [Catalog & Endpoints](#-ruleset-catalog--distribution-endpoints) • [Client Setup](#-client--platform-integration) • [Telemetry Sources](#-telemetry-sources--upstream-feeds) • [راهنمای جامع فارسی](#-راهنمای-جامع-به-زبان-فارسی)

</div>

---

## 🌐 Multi-Platform Client Matrix

This repository acts as an authoritative, single source of truth, compiling unified network telemetry into native runtime formats:

| Platform / Client Application | Target Core Engine | Native Binary Rule-Set | Classical / Text Source |
| :--- | :--- | :---: | :---: |
| **Clash Verge Rev, Mihomo Party, FlClash, Clash Nyanpasu** | Mihomo | **`.mrs`** (Radix Tree) | `.txt` / `.yaml` |
| **Hiddify, NekoBox, Karing, Box4Proxy** | Sing-box Core (v1.8+) | **`.srs`** (Compiled Protobuf) | `.json` (Headless Rule-Set) |
| **Marzban, 3X-UI, v2rayN, v2rayNG, V2Box** | Xray-core / V2Fly Core | **`geosite.dat` / `geoip.dat` / `iran.dat`** | — |
| **Shadowrocket, Surge, Loon, Stash, Surfboard, Egern** | Surge / Surfboard Engine | — | **`.list`** |

---

## 📐 The Strict Non-IR Direct Architecture

### Why Regular `.ir` Domains Are Excluded From Direct Rulesets:
In modern routing setups (Clash, Mihomo, Sing-box), all ordinary domestic `.ir` websites are covered with a single, ultra-lightweight rule:
```text
DOMAIN-SUFFIX,ir,DIRECT
```
Including tens of thousands of individual `.ir` domain entries in direct rulesets creates 100% redundant memory bloat. Therefore, this engine enforces a **Strict Non-IR Direct Paradigm** combined with **Direct-DNS Geo-Cross Check**:

1. **Direct Sets (`iran-all-domains` & Modular Sets):** Contain **purely non-`.ir` domains verified to host on Iranian IP space** (`.com`, `.net`, `.org`, `.io`, `.shop`, etc.) sourced from Enamad, CF-Web, IWMF, ITO, Mirava, V2Fly, Bootmortis, and TCI.
2. **Abroad-Hosted Set (`iran-domains-abroad`):** Isolates live Iranian-owned non-`.ir` domains hosted on foreign infrastructure (Hetzner, OVH, Cloudflare Anycast, etc.) into a dedicated ruleset so users can switch `IRAN-ABROAD` between `DIRECT` and `PROXIES` in one click without polluting domestic sets.
3. **Threat & Ad Sets (`iran-all-ads`, `iran-all-security`, `iran-modular-gambling`):** **Strictly retain domestic `.ir` threats**. Since security and adblock rules evaluate *before* `DOMAIN-SUFFIX,ir,DIRECT`, malicious or advertising `.ir` domains are intercepted and rejected (`REJECT`) before they can reach the direct rule!

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                  1. MACRO SUITE (Comprehensive All-In-One)                             │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ • Designed for maximum speed, simplicity, and zero-configuration domestic bypass.                      │
│ • iran-all-domains       : Geo-verified pure non-.ir domestic domains (Enamad, IWMF, V2Fly, TCI, etc.).│
│ • iran-domains-abroad    : Live Iran-owned non-.ir domains hosted abroad (Cloudflare, Hetzner, OVH).   │
│ • iran-all-domains-lite  : Curated set of high-traffic non-.ir domestic platforms.                     │
│ • iran-all-ip            : Full supernetted public IPv4/IPv6 subnets (RIPE, IR-ISP-Blocker, Clouds).   │
│ • iran-all-ads           : Unified domestic banner, SDK, and tracker blocking feed (Contains .ir ads). │
│ • iran-all-security      : Domestic phishing, banking trojans, and smishing portals (Contains .ir).    │
│ • iran-all-apps          : Native Android package names (incl. Hiddify list) and desktop processes.    │
│ • iran-app-exceptions    : Dedicated classical ruleset allowing domestic app analytics (Metrix, etc.). │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘

                                                   VS

┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              2. MODULAR SUITE (Zero-Overlap Disjoint Routing)                          │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ • Designed for precision traffic control, granular policy routing, and zero memory redundancy.         │
│ • iran-modular-banking   : Non-.ir banking portals, Shaparak infrastructure, bourse, & crypto.         │
│ • iran-modular-gov       : Non-.ir state portals, municipal, and judicial endpoints.                   │
│ • iran-modular-media     : Non-.ir VOD platforms, Aparat, Filimo, Telewebion, and broadcasters.        │
│ • iran-modular-gaming    : Domestic game matchmaking, Radar Game subnets, and low-latency servers.     │
│ • iran-modular-download  : Non-.ir software mirrors, Soft98, and Mirava Iranian Linux mirrors.         │
│ • iran-modular-cloud     : Domestic cloud datacenters (Arvan, Sotoon, Derak, IranServer, ParsPack).    │
│ • iran-modular-isp       : Direct domestic ISP infrastructure subnets (MCI, Irancell, Shatel, etc.).   │
│ • iran-modular-gambling  : Domestic online casinos, betting networks, and illegal payment scripts.     │
│ • iran-modular-other     : The mathematical remainder set (Enamad shops, IWMF, Startups, TCI).         │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### The Disjoint Mathematical Guarantee:
All ruleset layers enforce strict mathematical disjointness and Geo-Cross verification:
$$\text{Security} > \text{Ads} > \text{Direct}$$
$$\text{Ads} = \text{Ads} \setminus \text{Security}$$
$$\text{Candidates} = (\text{Candidates} \setminus \text{Ads} \setminus \text{Security}) \setminus \{ \text{all } .ir \text{ domains} \}$$
$$\text{Domestic} \cap \text{Abroad} = \emptyset$$
$$\text{banking} \cap \text{gov} \cap \text{media} \cap \text{gaming} \cap \text{download} \cap \text{other} = \emptyset$$

> **Zero Leakage & Zero Redundancy:** Direct sets contain 0% ads, 0% security threats, 0% foreign-hosted CDN pollution, and 0% ordinary `.ir` domains, eliminating radix tree bloat while providing 100% defense coverage.

---

## ⚡ Clash Verge Merge Scripts (JavaScript Runtime)

This repository includes specialized **Hardened v4.1 Client-Safe** JavaScript merge processors for **Clash Verge Rev**, **Mihomo Party**, and **FlClash**. All scripts integrate natively with **[HaGeZi_BlockLists_Compiled_format](https://github.com/Erfan4700/HaGeZi_BlockLists_Compiled_format)**, enforce clean domestic DNS policies, normalize V2RayNG/Xray subscriptions cleanly, and block foreign QUIC/UDP-443 leaks.

```text
├── clash-verge-merge-Macro.js       # [Ultra-Light] Full Macro: Iran Macro + HaGeZi Macro Bundles (Lowest RAM/CPU)
├── clash-verge-merge-IranMacro.js   # [Hybrid] Macro Iran (iran-all-*) + Granular Modular HaGeZi Lists
└── clash-verge-merge-modular.js     # [Full Granular] Per-category toggles for Iran (Banking, Media, Gov, etc.)
```

### Key Architectural Upgrades in Hardened v4.1 Runtime Processors:
* **V2RayNG / Xray → Mihomo Proxy Normalizer:** Automatically cleans and translates V2Ray/Xray proxy exports (`splithttp` → `xhttp`, `httpupgrade` → `ws` + `v2ray-http-upgrade`, REALITY `support-x25519mlkem768`, uTLS `client-fingerprint`, ALPN arrays, `xtls-rprx-vision`, Hysteria2 port-hopping, and deduplicated node names) without dropping nodes by name.
* **Client-Safe DNS & Non-Destructive Sniffer (`override-destination: false`):** Keeps TLS/HTTP sniffing active with `override-destination: false` so pure-IP connections retain `Metadata.Host` for security & anti-phishing matching, while `fake-ip-filter`, `direct-nameserver-follow-policy: true`, and `nameserver-policy` guarantee domestic domains resolve directly via pure Iranian DNS IPs (excluding anti-sanction spoofed DNS).
* **Deterministic Precedence & `IRAN-ABROAD` Smart Switch:**
  1. Private/LAN networks, Security (`iran-all-security`, HaGeZi TIF), Content, and Ads (`iran-all-ads`, HaGeZi) evaluate first.
  2. `SANCTIONED_ABROAD_OVERRIDE` & Waze always force Proxy + Proxy DoH (`nameserver-policy` Priority 1).
  3. `iran-domains-abroad` routes to the **`IRAN-ABROAD`** selector (defaulting to `DIRECT`, switchable to `PROXIES` in one click if an abroad-hosted Iranian site blocks direct connections).
  4. `iran-all-domains` / modular sets, `DOMAIN-SUFFIX,ir,DIRECT`, `iran-all-ip` / modular IPs, and `iran-asn` route domestic traffic `DIRECT`.
* **Emergency Slot (`EMERGENCY_MANUAL_DOMAINS`):** A dedicated, zero-delay array at the top of the scripts allowing immediate `DIRECT` routing and domestic DNS resolution for newly launched local domains.
* **Decoupled Tracker Routing (`iran-app-exceptions`):** Analytics endpoints utilized by essential domestic transport services (Metrix SDK used by Snapp, Tapsi, SnappFood) are dynamically routed via clean classical rulesets, eliminating ride-hailing crashes when domestic adblockers are active.

---

## 🛡️ Cyber Threat Mitigation & Whitelist Integrity

* **Targeted Threat Elimination (`iran-all-security` & `iran-all-security-ip`):** Intercepts cloned phishing portals mimicking judiciary services (`sana` / `adliran`), fraudulent subsidy pages, card-to-card traps, and malicious C2 IPs.
* **Safe Adblock Isolation (`iran-all-ads`):** Aggregates domestic ad networks from V2Fly (`category-ads-ir` + `@ads` tags), Bootmortis (`clash_rules_ads.txt`), Chocolate4U (`ads.txt`), `nimasaj/uBOPa`, and `farrokhi/adblock-iran`. AdBlock filter lists are parsed with an element-hiding (`##`), exception (`@@`), and conditional (`$domain=`) guard so normal Iranian sites are never accidentally blocked.
* **Safety Exclusions (No Broken Rules):** Excludes broken domains, overseas proxies (`animelist.ir`, `gamepass.ir`, `waze.com`), speedtest nodes (`ooklaserver.net`), international CDNs (`github.io`, `wordpress.com`, `googleapis.com`, `ubuntu.com`, `eset.com`, `cloudflare.com`), and IDN/Punycode (`xn--`) from direct routing.
* **Direct-DNS Geo-Cross Check & Cloudflare Anycast Isolation:** Every candidate non-`.ir` domain is checked in parallel via `dnspython` against public resolvers against the collapsed Iranian IP/Cloud matcher (including ArvanCloud, Sotoon, Derak, IranServer, and ParsPack). Domains resolving to Cloudflare Anycast (`104.21.x.x`, `172.67.x.x`) or foreign datacenters are isolated into `iran-domains-abroad`, while Anycast IPs are never added to `iran-all-ip`.
* **Deterministic Financial Protection (`UNBREAK_WHITELIST`):** Enforces an immutable exemption layer during Python compilation (`build.py`) for central payment infrastructure, licensed Payment Service Providers (Behpardakht, SepehrPay, ZarinPal, PayPing, etc.), core Iranian banks, crypto platforms (Nobitex, Wallex, AbanTether, Ramzinex, Exir), and critical SMS/platform endpoints.

---

## 🔄 Resilience & User Customization (`data/baseline/`)

To prevent build failures, cache corruption, or upstream network disruptions during GitHub Actions execution, the build pipeline incorporates a **Golden Baseline Resilience Database (`data/baseline/`)**:
* **Automated Fallback:** If an upstream source fails or returns insufficient entries, the pipeline automatically falls back to verified local baseline snapshots (`load_baseline`).
* **Manual Domain Additions (`data/baseline/custom-domains.txt`):** Users can manually add unindexed, private, or local enterprise non-`.ir` domains line-by-line.
  - Entries in `custom-domains.txt` are protected from silent DNS timeout/NXDOMAIN drops on GitHub Actions, deduplicated, pruned against Mozilla PSL, and included in both Macro and Modular rulesets.
* **Manual App Additions (`data/baseline/custom-apps.txt`):** Users can add custom Android package IDs (e.g. `com.example.app`) or Windows executables (e.g. `CustomApp.exe`) to be merged into `iran-all-apps`.
* **Automated Trigger:** Neither `custom-domains.txt` nor `custom-apps.txt` is ever overwritten by bots; committing to either file triggers an immediate release build via GitHub Actions.

---

## 📦 Ruleset Catalog & Distribution Endpoints

All release assets are rebuilt automatically twice daily (03:00 and 15:00 UTC) or upon manual push via parallelized compilation and distributed via both zero-cache GitHub direct links and purged jsDelivr edge mirrors:

* **Direct GitHub Releases URL (Recommended - Real-time & Zero Cache Lag):**  
  `https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/`
* **Edge CDN URL (Failover):**  
  `https://fastly.jsdelivr.net/gh/Erfan4700/iran-routing-rules@release/`

### 1. Macro Datasets (All-In-One Suite)
| Ruleset Identifier | Scope / Content | Action | Supported Formats |
| :--- | :--- | :---: | :---: |
| **`iran-all-domains`** | Geo-verified pure non-`.ir` domestic domains | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.list) |
| **`iran-domains-abroad`** | Live Iran-owned non-`.ir` sites hosted abroad (Cloudflare, Hetzner, OVH) | `IRAN-ABROAD` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.list) |
| **`iran-all-domains-lite`** | Essential high-traffic non-`.ir` domestic domains | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains-lite.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains-lite.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains-lite.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains-lite.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains-lite.list) |
| **`iran-all-ip`** | Full supernetted public IPv4/IPv6 subnets (ISPs + Clouds + ITO) | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.list) |
| **`iran-all-ads`** | Domestic ad servers, SDKs, and trackers (Contains `.ir`) | `REJECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.list) |
| **`iran-all-security`** | Phishing portals, fake banks, and malware (Contains `.ir`) | `REJECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.list) |
| **`iran-all-security-ip`**| Malicious IP addresses, C2 nodes, and bots | `REJECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security-ip.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security-ip.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security-ip.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security-ip.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security-ip.list) |
| **`iran-app-exceptions`** | Tracker exceptions for Snapp/Tapsi/Metrix | `DIRECT` | [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-app-exceptions.txt) |
| **`iran-all-apps`** | Android package IDs & Windows processes | `DIRECT` | [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps.txt) \| [yaml](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps.yaml) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps.json) \| [surfboard](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps-surfboard.list) \| [packages](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-apps-packages.txt) |
| **`iran-asn`** | Autonomous System Numbers of Iranian ISPs | `DIRECT` | [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-asn.txt) \| [yaml](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-asn.yaml) |
| **`iran-unified`** | Single classical master file for legacy clients | `DIRECT` | [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-unified.txt) \| [yaml](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-unified.yaml) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-unified.list) |

### 2. Modular Datasets (Zero-Overlap Granular Suite)
| Ruleset Identifier | Specific Scope | Action | Supported Formats |
| :--- | :--- | :---: | :---: |
| **`iran-modular-banking`** | Non-`.ir` banks, Shaparak gateways, crypto, bourse, insurance | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.list) |
| **`iran-modular-gov`** | Non-`.ir` state portals, Sana, judiciary, tax services | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gov.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gov.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gov.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gov.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gov.list) |
| **`iran-modular-media`** | Non-`.ir` VOD, streaming platforms, Aparat, Filimo, news | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-media.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-media.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-media.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-media.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-media.list) |
| **`iran-modular-gaming`** | Domestic game matchmaking & Radar Game | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gaming.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gaming.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gaming.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gaming.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gaming.list) |
| **`iran-modular-download`** | Non-`.ir` software mirrors, ISOs, Soft98, and Mirava mirrors | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-download.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-download.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-download.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-download.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-download.list) |
| **`iran-modular-cloud`** | National cloud CIDRs (Arvan, Sotoon, Derak, IranServer, ParsPack) | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-cloud.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-cloud.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-cloud.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-cloud.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-cloud.list) |
| **`iran-modular-isp`** | Supernetted ISP allocations (IP-CIDR) | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-isp.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-isp.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-isp.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-isp.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-isp.list) |
| **`iran-modular-gambling`** | Online gambling portals & betting scripts (Contains `.ir`) | `REJECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gambling.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gambling.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gambling.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gambling.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-gambling.list) |
| **`iran-modular-other`** | Remainder set (Enamad shops, IWMF, Startups, CF-Web, TCI) | `DIRECT` | [mrs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.mrs) \| [srs](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.srs) \| [txt](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.txt) \| [json](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.json) \| [list](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.list) |

### 3. Unified V2Ray / Xray Protobuf Datasets
* **`geosite.dat`**: Full tags (`geosite:iran-all-domains`, `geosite:iran-domains-abroad`, `geosite:iran-modular-banking`, `geosite:iran-modular-gov`, `geosite:iran-modular-media`, `geosite:iran-modular-gaming`, `geosite:iran-modular-download`, `geosite:iran-modular-other`, `geosite:iran-all-ads`, `geosite:iran-all-security`, `geosite:iran-modular-gambling`, `geosite:ir`) ➔ [Download geosite.dat](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/geosite.dat)
* **`geoip.dat`**: Country tags (`geoip:ir`, `geoip:iran-modular-cloud`, `geoip:iran-modular-isp`, `geoip:iran-all-security-ip`) ➔ [Download geoip.dat](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/geoip.dat)
* **`iran.dat`**: Drop-in unified replacement for Marzban and traditional Xray server deployments ➔ [Download iran.dat](https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran.dat)

---

## 🚀 Client & Platform Integration

### 1. Mihomo / Clash Meta (`config.yaml`) - Production Ready Setup

```yaml
rule-providers:
  iran-app-exceptions:
    type: http
    behavior: classical
    format: text
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-app-exceptions.txt"
    path: ./ruleset/iran-app-exceptions.txt
    interval: 172800

  iran-all-security:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.mrs"
    path: ./ruleset/iran-all-security.mrs
    interval: 86400

  iran-all-ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.mrs"
    path: ./ruleset/iran-all-ads.mrs
    interval: 172800

  iran-domains-abroad:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-domains-abroad.mrs"
    path: ./ruleset/iran-domains-abroad.mrs
    interval: 172800

  iran-modular-banking:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-banking.mrs"
    path: ./ruleset/iran-modular-banking.mrs
    interval: 172800

  iran-modular-other:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-modular-other.mrs"
    path: ./ruleset/iran-modular-other.mrs
    interval: 172800

  iran-all-ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.mrs"
    path: ./ruleset/iran-all-ip.mrs
    interval: 172800

rules:
  - GEOIP,private,DIRECT,no-resolve
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - RULE-SET,iran-app-exceptions,DIRECT
  - RULE-SET,iran-all-security,REJECT
  - RULE-SET,iran-all-ads,REJECT
  - RULE-SET,iran-domains-abroad,IRAN-ABROAD
  - RULE-SET,iran-modular-banking,DIRECT
  - RULE-SET,iran-modular-other,DIRECT
  - DOMAIN-SUFFIX,ir,DIRECT
  - RULE-SET,iran-all-ip,DIRECT,no-resolve
  - MATCH,PROXY
```

---

### 2. Sing-box Core (`config.json`)

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "iran-all-ads",
        "type": "remote",
        "format": "binary",
        "url": "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ads.srs",
        "download_detour": "direct"
      },
      {
        "tag": "iran-all-security",
        "type": "remote",
        "format": "binary",
        "url": "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-security.srs",
        "download_detour": "direct"
      },
      {
        "tag": "iran-all-domains",
        "type": "remote",
        "format": "binary",
        "url": "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-domains.srs",
        "download_detour": "direct"
      },
      {
        "tag": "iran-all-ip",
        "type": "remote",
        "format": "binary",
        "url": "https://github.com/Erfan4700/iran-routing-rules/releases/latest/download/iran-all-ip.srs",
        "download_detour": "direct"
      }
    ],
    "rules": [
      { "rule_set": "iran-all-ads", "outbound": "block" },
      { "rule_set": "iran-all-security", "outbound": "block" },
      { "rule_set": "iran-all-domains", "outbound": "direct" },
      { "domain_suffix": [".ir"], "outbound": "direct" },
      { "rule_set": "iran-all-ip", "outbound": "direct" }
    ]
  }
}
```

---

### 3. V2Ray / Xray / Marzban Outbound Server Routing

```json
{
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "outboundTag": "blocked",
        "domain": [
          "ext:iran.dat:iran-all-ads",
          "ext:iran.dat:iran-all-security",
          "ext:iran.dat:iran-modular-gambling"
        ]
      },
      {
        "type": "field",
        "outboundTag": "blocked",
        "domain": [
          "regexp:.*\\.ir$",
          "ext:iran.dat:iran-all-domains"
        ],
        "ip": [
          "geoip:ir"
        ]
      }
    ]
  }
}
```

---

## 📡 Telemetry Sources & Upstream Feeds

The automated pipeline (`build.py`) aggregates telemetry from authorized registries and vetted open-source feeds, then verifies every non-`.ir` candidate domain through Direct-DNS Geo-Cross Check:

### 1. Commercial, Web & E-Commerce Registries:
* **Official Enamad Mirror Database:** `@bootmortis/enamad-mirror` (`domains.csv` ~13MB) – Over 100,000 verified commercial Iranian platforms, sanitized to extract strictly non-`.ir` domains.
* **Iran Web & Mobile Festival (IWMF) Mirror:** `@Chocolate4U/iwmf.ir-Mirror` (`iwmf.csv`) – Extracts non-`.ir` `Website` and `PWA` domains of Iranian web startups and services.
* **Automated Iranian Domain Crawler:** `@aleskxyz/iran-domains` (`releases/latest/download/domains.txt`).

### 2. Cloudflare-Fronted Domestic Infrastructure:
* **CF-Web Registry:** `@hossein-mohseni/CF-Web` (`domains.json`) – Domestic Iranian websites utilizing Cloudflare edge proxies (non-`.ir` extracted; Cloudflare Anycast IPs discarded; foreign-hosted sites automatically partitioned into `iran-domains-abroad`).

### 3. Linux & Developer Mirrors (Mirava):
* **Mirava Registry:** `@MiravaOrg/Mirava` (`mirrors_list.yaml`) – Verified domestic mirrors for Ubuntu, Debian, Arch, PyPI, NPM, and Docker in Iran, routed directly to `iran-modular-download`.

### 4. Telecommunication Company of Iran (TCI):
* **ADSL TCI Subsidized Database:** `@bootmortis/iran-hosted-domains` (`src/data/adsl_tci.txt`) – Official half-price intranet portal dataset (all `.ir` removed, non-`.ir` retained and Geo-Checked).

### 5. Bootmortis & MetaCubeX & Chocolate4U Domain Feeds:
* **Bootmortis Release & Source Feeds:** `@bootmortis/iran-hosted-domains`
  - `clash_rules_other.txt`: Curated non-`.ir` domestic direct services.
  - `clash_rules_ads.txt`: Iranian ads & telemetry services.
  - `domains.txt`: Full candidate dataset (non-`.ir` extracted and verified via Geo-Cross Check).
  - `src/data/custom_domains.py`: AST-parsed tested non-`.ir` direct list (negative/proxy keys excluded).
  - `apps/apps.txt`: Iranian Android package IDs.
* **Chocolate4U Rules:** `@Chocolate4U/Iran-clash-rules` (`ir.txt`, `ir-lite.txt`, `nsfw.txt`) & `@Chocolate4U/Iran-v2ray-rules` (`category-ir.txt`).
* **MetaCubeX Rules:** `@MetaCubeX/meta-rules-dat` (`geosite/category-ir.list` & `geoip/ir.list`).

### 6. V2Fly Community Categorization (Recursive `include:` Engine):
* **V2Fly Domain Community Feeds:** `@v2fly/domain-list-community` (15 direct categories: `category-ir`, `category-bank-ir`, `category-gov-ir`, `category-media-ir`, `category-news-ir`, `category-tech-ir`, `category-bourse-ir`, `category-payment-ir`, `category-shopping-ir`, `category-scholar-ir`, `category-insurance-ir`, etc. + `category-ads-ir`). Recursively fetches all `include:` sub-lists (`snapp`, `digikala`, `aparat`, etc.) while isolating `@ads` entries strictly into `iran-all-ads`.

### 7. Official IP, Multi-RIR & ASN Allocations:
* **RIPE NCC & APNIC Delegated Statistics:** `delegated-ripencc-latest` (IPv4, IPv6, and ASN allocations for `IR`).
* **RIR & GeoIP Aggregations:** `ipverse/rir-ip` (`ipv4-aggregated.txt`, `ipv6-aggregated.txt`), `Loyalsoldier/geoip` (`text/ir.txt`), and `Chocolate4U/Iran-v2ray-rules` (`release/text/ir.txt` & `ip2location/IR.txt`).
* **Iranian ISP & Operator Lists:** `Kiya6955/IR-ISP-Blocker` (`lists/all-ir.v4`, `lists/all-ir.v6`, `data/isps.json`, `lists/asns.tsv`), `ygbkm/resources` (`ipv4.txt`, `ipv6.txt`), `Iman/javid-mask` (`singleton/ansible/files/iranian-ips.txt`), and `Chocolate4U/Iran-clash-rules` (`ircidr.txt`, `irasn.txt`).

### 8. Cloud Datacenters (Direct Official APIs + Fallbacks):
* **ArvanCloud:** Official `arvancloud.ir/fa/ips.txt` + `IR-ISP-Blocker` (`arvancloud.v4/v6`).
* **Sotoon Cloud:** Official `edge.sotoon.ir/ip-list.txt`.
* **Derak Cloud:** Official `api.derak.cloud/public/ipv4` & `ipv6` (+ Chocolate4U fallback).
* **IranServer:** Official `ips.f95.com/ip.txt` (+ Chocolate4U fallback).
* **ParsPack:** Official `parspack.com/cdnips.txt` (+ Chocolate4U fallback).

### 9. Domestic, Messengers & Government Domains/IPs:
* **Information Technology Organization (ITO):** `@bootmortis/ito-gov-mirror` (`out/domains.csv`) & `@Chocolate4U/ito.gov.ir-Mirror` (`Domains.csv` & `Messengers.csv`) — ingests both official domains and messenger/government public IP CIDRs.
* **Domestic Heuristics:** `@ygbkm/clash-rules-iran`.

### 10. Security, Phishing & Adblocking:
* **Global Phishing Filters:** `@curbengh/phishing-filter` (`phishing-filter-hosts.txt`).
* **Threat Intelligence Sets:** `Chocolate4U/Iran-clash-rules` (`phishing.txt`, `malware.txt`, `phishing-ip.txt`, `malware-ip.txt`, `ads.txt`).
* **Persian AdBlock Lists:** `@nimasaj/uBOPa` (`uBOPa.txt`) & `@farrokhi/adblock-iran` (`filter.txt`, `additional-trackers.txt`), sanitized to extract strictly unconditional domain-level ad rules.

### 11. Applications & Processes:
* **Iranian Android Packages:** `@hiddify/Android-GFW-Apps` (`direct_ir`), `@SamadiPour/iran-android-apps` (`packages.json`), `@Chocolate4U/Iran-clash-rules` (`apps.txt`), and `@bootmortis/iran-hosted-domains` (`apps/apps.txt`).
* **Desktop Windows Binaries:** Curated list (`Bale.exe`, `Eitaa.exe`, `Rubika.exe`, `Digikala.exe`) + `data/baseline/custom-apps.txt`.

---

## 🇮🇷 راهنمای جامع به زبان فارسی

<details>
<summary><b>برای مطالعه نکات تخصصی، چرایی حذف دامنه‌های ir. از دایرکت، تفکیک سایت‌های خارج از کشور و نحوه استفاده کلیک کنید</b></summary>
<br>

### چرا تمام دامنه‌های عادی `.ir` از لیست‌های دایرکت حذف شدند؟
در تنظیمات کلاینت‌های مدرن (کلش، سینگ‌باکس، نکوباکس و...) قانونی به نام `DOMAIN-SUFFIX,ir,DIRECT` وجود دارد. این قانون ساده با مصرف **تنها ۱ سطر حافظه در رم**، تمام دامنه‌های منتهی به `.ir` در کل کشور را دایرکت می‌کند.  
اگر ما صدها هزار دامنه `.ir` را خط‌به‌خط در فایل‌های دایرکت نگه می‌داشتیم، تنها باعث اشغال ده‌ها مگابایت رم اضافه و کندی سیستم می‌شد.  
به همین دلیل:
* **در رول‌ست‌های دایرکت (`iran-all-domains` و ماژول‌ها):** دامنه‌های منتهی به `.ir` کاملاً حذف شده‌اند تا فایل‌ها منحصراً شامل دامنه‌های باارزش غیر `.ir` (مانند `.com`، `.net`، `.org` اینماد، IWMF و...) با **تأییدیه IP داخل ایران (Geo-Cross Check)** باشند.
* **در رول‌ست `iran-domains-abroad`:** سایت‌های ایرانی غیر `.ir` که روی سرورهای خارج از کشور یا کلودفلر میزبانی می‌شوند به‌صورت جداگانه ایزوله شده‌اند تا در گروه `IRAN-ABROAD` به‌صورت پیش‌فرض روی `DIRECT` باشند و در صورت نیاز با یک کلیک به `PROXIES` تغییر داده شوند.
* **در رول‌ست‌های تبلیغات و امنیت (`iran-all-ads` و `iran-all-security`):** دامنه‌های مخرب و تبلیغاتی `.ir` (مانند یکتانت، تپسل یا درگاه‌های فیشینگ) **با دقت حفظ شده‌اند**؛ چرا که این قوانین در کلاینت *قبل* از قانون دایرکت `.ir` اجرا می‌شوند تا تبلیغات و تهدیدات در همان ابتدا مسدود (`REJECT`) گردند.

### چه وب‌سایت‌هایی در رول‌ست‌های دایرکت جدید قرار دارند؟
تمامی وب‌سایت‌ها و پلتفرم‌های ایرانی که دامنه غیر `.ir` دارند از مراجع معتبر زیر گردآوری و از طریق بررسی مستقیم DNS (`dnspython`) پالایش شده‌اند:
* پایگاه عظیم **اینماد (Enamad Mirror با حجم ۱۳ مگابایت)** شامل ده‌ها هزار فروشگاه، صرافی و خدمات آنلاین با دامنه بین‌المللی.
* آینه جشنواره وب و موبایل ایران (**IWMF**) و سازمان فناوری اطلاعات (**ITO** شامل دامنه‌ها و IPهای پیام‌رسان‌های داخلی).
* دیتابیس **CF-Web** (دامنه‌های پشت کلودفلر در `iran-domains-abroad` تفکیک می‌شوند بدون اینکه رنج‌های کلودفلر وارد `iran-all-ip` شوند).
* پایگاه تخصصی **Mirava** شامل سرورهای آینه‌ی لینوکس، پایتون (PyPI) و داکر در ایران.
* سامانه پورتال‌های نیم‌بهای **مخابرات ایران (TCI ADSL)**، لیست‌های **Bootmortis** (با بررسی کامل `include:`های **V2Fly**)، **Chocolate4U**، **MetaCubeX** و **aleskxyz**.
* دیتاسنترها و کلودهای رسمی ایران با دریافت مستقیم از API: **ابرآروان، ابر ستون، ابر دراک، ایران‌سرور و پارس‌پک**.

### نحوه افزودن دامنه یا اپلیکیشن اختصاصی کاربر (`data/baseline/`)
اگر دامنه یا اپلیکیشن داخلی خاصی دارید که هنوز در لیست‌ها نیست:
1. وارد مسیر `data/baseline/` در مخزن گیت‌هاب خود شوید.
2. برای دامنه، فایل `custom-domains.txt` و برای اپلیکیشن اندرویدی/ویندوزی، فایل `custom-apps.txt` را خط‌به‌خط ویرایش کنید.
3. با زدن دکمه Commit، گیت‌هاب اکشن به‌صورت خودکار اجرا شده و نسخه جدید را منتشر می‌کند. ربات‌های آپدیت روزانه هرگز محتوای این دو فایل را بازنویسی نخواهند کرد و دامنه‌های دستی شما در برابر Timeout موقت DNS محافظت می‌شوند.

### نحوه کارکرد Sniffer و DNS در اسکریپت‌های نسخه v4.1 چگونه است؟
در نسخه Hardened v4.1 اسکریپت‌های Merge، اسنیفر با تنظیم `override-destination: false` فعال است تا روی اتصالات مبتنی بر IP خالص هم نام دامنه از دست نرود و قوانین ضد فیشینگ و ادبلاکر به‌درستی اعمال شوند. هم‌زمان:
* با قرار گرفتن رول‌ست‌های دایرکت ایران و `+.ir` در `fake-ip-filter` و `nameserver-policy` (به‌همراه `direct-nameserver-follow-policy: true`)، ترافیک دامنه‌های داخلی به‌جای Fake-IP مستقیماً با **سرورهای DNS استاندارد داخلی** (بدون DNSهای تحریم‌شکن/تغییردهنده IP) رزولو می‌شوند تا سرعت باز شدن سایت‌ها حداکثری باشد و خطای ۴۰۳ یا تداخل Fake-IP رخ ندهد.
* دامنه‌های موجود در `SANCTIONED_ABROAD_OVERRIDE` و `waze.com` در بالاترین اولویت `nameserver-policy` با DoH پراکسی رزولو و از مسیر پراکسی عبور داده می‌شوند.

### راهنمای انتخاب بین ۳ اسکریپت Merge موجود در مخزن:
1. **`clash-verge-merge-Macro.js` (پیشنهادی برای موبایل):**  
   سبک‌ترین حالت ممکن؛ هم ترافیک ایران و هم پکیج‌های هاگزی را به‌صورت ماکروهای تجمیعی لود می‌کند تا مصرف رم به حداقل برسد.
2. **`clash-verge-merge-IranMacro.js` (پیشنهادی برای مصرف عمومی کامپیوتر):**  
   ترافیک ایران به‌صورت ماکرو و دایرکت یکپارچه است، اما سوییچ‌های امنیتی و محتوایی هاگزی ماژولار و قابل انتخاب هستند.
3. **`clash-verge-merge-modular.js` (پیشرفته‌ترین حالت برای کامپیوتر):**  
   تمامی دسته‌بندی‌های ایران (بانک، رسانه، دولت، بازی، ابر، دانلود و سایر) دارای کلیدهای مستقل روشن/خاموش در کنترل‌پنل هستند.

### چرا تپسی، اسنپ و اسنپ‌فود با ادبلاکرها به مشکل نمی‌خورند؟
بسیاری از اپلیکیشن‌های تاکسی و غذا از ترکر `metrix.ir` استفاده می‌کنند. رول‌ست **`iran-app-exceptions`** قبل از قوانین ادبلاکر لود می‌شود و بررسی می‌کند که اگر پکت از سمت اپلیکیشن‌های رسمی نظیر `cab.snapp.passenger` ارسال شد، مستقیماً عبور کند (`DIRECT`) و بقیه ترافیک‌های تبلیغاتی مسدود بمانند.

### نحوه استفاده از اسکریپت‌های ادغام در Clash Verge Rev
1. وارد نرم‌افزار **Clash Verge Rev** شوید.
2. به بخش **Profiles** رفته و روی پروفایل اشتراک فعال خود راست‌کلیک کرده و گزینه **Edit Rules** یا **Merge Scripts** را باز کنید.
3. کد یکی از فایل‌های اسکریپت بالا را کپی کرده و در تب مربوطه جای‌گذاری کنید.
4. تغییرات را ذخیره نموده و پروفایل را فعال کنید.

</details>

---

## 📄 License

This repository is licensed under the **[MIT License](LICENSE)**. Network routing telemetry and domain datasets remain under the intellectual rights of their respective official registries and maintainers.
```
