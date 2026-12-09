// ==============================================================================
// 0. USER CONTROL PANEL (MODULAR - Hardened v4.1 Client-Safe)
// ==============================================================================

// --- PROXY & V2RAYNG SUBSCRIPTION ENGINE ---
const OVERRIDE_SUBSCRIPTION_GROUPS = true; // [Recommended] Cleanly rebuild groups from nodes so v2rayng/converted subs never hijack routing via AUTO
const ENABLE_AUTO_GROUP = false;           // [Recommended: false] Keep default & switching strictly manual on nodes (set true to append AUTO at the end)
const ENABLE_REALITY_MLKEM768 = false;     // [Optional] Force support-x25519mlkem768 on REALITY nodes if omitted by links (Required by Xray v26.9.8+)
const DOWNLOAD_RULESETS_VIA_PROXY = false; // [Optional] Set true to route rule-provider GitHub downloads through defaultProxyGroup instead of DIRECT
const USE_JSDELIVR_CDN = false;            // [Optional] Set true to fetch Iran & GeoLite2-ASN rulesets via jsDelivr CDN (@release) if GitHub Releases are throttled
const GITHUB_MIRROR_PREFIX = "";           // [Optional] Prefix for GitHub URLs if direct GitHub is throttled (e.g. "https://ghfast.top/")

// --- CORE SYSTEM SWITCHES ---
// Note: Top-level client-managed keys (`mode`, `ipv6`, `unified-delay`) are intentionally left to GUI Client Settings
// to prevent Discard warnings/conflicts in Clash Verge Rev, Clash Party, and FlClash.
// Meanwhile, `dns.ipv6` is explicitly guarded below so dirty subscriptions cannot leak `dns.ipv6: true` into Mihomo.
const ENABLE_DNS_IPV6 = false;          // [Recommended: false] Prevents subscription `dns.ipv6: true` / AAAA leaks with IPv4-only Fake-IP
const ENABLE_SAFE_SEARCH = false;       // [Optional] Enforce SafeSearch on Google & Bing
const ENABLE_QUIC_BLOCK = true;         // [Recommended] Force TCP fallback for foreign/proxy UDP-443 traffic

// Available Tiers:
// "light" | "normal" | "pro" | "promini" | "proplus" | "proplusmini" | "ultimate" | "ultimatemini"
// Note: "ProPlus" is optimal. Mini versions significantly reduce RAM usage on low-end hardware.
const HAGEZI_TIER = "proplus";

// --- GLOBAL CONTENT BLOCKING (Modular Add-ons) ---
const ENABLE_PORN_FILTER = true;        // [Optional | Modular] HaGeZi NSFW (Never included in main tiers)
const ENABLE_GAMBLING_FILTER = true;    // [Optional | Modular] HaGeZi Gambling + Iran Betting (Not in main tiers)
const ENABLE_POPUP_ADS = false;         // [Redundant in Pro/ProPlus] Already covered; enable only if using Light/Normal
const ENABLE_SOCIAL_BLOCK = false;      // [Optional | Modular] Blocks social media platforms (Strict environments)
const ENABLE_URL_SHORTENER = false;     // [Optional | Modular] Blocks link shorteners & click trackers (May break short links)

// --- ADVANCED THREAT INTELLIGENCE & SECURITY ---
const ENABLE_HAGEZI_TIF = false;        // [High RAM/CPU] Heavy 12MB Threat Intel feed (Redundant with TIF_IP on routers)
const ENABLE_HAGEZI_TIF_MEDIUM = false; // [Moderate/High RAM/CPU] Medium 3MB Threat Intel feed
const ENABLE_HAGEZI_TIF_MINI = true;    // [Moderate RAM] Lightweight 1-2MB Threat Intel feed
const ENABLE_HAGEZI_TIF_IP = true;      // [Recommended | Modular] Lightweight IP-CIDR feed; blocks direct C2/malware server IPs
const ENABLE_HAGEZI_FAKE = false;       // [Partially in ProPlus] Scam/Fake shops; enable for extra e-commerce guard
const ENABLE_HAGEZI_BADWARE = false;    // [Redundant in Pro/ProPlus] Known malware hosting providers
const ENABLE_HAGEZI_DGA7 = false;       // [Optional | Aggressive] Algorithmic dynamic domains (7-day lifecycle)
const ENABLE_HAGEZI_DGA14 = false;      // [Optional | Aggressive] Algorithmic dynamic domains (14-day lifecycle)
const ENABLE_HAGEZI_DYNDNS = false;     // [Aggressive | May Break] Blocks DDNS providers; breaks dynamic IP hosting/cameras
const ENABLE_HAGEZI_SPAM_TLDS = false;  // [Aggressive | May Break] Blocks spam-heavy TLD extensions (.top, .xyz, etc.)
const ENABLE_HAGEZI_DOH_IP = false;     // [Optional | Modular] Blocks public DoH/DoT resolver IPs (Prevents DNS bypass)

// --- NATIVE OEM & APP TRACKERS (Device Specific) ---
// Note: Native lists prevent telemetry without breaking core operating system features.
const ENABLE_TRACKER_XIAOMI = false;    // [Optional] Xiaomi / HyperOS telemetry & system ads
const ENABLE_TRACKER_SAMSUNG = false;   // [Optional] Samsung OneUI analytics & diagnostic services
const ENABLE_TRACKER_APPLE = false;     // [Optional] Apple analytics (Keep false if you use iCloud Private Relay)
const ENABLE_TRACKER_MICROSOFT = true;  // [Optional] Windows diagnostic, Cortana & Office telemetry
const ENABLE_TRACKER_HUAWEI = false;    // [Optional] Huawei device telemetry
const ENABLE_TRACKER_BBK = false;       // [Optional] Oppo / Realme / Vivo tracking
const ENABLE_TRACKER_AMAZON = false;    // [Optional] Amazon Echo, Alexa, & FireTV tracking
const ENABLE_TRACKER_LG = false;        // [Optional] LG Smart TV (webOS) analytics & ACR advertising
const ENABLE_TRACKER_ROKU = false;      // [Optional] Roku streaming media tracking
const ENABLE_TRACKER_TIKTOK = true;     // [Optional] TikTok app telemetry & analytics
const ENABLE_TRACKER_TIKTOK_EXT = false;// [Aggressive] Extended TikTok tracker list (May break feed/login)

// --- ANTI-PIRACY & COPYRIGHT ---
const ENABLE_ANTI_PIRACY = false;       // [Optional | Modular] Blocks torrent indexers, warez, & streaming piracy

// --- IRAN MODULAR SUB-CATEGORIES (ALL DISJOINT / ZERO OVERLAP) ---
const ENABLE_IRAN_ADS = true;           // [Recommended] Iran Ads & Trackers
const ENABLE_IRAN_SECURITY = true;      // [Recommended] Iran Phishing, Fake Gateways & Malware
const ENABLE_IRAN_DIRECT = true;        // [Recommended] Master Switch for Domestic Direct Routing

const ENABLE_MODULAR_BANKING = true;    // [Modular] Iranian Banks & Payment Gateways (100% Domestic IPs)
const ENABLE_MODULAR_GOV = true;        // [Modular] Government & Public Service Portals
const ENABLE_MODULAR_MEDIA = true;      // [Modular] Domestic VODs, Streams & Broadcasters
const ENABLE_MODULAR_GAMING = true;     // [Modular] Domestic Game Servers & Matchmaking (Anti-Sanction Purged)
const ENABLE_MODULAR_DOWNLOAD = true;   // [Modular] High-Bandwidth Domestic Download Hosts
const ENABLE_MODULAR_OTHER = true;      // [Modular] General Domestic Websites & Businesses
const ENABLE_IRAN_ABROAD = true;        // [Recommended | Modular] Iran-owned sites hosted abroad (Hetzner, OVH, etc.)
const ENABLE_MODULAR_ISP = true;        // [Modular] Domestic ISP IP-CIDR Subnets
const ENABLE_MODULAR_CLOUD = true;      // [Modular] Domestic Cloud & Datacenter Subnets
const ENABLE_MODULAR_ASN = true;        // [Modular] Domestic ASN Rules (Requires GeoLite2-ASN.mmdb)
const ENABLE_MODULAR_APPS = true;       // [Modular] Native Iranian Android/Windows Applications (via iran-all-apps.txt)

// Set true if an Iranian app breaks due to an Ad/Tracker rule blocking its internal SDK
const BYPASS_ADBLOCK_FOR_IRAN_APPS = false;

// Specific foreign-hosted or sanctioned domains that MUST use Proxy (evaluated BEFORE Iran Direct rules & domestic DNS)
const SANCTIONED_ABROAD_OVERRIDE = Object.freeze([
  // "sanctioned-service-sample.com",
]);

// Emergency domestic domains routed DIRECT with domestic DNS (works regardless of remote rule-set updates)
const EMERGENCY_MANUAL_DOMAINS = Object.freeze([
  // "custom-portal.ir",
]);

const SECURITY_INTERVAL = 48 * 3600;    // 48 Hours update interval for fast-changing threat feeds
const STANDARD_INTERVAL = 96 * 3600;    // 96 Hours update interval for general adblock rules

// ==============================================================================
// 1. DATASETS & STATIC ASSETS (PRE-LOADED IN ENGINE MEMORY)
// ==============================================================================

const IRAN_RULES_BASE_URL = USE_JSDELIVR_CDN
  ? "https://cdn.jsdelivr.net/gh/Erfan4700/iran-routing-rules@release/"
  : "https://github.com/Erfan4700/iran-routing-rules/releases/download/latest/";
const HAGEZI_RAW_URL = "https://github.com/Erfan4700/HaGeZi_BlockLists_Compiled_format/releases/download/latest/";
const GEO_ASN_MMDB_URL = USE_JSDELIVR_CDN
  ? "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"
  : "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb";

const HAGEZI_TIERS_MAP = Object.freeze({
  light: "HageziLight",
  normal: "HageziNormal",
  pro: "HageziPro",
  promini: "HageziProMini",
  proplus: "HageziProPlus",
  proplusmini: "HageziProPlusMini",
  ultimate: "HageziUltimate",
  ultimatemini: "HageziUltimateMini"
});

const tierKey = String(HAGEZI_TIER ?? "proplus").trim().toLowerCase();
const SELECTED_HAGEZI_NAME = HAGEZI_TIERS_MAP[tierKey] ?? "HageziProPlus";

// Strip foreign CN/RU rules inherited from generic templates (lookbehind-free for maximum JS engine compatibility)
const JUNK_RULES_REGEX = /(?:GEOIP|GEOSITE|RULE-SET),(?:[^,\n]*[^a-z0-9,\n])?(?:CN|CHINA|RU|RUSSIA)(?:[^a-z0-9\n]|$)/i;
const LOGIC_GEO_RULE_REGEX = /\(\s*(?:GEOIP|GEOSITE)\s*,/i;
const PROXY_SELECT_KEYWORD_REGEX = /proxy|proxies|select|default|manual|nodes|نهایی|اینترنت|دستی|انتخاب|🚀/i;
const AUTO_NAME_REGEX = /auto|url-test|fastest|latency|خودکار|♻️|⚡/i;
const DIRECT_OR_REJECT_GROUP_NAME_REGEX = /reject|adblock|block|direct/i;
const HEX_FINGERPRINT_REGEX = /^[a-f0-9:]{32,}$/i;

const BUILTIN_RULE_TARGETS = new Set(["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]);
const RESERVED_PROXY_NAMES = new Set([
  "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL",
  "PROXIES", "AUTO", "IRAN-ABROAD"
]);
const IP_RULE_TYPES = new Set(["GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6"]);
const LOGIC_RULE_TYPES = new Set(["AND", "OR", "NOT"]);

const UDP_CAPABLE_TYPES = new Set([
  "vless", "vmess", "trojan", "ss", "ssr",
  "hysteria", "hysteria2", "tuic", "anytls", "socks5", "wireguard", "snell"
]);
const UTLS_FINGERPRINT_TYPES = new Set([
  "vless", "vmess", "trojan", "anytls"
]);
const REALITY_CAPABLE_TYPES = new Set([
  "vless", "vmess", "trojan"
]);
const SNI_FIELD_TYPES = new Set([
  "trojan", "hysteria", "hysteria2", "tuic", "anytls"
]);
const TYPE_ALIASES = Object.freeze({
  shadowsocks: "ss",
  shadowsocksr: "ssr",
  hy2: "hysteria2",
  hy: "hysteria",
  socks: "socks5"
});

const FROZEN_HOSTS = Object.freeze({
  "forcesafesearch.google.com": "216.239.38.120",
  "www.google.com": "216.239.38.120",
  "google.com": "216.239.38.120",
  "strict.bing.com": "204.79.197.220",
  "www.bing.com": "204.79.197.220",
  "bing.com": "204.79.197.220"
});

// Pure IP resolvers ONLY for default-nameserver (Mihomo requires IPs here; anti-sanction/spoofing DNS excluded)
const PURE_BOOTSTRAP_DNS_IPS = Object.freeze([
  "185.98.113.113",
  "185.98.114.114",
  "217.218.127.127",
  "217.218.155.155"
]);

// Domestic resolvers for proxy node resolution & direct traffic (excludes "system" to avoid TUN DNS loops)
const PURE_DOMESTIC_RESOLVERS = Object.freeze([
  ...PURE_BOOTSTRAP_DNS_IPS
]);

const DOH_ENDPOINTS = Object.freeze([
  "https://1.1.1.1/dns-query",
  "https://8.8.8.8/dns-query",
  "https://9.9.9.9/dns-query"
]);

// ==============================================================================
// 2. UPGRADED V2RAYNG / MIHOMO ENGINE & HELPERS
// ==============================================================================

const isPlainObject = (val) => val !== null && typeof val === "object" && !Array.isArray(val);

const withMirror = (url) => {
  if (url.startsWith("https://cdn.jsdelivr.net/")) return url;
  const prefix = typeof GITHUB_MIRROR_PREFIX === "string" ? GITHUB_MIRROR_PREFIX.trim() : "";
  if (!prefix) return url;
  const normalizedPrefix = prefix.endsWith("/") ? prefix : `${prefix}/`;
  return `${normalizedPrefix}${url}`;
};

const makeProvider = (name, behavior, format, url, interval) => ({
  type: "http",
  behavior,
  format,
  url: withMirror(url),
  path: `./ruleset/${name}.${format === "mrs" ? "mrs" : format === "yaml" ? "yaml" : "txt"}`,
  interval
});

function normalizeDomainEntry(raw) {
  if (typeof raw !== "string") return "";
  let d = raw.trim().toLowerCase();
  if (!d) return "";
  d = d.replace(/^[a-z]+:\/\//i, "");
  const slashIdx = d.indexOf("/");
  if (slashIdx !== -1) d = d.slice(0, slashIdx);
  const colonIdx = d.indexOf(":");
  if (colonIdx !== -1) d = d.slice(0, colonIdx);
  d = d.replace(/^(?:\+\.|\*\.)+/, "").replace(/^\.+|\.+$/g, "");
  return d;
}

function coerceBoolean(val) {
  if (typeof val === "boolean") return val;
  if (typeof val === "string") {
    const lower = val.trim().toLowerCase();
    if (lower === "true" || lower === "1") return true;
    if (lower === "false" || lower === "0") return false;
  }
  if (typeof val === "number") {
    if (val === 1) return true;
    if (val === 0) return false;
  }
  return val;
}

function coerceInteger(val) {
  if (typeof val === "number") return Number.isInteger(val) ? val : Math.trunc(val);
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (/^-?\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
  }
  return null;
}

function parseValidPort(port) {
  if (typeof port === "number") {
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  }
  if (typeof port === "string") {
    const trimmed = port.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const num = Number.parseInt(trimmed, 10);
    return num >= 1 && num <= 65535 ? num : null;
  }
  return null;
}

function normalizeAlpn(alpn) {
  if (Array.isArray(alpn)) {
    const cleaned = alpn
      .map(item => String(item ?? "").trim())
      .filter(Boolean);
    return cleaned.length > 0 ? cleaned : null;
  }
  if (typeof alpn === "string") {
    const cleaned = alpn
      .split(",")
      .map(item => item.trim())
      .filter(Boolean);
    return cleaned.length > 0 ? cleaned : null;
  }
  return null;
}

function makeUniqueName(baseName, nameCounts) {
  const count = nameCounts.get(baseName) ?? 0;
  nameCounts.set(baseName, count + 1);
  if (count === 0) return baseName;

  let suffix = count + 1;
  let candidate = `${baseName} (${suffix})`;
  while (nameCounts.has(candidate)) {
    suffix++;
    candidate = `${baseName} (${suffix})`;
  }
  nameCounts.set(candidate, 1);
  return candidate;
}

function cleanXhttpOpts(rawXo) {
  if (!isPlainObject(rawXo)) return rawXo;
  const xo = { ...rawXo };
  if (typeof xo.path === "string") xo.path = xo.path.trim() || "/";
  if (Array.isArray(xo.host)) {
    const first = String(xo.host[0] ?? "").trim();
    if (first) xo.host = first;
    else delete xo.host;
  } else if (typeof xo.host === "string") {
    xo.host = xo.host.trim();
    if (!xo.host) delete xo.host;
  }
  if (typeof xo.mode === "string") {
    xo.mode = xo.mode.trim().toLowerCase();
    if (!xo.mode) delete xo.mode;
  }
  if (String(xo["x-padding-bytes"] ?? "").trim() === "0-0") {
    delete xo["x-padding-bytes"];
  }
  if (isPlainObject(xo["download-settings"])) {
    const ds = { ...xo["download-settings"] };
    if (isPlainObject(ds["xhttp-opts"])) {
      ds["xhttp-opts"] = cleanXhttpOpts(ds["xhttp-opts"]);
    }
    xo["download-settings"] = ds;
  }
  return xo;
}

function normalizeProxyNode(rawProxy, nameCounts) {
  if (!isPlainObject(rawProxy)) return null;

  const rawType = typeof rawProxy.type === "string" ? rawProxy.type.trim().toLowerCase() : "";
  const type = TYPE_ALIASES[rawType] ?? rawType;
  let server = typeof rawProxy.server === "string" ? rawProxy.server.trim() : "";
  // Strip IPv6 brackets emitted by some URI converters (e.g. "[2001:db8::1]")
  if (server.startsWith("[") && server.endsWith("]") && server.length > 2) {
    server = server.slice(1, -1).trim();
  }
  if (!type || !server) return null;

  const p = { ...rawProxy, type, server };

  // Port validation & string-to-integer casting (supports Hysteria/Hysteria2 port hopping via `ports`)
  if (typeof p.ports === "number") {
    p.ports = String(p.ports);
  }
  const validPort = parseValidPort(p.port);
  const hasPortRange = (type === "hysteria" || type === "hysteria2") && typeof p.ports === "string" && p.ports.trim().length > 0;
  if (validPort !== null) {
    p.port = validPort;
  } else if (!hasPortRange) {
    return null;
  } else {
    delete p.port;
  }

  // Clean whitespace & deduplicate node name (NO regex-based node dropping; avoids collisions with reserved group/builtin names)
  const rawName = typeof p.name === "string" ? p.name.trim() : "";
  const fallbackName = `${type.toUpperCase()} ${server}:${p.port ?? p.ports}`;
  let baseName = rawName || fallbackName;
  if (RESERVED_PROXY_NAMES.has(baseName)) {
    baseName = `${baseName} [Node]`;
  }
  p.name = makeUniqueName(baseName, nameCounts);

  // Coerce numeric credentials mistakenly parsed as YAML numbers into strings
  const stringifyCredKeys = ["uuid", "password", "obfs-password", "psk"];
  for (let i = 0; i < stringifyCredKeys.length; i++) {
    const k = stringifyCredKeys[i];
    if (typeof p[k] === "number") p[k] = String(p[k]);
  }

  // Trim string credentials, hostnames & transport parameters
  const trimKeys = [
    "uuid", "password", "psk", "servername", "sni", "host",
    "encryption", "flow", "cipher", "network", "packet-encoding",
    "obfs", "obfs-password", "ports"
  ];
  for (let i = 0; i < trimKeys.length; i++) {
    const k = trimKeys[i];
    if (typeof p[k] === "string") {
      const val = p[k].trim();
      if (val) p[k] = val;
      else delete p[k];
    }
  }

  // Coerce stringified booleans from JSON/URI converters
  const boolKeys = [
    "tls", "udp", "xudp", "skip-cert-verify", "tfo",
    "fast-open", "disable-sni", "reduce-rtt", "mptcp",
    "packet-addr"
  ];
  for (let i = 0; i < boolKeys.length; i++) {
    const k = boolKeys[i];
    if (p[k] !== undefined) p[k] = coerceBoolean(p[k]);
  }

  // Map `fast-open` alias to Mihomo's `tfo`
  if (p["fast-open"] !== undefined) {
    if (p.tfo === undefined) p.tfo = p["fast-open"];
    delete p["fast-open"];
  }

  // Coerce integer fields that converters sometimes emit as strings
  const intKeys = [
    "alterId", "hop-interval", "mtu",
    "idle-session-check-interval", "idle-session-timeout", "min-idle-session"
  ];
  for (let i = 0; i < intKeys.length; i++) {
    const k = intKeys[i];
    if (p[k] !== undefined) {
      const parsed = coerceInteger(p[k]);
      if (parsed !== null) p[k] = parsed;
      else delete p[k];
    }
  }

  // Enable UDP by default for UDP-capable protocols (matches V2RayNG behavior)
  if (p.udp === undefined && UDP_CAPABLE_TYPES.has(type)) {
    p.udp = true;
  }

  // Fix `fingerprint` (SHA-256 cert pin in Mihomo) vs `client-fingerprint` (uTLS browser fingerprint)
  if (typeof p.fingerprint === "string") {
    const fp = p.fingerprint.trim();
    if (!fp) {
      delete p.fingerprint;
    } else if (!HEX_FINGERPRINT_REGEX.test(fp)) {
      if (UTLS_FINGERPRINT_TYPES.has(type) && !p["client-fingerprint"]) {
        p["client-fingerprint"] = fp.toLowerCase() === "randomized" ? "random" : fp;
      }
      delete p.fingerprint;
    } else {
      p.fingerprint = fp;
    }
  }

  if (typeof p["client-fingerprint"] === "string") {
    const cfp = p["client-fingerprint"].trim();
    if (!cfp || !UTLS_FINGERPRINT_TYPES.has(type)) {
      delete p["client-fingerprint"];
    } else {
      p["client-fingerprint"] = cfp.toLowerCase() === "randomized" ? "random" : cfp;
    }
  }

  // Normalize SNI <-> Servername per Mihomo protocol schema
  if (type === "vless" || type === "vmess") {
    if (p.sni && !p.servername) p.servername = p.sni;
    delete p.sni;
  } else if (SNI_FIELD_TYPES.has(type)) {
    if (p.servername && !p.sni) p.sni = p.servername;
    delete p.servername;
  }

  // Normalize Xray-core / V2Ray transport names (raw -> tcp, splithttp -> xhttp, httpupgrade -> ws + v2ray-http-upgrade)
  if (typeof p.network === "string") {
    const net = p.network.toLowerCase();
    if (net === "raw") {
      p.network = "tcp";
    } else if (net === "splithttp") {
      p.network = "xhttp";
    } else if (net === "httpupgrade") {
      p.network = "ws";
      const wsOpts = isPlainObject(p["ws-opts"]) ? { ...p["ws-opts"] } : {};
      if (isPlainObject(p["httpupgrade-opts"])) {
        Object.assign(wsOpts, p["httpupgrade-opts"]);
      }
      wsOpts["v2ray-http-upgrade"] = true;
      p["ws-opts"] = wsOpts;
      delete p["httpupgrade-opts"];
    } else {
      p.network = net;
    }
  }

  // Clean nested transport options
  if (isPlainObject(p["xhttp-opts"])) {
    p["xhttp-opts"] = cleanXhttpOpts(p["xhttp-opts"]);
  }

  if (isPlainObject(p["ws-opts"])) {
    const wo = { ...p["ws-opts"] };
    if (typeof wo.path === "string") wo.path = wo.path.trim() || "/";
    // Mihomo `ws-opts` uses `headers.Host`, NOT top-level `host`
    const wsHost = typeof wo.host === "string" ? wo.host.trim() : (typeof p.host === "string" && p.network === "ws" ? p.host : "");
    if (wsHost) {
      const headers = isPlainObject(wo.headers) ? { ...wo.headers } : {};
      if (!headers.Host && !headers.host) headers.Host = wsHost;
      wo.headers = headers;
    }
    delete wo.host;
    if (wo["max-early-data"] !== undefined) {
      const med = coerceInteger(wo["max-early-data"]);
      if (med !== null && med > 0) wo["max-early-data"] = med;
      else delete wo["max-early-data"];
    }
    p["ws-opts"] = wo;
  }

  if (isPlainObject(p["h2-opts"])) {
    const ho = { ...p["h2-opts"] };
    if (typeof ho.path === "string") ho.path = ho.path.trim() || "/";
    // Mihomo `h2-opts.host` MUST be []string
    if (typeof ho.host === "string") {
      const h = ho.host.trim();
      if (h) ho.host = [h];
      else delete ho.host;
    } else if (Array.isArray(ho.host)) {
      const cleaned = ho.host.map(x => String(x ?? "").trim()).filter(Boolean);
      if (cleaned.length > 0) ho.host = cleaned;
      else delete ho.host;
    }
    p["h2-opts"] = ho;
  }

  if (isPlainObject(p["http-opts"])) {
    const hto = { ...p["http-opts"] };
    // Mihomo `http-opts.path` MUST be []string
    if (typeof hto.path === "string") {
      const hp = hto.path.trim();
      hto.path = [hp || "/"];
    } else if (Array.isArray(hto.path)) {
      const cleaned = hto.path.map(x => String(x ?? "").trim()).filter(Boolean);
      hto.path = cleaned.length > 0 ? cleaned : ["/"];
    }
    p["http-opts"] = hto;
  }

  if (isPlainObject(p["grpc-opts"])) {
    const go = { ...p["grpc-opts"] };
    if (typeof go["grpc-service-name"] === "string") {
      go["grpc-service-name"] = go["grpc-service-name"].trim();
    }
    p["grpc-opts"] = go;
  }

  // Normalize VLESS flow (Vision UDP443 & incompatible non-TCP guard)
  if (type === "vless") {
    if (p.flow === "xtls-rprx-vision-udp443") {
      p.flow = "xtls-rprx-vision";
    }
    if (p.flow === "xtls-rprx-vision" && p.network && p.network !== "tcp") {
      delete p.flow;
    }
  }

  // Normalize REALITY options across VLESS / VMess / Trojan (guard against empty public-key)
  if (REALITY_CAPABLE_TYPES.has(type) && isPlainObject(p["reality-opts"])) {
    const ro = { ...p["reality-opts"] };
    const pubKey = typeof ro["public-key"] === "string" ? ro["public-key"].trim() : "";
    if (!pubKey) {
      delete p["reality-opts"];
    } else {
      ro["public-key"] = pubKey;
      if (ro["short-id"] !== undefined && ro["short-id"] !== null) {
        ro["short-id"] = String(ro["short-id"]).trim();
      }
      if (ro["spider-x"] !== undefined && typeof ro["spider-x"] === "string") {
        ro["spider-x"] = ro["spider-x"].trim();
        if (!ro["spider-x"]) delete ro["spider-x"];
      }
      if (ro["support-x25519mlkem768"] !== undefined) {
        ro["support-x25519mlkem768"] = coerceBoolean(ro["support-x25519mlkem768"]);
      } else if (p["support-x25519mlkem768"] !== undefined) {
        ro["support-x25519mlkem768"] = coerceBoolean(p["support-x25519mlkem768"]);
      } else if (ENABLE_REALITY_MLKEM768) {
        ro["support-x25519mlkem768"] = true;
      }
      p["reality-opts"] = ro;
      p.tls = true;
    }
  }
  delete p["support-x25519mlkem768"];

  // Ensure XUDP for VLESS/VMess UDP relay via canonical `packet-encoding` when unset
  if ((type === "vless" || type === "vmess") && p.udp && p.xudp === undefined && !p["packet-encoding"] && !p["packet-addr"]) {
    p["packet-encoding"] = "xudp";
  }

  // Clean empty optional fields that break strict parsers (e.g. Hysteria2 up/down/obfs)
  const optionalEmptyKeys = ["up", "down", "obfs", "obfs-password", "alpn"];
  for (let i = 0; i < optionalEmptyKeys.length; i++) {
    const k = optionalEmptyKeys[i];
    if (typeof p[k] === "string" && p[k].trim() === "") delete p[k];
  }

  // Normalize ALPN list
  if (p.alpn !== undefined) {
    const cleanedAlpn = normalizeAlpn(p.alpn);
    if (cleanedAlpn) p.alpn = cleanedAlpn;
    else delete p.alpn;
  }

  // Apply uTLS Chrome fingerprint on supported TLS/REALITY protocols when missing
  if (UTLS_FINGERPRINT_TYPES.has(type) && (p.tls || p["reality-opts"] || type === "trojan" || type === "anytls")) {
    p["client-fingerprint"] ??= "chrome";
  }

  return p;
}

function buildProxyGroups(config, validProxyNames, providerNames, rawNameToNormalized) {
  const hasNodes = validProxyNames.length > 0;
  const hasProviders = providerNames.length > 0;
  const existingGroups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];

  if (OVERRIDE_SUBSCRIPTION_GROUPS || existingGroups.length === 0) {
    const primaryMembers = [];
    if (hasNodes) {
      primaryMembers.push(...validProxyNames);
      if (ENABLE_AUTO_GROUP) primaryMembers.push("AUTO");
      primaryMembers.push("DIRECT");
    }

    const proxiesGroup = {
      name: "PROXIES",
      type: "select"
    };

    if (hasNodes) {
      proxiesGroup.proxies = primaryMembers;
    } else if (!hasProviders) {
      // Only fall back to DIRECT if there are neither inline nodes nor proxy-providers
      proxiesGroup.proxies = ["DIRECT"];
    }
    // When !hasNodes && hasProviders, omit `proxies` so Mihomo defaults strictly to the 1st provider node (never DIRECT or AUTO)
    if (hasProviders) {
      proxiesGroup.use = [...providerNames];
    }

    const groups = [proxiesGroup];

    if (ENABLE_AUTO_GROUP && (hasNodes || hasProviders)) {
      const autoGroup = {
        name: "AUTO",
        type: "url-test",
        url: "https://www.gstatic.com/generate_204",
        interval: 600,
        tolerance: 100,
        lazy: true
      };
      if (hasNodes) autoGroup.proxies = [...validProxyNames];
      if (hasProviders) autoGroup.use = [...providerNames];
      groups.push(autoGroup);
    }

    if (ENABLE_IRAN_DIRECT && ENABLE_IRAN_ABROAD) {
      groups.push({
        name: "IRAN-ABROAD",
        type: "select",
        // Default to DIRECT; switch to PROXIES inside the UI if an abroad-hosted Iranian service is unreachable directly
        proxies: ["DIRECT", "PROXIES"]
      });
    }

    return { groups, defaultProxyGroup: "PROXIES" };
  }

  // Preserve custom multi-group Clash profiles while guaranteeing manual node default (never DIRECT/AUTO first on proxy groups)
  const validNodeSet = new Set(validProxyNames);
  const groupNameSet = new Set(existingGroups.map(g => g?.name).filter(Boolean));
  const groups = [];
  const rejectedOrDirectGroupNames = new Set();

  for (let i = 0; i < existingGroups.length; i++) {
    const g = existingGroups[i];
    if (!isPlainObject(g) || typeof g.name !== "string" || !g.name.trim()) continue;
    const clone = { ...g, name: g.name.trim() };
    const usesProviders =
      (Array.isArray(clone.use) && clone.use.length > 0) ||
      Boolean(clone["include-all"]) ||
      Boolean(clone["include-all-proxies"]) ||
      Boolean(clone["include-all-providers"]);

    if (Array.isArray(clone.proxies)) {
      const mapped = [];
      const seenMembers = new Set();

      for (let j = 0; j < clone.proxies.length; j++) {
        let member = clone.proxies[j];
        if (typeof member !== "string") continue;

        if (!BUILTIN_RULE_TARGETS.has(member) && !validNodeSet.has(member) && !groupNameSet.has(member)) {
          const resolved = rawNameToNormalized.get(member) ?? rawNameToNormalized.get(member.trim());
          if (resolved) member = resolved;
          else continue;
        }

        if (!seenMembers.has(member)) {
          seenMembers.add(member);
          mapped.push(member);
        }
      }

      const hasAnyProxyMember = usesProviders || mapped.some(m => !BUILTIN_RULE_TARGETS.has(m));
      const isDirectOrRejectGroup =
        (!hasAnyProxyMember && mapped.some(m => m === "DIRECT" || m === "REJECT" || m === "REJECT-DROP")) ||
        (DIRECT_OR_REJECT_GROUP_NAME_REGEX.test(clone.name) && !hasAnyProxyMember);

      if (isDirectOrRejectGroup) {
        rejectedOrDirectGroupNames.add(clone.name);
      }

      if (clone.type === "select" && !isDirectOrRejectGroup && clone.name !== "IRAN-ABROAD" && mapped.length > 0) {
        // Always place actual proxy/sub-groups first, then AUTO groups (never proxy nodes!), then builtin DIRECT/REJECT last
        const regularMembers = [];
        const autoMembers = [];
        const builtinMembers = [];

        for (let j = 0; j < mapped.length; j++) {
          const m = mapped[j];
          if (BUILTIN_RULE_TARGETS.has(m)) builtinMembers.push(m);
          else if (!validNodeSet.has(m) && groupNameSet.has(m) && AUTO_NAME_REGEX.test(m)) autoMembers.push(m);
          else regularMembers.push(m);
        }

        const reordered = [...regularMembers, ...autoMembers, ...builtinMembers];
        if (reordered.length > 0 && !BUILTIN_RULE_TARGETS.has(reordered[0])) {
          clone.proxies = reordered;
        } else if (usesProviders) {
          delete clone.proxies;
        } else if (hasNodes) {
          clone.proxies = [...validProxyNames, "DIRECT"];
        } else {
          clone.proxies = reordered;
        }
      } else if (mapped.length > 0) {
        clone.proxies = mapped;
      } else if (usesProviders) {
        delete clone.proxies;
      } else {
        clone.proxies = isDirectOrRejectGroup
          ? ["DIRECT"]
          : (hasNodes ? [...validProxyNames, "DIRECT"] : ["DIRECT"]);
      }
    }
    groups.push(clone);
  }

  let defaultProxyGroup = null;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (g.type !== "select") continue;
    if (rejectedOrDirectGroupNames.has(g.name) || g.name === "IRAN-ABROAD") continue;
    if (PROXY_SELECT_KEYWORD_REGEX.test(g.name)) {
      defaultProxyGroup = g.name;
      break;
    }
    if (!defaultProxyGroup) defaultProxyGroup = g.name;
  }

  if (!defaultProxyGroup) {
    defaultProxyGroup = "PROXIES";
    const fallbackGroup = {
      name: "PROXIES",
      type: "select"
    };
    if (hasNodes) {
      fallbackGroup.proxies = [...validProxyNames, "DIRECT"];
    } else if (!hasProviders) {
      fallbackGroup.proxies = ["DIRECT"];
    }
    if (hasProviders) fallbackGroup.use = [...providerNames];
    groups.unshift(fallbackGroup);
  }

  if (ENABLE_IRAN_DIRECT && ENABLE_IRAN_ABROAD) {
    const existingAbroad = groups.find(g => g.name === "IRAN-ABROAD");
    if (!existingAbroad) {
      groups.push({
        name: "IRAN-ABROAD",
        type: "select",
        proxies: ["DIRECT", defaultProxyGroup]
      });
    } else if (Array.isArray(existingAbroad.proxies) && existingAbroad.proxies[0] !== "DIRECT") {
      const rest = existingAbroad.proxies.filter(m => m !== "DIRECT");
      existingAbroad.proxies = ["DIRECT", ...(rest.length > 0 ? rest : [defaultProxyGroup])];
    }
  }

  return { groups, defaultProxyGroup };
}

function splitTopLevelRule(rule) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0, len = rule.length; i < len; i++) {
    const ch = rule[i];
    if (ch === "(") depth++;
    else if (ch === ")" && depth > 0) depth--;
    else if (ch === "," && depth === 0) {
      parts.push(rule.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(rule.slice(start).trim());
  return parts;
}

function parseRuleSetNamesFromPolicyKey(key) {
  const tokens = key.split(",");
  const names = [];
  let inRuleSet = false;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i].trim();
    if (!t) continue;
    if (/^rule-set:/i.test(t)) {
      inRuleSet = true;
      const name = t.slice("rule-set:".length).trim();
      if (name) names.push(name);
    } else if (t.includes(":")) {
      inRuleSet = false;
    } else if (inRuleSet) {
      names.push(t);
    }
  }
  return names;
}

function sanitizeUserRules(rawRules, validTargets, ruleProviders, validRuleProviderNames, validSubRuleNames, defaultProxyGroup, seenRules) {
  const userRejectRules = [];
  const userDirectRules = [];
  const userOtherRules = [];
  if (!Array.isArray(rawRules)) return { userRejectRules, userDirectRules, userOtherRules };

  for (let i = 0, len = rawRules.length; i < len; i++) {
    const raw = rawRules[i];
    if (typeof raw !== "string") continue;

    const clean = raw.trim();
    if (!clean || JUNK_RULES_REGEX.test(clean)) continue;

    const parts = splitTopLevelRule(clean);
    if (parts.length < 2) continue;

    const ruleType = parts[0].toUpperCase();

    // Never preserve subscription MATCH rules (prevents hidden routing to AUTO or DIRECT)
    if (ruleType === "MATCH") continue;

    // With geodata-mode disabled in override mode, drop top-level and nested GEOSITE / GEOIP rules
    if (OVERRIDE_SUBSCRIPTION_GROUPS) {
      if (ruleType === "GEOSITE" || ruleType === "GEOIP") continue;
      if (LOGIC_RULE_TYPES.has(ruleType) && LOGIC_GEO_RULE_REGEX.test(clean)) continue;
    }

    if (parts.length < 3) continue;

    // Drop RULE-SET rules referencing undefined rule-providers
    if (ruleType === "RULE-SET" && !validRuleProviderNames.has(parts[1])) {
      continue;
    }

    // Drop nested RULE-SET in logic rules if referencing undefined rule-provider
    if (LOGIC_RULE_TYPES.has(ruleType) && /rule-set\s*,/i.test(parts[1])) {
      const nestedMatches = parts[1].matchAll(/\(\s*RULE-SET\s*,\s*([^,)\s]+)/gi);
      let hasMissingProvider = false;
      for (const m of nestedMatches) {
        if (!validRuleProviderNames.has(m[1].trim())) {
          hasMissingProvider = true;
          break;
        }
      }
      if (hasMissingProvider) continue;
    }

    // Drop dangling SUB-RULE targets not present in config["sub-rules"]
    if (ruleType === "SUB-RULE") {
      if (!validSubRuleNames.has(parts[2])) continue;
    } else if (!validTargets.has(parts[2])) {
      parts[2] = defaultProxyGroup;
    }

    // Enforce no-resolve on IP/ASN/GEOIP rules and ipcidr RULE-SETs to prevent local DNS leaks
    const isIpRuleSet =
      ruleType === "RULE-SET" &&
      ruleProviders[parts[1]]?.behavior === "ipcidr";
    if ((IP_RULE_TYPES.has(ruleType) || isIpRuleSet) && !parts.some(p => p.toLowerCase() === "no-resolve")) {
      parts.push("no-resolve");
    }

    const formatted = parts.join(",");
    if (!seenRules.has(formatted)) {
      seenRules.add(formatted);
      if (parts[2] === "REJECT" || parts[2] === "REJECT-DROP") {
        userRejectRules.push(formatted);
      } else if (parts[2] === "DIRECT") {
        userDirectRules.push(formatted);
      } else {
        userOtherRules.push(formatted);
      }
    }
  }

  return { userRejectRules, userDirectRules, userOtherRules };
}

// ==============================================================================
// 3. ZERO-COST COMPILATION (PRE-BUILDING RULES & PROVIDERS AT SCRIPT LOAD)
// ==============================================================================

const BASE_RULE_PROVIDERS = {};
const STATIC_RULES_STAGE1 = []; // Local networks, Threat Intel, Content, Native Ads
const STATIC_RULES_STAGE2 = []; // Domestic whitelist & Iran Modular rules

const CLEAN_EMERGENCY_DOMAINS = [...new Set(
  EMERGENCY_MANUAL_DOMAINS.map(normalizeDomainEntry).filter(Boolean)
)];

const CLEAN_SANCTIONED_DOMAINS = [...new Set(
  SANCTIONED_ABROAD_OVERRIDE.map(normalizeDomainEntry).filter(Boolean)
)];

// Do NOT put `+.ir` or EMERGENCY_MANUAL_DOMAINS in skip-domain!
// With `override-destination: false`, keeping SNI sniffing active ensures pure-IP connections
// (e.g. TUN + fake-ip-filter) retain Metadata.Host for domain & anti-phishing rule matching.
const BASE_SNIFFER_SKIP_DOMAINS = [
  "Mijia Cloud", "+.push.apple.com",
  "+.lan", "+.local", "+.home.arpa"
];

const DIRECT_REAL_IP_SYSTEM_DOMAINS = [
  "captive.apple.com", "+.connectivitycheck.gstatic.com",
  "detectportal.firefox.com", "+.msftconnecttest.com", "+.msftncsi.com",
  "time.apple.com", "time.google.com", "time.windows.com", "time.nist.gov",
  "+.pool.ntp.org", "+.ntp.org",
  "+.steamcontent.com", "+.battlenet.com", "+.battle.net", "+.ea.com",
  "stun.*.*", "stun.*.*.*", "+.stun.*.*", "+.stun.*.*.*",
  "supl.google.com", "+.supl.google.com",
  "location.services.mozilla.com"
];

const BASE_FAKE_IP_FILTER = [
  "+.lan", "+.local", "+.home.arpa",
  ...DIRECT_REAL_IP_SYSTEM_DOMAINS
];

const BASE_NS_POLICY = {};
for (let i = 0; i < DIRECT_REAL_IP_SYSTEM_DOMAINS.length; i++) {
  BASE_NS_POLICY[DIRECT_REAL_IP_SYSTEM_DOMAINS[i]] = [...PURE_DOMESTIC_RESOLVERS];
}

for (let i = 0; i < CLEAN_EMERGENCY_DOMAINS.length; i++) {
  const d = CLEAN_EMERGENCY_DOMAINS[i];
  BASE_FAKE_IP_FILTER.push(`+.${d}`);
  BASE_NS_POLICY[`+.${d}`] = [...PURE_DOMESTIC_RESOLVERS];
}

if (ENABLE_IRAN_DIRECT) {
  BASE_FAKE_IP_FILTER.push("+.ir");
  BASE_NS_POLICY["+.ir"] = [...PURE_DOMESTIC_RESOLVERS];
}

// ------------------------------------------------------------------------------
// Compile Static Pipeline (Stage 1)
// ------------------------------------------------------------------------------

// 1. Essential Local/Private/Reserved Networks (Zero-MMDB) & GPS/SUPL (7275) Bypass (Direct)
STATIC_RULES_STAGE1.push(
  "IP-CIDR,0.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
  "IP-CIDR,192.0.0.0/24,DIRECT,no-resolve",
  "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
  "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
  "IP-CIDR,203.0.113.0/24,DIRECT,no-resolve",
  "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
  "IP-CIDR,240.0.0.0/4,DIRECT,no-resolve",
  "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
  "IP-CIDR6,::/128,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
  "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
  "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
  "DST-PORT,7275,DIRECT"
);

function compileFeed(cond, id, behavior, format, url, interval, action, noResolve) {
  if (!cond) return;
  BASE_RULE_PROVIDERS[id] = makeProvider(id, behavior, format, url, interval);
  if (action) {
    STATIC_RULES_STAGE1.push(`RULE-SET,${id},${action}${noResolve ? ",no-resolve" : ""}`);
  }
}

// 2. Security, Phishing, Malware & Threat Intel
compileFeed(ENABLE_HAGEZI_TIF, "hagezi-tif", "domain", "mrs", `${HAGEZI_RAW_URL}HageziTIF.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_TIF_MEDIUM, "hagezi-tif-medium", "domain", "mrs", `${HAGEZI_RAW_URL}HageziTIFMedium.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_TIF_MINI, "hagezi-tif-mini", "domain", "mrs", `${HAGEZI_RAW_URL}HageziTIFMini.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_TIF_IP, "hagezi-tif-ip", "ipcidr", "mrs", `${HAGEZI_RAW_URL}HageziTIF_IP.mrs`, SECURITY_INTERVAL, "REJECT", true);
compileFeed(ENABLE_HAGEZI_FAKE, "hagezi-fake", "domain", "mrs", `${HAGEZI_RAW_URL}HageziFake.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_BADWARE, "hagezi-badware", "domain", "mrs", `${HAGEZI_RAW_URL}HageziBadwareHoster.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_DGA7, "hagezi-dga7", "domain", "mrs", `${HAGEZI_RAW_URL}HageziDGA7.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_DGA14, "hagezi-dga14", "domain", "mrs", `${HAGEZI_RAW_URL}HageziDGA14.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_DYNDNS, "hagezi-dyndns", "domain", "mrs", `${HAGEZI_RAW_URL}HageziDynDNS.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_SPAM_TLDS, "hagezi-spamtlds", "domain", "mrs", `${HAGEZI_RAW_URL}HageziSpamTLDs.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_HAGEZI_DOH_IP, "hagezi-doh-ip", "ipcidr", "mrs", `${HAGEZI_RAW_URL}HageziDoH_IP.mrs`, STANDARD_INTERVAL, "REJECT", true);
compileFeed(ENABLE_IRAN_SECURITY, "iran-all-security", "domain", "mrs", `${IRAN_RULES_BASE_URL}iran-all-security.mrs`, SECURITY_INTERVAL, "REJECT", false);
compileFeed(ENABLE_IRAN_SECURITY, "iran-all-security-ip", "ipcidr", "mrs", `${IRAN_RULES_BASE_URL}iran-all-security-ip.mrs`, SECURITY_INTERVAL, "REJECT", true);

// 3. Content Filtering: Porn, Gambling, Popups, Social, Shorteners
compileFeed(ENABLE_PORN_FILTER, "hagezi-nsfw", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNSFW.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_GAMBLING_FILTER, "hagezi-gambling", "domain", "mrs", `${HAGEZI_RAW_URL}HageziGamblingMedium.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_GAMBLING_FILTER, "iran-modular-gambling", "domain", "mrs", `${IRAN_RULES_BASE_URL}iran-modular-gambling.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_POPUP_ADS, "hagezi-popups", "domain", "mrs", `${HAGEZI_RAW_URL}HageziPopUpAds.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_SOCIAL_BLOCK, "hagezi-social", "domain", "mrs", `${HAGEZI_RAW_URL}HageziSocial.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_URL_SHORTENER, "hagezi-urlshortener", "domain", "mrs", `${HAGEZI_RAW_URL}HageziURLShortener.mrs`, STANDARD_INTERVAL, "REJECT", false);

// 4. Standalone Anti-Piracy
compileFeed(ENABLE_ANTI_PIRACY, "hagezi-antipiracy", "domain", "mrs", `${HAGEZI_RAW_URL}HageziAntiPiracy.mrs`, STANDARD_INTERVAL, "REJECT", false);

// 5. Iranian App Exceptions & Optional Pre-Adblock App Bypass (Process-level routing; metrix.ir DNS already handled by +.ir)
if (ENABLE_IRAN_DIRECT) {
  compileFeed(true, "iran-app-exceptions", "classical", "text", `${IRAN_RULES_BASE_URL}iran-app-exceptions.txt`, STANDARD_INTERVAL, "DIRECT", false);

  if (ENABLE_MODULAR_APPS && BYPASS_ADBLOCK_FOR_IRAN_APPS) {
    compileFeed(true, "iran-all-apps", "classical", "text", `${IRAN_RULES_BASE_URL}iran-all-apps.txt`, STANDARD_INTERVAL, "DIRECT", false);
  }
}

// 6. General Ads & Base Trackers
compileFeed(true, "hagezi-main", "domain", "mrs", `${HAGEZI_RAW_URL}${SELECTED_HAGEZI_NAME}.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_IRAN_ADS, "iran-all-ads", "domain", "mrs", `${IRAN_RULES_BASE_URL}iran-all-ads.mrs`, STANDARD_INTERVAL, "REJECT", false);

// 7. Native OEM & App Telemetry Blockers
compileFeed(ENABLE_TRACKER_APPLE, "hagezi-native-apple", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeApple.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_MICROSOFT, "hagezi-native-microsoft", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeMicrosoft.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_XIAOMI, "hagezi-native-xiaomi", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeXiaomi.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_SAMSUNG, "hagezi-native-samsung", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeSamsung.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_HUAWEI, "hagezi-native-huawei", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeHuawei.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_BBK, "hagezi-native-oppo-realme", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeOppoRealme.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_BBK, "hagezi-native-vivo", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeVivo.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_AMAZON, "hagezi-native-amazon", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeAmazon.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_LG, "hagezi-native-lg", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeLGWebOS.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_ROKU, "hagezi-native-roku", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeRoku.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_TIKTOK, "hagezi-native-tiktok", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeTikTok.mrs`, STANDARD_INTERVAL, "REJECT", false);
compileFeed(ENABLE_TRACKER_TIKTOK_EXT, "hagezi-native-tiktok-ext", "domain", "mrs", `${HAGEZI_RAW_URL}HageziNativeTikTokExtended.mrs`, STANDARD_INTERVAL, "REJECT", false);

// 7b. P2P Bypass placed AFTER all Security/Threat-Intel/Adblock lists (only when anti-piracy is off)
if (!ENABLE_ANTI_PIRACY) {
  STATIC_RULES_STAGE1.push(
    "DST-PORT,6881-6889,DIRECT",
    "DST-PORT,51413,DIRECT"
  );
}

// ------------------------------------------------------------------------------
// Compile Post-Waze Domestic Whitelist Pipeline (Stage 2)
// ------------------------------------------------------------------------------

for (let i = 0; i < CLEAN_EMERGENCY_DOMAINS.length; i++) {
  STATIC_RULES_STAGE2.push(`DOMAIN-SUFFIX,${CLEAN_EMERGENCY_DOMAINS[i]},DIRECT`);
}

// 8 & 9. Iran Modular Direct & Abroad Routing (Disjoint / Zero-Overlap)
if (ENABLE_IRAN_DIRECT) {
  if (ENABLE_MODULAR_APPS && !BYPASS_ADBLOCK_FOR_IRAN_APPS) {
    BASE_RULE_PROVIDERS["iran-all-apps"] = makeProvider("iran-all-apps", "classical", "text", `${IRAN_RULES_BASE_URL}iran-all-apps.txt`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-all-apps,DIRECT");
  }

  const IRAN_DOMAINS = [
    [ENABLE_MODULAR_BANKING, "iran-modular-banking"],
    [ENABLE_MODULAR_GOV, "iran-modular-gov"],
    [ENABLE_MODULAR_MEDIA, "iran-modular-media"],
    [ENABLE_MODULAR_GAMING, "iran-modular-gaming"],
    [ENABLE_MODULAR_DOWNLOAD, "iran-modular-download"],
    [ENABLE_MODULAR_OTHER, "iran-modular-other"]
  ];

  for (let i = 0; i < IRAN_DOMAINS.length; i++) {
    const [cond, name] = IRAN_DOMAINS[i];
    if (!cond) continue;
    BASE_RULE_PROVIDERS[name] = makeProvider(name, "domain", "mrs", `${IRAN_RULES_BASE_URL}${name}.mrs`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push(`RULE-SET,${name},DIRECT`);

    // Prevent Fake-IP (198.18.x.x) & enforce domestic DNS only for enabled modular domain providers
    BASE_FAKE_IP_FILTER.push(`rule-set:${name}`);
    BASE_NS_POLICY[`rule-set:${name}`] = [...PURE_DOMESTIC_RESOLVERS];
  }

  // Register Abroad-Hosted Iranian Services Provider BEFORE `.ir` catch-all (Smart Routing to IRAN-ABROAD, defaulted to DIRECT)
  if (ENABLE_IRAN_ABROAD) {
    BASE_RULE_PROVIDERS["iran-domains-abroad"] = makeProvider("iran-domains-abroad", "domain", "mrs", `${IRAN_RULES_BASE_URL}iran-domains-abroad.mrs`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-domains-abroad,IRAN-ABROAD");
  }

  STATIC_RULES_STAGE2.push("DOMAIN-SUFFIX,ir,DIRECT");

  if (ENABLE_MODULAR_CLOUD) {
    BASE_RULE_PROVIDERS["iran-modular-cloud"] = makeProvider("iran-modular-cloud", "ipcidr", "mrs", `${IRAN_RULES_BASE_URL}iran-modular-cloud.mrs`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-modular-cloud,DIRECT,no-resolve");
  }
  if (ENABLE_MODULAR_ISP) {
    BASE_RULE_PROVIDERS["iran-modular-isp"] = makeProvider("iran-modular-isp", "ipcidr", "mrs", `${IRAN_RULES_BASE_URL}iran-modular-isp.mrs`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-modular-isp,DIRECT,no-resolve");
  }
  if (ENABLE_MODULAR_ASN) {
    BASE_RULE_PROVIDERS["iran-asn"] = makeProvider("iran-asn", "classical", "text", `${IRAN_RULES_BASE_URL}iran-asn.txt`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-asn,DIRECT,no-resolve");
  }
}

const QUIC_BLOCK_RULES = ENABLE_QUIC_BLOCK
  ? ["AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"]
  : [];

// Pre-create the Set of base rules for O(1) deduplication against user rules
const PRECOMPILED_BASE_RULES_SET = new Set([
  ...STATIC_RULES_STAGE1,
  ...STATIC_RULES_STAGE2,
  ...QUIC_BLOCK_RULES
]);

// ==============================================================================
// 4. MAIN RUNTIME PIPELINE
// ==============================================================================

function main(config, profileName) {
  if (!isPlainObject(config)) config = {};

  // --------------------------------------------------------------------------
  // [1] Upgraded V2RayNG / Xray -> Mihomo Proxy Normalization (No Name Filtering)
  // --------------------------------------------------------------------------
  const normalizedProxies = [];
  const validProxyNames = [];
  const nameCounts = new Map();
  const rawNameToNormalized = new Map();

  if (Array.isArray(config.proxies)) {
    const raw = config.proxies;
    for (let i = 0, len = raw.length; i < len; i++) {
      const origName = typeof raw[i]?.name === "string" ? raw[i].name : "";
      const normalized = normalizeProxyNode(raw[i], nameCounts);
      if (!normalized) continue;
      normalizedProxies.push(normalized);
      validProxyNames.push(normalized.name);
      if (origName && !rawNameToNormalized.has(origName)) {
        rawNameToNormalized.set(origName, normalized.name);
      }
      const trimmedOrig = origName.trim();
      if (trimmedOrig && !rawNameToNormalized.has(trimmedOrig)) {
        rawNameToNormalized.set(trimmedOrig, normalized.name);
      }
    }
  }
  config.proxies = normalizedProxies;

  // Clean proxy-providers (drop null/broken entries)
  const cleanProxyProviders = {};
  if (isPlainObject(config["proxy-providers"])) {
    for (const [k, v] of Object.entries(config["proxy-providers"])) {
      if (isPlainObject(v)) cleanProxyProviders[k] = { ...v };
    }
    config["proxy-providers"] = cleanProxyProviders;
  }
  const providerNames = Object.keys(cleanProxyProviders);

  // --------------------------------------------------------------------------
  // [2] Deterministic Proxy-Group Builder (PROXIES = Node Default, IRAN-ABROAD = DIRECT Default)
  // --------------------------------------------------------------------------
  const { groups, defaultProxyGroup } = buildProxyGroups(
    config,
    validProxyNames,
    providerNames,
    rawNameToNormalized
  );
  config["proxy-groups"] = groups;

  const validTargets = new Set(BUILTIN_RULE_TARGETS);
  for (let i = 0; i < groups.length; i++) {
    validTargets.add(groups[i].name);
  }

  // Ensure proxy-providers never reference deleted subscription groups in `proxy:`
  for (let i = 0; i < providerNames.length; i++) {
    const prov = cleanProxyProviders[providerNames[i]];
    if (typeof prov.proxy === "string" && prov.proxy !== "DIRECT" && !validTargets.has(prov.proxy)) {
      delete prov.proxy;
    }
  }

  // Core System Kernel Settings (Client-managed keys like `mode`, `ipv6`, `unified-delay` are left to GUI Settings)
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";

  delete config["global-client-fingerprint"];

  if (OVERRIDE_SUBSCRIPTION_GROUPS) {
    config["geodata-mode"] = false;
    config["geo-auto-update"] = false;
  }

  if (ENABLE_IRAN_DIRECT && ENABLE_MODULAR_ASN) {
    const geox = isPlainObject(config["geox-url"]) ? { ...config["geox-url"] } : {};
    geox.asn = withMirror(GEO_ASN_MMDB_URL);
    config["geox-url"] = geox;
  }

  config["keep-alive-idle"] = 60;
  config["keep-alive-interval"] = 15;

  const experimental = isPlainObject(config.experimental) ? config.experimental : (config.experimental = {});
  experimental["quic-go-disable-ecn"] = true;

  const profile = isPlainObject(config.profile) ? config.profile : (config.profile = {});
  profile["store-fake-ip"] = true;
  profile["store-selected"] = true;

  // --------------------------------------------------------------------------
  // [3] Zero-Allocation Sniffer Configuration
  // --------------------------------------------------------------------------
  config.sniffer = {
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": false,
    sniff: {
      TLS: { ports: [443, 8443, 2053, 2083, 2087, 2096] },
      HTTP: { ports: [80, 8080, 8880] },
      QUIC: { ports: [443, 8443] }
    },
    "skip-dst-address": [
      "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
      "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
      "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"
    ],
    "skip-domain": [...BASE_SNIFFER_SKIP_DOMAINS]
  };

  if (ENABLE_SAFE_SEARCH) {
    const existingHosts = isPlainObject(config.hosts) ? config.hosts : {};
    config.hosts = Object.assign({}, existingHosts, FROZEN_HOSTS);
  } else if (OVERRIDE_SUBSCRIPTION_GROUPS && config.hosts !== undefined && !isPlainObject(config.hosts)) {
    delete config.hosts;
  }

  // --------------------------------------------------------------------------
  // [4] DNS Architecture & Dynamic Nameserver Policy Mapping
  // --------------------------------------------------------------------------
  const resolvedBaseProviders = {};
  for (const [id, def] of Object.entries(BASE_RULE_PROVIDERS)) {
    resolvedBaseProviders[id] = DOWNLOAD_RULESETS_VIA_PROXY
      ? { ...def, proxy: defaultProxyGroup }
      : { ...def };
  }

  // Merge Rule Providers (BASE_RULE_PROVIDERS takes precedence over subscription overrides)
  const existingProviders = isPlainObject(config["rule-providers"]) ? config["rule-providers"] : {};
  const mergedRuleProviders = {};
  for (const [k, v] of Object.entries(existingProviders)) {
    if (isPlainObject(v)) mergedRuleProviders[k] = v;
  }
  Object.assign(mergedRuleProviders, resolvedBaseProviders);
  config["rule-providers"] = mergedRuleProviders;
  const validRuleProviderNames = new Set(Object.keys(mergedRuleProviders));

  const dns = isPlainObject(config.dns) ? config.dns : (config.dns = {});
  dns.enable = true;
  dns["enhanced-mode"] = "fake-ip";
  dns["fake-ip-range"] = "198.18.0.1/16";
  dns["fake-ip-filter-mode"] = "blacklist";
  dns["cache-algorithm"] = "arc";
  dns["respect-rules"] = false;
  dns["direct-nameserver-follow-policy"] = true;
  dns["use-system-hosts"] = true;
  dns["use-hosts"] = true;
  dns.ipv6 = ENABLE_DNS_IPV6; // Guard against subscription `dns.ipv6: true` without touching client-managed `config.ipv6`
  dns["prefer-h3"] = false;

  if (!ENABLE_DNS_IPV6) {
    delete dns["fake-ip-range6"];
  }
  delete dns["cache-size"];
  delete dns.fallback;
  delete dns["fallback-filter"];
  if (OVERRIDE_SUBSCRIPTION_GROUPS) {
    delete dns["proxy-server-nameserver-policy"];
  }

  const proxyDohUpstreams = DOH_ENDPOINTS.map(url => `${url}#${defaultProxyGroup}`);
  dns["default-nameserver"] = [...PURE_BOOTSTRAP_DNS_IPS];
  dns["proxy-server-nameserver"] = [...PURE_DOMESTIC_RESOLVERS];
  dns["direct-nameserver"] = [...PURE_DOMESTIC_RESOLVERS];
  dns["fake-ip-filter"] = [...BASE_FAKE_IP_FILTER];
  dns.nameserver = proxyDohUpstreams;

  // Priority 1 in nameserver-policy: Sanctioned overrides & Waze ALWAYS use Proxy DoH (beats `+.ir` / modular Iran lists)
  const topPriorityPolicy = {};
  const wazeDomains = ["waze.com", "waze.co"];
  const proxyPolicyDomains = [...CLEAN_SANCTIONED_DOMAINS, ...wazeDomains];
  for (let i = 0; i < proxyPolicyDomains.length; i++) {
    topPriorityPolicy[`+.${proxyPolicyDomains[i]}`] = [...proxyDohUpstreams];
  }

  const cleanPolicy = {};
  if (!OVERRIDE_SUBSCRIPTION_GROUPS && isPlainObject(dns["nameserver-policy"])) {
    for (const [k, v] of Object.entries(dns["nameserver-policy"])) {
      if (/(?:geosite|rule-set):[^,]*(?:cn|china|ru|russia)/i.test(k)) continue;
      if (config["geodata-mode"] === false && /(?:^|,)geosite:/i.test(k)) continue;

      const referencedRuleSets = parseRuleSetNamesFromPolicyKey(k);
      if (referencedRuleSets.some(rs => !validRuleProviderNames.has(rs))) continue;

      const sanitizeUpstream = (u) => {
        if (typeof u !== "string") return u;
        const hashIdx = u.indexOf("#");
        if (hashIdx === -1) return u;
        const target = u.slice(hashIdx + 1).trim();
        if (!target || validTargets.has(target)) return u;
        return `${u.slice(0, hashIdx)}#${defaultProxyGroup}`;
      };

      cleanPolicy[k] = Array.isArray(v) ? v.map(sanitizeUpstream) : sanitizeUpstream(v);
    }
  }

  // Order matters in Mihomo nameserver-policy: topPriorityPolicy -> cleanPolicy -> BASE_NS_POLICY
  dns["nameserver-policy"] = Object.assign({}, topPriorityPolicy, cleanPolicy, BASE_NS_POLICY);

  // --------------------------------------------------------------------------
  // [5] Safe User Rules Sanitization & Deterministic Precedence Assembly
  // --------------------------------------------------------------------------
  const seenRules = new Set(PRECOMPILED_BASE_RULES_SET);
  const validSubRuleNames = isPlainObject(config["sub-rules"])
    ? new Set(Object.keys(config["sub-rules"]))
    : new Set();

  // Compile Top-Priority Sanction Overrides & Waze (Evaluated BEFORE domestic Stage 2)
  const sanctionOverrideRules = [];
  const quicOverrideRules = [];

  for (let i = 0; i < CLEAN_SANCTIONED_DOMAINS.length; i++) {
    const d = CLEAN_SANCTIONED_DOMAINS[i];
    if (ENABLE_QUIC_BLOCK) {
      const qRule = `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`;
      quicOverrideRules.push(qRule);
      seenRules.add(qRule);
    }
    const sRule = `DOMAIN-SUFFIX,${d},${defaultProxyGroup}`;
    sanctionOverrideRules.push(sRule);
    seenRules.add(sRule);
  }

  const wazeRules = [];
  for (let i = 0; i < wazeDomains.length; i++) {
    const wd = wazeDomains[i];
    if (ENABLE_QUIC_BLOCK) {
      const wQuic = `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${wd})),REJECT`;
      quicOverrideRules.push(wQuic);
      seenRules.add(wQuic);
    }
    const wRule = `DOMAIN-SUFFIX,${wd},${defaultProxyGroup}`;
    wazeRules.push(wRule);
    seenRules.add(wRule);
  }

  const { userRejectRules, userDirectRules, userOtherRules } = sanitizeUserRules(
    config.rules,
    validTargets,
    mergedRuleProviders,
    validRuleProviderNames,
    validSubRuleNames,
    defaultProxyGroup,
    seenRules
  );

  // Final Assembly:
  // Stage 1 (Private/Security/Ads) -> User Rejects -> QUIC Block (Overrides/Waze) -> Sanctions Override -> Waze -> Stage 2 (Iran Direct/Abroad) -> User Direct Rules -> QUIC Block -> User Other Rules -> Deterministic Match
  config.rules = [
    ...STATIC_RULES_STAGE1,
    ...userRejectRules,
    ...quicOverrideRules,
    ...sanctionOverrideRules,
    ...wazeRules,
    ...STATIC_RULES_STAGE2,
    ...userDirectRules,
    ...QUIC_BLOCK_RULES,
    ...userOtherRules,
    `MATCH,${defaultProxyGroup}`
  ];

  return config;
}
