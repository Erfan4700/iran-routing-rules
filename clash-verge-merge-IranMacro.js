// ==============================================================================
// 0. USER CONTROL PANEL (MODULAR)
// ==============================================================================

// --- PROXY & V2RAYNG SUBSCRIPTION ENGINE ---
const OVERRIDE_SUBSCRIPTION_GROUPS = true; // [Recommended] Cleanly rebuild groups from nodes so v2rayng/converted subs never hijack routing via AUTO
const ENABLE_AUTO_GROUP = false;           // [Recommended: false] Keep default & switching strictly manual on nodes (set true to append AUTO at the end)
const ENABLE_REALITY_MLKEM768 = false;     // [Optional] Force support-x25519mlkem768 on REALITY nodes if omitted by links (Required by Xray v26.9.8+)
const DOWNLOAD_RULESETS_VIA_PROXY = false; // [Optional] Set true to route rule-provider GitHub downloads through defaultProxyGroup instead of DIRECT
const GITHUB_MIRROR_PREFIX = "";           // [Optional] Prefix for GitHub rule-provider URLs if direct GitHub is throttled (e.g. "https://ghfast.top/")

// --- CORE SYSTEM SWITCHES ---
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
const ENABLE_MODULAR_ASN = true;        // [Modular] Domestic ASN Rules (Requires ASN.mmdb / GeoLite2-ASN.mmdb)
const ENABLE_MODULAR_APPS = true;       // [Modular] Native Iranian Android/Windows Applications (via iran-all-apps.txt)

// Set true if an Iranian app breaks due to an Ad/Tracker rule blocking its internal SDK
const BYPASS_ADBLOCK_FOR_IRAN_APPS = false;

// Specific foreign-hosted Iranian domains that trigger 403 Sanction blocks and MUST use Proxy
const SANCTIONED_ABROAD_OVERRIDE = Object.freeze([
  // "sanctioned-service-sample.com",
]);

const SECURITY_INTERVAL = 48 * 3600;    // 48 Hours update interval for fast-changing threat feeds
const STANDARD_INTERVAL = 96 * 3600;    // 96 Hours update interval for general adblock rules

// ==============================================================================
// 1. DATASETS & STATIC ASSETS (PRE-LOADED IN ENGINE MEMORY)
// ==============================================================================

const IRAN_RULES_BASE_URL = "https://github.com/Erfan4700/iran-routing-rules/releases/download/latest/";
const HAGEZI_RAW_URL = "https://github.com/Erfan4700/HaGeZi_BlockLists_Compiled_format/releases/download/latest/";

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

const SELECTED_HAGEZI_NAME = HAGEZI_TIERS_MAP[HAGEZI_TIER.toLowerCase()] ?? "HageziProPlus";

// Strip foreign CN/RU rules inherited from generic templates (NO node-name regex filtering)
const JUNK_RULES_REGEX = /(?:GEOIP|GEOSITE|RULE-SET),[^,\n]*(?<![a-z0-9])(?:CN|CHINA|RU|RUSSIA)(?![a-z0-9])/i;
const PROXY_SELECT_KEYWORD_REGEX = /proxy|proxies|select|default|manual|nodes|نهایی|اینترنت|دستی|انتخاب|🚀/i;
const AUTO_NAME_REGEX = /auto|url-test|fastest|latency|خودکار|♻️|⚡/i;
const HEX_FINGERPRINT_REGEX = /^[a-f0-9:]{32,}$/i;

const BUILTIN_RULE_TARGETS = new Set(["DIRECT", "REJECT", "REJECT-DROP", "PASS"]);
const IP_RULE_TYPES = new Set(["GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6"]);

const UDP_CAPABLE_TYPES = new Set([
  "vless", "vmess", "trojan", "ss", "ssr",
  "hysteria", "hysteria2", "tuic", "anytls", "socks5", "wireguard"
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

const EMERGENCY_MANUAL_DOMAINS = Object.freeze([
  // "custom-portal.ir",
]);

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

const withMirror = (url) => {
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

function coerceBoolean(val) {
  if (typeof val === "boolean") return val;
  if (typeof val === "string") {
    const lower = val.trim().toLowerCase();
    if (lower === "true" || lower === "1") return true;
    if (lower === "false" || lower === "0") return false;
  }
  return val;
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

function normalizeProxyNode(rawProxy, nameCounts) {
  if (!rawProxy || typeof rawProxy !== "object") return null;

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
  const validPort = parseValidPort(p.port);
  const hasPortRange = (type === "hysteria" || type === "hysteria2") && typeof p.ports === "string" && p.ports.trim().length > 0;
  if (validPort !== null) {
    p.port = validPort;
  } else if (!hasPortRange) {
    return null;
  } else {
    delete p.port;
  }

  // Clean whitespace & deduplicate node name (NO regex-based node dropping)
  const rawName = typeof p.name === "string" ? p.name.trim() : "";
  const fallbackName = `${type.toUpperCase()} ${server}:${p.port ?? p.ports}`;
  p.name = makeUniqueName(rawName || fallbackName, nameCounts);

  // Trim string credentials, hostnames & transport parameters
  const trimKeys = [
    "uuid", "password", "servername", "sni", "host",
    "encryption", "flow", "cipher", "network", "packet-encoding"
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
      const wsOpts = (p["ws-opts"] && typeof p["ws-opts"] === "object") ? { ...p["ws-opts"] } : {};
      if (p["httpupgrade-opts"] && typeof p["httpupgrade-opts"] === "object") {
        Object.assign(wsOpts, p["httpupgrade-opts"]);
      }
      wsOpts["v2ray-http-upgrade"] = true;
      p["ws-opts"] = wsOpts;
      delete p["httpupgrade-opts"];
    } else {
      p.network = net;
    }
  }

  // Clean nested transport options (xhttp padding bug "0-0" & whitespace)
  if (p["xhttp-opts"] && typeof p["xhttp-opts"] === "object") {
    const xo = { ...p["xhttp-opts"] };
    if (typeof xo.path === "string") xo.path = xo.path.trim() || "/";
    if (typeof xo.host === "string") {
      xo.host = xo.host.trim();
      if (!xo.host) delete xo.host;
    }
    if (String(xo["x-padding-bytes"] ?? "").trim() === "0-0") {
      delete xo["x-padding-bytes"];
    }
    p["xhttp-opts"] = xo;
  }
  if (p["ws-opts"] && typeof p["ws-opts"] === "object") {
    const wo = { ...p["ws-opts"] };
    if (typeof wo.path === "string") wo.path = wo.path.trim() || "/";
    p["ws-opts"] = wo;
  }
  if (p["grpc-opts"] && typeof p["grpc-opts"] === "object") {
    const go = { ...p["grpc-opts"] };
    if (typeof go["grpc-service-name"] === "string") go["grpc-service-name"] = go["grpc-service-name"].trim();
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

  // Normalize REALITY options across VLESS / VMess / Trojan
  if (REALITY_CAPABLE_TYPES.has(type) && p["reality-opts"] && typeof p["reality-opts"] === "object") {
    const ro = { ...p["reality-opts"] };
    if (typeof ro["public-key"] === "string") ro["public-key"] = ro["public-key"].trim();
    if (ro["short-id"] !== undefined && ro["short-id"] !== null) {
      ro["short-id"] = String(ro["short-id"]).trim();
    }
    if (ro["spider-x"] !== undefined && typeof ro["spider-x"] === "string") {
      ro["spider-x"] = ro["spider-x"].trim();
      if (!ro["spider-x"]) delete ro["spider-x"];
    }
    // Move/coerce `support-x25519mlkem768` properly inside `reality-opts`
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
    // When !hasNodes && hasProviders, omit `proxies` so Mihomo defaults strictly to the 1st provider node (never DIRECT)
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
        // IRAN-ABROAD stays on DIRECT by default (while main PROXIES group defaults to node)
        proxies: ["DIRECT", "PROXIES"]
      });
    }

    return { groups, defaultProxyGroup: "PROXIES" };
  }

  // Preserve custom multi-group Clash profiles while guaranteeing manual node default on main groups
  const validNodeSet = new Set(validProxyNames);
  const groupNameSet = new Set(existingGroups.map(g => g?.name).filter(Boolean));
  const groups = [];
  const rejectedOrDirectGroupNames = new Set();

  for (let i = 0; i < existingGroups.length; i++) {
    const g = existingGroups[i];
    if (!g || !g.name) continue;
    const clone = { ...g };
    const usesProviders = (Array.isArray(clone.use) && clone.use.length > 0) || Boolean(clone["include-all"]) || Boolean(clone["include-all-proxies"]) || Boolean(clone["include-all-providers"]);

    if (Array.isArray(clone.proxies)) {
      const originalHadReject = clone.proxies.some(m => typeof m === "string" && (m === "REJECT" || m === "REJECT-DROP"));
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

      const lowerGroupName = clone.name.toLowerCase();
      const isDirectOrRejectGroup =
        lowerGroupName.includes("reject") ||
        lowerGroupName.includes("direct") ||
        lowerGroupName.includes("adblock") ||
        lowerGroupName.includes("block") ||
        originalHadReject;

      if (isDirectOrRejectGroup) {
        rejectedOrDirectGroupNames.add(clone.name);
      }

      const isDirectOrRejectOrAbroadGroup = isDirectOrRejectGroup || clone.name === "IRAN-ABROAD";

      if (clone.type === "select" && !isDirectOrRejectOrAbroadGroup && mapped.length > 0) {
        // Always place actual proxy/sub-groups first, then AUTO, then builtin DIRECT/REJECT last
        const regularMembers = [];
        const autoMembers = [];
        const builtinMembers = [];

        for (let j = 0; j < mapped.length; j++) {
          const m = mapped[j];
          if (BUILTIN_RULE_TARGETS.has(m)) builtinMembers.push(m);
          else if (AUTO_NAME_REGEX.test(m)) autoMembers.push(m);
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

function sanitizeUserRules(rawRules, validTargets, ruleProviders, defaultProxyGroup, seenRules) {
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

    // With geodata-mode disabled in override mode, drop subscription GEOSITE / GEOIP rules
    if (OVERRIDE_SUBSCRIPTION_GROUPS && (ruleType === "GEOSITE" || ruleType === "GEOIP")) {
      continue;
    }

    if (parts.length < 3) continue;

    // Drop RULE-SET rules referencing undefined rule-providers
    if (ruleType === "RULE-SET" && !Object.prototype.hasOwnProperty.call(ruleProviders, parts[1])) {
      continue;
    }

    // Remap stale or unknown subscription group targets to primary manual group (preserve SUB-RULE target name)
    if (ruleType !== "SUB-RULE" && !validTargets.has(parts[2])) {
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

if (ENABLE_IRAN_DIRECT) {
  BASE_SNIFFER_SKIP_DOMAINS.push("+.ir");
  BASE_FAKE_IP_FILTER.push("+.ir");
  BASE_NS_POLICY["+.ir"] = [...PURE_DOMESTIC_RESOLVERS];

  for (let i = 0; i < EMERGENCY_MANUAL_DOMAINS.length; i++) {
    const d = EMERGENCY_MANUAL_DOMAINS[i];
    BASE_SNIFFER_SKIP_DOMAINS.push(`+.${d}`);
    BASE_FAKE_IP_FILTER.push(`+.${d}`);
    BASE_NS_POLICY[`+.${d}`] = [...PURE_DOMESTIC_RESOLVERS];
  }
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

// 5. Iranian App Exceptions & Optional Pre-Adblock App Bypass
if (ENABLE_IRAN_DIRECT) {
  compileFeed(true, "iran-app-exceptions", "classical", "text", `${IRAN_RULES_BASE_URL}iran-app-exceptions.txt`, STANDARD_INTERVAL, "DIRECT", false);
  if (ENABLE_MODULAR_APPS && BYPASS_ADBLOCK_FOR_IRAN_APPS) {
    compileFeed(true, "iran-all-apps", "classical", "text", `${IRAN_RULES_BASE_URL}iran-all-apps.txt`, STANDARD_INTERVAL, "DIRECT", false);
    BASE_FAKE_IP_FILTER.push("rule-set:iran-all-apps");
    BASE_NS_POLICY["rule-set:iran-all-apps"] = [...PURE_DOMESTIC_RESOLVERS];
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

// 8 & 9. Iran Modular Direct & Abroad Routing (Disjoint / Zero-Overlap)
if (ENABLE_IRAN_DIRECT) {
  for (let i = 0; i < EMERGENCY_MANUAL_DOMAINS.length; i++) {
    STATIC_RULES_STAGE2.push(`DOMAIN-SUFFIX,${EMERGENCY_MANUAL_DOMAINS[i]},DIRECT`);
  }

  if (ENABLE_MODULAR_APPS && !BYPASS_ADBLOCK_FOR_IRAN_APPS) {
    BASE_RULE_PROVIDERS["iran-all-apps"] = makeProvider("iran-all-apps", "classical", "text", `${IRAN_RULES_BASE_URL}iran-all-apps.txt`, STANDARD_INTERVAL);
    STATIC_RULES_STAGE2.push("RULE-SET,iran-all-apps,DIRECT");
    BASE_FAKE_IP_FILTER.push("rule-set:iran-all-apps");
    BASE_NS_POLICY["rule-set:iran-all-apps"] = [...PURE_DOMESTIC_RESOLVERS];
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

  const providerNames = config["proxy-providers"] && typeof config["proxy-providers"] === "object"
    ? Object.keys(config["proxy-providers"])
    : [];

  // --------------------------------------------------------------------------
  // [2] Deterministic Proxy-Group Builder (Main on Node, IRAN-ABROAD on DIRECT)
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

  // Core System Kernel Settings (Never start in `direct` mode)
  if (!config.mode || String(config.mode).trim().toLowerCase() === "direct") {
    config.mode = "rule";
  }
  config["tcp-concurrent"] = true;
  config["unified-delay"] = true;
  config["find-process-mode"] = "strict";

  delete config["global-client-fingerprint"];

  if (OVERRIDE_SUBSCRIPTION_GROUPS) {
    config["geodata-mode"] = false;
    config["geo-auto-update"] = false;
  }

  config["keep-alive-idle"] = 60;
  config["keep-alive-interval"] = 15;

  (config.experimental ??= {})["quic-go-disable-ecn"] = true;

  const profile = (config.profile ??= {});
  profile["store-fake-ip"] = true;
  profile["store-selected"] = true;

  // --------------------------------------------------------------------------
  // [3] Zero-Allocation Sniffer Configuration (Pre-compiled Domain Bypass)
  // --------------------------------------------------------------------------
  config.sniffer = {
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": false,
    sniff: {
      TLS: { ports: [443, 8443, 2053, 2083, 2087, 2096] },
      HTTP: { ports: [80, 8080, 8880] }
    },
    "skip-dst-address": [
      "127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
      "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"
    ],
    "skip-domain": [...BASE_SNIFFER_SKIP_DOMAINS]
  };

  if (ENABLE_SAFE_SEARCH) {
    config.hosts = Object.assign({}, config.hosts ?? {}, FROZEN_HOSTS);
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
  const existingProviders = config["rule-providers"] && typeof config["rule-providers"] === "object"
    ? config["rule-providers"]
    : {};
  const mergedRuleProviders = Object.assign({}, existingProviders, resolvedBaseProviders);
  config["rule-providers"] = mergedRuleProviders;

  const dns = (config.dns ??= {});
  dns.enable = true;
  dns["enhanced-mode"] = "fake-ip";
  dns["fake-ip-range"] = "198.18.0.1/16";
  dns["fake-ip-filter-mode"] = "blacklist";
  dns["cache-algorithm"] = "arc";
  dns["respect-rules"] = false;
  dns["direct-nameserver-follow-policy"] = true;
  dns["use-system-hosts"] = true;
  dns["use-hosts"] = true;
  dns.ipv6 = false;
  dns["prefer-h3"] = false;

  delete dns["cache-size"];
  delete dns.fallback;
  delete dns["fallback-filter"];

  dns["default-nameserver"] = [...PURE_BOOTSTRAP_DNS_IPS];
  dns["proxy-server-nameserver"] = [...PURE_DOMESTIC_RESOLVERS];
  dns["direct-nameserver"] = [...PURE_DOMESTIC_RESOLVERS];
  dns["fake-ip-filter"] = [...BASE_FAKE_IP_FILTER];
  dns.nameserver = DOH_ENDPOINTS.map(url => `${url}#${defaultProxyGroup}`);

  const cleanPolicy = {};
  if (!OVERRIDE_SUBSCRIPTION_GROUPS && dns["nameserver-policy"] && typeof dns["nameserver-policy"] === "object") {
    for (const [k, v] of Object.entries(dns["nameserver-policy"])) {
      if (/(?:geosite|rule-set):[^,]*(?:cn|china|ru|russia)/i.test(k)) continue;
      if (config["geodata-mode"] === false && /(?:^|,)geosite:/i.test(k)) continue;

      const rsMatch = k.match(/(?:^|,)rule-set:([^,]+)/i);
      if (rsMatch && !Object.prototype.hasOwnProperty.call(mergedRuleProviders, rsMatch[1].trim())) continue;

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
  dns["nameserver-policy"] = Object.assign(cleanPolicy, BASE_NS_POLICY);

  // --------------------------------------------------------------------------
  // [5] Safe User Rules Sanitization & Deterministic Precedence Assembly
  // --------------------------------------------------------------------------
  const seenRules = new Set(PRECOMPILED_BASE_RULES_SET);

  // Compile Top-Priority Sanction Overrides & Waze (Evaluated BEFORE domestic Stage 2)
  const sanctionOverrideRules = [];
  const quicOverrideRules = [];

  for (let i = 0; i < SANCTIONED_ABROAD_OVERRIDE.length; i++) {
    const d = SANCTIONED_ABROAD_OVERRIDE[i];
    if (!d) continue;
    if (ENABLE_QUIC_BLOCK) {
      const qRule = `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`;
      quicOverrideRules.push(qRule);
      seenRules.add(qRule);
    }
    const sRule = `DOMAIN-SUFFIX,${d},${defaultProxyGroup}`;
    sanctionOverrideRules.push(sRule);
    seenRules.add(sRule);
  }

  const wazeDomains = ["waze.com", "waze.co"];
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
    defaultProxyGroup,
    seenRules
  );

  // Final Assembly:
  // Stage 1 (Private/Security/Ads) -> User Rejects -> QUIC Block (Overrides/Waze) -> Sanctions Override -> Waze -> Stage 2 (Modular Direct/Abroad) -> User Direct Rules -> QUIC Block -> User Other Rules -> Deterministic Match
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
