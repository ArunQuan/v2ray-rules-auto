#!/usr/bin/env python3
"""Generate ultra-low-latency v2rayN routing presets (Auto-v4).

Design goals:
  1. Ultra-low latency for web browsing & checkout/ordering:
     - Drops the bloated 2.07 MB geosite:category-ads-all (high false positives on analytics/checkout).
     - Marks all domain-based block rules with `ruleType: 1` (ERuleType.Routing) so v2rayN's
       sing-box TUN never emits DNS NXDOMAIN (eliminating Windows 11.2s multi-NIC DNS fallback stalls).
     - Preserves domestic HTTP/3 (UDP/443 QUIC) while blocking overseas UDP/443 for stable TCP.
  2. Strict domestic + foreign pure-ad blocking with zero ordering/payment/CDN false positives:
     - Compiles AWAvenue Only.Ads (pure ads only, no telemetry/analytics) + verified foreign ad networks,
       filtered through a strict e-commerce / payment / captcha / image-CDN allowlist.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "v2rayN"
RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN"

AWAVENUE_ONLY_ADS_URL = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/"
    "AWAvenue-Ads-Rule-Surge-RULE-SET-Only.Ads.list"
)

DOMAIN_TOKEN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

CN_DNS_DOMAINS = [
    "domain:alidns.com",
    "domain:doh.pub",
    "domain:dot.pub",
    "domain:360.cn",
    "domain:onedns.net",
]

CN_DNS_IPS = [
    "223.5.5.5",
    "223.6.6.6",
    "2400:3200::1",
    "2400:3200:baba::1",
    "119.29.29.29",
    "1.12.12.12",
    "120.53.53.53",
    "2402:4e00::",
    "2402:4e00:1::",
    "180.76.76.76",
    "2400:da00::6666",
    "114.114.114.114",
    "114.114.115.115",
    "114.114.114.119",
    "114.114.115.119",
    "114.114.114.110",
    "114.114.115.110",
    "180.184.1.1",
    "180.184.2.2",
    "101.226.4.6",
    "218.30.118.6",
    "123.125.81.6",
    "140.207.198.6",
    "1.2.4.8",
    "210.2.4.8",
    "52.80.66.66",
    "117.50.22.22",
    "2400:7fc0:849e:200::4",
    "2404:c2c0:85d8:901::4",
    "117.50.10.10",
    "52.80.52.52",
    "2400:7fc0:849e:200::8",
    "2404:c2c0:85d8:901::8",
    "117.50.60.30",
    "52.80.60.30",
]

FOREIGN_DNS_DOMAINS = [
    "domain:cloudflare-dns.com",
    "domain:one.one.one.one",
    "domain:dns.google",
    "domain:adguard-dns.com",
    "domain:opendns.com",
    "domain:umbrella.com",
    "domain:quad9.net",
]

FOREIGN_DNS_IPS = [
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    "94.140.14.14",
    "94.140.15.15",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
]

# 100% pure ad-serving networks (NO analytics, NO tag managers, NO checkout/affiliate/captcha/CDN).
STRICT_FOREIGN_AD_SUFFIXES = (
    "doubleclick.net",
    "doubleclick-cn.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "2mdn.net",
    "2mdn-cn.net",
    "admob.com",
    "admob-cn.com",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "pubmatic.com",
    "openx.net",
    "rubiconproject.com",
    "casalemedia.com",
    "media.net",
    "unityads.unity3d.com",
    "applovin.com",
    "applvn.com",
    "vungle.com",
    "supersonicads.com",
    "ironsrc.com",
    "chartboost.com",
    "mopub.com",
    "smartadserver.com",
    "indexww.com",
    "bidswitch.net",
    "advertising.com",
    "adcolony.com",
    "inmobi.com",
    "moatads.com",
    "doubleverify.com",
    "adsafeprotected.com",
    "revcontent.com",
    "mgid.com",
    "popads.net",
    "propellerads.com",
    "exoclick.com",
)

# Guaranteed domestic pure-ad fallback domains (active even if upstream fetch fails)
STRICT_CN_AD_FALLBACK_EXACT = (
    "ad.12306.cn",
    "ad.qq.com",
    "adsfile.qq.com",
    "c2.gdt.qq.com",
    "pgdt.gtimg.cn",
    "ad4.sina.com.cn",
    "adbox.sina.com.cn",
    "ad.api.3g.youku.com",
    "ad.bn.netease.com",
    "ads-img-al.xhscdn.com",
    "ads-img-qc.xhscdn.com",
    "t-dsp.pinduoduo.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "eclick.baidu.com",
    "mobads.baidu.com",
)

# Hard allowlist: NEVER block e-commerce, checkout, payment, captcha, auth, image CDNs, or site analytics.
ADBLOCK_PROTECTED_EXACT = {
    "img2.360buyimg.com",
    "mapi.m.jd.com",
    "kepler.jd.com",
    "hybrid.miniapp.taobao.com",
    "wcp.taobao.com",
    "baichuan-sdk.taobao.com",
    "baichuan-sdk.alicdn.com",
    "gvideo.qpic.cn",
    "adjust.cn",
    "static.cloudflareinsights.com",
    "collector.github.com",
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "google-analytics.com",
    "app-measurement.com",
}

ADBLOCK_PROTECTED_SUBSTRINGS = (
    "360buyimg",
    "miniapp.taobao",
    "baichuan-sdk",
    "wxamedia.com",
    "alipay",
    "stripe",
    "paypal",
    "shopify",
    "checkout",
    "cloudflare",
    "turnstile",
    "recaptcha",
    "hcaptcha",
    "arkoselabs",
    "funcaptcha",
    "github.com",
    "githubusercontent",
    "githubassets",
    "googletagmanager",
    "google-analytics",
    "douyinpic",
    "byteimg",
    "kwimgs",
    "hdslb",
    "bilivideo",
)

APPLE_OVERSEAS_DOMAINS = [
    "geosite:apple-tvplus",
    "geosite:apple-intelligence",
    "geosite:icloudprivaterelay",
    "domain:guzzoni.apple.com",
    "domain:smoot.apple.com",
    "domain:gspe1-ssl.ls.apple.com",
    "domain:apple-relay.apple.com",
    "domain:apple-relay.cloudflare.com",
    "domain:apple-relay.fastly-edge.com",
    "domain:cp4.cloudflare.com",
    "domain:apple.news",
    "domain:news-assets.apple.com",
    "domain:news-client.apple.com",
    "domain:news-client-search.apple.com",
    "domain:news-edge.apple.com",
    "domain:news-events.apple.com",
    "full:podcasts.apple.com",
    "full:bookkeeper.itunes.apple.com",
    "full:play.itunes.apple.com",
]

# Split strictly into region-qualified geosites (*@cn) vs non-region items.
# Why: v2rayN 7.25.6 SingboxDnsService.cs splits a single direct rule when DirectExpectedIPs=geoip:cn
# is enabled AND calls BuildMultiRules twice with the SAME item.Id, causing sing-box to crash with
# "FATAL: duplicate evaluate tag". Keeping them in separate rules guarantees 100% unique tags.
CN_REGION_CDN_GEOSITES = [
    "geosite:category-games@cn",
    "geosite:steam@cn",
    "geosite:category-game-platforms-download@cn",
    "geosite:microsoft@cn",
]

CN_NON_REGION_DIRECT_DOMAINS = [
    "geosite:category-public-tracker",
    "domain:msftconnecttest.com",
    "domain:msftncsi.com",
    "domain:windowsupdate.com",
    "domain:dl.delivery.mp.microsoft.com",
    "domain:officecdn.microsoft.com",
]


def _is_cn_region_geosite(entry: str) -> bool:
    if not entry.startswith("geosite:"):
        return False
    g = entry[len("geosite:"):].lower()
    return g == "cn" or g.endswith("-cn") or g.endswith("@cn")


def _append_safe_direct_rules(rules: list[dict], domains: list[str], remarks: str) -> None:
    """Append direct domain rules without ever mixing cn-region geosites and non-region entries."""
    cn_region = [d for d in domains if _is_cn_region_geosite(d)]
    non_region = [d for d in domains if not _is_cn_region_geosite(d)]
    if cn_region:
        rules.append({
            "outboundTag": "direct",
            "enabled": True,
            "remarks": remarks,
            "domain": cn_region,
        })
    if non_region:
        rules.append({
            "outboundTag": "direct",
            "enabled": True,
            "remarks": f"{remarks}(非区域项)" if cn_region else remarks,
            "domain": non_region,
        })


def load_custom(path: Path) -> list[str]:
    if not path.is_file():
        return []
    items: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line in seen:
            continue
        seen.add(line)
        items.append(line)
    return items


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (v2ray-rules-auto/4.0)"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            if "<html" in data[:300].lower() or "<!doctype html" in data[:300].lower():
                raise RuntimeError(f"Unexpected HTML response from {url}")
            return data
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def is_protected_from_adblock(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d in ADBLOCK_PROTECTED_EXACT:
        return True
    if any(sub in d for sub in ADBLOCK_PROTECTED_SUBSTRINGS):
        return True
    return False


def is_covered_by_suffix(domain: str, suffixes: set[str]) -> bool:
    if domain in suffixes:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in suffixes:
            return True
    return False


def collapse_suffixes(domains: set[str]) -> list[str]:
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if not any(".".join(parts[i:]) in kept for i in range(1, len(parts) - 1)):
            kept.add(d)
    return sorted(kept)


def compile_strict_adblock_domains(
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[str]:
    """Compile surgical domestic + foreign pure-ad domains (AWAvenue Only.Ads + core foreign ad networks)."""
    override_domains: set[str] = set()
    for item in (*custom_direct, *custom_proxy):
        val = item.split(":", 1)[1] if ":" in item else item
        override_domains.add(val.lower().strip("."))

    suffix_set: set[str] = set(STRICT_FOREIGN_AD_SUFFIXES)
    exact_set: set[str] = set(STRICT_CN_AD_FALLBACK_EXACT)

    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_URL)
        for raw in txt.replace("\r\n", "\n").splitlines():
            s = raw.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            parts = [p.strip() for p in s.split(",")]
            if len(parts) < 2:
                continue
            rtype = parts[0].upper()
            val = parts[1].lower().strip(".")
            if not DOMAIN_TOKEN_RE.match(val):
                continue
            if rtype == "DOMAIN":
                exact_set.add(val)
            elif rtype == "DOMAIN-SUFFIX":
                suffix_set.add(val)
    except Exception as exc:
        print(f"[WARN] Could not fetch AWAvenue Only.Ads ({exc}); using built-in fallback core.")

    clean_suffix = {
        d for d in suffix_set
        if d not in override_domains and not is_protected_from_adblock(d)
    }
    collapsed_suffix = collapse_suffixes(clean_suffix)
    collapsed_suffix_set = set(collapsed_suffix)

    clean_exact = sorted(
        d for d in exact_set
        if d not in override_domains
        and not is_protected_from_adblock(d)
        and not is_covered_by_suffix(d, collapsed_suffix_set)
    )

    compiled = (
        [f"domain:{d}" for d in collapsed_suffix]
        + [f"full:{d}" for d in clean_exact]
    )
    print(f"[OK] Compiled strict pure-ad rules: {len(compiled)} ({len(collapsed_suffix)} suffix + {len(clean_exact)} exact)")
    return compiled


def build_whitelist(
    *,
    strict_ads: list[str] | None,
    custom_block: list[str],
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[dict]:
    rules: list[dict] = []

    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "自定义拦截(仅路由层TCP RST秒拒，零Windows DNS 11s转圈)",
            "domain": custom_block,
        })

    if custom_direct:
        _append_safe_direct_rules(rules, custom_direct, "自定义直连")

    if custom_proxy:
        rules.append({
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "自定义代理",
            "domain": custom_proxy,
        })

    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "BitTorrent直连（避免BT/PT流量消耗VPS与DMCA风险）",
            "protocol": ["bittorrent"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网域名直连",
            "domain": ["geosite:private"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "中国公共DNS域名直连",
            "domain": CN_DNS_DOMAINS,
        },
    ])

    # Surgical domestic + foreign pure-ad blocking:
    # - Placed ahead of CN/overseas rules so BOTH domestic & foreign verified pure ads are blocked.
    # - Strictly filtered against e-commerce/payment/captcha/CDN/analytics allowlist (zero order disruption).
    # - `ruleType: 1` (ERuleType.Routing) prevents sing-box TUN DNS NXDOMAIN -> zero 11.2s Windows stall.
    if strict_ads:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": f"国内外精准纯广告拦截({len(strict_ads)}条；零电商/图片/支付误杀，仅路由TCP RST秒拒)",
            "domain": strict_ads,
        })

    rules.extend([
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Apple海外专属服务代理（Apple TV+/Intelligence/News/外区播客）",
            "domain": APPLE_OVERSEAS_DOMAINS,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google中国跳转域名代理（避免被geosite:cn截胡）",
            "domain": ["domain:google.cn", "domain:g.cn"],
        },
    ])

    if not strict_ads:
        rules.append({
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google全部代理(TCP；避免geosite:cn误收的Google子域走直连，UDP443落底部阻断)",
            "domain": ["geosite:google"],
            "network": "tcp",
        })

    # 国内全生态与大流量CDN直连：完整保留国内HTTP/3 QUIC加速
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "国内域名直连（保留国内QUIC极限低延迟）",
            "domain": ["geosite:cn"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": ".cn后缀直连（保留国内QUIC极限低延迟）",
            "domain": ["geosite:tld-cn"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "国内游戏下载/微软国内CDN直连（纯@cn组，防v2rayN sing-box标签冲突）",
            "domain": CN_REGION_CDN_GEOSITES,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "微软更新/联网检测/BT Tracker直连（非区域独立组）",
            "domain": CN_NON_REGION_DIRECT_DOMAINS,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "Apple国内节点直连（App Store下载/更新/国区iCloud满速）",
            "domain": ["geosite:apple-cn"],
        },
    ])

    # Known overseas domains on TCP go immediately to proxy (0 pre-routing resolve wait under IPIfNonMatch);
    # overseas UDP/443 falls through to the domainless UDP/443 block rule below.
    rules.extend([
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google与海外AI服务代理(TCP；UDP443落入底部阻断防QUIC断流)",
            "domain": ["geosite:google", "geosite:category-ai-!cn"],
            "network": "tcp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "境外域名代理(TCP；UDP443落入底部阻断防QUIC断流)",
            "domain": ["geosite:geolocation-!cn"],
            "network": "tcp",
        },
        # --- IP规则区（全部位于domain规则之后；IPIfNonMatch 仅对未收录域名才触发 resolve + geoip:cn）---
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网IP直连",
            "ip": ["geoip:private"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "中国公共DNS IP直连",
            "ip": CN_DNS_IPS,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "未知域名按IP二次分流：国内IP直连",
            "ip": ["geoip:cn"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "阻断海外流量QUIC(UDP443)强制稳定TCP（不带domain，兼容v2rayN TUN）",
            "port": "443",
            "network": "udp",
        },
        # No explicit 0-65535 catch-all rule here: template.json sets finalOutboundTag="proxy" so
        # IPIfNonMatch resolves unknown domains against geoip:cn before falling back to proxy.
    ])
    return rules


def build_global(
    *,
    strict_ads: list[str],
    custom_block: list[str],
    custom_direct: list[str],
) -> list[dict]:
    rules: list[dict] = []
    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "自定义拦截(仅路由层拦截)",
            "domain": custom_block,
        })
    if custom_direct:
        _append_safe_direct_rules(rules, custom_direct, "自定义直连")
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网域名直连",
            "domain": ["geosite:private"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": f"国内外精准纯广告拦截({len(strict_ads)}条；仅路由TCP RST秒拒)",
            "domain": strict_ads,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网IP直连",
            "ip": ["geoip:private"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "阻断代理流量QUIC(UDP443)强制稳定TCP",
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "其余全部代理",
            "port": "0-65535",
            "network": "tcp,udp",
        },
    ])
    return rules


def build_blacklist(
    *,
    strict_ads: list[str],
    custom_block: list[str],
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[dict]:
    rules: list[dict] = [
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "BitTorrent直连",
            "protocol": ["bittorrent"],
        },
    ]
    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "自定义拦截(仅路由层拦截)",
            "domain": custom_block,
        })
    if custom_direct:
        _append_safe_direct_rules(rules, custom_direct, "自定义直连")
    if custom_proxy:
        rules.append({
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "自定义代理",
            "domain": custom_proxy,
        })
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网域名直连",
            "domain": ["geosite:private"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": f"国内外精准纯广告拦截({len(strict_ads)}条；仅路由TCP RST秒拒)",
            "domain": strict_ads,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Apple海外专属服务代理",
            "domain": APPLE_OVERSEAS_DOMAINS,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google中国跳转域名代理",
            "domain": ["domain:google.cn", "domain:g.cn"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "国内域名与区域CDN直连（保留国内QUIC）",
            "domain": [
                "geosite:cn",
                "geosite:tld-cn",
                "geosite:apple-cn",
                *CN_REGION_CDN_GEOSITES,
            ],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "微软更新/联网检测/BT Tracker直连（非区域独立组）",
            "domain": CN_NON_REGION_DIRECT_DOMAINS,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google与海外AI服务代理",
            "domain": ["geosite:google", "geosite:category-ai-!cn"],
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "境外公共DNS域名代理",
            "domain": FOREIGN_DNS_DOMAINS,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "被墙域名代理",
            "domain": ["geosite:gfw", "geosite:greatfire"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网IP直连",
            "ip": ["geoip:private"],
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "境外公共DNS IP代理",
            "ip": FOREIGN_DNS_IPS,
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "常见海外服务IP代理",
            "ip": [
                "geoip:facebook",
                "geoip:fastly",
                "geoip:google",
                "geoip:netflix",
                "geoip:telegram",
                "geoip:twitter",
            ],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "其余全部直连",
            "port": "0-65535",
            "network": "tcp,udp",
        },
    ])
    return rules


def build_template() -> dict:
    return {
        "routingItems": [
            {
                "domainStrategy": "IPIfNonMatch",
                "finalOutboundTag": "proxy",
                "remarks": "智能分流（国内外精准去广告·极速）",
                "url": f"{RAW_BASE}/whitelist.json",
            },
            {
                "domainStrategy": "IPIfNonMatch",
                "finalOutboundTag": "proxy",
                "remarks": "智能分流（无去广告·极限低延迟）",
                "url": f"{RAW_BASE}/whitelist-noad.json",
            },
            {
                "domainStrategy": "AsIs",
                "finalOutboundTag": "proxy",
                "remarks": "全局代理",
                "url": f"{RAW_BASE}/global.json",
            },
            {
                "domainStrategy": "AsIs",
                "finalOutboundTag": "direct",
                "remarks": "仅代理被墙",
                "url": f"{RAW_BASE}/blacklist.json",
            },
        ],
        "version": "Auto-v4.1",
    }


def write_json(path: Path, data: object) -> None:
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    custom_direct = load_custom(ROOT / "custom-direct.txt")
    custom_proxy = load_custom(ROOT / "custom-proxy.txt")
    custom_block = load_custom(ROOT / "custom-block.txt")
    strict_ads = compile_strict_adblock_domains(custom_direct, custom_proxy)

    write_json(
        OUT_DIR / "whitelist.json",
        build_whitelist(
            strict_ads=strict_ads,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(
        OUT_DIR / "whitelist-noad.json",
        build_whitelist(
            strict_ads=None,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(
        OUT_DIR / "global.json",
        build_global(
            strict_ads=strict_ads,
            custom_block=custom_block,
            custom_direct=custom_direct,
        ),
    )
    write_json(
        OUT_DIR / "blacklist.json",
        build_blacklist(
            strict_ads=strict_ads,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(OUT_DIR / "template.json", build_template())
    print("Generated Auto-v4.1 v2rayN routing presets successfully.")


if __name__ == "__main__":
    main()
