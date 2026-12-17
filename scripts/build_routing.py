#!/usr/bin/env python3
"""Generate clean v2rayN routing rule presets and template.json."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "v2rayN"
RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN"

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


FOREIGN_AD_CORE_DOMAINS = [
    "domain:doubleclick.net",
    "domain:googlesyndication.com",
    "domain:googleadservices.com",
    "domain:adservice.google.com",
]


def build_whitelist(
    *,
    enable_ads: bool,
    custom_block: list[str],
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[dict]:
    rules: list[dict] = []

    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "remarks": "自定义拦截",
            "domain": custom_block,
        })

    rules.append({
        "outboundTag": "block",
        "enabled": True,
        "remarks": "阻断UDP443禁QUIC",
        "port": "443",
        "network": "udp",
    })

    rules.append({
        "outboundTag": "direct",
        "enabled": True,
        "remarks": "局域网域名直连",
        "domain": ["geosite:private"],
    })

    if custom_direct:
        rules.append({
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "自定义直连",
            "domain": custom_direct,
        })

    if custom_proxy:
        rules.append({
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "自定义代理",
            "domain": custom_proxy,
        })

    if enable_ads:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "remarks": "海外核心广告前置拦截（避免被geosite:cn误收录的Google广告漏拦）",
            "domain": FOREIGN_AD_CORE_DOMAINS,
        })
        rules.extend([
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "中国公共DNS域名直连",
                "domain": CN_DNS_DOMAINS,
            },
            {
                "outboundTag": "proxy",
                "enabled": True,
                "remarks": "Google中国跳转域名代理（避免被geosite:cn截胡）",
                "domain": ["domain:google.cn", "domain:g.cn"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "国内域名直连（优先于广告拦截，国内零误杀）",
                "domain": ["geosite:cn"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": ".cn后缀直连（优先于广告拦截，国内零误杀）",
                "domain": ["geosite:tld-cn"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "Apple国内节点直连（海外苹果服务走后续代理）",
                "domain": ["geosite:apple-cn"],
            },
            {
                "outboundTag": "block",
                "enabled": True,
                "remarks": "仅拦截国外广告（国内域名已在上方放行直连）",
                "domain": ["geosite:category-ads-all"],
            },
            {
                "outboundTag": "proxy",
                "enabled": True,
                "remarks": "Google全部代理",
                "domain": ["geosite:google"],
            },
        ])
    else:
        rules.extend([
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "中国公共DNS域名直连",
                "domain": CN_DNS_DOMAINS,
            },
            {
                "outboundTag": "proxy",
                "enabled": True,
                "remarks": "Google全部代理",
                "domain": ["geosite:google"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "国内域名直连",
                "domain": ["geosite:cn"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": ".cn后缀直连",
                "domain": ["geosite:tld-cn"],
            },
            {
                "outboundTag": "direct",
                "enabled": True,
                "remarks": "Apple国内节点直连（海外苹果服务走后续代理）",
                "domain": ["geosite:apple-cn"],
            },
        ])

    rules.extend([
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "境外域名代理",
            "domain": ["geosite:geolocation-!cn"],
        },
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
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "其余全部代理（国外及不确定流量兜底）",
            "port": "0-65535",
            "network": "tcp,udp",
        },
    ])
    return rules


def build_global(custom_block: list[str], custom_direct: list[str]) -> list[dict]:
    rules: list[dict] = []
    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "remarks": "自定义拦截",
            "domain": custom_block,
        })
    rules.extend([
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "广告拦截",
            "domain": ["geosite:category-ads-all"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网域名直连",
            "domain": ["geosite:private"],
        },
    ])
    if custom_direct:
        rules.append({
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "自定义直连",
            "domain": custom_direct,
        })
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "局域网IP直连",
            "ip": ["geoip:private"],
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
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "阻断UDP443禁QUIC",
            "port": "443",
            "network": "udp",
        },
    ]
    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "remarks": "自定义拦截",
            "domain": custom_block,
        })
    if custom_direct:
        rules.append({
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "自定义直连",
            "domain": custom_direct,
        })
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
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google中国跳转域名代理",
            "domain": ["domain:google.cn", "domain:g.cn"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "海外核心广告前置拦截",
            "domain": FOREIGN_AD_CORE_DOMAINS,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "国内域名直连（避免广告规则误杀国内网络）",
            "domain": ["geosite:cn", "geosite:tld-cn", "geosite:apple-cn"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "remarks": "仅拦截国外广告",
            "domain": ["geosite:category-ads-all"],
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "remarks": "Google代理",
            "domain": ["geosite:google"],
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
                "domainStrategy": "IPOnDemand",
                "finalOutboundTag": "proxy",
                "remarks": "智能分流（仅去国外广告）",
                "url": f"{RAW_BASE}/whitelist.json",
            },
            {
                "domainStrategy": "IPOnDemand",
                "finalOutboundTag": "proxy",
                "remarks": "智能分流（无去广告）",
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
        "version": "Auto-v2",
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

    write_json(
        OUT_DIR / "whitelist.json",
        build_whitelist(
            enable_ads=True,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(
        OUT_DIR / "whitelist-noad.json",
        build_whitelist(
            enable_ads=False,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(
        OUT_DIR / "global.json",
        build_global(custom_block=custom_block, custom_direct=custom_direct),
    )
    write_json(
        OUT_DIR / "blacklist.json",
        build_blacklist(
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(OUT_DIR / "template.json", build_template())
    print("Generated v2rayN routing presets successfully.")


if __name__ == "__main__":
    main()
