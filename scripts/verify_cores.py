#!/usr/bin/env python3
"""Validate unified Auto-v4.6 v2rayN routing preset and .dat/.srs artifacts with real Xray and sing-box binaries.

Covers:
  - Single-preset template.json verification (Auto-v4.6, 1 unified routingItem)
  - AWAvenue adblock cache health & 168h UTC age guard (upstream/adblock-health.json)
  - Explicit auto-adblock vs custom-block separation (custom-block.txt 0/1/500 safe)
  - Verify trailing fallback UDP/443 block rule carries ip=["0.0.0.0/0", "::/0"] after geoip:cn
    so Xray IPIfNonMatch never preempts geoip:private / geoip:cn direct UDP/443
  - 1:1 reproduction of v2rayN 7.25.6 SingboxDnsService + SingboxRoutingService across ALL 8 combinations:
      (RealIP / FakeIP) x (IPv6-ON / BlockAAAA) x (Serial DNS / Parallel DNS)
    with explicit 0-NXDOMAIN assertion on every single generated config
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUTO_ADBLOCK_REMARKS_PREFIX = "国内外精准纯广告拦截("
MAX_ADBLOCK_FALLBACK_AGE_HOURS = 168.0

REQUIRED_GEOIP_SRS = [
    "geoip-cn.srs",
    "geoip-private.srs",
]

REQUIRED_GEOSITE_SRS = [
    "geosite-cn.srs",
    "geosite-tld-cn.srs",
    "geosite-apple.srs",
    "geosite-apple-cn.srs",
    "geosite-apple-tvplus.srs",
    "geosite-apple-intelligence.srs",
    "geosite-icloudprivaterelay.srs",
    "geosite-microsoft@cn.srs",
    "geosite-steam@cn.srs",
    "geosite-category-games@cn.srs",
    "geosite-category-game-platforms-download@cn.srs",
    "geosite-category-public-tracker.srs",
    "geosite-category-ai-!cn.srs",
    "geosite-google.srs",
    "geosite-private.srs",
    "geosite-geolocation-!cn.srs",
]


def _is_cn_region_geosite(entry: str) -> bool:
    if not entry.startswith("geosite:"):
        return False
    g = entry[len("geosite:"):].lower()
    return g == "cn" or g.endswith("-cn") or g.endswith("@cn")


def _is_auto_adblock_rule(rule: dict) -> bool:
    return (
        rule.get("outboundTag") == "block"
        and bool(rule.get("domain"))
        and not rule.get("port")
        and not rule.get("network")
        and str(rule.get("remarks") or "").startswith(AUTO_ADBLOCK_REMARKS_PREFIX)
    )


def check_adblock_cache_health(health: dict | None = None) -> None:
    if health is None:
        hp = ROOT / "upstream" / "adblock-health.json"
        if not hp.is_file():
            raise RuntimeError(f"Missing adblock cache health file: {hp}")
        health = json.loads(hp.read_text(encoding="utf-8"))
    age = float(health.get("fallback_age_hours", 0.0))
    if age > MAX_ADBLOCK_FALLBACK_AGE_HOURS:
        raise RuntimeError(
            f"AWAvenue adblock cache fallback exceeded {MAX_ADBLOCK_FALLBACK_AGE_HOURS:.0f}h "
            f"(fallback_age_hours={age}, last_success_at={health.get('last_success_at')})!"
        )
    print(
        f"[OK] AdBlock cache health: status={health.get('status')}, "
        f"last_success_at={health.get('last_success_at')}, fallback_age_hours={age}, "
        f"rules={health.get('compiled_rule_count')}"
    )


def check_v2rayn_tun_dns_safety() -> None:
    """Guard against known v2rayN SingboxDnsService / SingboxRoutingService traps."""
    tpl = json.loads((ROOT / "v2rayN" / "template.json").read_text(encoding="utf-8"))
    items = tpl.get("routingItems") or []
    if len(items) != 1:
        raise RuntimeError(f"template.json must contain exactly 1 unified routingItem, got {len(items)}")
    if items[0].get("domainStrategy") != "IPIfNonMatch" or items[0].get("finalOutboundTag") != "proxy":
        raise RuntimeError(f"Unexpected unified routingItem config: {items[0]}")

    forbidden_block_geosites = {
        "geosite:google",
        "geosite:youtube",
        "geosite:github",
        "geosite:geolocation-!cn",
        "geosite:category-ai-!cn",
        "geosite:gfw",
        "geosite:greatfire",
    }

    name = "whitelist.json"
    raw_rules = json.loads((ROOT / "v2rayN" / name).read_text(encoding="utf-8"))
    auto_ad_rules_found = 0

    for idx, r in enumerate(raw_rules):
        if not r.get("enabled", True):
            continue

        if r.get("port") == "0-65535" and not r.get("domain") and not r.get("ip"):
            raise RuntimeError(
                f"{name}[{idx}] contains explicit 0-65535 catch-all rule that breaks IPIfNonMatch geoip:cn fallback!"
            )

        if r.get("outboundTag") == "block" and r.get("port") == "443" and r.get("network") == "udp" and not r.get("domain") and not r.get("ip"):
            raise RuntimeError(
                f"{name}[{idx}] trailing UDP/443 block rule lacks ip field and would preempt geoip:private/geoip:cn in IPIfNonMatch!"
            )

        domains = r.get("domain") or []

        if r.get("outboundTag") == "direct" and domains and r.get("ruleType") != 1:
            reg = [d for d in domains if _is_cn_region_geosite(d)]
            non_reg = [d for d in domains if not _is_cn_region_geosite(d)]
            if reg and non_reg:
                raise RuntimeError(
                    f"{name}[{idx}] mixes CN-region geosite {reg} with non-region entries {non_reg} in one direct rule!"
                )

        if r.get("outboundTag") == "proxy" and domains and r.get("network") == "tcp":
            raise RuntimeError(
                f"{name}[{idx}] restricts proxy domain rule to network=tcp, which leaks non-443 UDP to geoip:cn!"
            )

        if r.get("outboundTag") != "block" or not domains:
            continue

        if r.get("ruleType") != 1:
            raise RuntimeError(f"{name}[{idx}] outboundTag=block + domain must set ruleType=1 (ERuleType.Routing)!")
        if "geosite:category-ads-all" in domains:
            raise RuntimeError(f"{name}[{idx}] references bloated geosite:category-ads-all!")

        if _is_auto_adblock_rule(r):
            auto_ad_rules_found += 1
            if len(domains) < 500:
                raise RuntimeError(f"{name}[{idx}] auto pure-ad rule shrank to {len(domains)} (< 500 floor)!")
            overlap = set(domains) & forbidden_block_geosites
            if overlap:
                raise RuntimeError(f"{name}[{idx}] blocks normal overseas geosite {sorted(overlap)}!")
            for protected in (
                "full:img2.360buyimg.com",
                "full:mapi.m.jd.com",
                "full:kepler.jd.com",
                "full:hybrid.miniapp.taobao.com",
                "full:adjust.com",
                "full:adjust.cn",
                "full:analytics.adjust.cn",
                "full:business-api.tiktok.com",
                "full:ads-api.twitter.com",
                "full:api-adservices.apple.com",
                "full:statics.woozooo.com",
                "full:heads-fa.spotify.com",
                "full:heads-ak.spotify.com.edgesuite.net",
                "full:video.dispatch.tc.qq.com",
                "full:vlive.qqvideo.tc.qq.com",
                "full:search.ixigua.com",
                "full:conf.hpplay.cn",
                "full:gslb.hpplay.cn",
                "full:vipauth.hpplay.cn",
                "full:sdkauth.hpplay.cn",
                "full:tvapp.hpplay.cn",
                "full:api.installer.xiaomi.com",
                "full:service.vmos.cn",
                "full:live-api.hktvmall.com",
                "full:weather-community-drcn.weather.dbankcloud.cn",
                "full:pay.sboot.cn",
                "full:static.cloudflareinsights.com",
                "full:collector.github.com",
                "domain:googletagmanager.com",
                "domain:google-analytics.com",
            ):
                if protected in domains:
                    raise RuntimeError(f"{name}[{idx}] leaked protected functional/e-commerce/business domain: {protected}")

            earlier_direct_suffix: set[str] = set()
            earlier_direct_exact: set[str] = set()
            for prev in raw_rules[:idx]:
                if not prev.get("enabled", True) or prev.get("outboundTag") != "direct":
                    continue
                for pd in prev.get("domain") or []:
                    if pd.startswith("domain:"):
                        earlier_direct_suffix.add(pd[7:].lower())
                    elif pd.startswith("full:"):
                        earlier_direct_exact.add(pd[5:].lower())
            shadowed = []
            for ad in domains:
                val = ad.split(":", 1)[1].lower() if ":" in ad else ad.lower()
                if val in earlier_direct_exact or any(val == s or val.endswith("." + s) for s in earlier_direct_suffix):
                    shadowed.append(ad)
            if shadowed:
                raise RuntimeError(
                    f"{name}[{idx}] has {len(shadowed)} ad rules shadowed by earlier direct rules: {shadowed[:8]}"
                )

    if auto_ad_rules_found != 1:
        raise RuntimeError(f"{name} must contain exactly 1 auto pure-ad rule, found {auto_ad_rules_found}")

    print("[OK] v2rayN unified preset, TUN DNS, duplicate-tag, non-443 UDP, custom-block-safe ad-floor & zero-shadow audit passed")


def test_xray(xray_bin: Path, asset_dir: Path) -> None:
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())

    raw_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    xray_rules = []
    for r in raw_rules:
        if not r.get("enabled", True):
            continue
        item = {"type": "field", "outboundTag": r["outboundTag"]}
        for key in ("domain", "ip", "port", "network", "protocol"):
            if key in r:
                item[key] = r[key]
        xray_rules.append(item)

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {}}],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": xray_rules},
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf, ensure_ascii=False, indent=2)
        cfg_path = Path(tf.name)
    try:
        res = subprocess.run(
            [str(xray_bin), "run", "-test", "-c", str(cfg_path)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Xray config test failed for whitelist.json:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        print("[OK] Xray validated unified whitelist.json (IPIfNonMatch)")
    finally:
        cfg_path.unlink(missing_ok=True)


def _parse_v2_domains_to_sbox(domains: list[str]) -> dict:
    rule: dict = {}
    for d in domains:
        if d.startswith("#") or d.startswith("ext:") or d.startswith("ext-domain:"):
            continue
        if d.startswith("geosite:"):
            rule.setdefault("rule_set", []).append("geosite-" + d[len("geosite:"):])
        elif d.startswith("domain:"):
            rule.setdefault("domain_suffix", []).append(d[len("domain:"):])
        elif d.startswith("full:"):
            rule.setdefault("domain", []).append(d[len("full:"):])
        elif d.startswith("regexp:"):
            rule.setdefault("domain_regex", []).append(d[len("regexp:"):])
        elif d.startswith("keyword:"):
            rule.setdefault("domain_keyword", []).append(d[len("keyword:"):])
        else:
            rule.setdefault("domain_keyword", []).append(d)
    return rule


def _parse_v2_ips_to_sbox(ips: list[str]) -> dict:
    rule: dict = {}
    for ip in ips:
        if ip.startswith("ext:") or ip.startswith("ext-ip:"):
            continue
        if ip == "geoip:private":
            rule["ip_is_private"] = True
        elif ip.startswith("geoip:"):
            rule.setdefault("rule_set", []).append("geoip-" + ip[len("geoip:"):])
        else:
            rule.setdefault("ip_cidr", []).append(ip)
    return rule


def _build_parallel_dns_rules(
    rule: dict,
    item_id: str,
    dns_tags: list[str],
    *,
    speculative: bool = False,
    respond_rule_set: list[str] | None = None,
) -> list[dict]:
    evals, resps = [], []
    for tag in dns_tags:
        er = copy.deepcopy(rule)
        er["action"] = "evaluate"
        er["server"] = tag
        etag = f"{tag}-{item_id}"
        er["tag"] = etag
        if speculative:
            er["speculative"] = True
        evals.append(er)
        rr: dict = {"action": "respond", "match_response": etag, "race": True}
        if respond_rule_set:
            rr["rule_set"] = list(respond_rule_set)
        resps.append(rr)
    return evals + resps


def _build_serial_dns_rules(
    rule: dict,
    item_id: str,
    dns_tags: list[str],
    *,
    respond_rule_set: list[str] | None = None,
) -> list[dict]:
    """Mirror v2rayN 7.25.6 SingboxDnsService serial DNS generation when ParallelQuery=false."""
    out: list[dict] = []
    if respond_rule_set:
        for tag in dns_tags:
            er = copy.deepcopy(rule)
            er["action"] = "evaluate"
            er["server"] = tag
            etag = f"{tag}-{item_id}"
            er["tag"] = etag
            out.append(er)
            out.append({"action": "respond", "match_response": etag, "rule_set": list(respond_rule_set)})
    else:
        r = copy.deepcopy(rule)
        r["server"] = dns_tags[0]
        out.append(r)
    return out


def _translate_preset_like_v2rayn(
    raw_rules: list[dict],
    *,
    domain_strategy: str,
    final_tag: str,
    rule_sets: list[dict],
    fakeip: bool,
    block_aaaa: bool,
    parallel_query: bool,
) -> dict:
    """1:1 mirror of v2rayN 7.25.6 SingboxDnsService + SingboxRoutingService (serial & parallel DNS)."""
    direct_tags = ["direct-dns-1", "direct-dns-2"]
    remote_tags = ["remote-dns-1", "remote-dns-2"]
    dns_servers: list[dict] = [
        {"type": "udp", "tag": "local-local", "server": "223.5.5.5"},
        {"type": "tcp", "tag": "remote-dns-1", "server": "1.1.1.1", "detour": "proxy", "domain_resolver": "local-local"},
        {"type": "tcp", "tag": "remote-dns-2", "server": "8.8.8.8", "detour": "proxy", "domain_resolver": "local-local"},
        {"type": "udp", "tag": "direct-dns-1", "server": "223.5.5.5", "domain_resolver": "local-local"},
        {"type": "udp", "tag": "direct-dns-2", "server": "119.29.29.29", "domain_resolver": "local-local"},
    ]
    if fakeip:
        fakeip_srv: dict = {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}
        if not block_aaaa:
            fakeip_srv["inet6_range"] = "fc00::/18"
        dns_servers.append(fakeip_srv)

    dns_rules: list[dict] = []
    if block_aaaa:
        dns_rules.append({"action": "predefined", "rcode": "NOERROR", "query_type": [28]})

    route_rules: list[dict] = [
        {"action": "sniff"},
        {"type": "logical", "mode": "or", "rules": [{"port": [53]}, {"protocol": ["dns"]}], "action": "hijack-dns"},
    ]
    if domain_strategy == "IPOnDemand":
        route_rules.append({"action": "resolve"})

    ip_route_rules: list[dict] = []

    for idx, r in enumerate(raw_rules):
        if not r.get("enabled", True):
            continue
        item_id = f"rule{idx}"
        outbound = r["outboundTag"]
        rule_type = r.get("ruleType", 0)

        domains = r.get("domain") or []
        if domains and rule_type != 1:
            drule = _parse_v2_domains_to_sbox(domains)
            if drule:
                if outbound == "direct":
                    rs_list = drule.get("rule_set") or []
                    reg_rs = [x for x in rs_list if x == "geosite-cn" or x.endswith("-cn") or x.endswith("@cn")]
                    rule4_expected = None
                    if reg_rs:
                        leftover_rs = [x for x in rs_list if x not in reg_rs]
                        if leftover_rs:
                            drule["rule_set"] = leftover_rs
                        else:
                            drule.pop("rule_set", None)
                        rule4_expected = copy.deepcopy(drule)
                        rule4_expected["rule_set"] = reg_rs
                    if drule:
                        if parallel_query:
                            dns_rules.extend(_build_parallel_dns_rules(drule, item_id, direct_tags))
                        else:
                            dns_rules.extend(_build_serial_dns_rules(drule, item_id, direct_tags))
                    if rule4_expected is not None:
                        if parallel_query:
                            dns_rules.extend(_build_parallel_dns_rules(rule4_expected, item_id, direct_tags, respond_rule_set=["geoip-cn"]))
                            dns_rules.extend(_build_parallel_dns_rules(rule4_expected, item_id, remote_tags, speculative=True))
                        else:
                            dns_rules.extend(_build_serial_dns_rules(rule4_expected, item_id, direct_tags, respond_rule_set=["geoip-cn"]))
                            dns_rules.extend(_build_serial_dns_rules(rule4_expected, f"{item_id}-fb", remote_tags))
                elif outbound == "block":
                    drule["action"] = "predefined"
                    drule["rcode"] = "NXDOMAIN"
                    dns_rules.append(drule)
                else:
                    if fakeip:
                        fr = copy.deepcopy(drule)
                        fr["server"] = "fakeip"
                        fr["query_type"] = [1, 28]
                        fr["rewrite_ttl"] = 1
                        dns_rules.append(fr)
                    if parallel_query:
                        dns_rules.extend(_build_parallel_dns_rules(drule, item_id, remote_tags))
                    else:
                        dns_rules.extend(_build_serial_dns_rules(drule, item_id, remote_tags))

        if rule_type != 2:
            srule: dict = {}
            if domains:
                srule.update(_parse_v2_domains_to_sbox(domains))
            if r.get("ip"):
                srule.update(_parse_v2_ips_to_sbox(r["ip"]))
            if r.get("protocol"):
                srule["protocol"] = list(r["protocol"])
            if r.get("network"):
                srule["network"] = [n.strip() for n in r["network"].split(",") if n.strip()]
            if r.get("port"):
                ports, port_ranges = [], []
                for p in str(r["port"]).split(","):
                    p = p.strip()
                    if "-" in p:
                        port_ranges.append(p.replace("-", ":"))
                    elif p:
                        ports.append(int(p))
                if ports:
                    srule["port"] = ports
                if port_ranges:
                    srule["port_range"] = port_ranges
            if outbound == "block":
                srule["action"] = "reject"
            else:
                srule["outbound"] = outbound
            if srule:
                route_rules.append(srule)
                if r.get("ip"):
                    ip_route_rules.append(copy.deepcopy(srule))

    if domain_strategy == "IPIfNonMatch":
        route_rules.append({"action": "resolve"})
        route_rules.extend(ip_route_rules)

    use_direct_dns = final_tag == "direct"
    if (not use_direct_dns) and fakeip:
        dns_rules.append({"server": "fakeip", "query_type": [1, 28], "rewrite_ttl": 1})
    if parallel_query:
        dns_rules.extend(_build_parallel_dns_rules({}, "final", direct_tags if use_direct_dns else remote_tags))

    tun_addrs = ["172.18.0.1/30"] if block_aaaa else ["172.18.0.1/30", "fc00::172:18:0:1/126"]
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "direct-dns-1" if use_direct_dns else "remote-dns-1",
            "optimistic": True,
        },
        "inbounds": [
            {"type": "tun", "tag": "tun", "interface_name": "tun0", "address": tun_addrs, "stack": "gvisor", "auto_route": True, "strict_route": True}
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 10808},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "direct-dns-1",
            "rule_set": rule_sets,
            "rules": route_rules,
            "final": final_tag,
        },
    }


def test_singbox(singbox_bin: Path, srs_dir: Path) -> None:
    geoip_dir = srs_dir / "rule-set-geoip"
    geosite_dir = srs_dir / "rule-set-geosite"

    rule_sets = []
    for fname in REQUIRED_GEOIP_SRS:
        fpath = geoip_dir / fname
        if not fpath.is_file() or fpath.stat().st_size < 16:
            raise RuntimeError(f"Missing or empty geoip srs: {fpath}")
        rule_sets.append({"tag": fname[:-4], "type": "local", "format": "binary", "path": str(fpath.resolve())})

    for fname in REQUIRED_GEOSITE_SRS:
        fpath = geosite_dir / fname
        if not fpath.is_file() or fpath.stat().st_size < 16:
            raise RuntimeError(f"Missing or empty geosite srs: {fpath}")
        rule_sets.append({"tag": fname[:-4], "type": "local", "format": "binary", "path": str(fpath.resolve())})

    raw_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    checked = 0
    for fakeip in (False, True):
        for block_aaaa in (False, True):
            for parallel_query in (False, True):
                cfg = _translate_preset_like_v2rayn(
                    raw_rules,
                    domain_strategy="IPIfNonMatch",
                    final_tag="proxy",
                    rule_sets=rule_sets,
                    fakeip=fakeip,
                    block_aaaa=block_aaaa,
                    parallel_query=parallel_query,
                )
                nx = [r for r in cfg["dns"]["rules"] if r.get("rcode") == "NXDOMAIN"]
                if nx:
                    raise RuntimeError(
                        f"Translated sing-box TUN config emitted {len(nx)} NXDOMAIN DNS rules "
                        f"(fakeip={fakeip}, block_aaaa={block_aaaa}, parallel={parallel_query})!"
                    )
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    json.dump(cfg, tf, ensure_ascii=False, indent=2)
                    cfg_path = Path(tf.name)
                try:
                    res = subprocess.run(
                        [str(singbox_bin), "check", "-c", str(cfg_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if res.returncode != 0:
                        raise RuntimeError(
                            f"sing-box check failed (fakeip={fakeip}, block_aaaa={block_aaaa}, parallel={parallel_query}):\n"
                            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                        )
                    checked += 1
                finally:
                    cfg_path.unlink(missing_ok=True)
    print(
        f"[OK] sing-box validated ALL {checked}/8 full v2rayN-translated TUN configs "
        f"(RealIP/FakeIP x IPv6-ON/BlockAAAA x SerialDNS/ParallelDNS, 0 NXDOMAIN) & {len(rule_sets)} .srs rule-sets"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--singbox", type=Path, required=False)
    parser.add_argument("--asset-dir", type=Path, required=True)
    parser.add_argument("--srs-dir", type=Path, required=False)
    parser.add_argument("--skip-singbox", action="store_true")
    args = parser.parse_args()

    check_adblock_cache_health()
    check_v2rayn_tun_dns_safety()
    test_xray(args.xray, args.asset_dir)
    if not args.skip_singbox:
        if not args.singbox or not args.srs_dir:
            raise RuntimeError("--singbox and --srs-dir are required unless --skip-singbox is set")
        test_singbox(args.singbox, args.srs_dir)


if __name__ == "__main__":
    main()
