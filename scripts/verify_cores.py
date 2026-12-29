#!/usr/bin/env python3
"""Validate generated routing presets and .dat/.srs artifacts with real Xray and sing-box binaries.

Includes a 1:1 reproduction of v2rayN 7.25.6 SingboxDnsService + SingboxRoutingService translation
(dual DirectDNS + dual RemoteDNS + DirectExpectedIPs=geoip:cn + ParallelQuery + ServeStale +
BlockAAAA + TUN mixed + IPIfNonMatch, in both real-IP and overseas FakeIP modes) so any v2rayN
core-generation incompatibility is caught BEFORE release.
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

REQUIRED_GEOIP_SRS = [
    "geoip-cn.srs",
    "geoip-private.srs",
    "geoip-google.srs",
    "geoip-telegram.srs",
    "geoip-facebook.srs",
    "geoip-fastly.srs",
    "geoip-netflix.srs",
    "geoip-twitter.srs",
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
    "geosite-gfw.srs",
    "geosite-greatfire.srs",
]


def _is_cn_region_geosite(entry: str) -> bool:
    if not entry.startswith("geosite:"):
        return False
    g = entry[len("geosite:"):].lower()
    return g == "cn" or g.endswith("-cn") or g.endswith("@cn")


def check_v2rayn_tun_dns_safety() -> None:
    """Guard against known v2rayN SingboxDnsService / SingboxRoutingService traps."""
    presets = ["whitelist.json", "whitelist-noad.json", "global.json", "blacklist.json"]
    forbidden_block_geosites = {
        "geosite:google",
        "geosite:youtube",
        "geosite:github",
        "geosite:geolocation-!cn",
        "geosite:category-ai-!cn",
        "geosite:gfw",
        "geosite:greatfire",
    }
    for name in presets:
        raw_rules = json.loads((ROOT / "v2rayN" / name).read_text(encoding="utf-8"))
        for idx, r in enumerate(raw_rules):
            if not r.get("enabled", True):
                continue

            # Guard 1: IPIfNonMatch whitelist presets must not contain an explicit 0-65535 catch-all rule
            # (which would short-circuit Pass 1 before resolve + geoip:cn runs).
            if name.startswith("whitelist") and r.get("port") == "0-65535" and not r.get("domain") and not r.get("ip"):
                raise RuntimeError(
                    f"{name}[{idx}] contains explicit 0-65535 catch-all rule that breaks IPIfNonMatch geoip:cn fallback; "
                    "rely on template.json finalOutboundTag instead!"
                )

            domains = r.get("domain") or []

            # Guard 2: v2rayN 7.25.6 SingboxDnsService.cs bug: mixing cn-region geosites (cn/*-cn/*@cn)
            # with non-region domains/geosites in a single direct rule causes duplicate evaluate tags under
            # DirectExpectedIPs=geoip:cn + dual DirectDNS, crashing sing-box on startup!
            if r.get("outboundTag") == "direct" and domains and r.get("ruleType") != 1:
                reg = [d for d in domains if _is_cn_region_geosite(d)]
                non_reg = [d for d in domains if not _is_cn_region_geosite(d)]
                if reg and non_reg:
                    raise RuntimeError(
                        f"{name}[{idx}] mixes CN-region geosite {reg} with non-region entries {non_reg} in one direct rule! "
                        "v2rayN SingboxDnsService splits this with duplicate item.Id and crashes sing-box with 'duplicate evaluate tag'."
                    )

            if r.get("outboundTag") != "block" or not domains:
                continue

            # Guard 3: Every block+domain rule MUST set ruleType=1 (ERuleType.Routing).
            # With ruleType=1, v2rayN SingboxDnsService skips it completely (zero DNS NXDOMAIN / zero 11s stall),
            # while SingboxRoutingService & Xray enforce exact routing-layer reject (including UDP/443 QUIC blocks).
            if r.get("ruleType") != 1:
                raise RuntimeError(
                    f"{name}[{idx}] outboundTag=block + domain must set ruleType=1 (ERuleType.Routing) "
                    "to avoid sing-box TUN DNS NXDOMAIN causing 11s Windows multi-NIC DNS fallback stalls!"
                )
            if "geosite:category-ads-all" in domains:
                raise RuntimeError(
                    f"{name}[{idx}] still references bloated 2MB geosite:category-ads-all (high false positives); "
                    "use surgical strict pure-ad list instead!"
                )
            # Only unconditional (non-port/network-scoped) block rules are pure-ad lists; check their floor & safety
            is_unconditional_ad_rule = not r.get("port") and not r.get("network")
            if is_unconditional_ad_rule:
                if len(domains) < 500:
                    raise RuntimeError(
                        f"{name}[{idx}] pure-ad block rule shrank to {len(domains)} (< 500 floor)!"
                    )
                overlap = set(domains) & forbidden_block_geosites
                if overlap:
                    raise RuntimeError(
                        f"{name}[{idx}] blocks normal overseas geosite {sorted(overlap)} unconditionally!"
                    )
                for protected in (
                    "full:img2.360buyimg.com",
                    "full:mapi.m.jd.com",
                    "full:kepler.jd.com",
                    "full:hybrid.miniapp.taobao.com",
                    "full:static.cloudflareinsights.com",
                    "full:collector.github.com",
                    "domain:googletagmanager.com",
                    "domain:google-analytics.com",
                ):
                    if protected in domains:
                        raise RuntimeError(f"{name}[{idx}] leaked protected e-commerce/analytics domain: {protected}")

                # Guard 5: No earlier direct domain/full rule may shadow any pure-ad entry (e.g. old domain:360.cn bug).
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

    # Guard 6: whitelist.json (minus pure-ad rule) and whitelist-noad.json must be 100% identical
    wl = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    wl_noad = json.loads((ROOT / "v2rayN" / "whitelist-noad.json").read_text(encoding="utf-8"))
    wl_non_ad = [r for r in wl if not (r.get("outboundTag") == "block" and r.get("domain") and not r.get("port") and not r.get("network"))]
    if wl_non_ad != wl_noad:
        raise RuntimeError("whitelist.json and whitelist-noad.json diverge on non-ad rules!")

    print("[OK] v2rayN sing-box TUN DNS, duplicate-tag guard, ad-floor(>=500), non-ad parity & zero-shadow audit passed")


def test_xray(xray_bin: Path, asset_dir: Path) -> None:
    presets = [
        ("whitelist.json", "IPIfNonMatch"),
        ("whitelist-noad.json", "IPIfNonMatch"),
        ("global.json", "AsIs"),
        ("blacklist.json", "AsIs"),
    ]
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())

    for name, strategy in presets:
        raw_rules = json.loads((ROOT / "v2rayN" / name).read_text(encoding="utf-8"))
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
            "inbounds": [
                {"port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {}}
            ],
            "outbounds": [
                {"tag": "proxy", "protocol": "freedom"},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": strategy,
                "rules": xray_rules,
            },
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
                    f"Xray config test failed for {name}:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                )
            print(f"[OK] Xray validated {name} ({strategy})")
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


def _build_parallel_dns_rules(rule: dict, item_id: str, dns_tags: list[str], *, speculative: bool = False, respond_rule_set: list[str] | None = None) -> list[dict]:
    evals = []
    resps = []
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


def _translate_preset_like_v2rayn(
    raw_rules: list[dict],
    *,
    domain_strategy: str,
    final_tag: str,
    rule_sets: list[dict],
    fakeip: bool,
) -> dict:
    """1:1 mirror of v2rayN 7.25.6 SingboxDnsService + SingboxRoutingService under Auto-v4.1 settings."""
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
        dns_servers.append({"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"})

    dns_rules: list[dict] = [
        {"action": "predefined", "rcode": "NOERROR", "query_type": [28]},  # BlockAAAAQuery=true
    ]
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

        # --- DNS rules (mirrors SingboxDnsService.cs lines 341-440) ---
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
                        dns_rules.extend(_build_parallel_dns_rules(drule, item_id, direct_tags))
                    if rule4_expected is not None:
                        dns_rules.extend(_build_parallel_dns_rules(rule4_expected, item_id, direct_tags, respond_rule_set=["geoip-cn"]))
                        dns_rules.extend(_build_parallel_dns_rules(rule4_expected, item_id, remote_tags, speculative=True))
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
                    dns_rules.extend(_build_parallel_dns_rules(drule, item_id, remote_tags))

        # --- Route rules (mirrors SingboxRoutingService.cs) ---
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
                ports = []
                port_ranges = []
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
    dns_rules.extend(_build_parallel_dns_rules({}, "final", direct_tags if use_direct_dns else remote_tags))

    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "direct-dns-1" if use_direct_dns else "remote-dns-1",
            "optimistic": True,
        },
        "inbounds": [
            {"type": "tun", "tag": "tun", "interface_name": "tun0", "address": ["172.18.0.1/30"], "stack": "gvisor", "auto_route": True, "strict_route": True}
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
        rule_sets.append({
            "tag": fname[:-4],
            "type": "local",
            "format": "binary",
            "path": str(fpath.resolve()),
        })

    for fname in REQUIRED_GEOSITE_SRS:
        fpath = geosite_dir / fname
        if not fpath.is_file() or fpath.stat().st_size < 16:
            raise RuntimeError(f"Missing or empty geosite srs: {fpath}")
        rule_sets.append({
            "tag": fname[:-4],
            "type": "local",
            "format": "binary",
            "path": str(fpath.resolve()),
        })

    presets = [
        ("whitelist.json", "IPIfNonMatch", "proxy"),
        ("whitelist-noad.json", "IPIfNonMatch", "proxy"),
        ("global.json", "AsIs", "proxy"),
        ("blacklist.json", "AsIs", "direct"),
    ]
    checked = 0
    for name, strategy, final_tag in presets:
        raw_rules = json.loads((ROOT / "v2rayN" / name).read_text(encoding="utf-8"))
        for fakeip in (False, True):
            cfg = _translate_preset_like_v2rayn(
                raw_rules,
                domain_strategy=strategy,
                final_tag=final_tag,
                rule_sets=rule_sets,
                fakeip=fakeip,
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
                    mode = "FakeIP" if fakeip else "RealIP"
                    raise RuntimeError(
                        f"sing-box check failed for v2rayN-translated {name} ({strategy}/{mode}):\n"
                        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                    )
                checked += 1
            finally:
                cfg_path.unlink(missing_ok=True)
    print(f"[OK] sing-box validated {checked} full v2rayN-translated TUN configs (4 presets x RealIP/FakeIP) & {len(rule_sets)} .srs rule-sets")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--singbox", type=Path, required=False)
    parser.add_argument("--asset-dir", type=Path, required=True)
    parser.add_argument("--srs-dir", type=Path, required=False)
    parser.add_argument("--skip-singbox", action="store_true")
    args = parser.parse_args()

    check_v2rayn_tun_dns_safety()
    test_xray(args.xray, args.asset_dir)
    if not args.skip_singbox:
        if not args.singbox or not args.srs_dir:
            raise RuntimeError("--singbox and --srs-dir are required unless --skip-singbox is set")
        test_singbox(args.singbox, args.srs_dir)


if __name__ == "__main__":
    main()
