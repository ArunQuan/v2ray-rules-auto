#!/usr/bin/env python3
"""Validate unified Policy v1.0 Auto-v5.0 v2rayN preset and .dat/.srs artifacts with real Xray and sing-box binaries.

Covers:
  - Single-preset template.json verification (Auto-v5.0, policyVersion=1.0, domainStrategy=AsIs, finalOutboundTag=proxy)
  - Strict zero-overlap DNS architecture audit:
      * ALL proxy & block rules carry ruleType=1 (zero ProxyDomainList DNS overlap in v2rayN 7.25.6 SimpleDNS)
      * ZERO broad direct rules (no geosite:cn, geosite:tld-cn, geosite:microsoft@cn, geosite:steam@cn,
        geosite:category-game-platforms-download@cn, or blanket domain:steamcontent.com)
  - AWAvenue adblock cache health & 168h UTC age guard (upstream/adblock-health.json)
  - Exact 1:1 mirror of v2rayN 7.25.6 SingboxDnsService (dual-server serial & parallel) + SingboxRoutingService
    across ALL 8 combinations: (RealIP / FakeIP) x (IPv6-ON / BlockAAAA) x (Serial DNS / Parallel DNS), 0 NXDOMAIN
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
POLICY_PATH = ROOT / "scripts" / "policy.json"
AUTO_ADBLOCK_REMARKS_PREFIX = "国内外精准纯广告拦截("
MAX_ADBLOCK_FALLBACK_AGE_HOURS = 168.0

REQUIRED_GEOIP_SRS = [
    "geoip-cn.srs",
    "geoip-private.srs",
]

REQUIRED_GEOSITE_SRS = [
    "geosite-private.srs",
    "geosite-cn-strict.srs",
    "geosite-overseas-strict.srs",
]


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
            f"(fallback_age_hours={age}, first_failure_at={health.get('first_failure_at')})!"
        )
    print(
        f"[OK] AdBlock cache health: status={health.get('status')}, "
        f"first_failure_at={health.get('first_failure_at')}, fallback_age_hours={age}, "
        f"rules={health.get('compiled_rule_count')}"
    )


def check_v2rayn_policy_and_dns_safety() -> None:
    """Enforce Policy v1.0 strict overseas-first, zero-DNS-overlap & TUN safety invariants."""
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    tpl = json.loads((ROOT / "v2rayN" / "template.json").read_text(encoding="utf-8"))
    items = tpl.get("routingItems") or []
    if len(items) != 1:
        raise RuntimeError(f"template.json must contain exactly 1 unified routingItem, got {len(items)}")
    if items[0].get("domainStrategy") != "AsIs" or items[0].get("finalOutboundTag") != "proxy":
        raise RuntimeError(f"Policy v1.0 requires domainStrategy=AsIs & finalOutboundTag=proxy, got: {items[0]}")

    name = "whitelist.json"
    raw_rules = json.loads((ROOT / "v2rayN" / name).read_text(encoding="utf-8"))
    auto_ad_rules_found = 0
    seen_ad_idx = -1
    seen_steam_dl_idx = -1
    seen_layer5_idx = -1
    seen_steam_proxy_idx = -1
    seen_cn_strict_idx = -1
    seen_unknown_dom_idx = -1
    seen_geoip_cn_idx = -1

    forbidden_direct_entries = {
        "geosite:cn",
        "geosite:tld-cn",
        "geosite:microsoft@cn",
        "geosite:steam@cn",
        "geosite:category-game-platforms-download@cn",
        "domain:steamcontent.com",
        "domain:steamstatic.com",
        "domain:steamusercontent.com",
        "domain:steampowered.com.8686c.com",
        "domain:windowsupdate.com",
        "domain:update.microsoft.com",
        "domain:officecdn.microsoft.com",
        "domain:msftconnecttest.com",
        "domain:googleapis.cn",
        "domain:gstatic.cn",
        "domain:ggpht.cn",
        "full:oneclient.sfx.ms",
        "full:captive.apple.com",
        "full:time.apple.com",
        "full:dcn01.ps5.update.playstation.net",
        "full:cn.bing.com",
    }

    for idx, r in enumerate(raw_rules):
        if not r.get("enabled", True):
            continue

        ot = r.get("outboundTag")
        domains = r.get("domain") or []
        ips = r.get("ip") or []
        rtype = r.get("ruleType", 0)
        remarks = str(r.get("remarks") or "")

        if r.get("port") == "0-65535" and not domains and not ips:
            raise RuntimeError(f"{name}[{idx}] contains forbidden 0-65535 catch-all rule!")

        if ot == "block" and r.get("port") == "443" and r.get("network") == "udp" and not domains and not ips:
            raise RuntimeError(f"{name}[{idx}] trailing UDP/443 block rule lacks ip field!")

        # Zero-DNS-overlap invariant: every proxy & block rule MUST set ruleType=1 (routing-only)
        if ot in ("proxy", "block") and rtype != 1:
            raise RuntimeError(
                f"{name}[{idx}] ({remarks}) outboundTag={ot} MUST set ruleType=1 so v2rayN SimpleDNS has 0 overlap!"
            )

        if ot == "direct" and domains:
            is_user_custom_direct = remarks.startswith("1.自定义直连")
            for d in domains:
                dl = d.lower()
                if is_user_custom_direct and dl not in ("geosite:cn", "geosite:tld-cn"):
                    continue
                if dl in forbidden_direct_entries:
                    raise RuntimeError(f"{name}[{idx}] direct rule contains forbidden Policy v1.4 legacy entry: {d}")

        if _is_auto_adblock_rule(r):
            auto_ad_rules_found += 1
            seen_ad_idx = idx
            if len(domains) < 500:
                raise RuntimeError(f"{name}[{idx}] auto pure-ad rule shrank to {len(domains)} (< 500 floor)!")
            for prot in policy["adblock"]["protected_exact"]:
                if f"full:{prot}" in domains or f"domain:{prot}" in domains:
                    raise RuntimeError(f"{name}[{idx}] leaked protected functional/business domain: {prot}")
            # Verify no earlier direct rule shadows auto-adblock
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
                raise RuntimeError(f"{name}[{idx}] has {len(shadowed)} ad rules shadowed by earlier direct rules: {shadowed[:8]}")

        if ot == "direct" and "Steam中国大陆游戏内容下载" in remarks:
            seen_steam_dl_idx = idx
        if ot == "proxy" and "四固定海外站点" in remarks:
            seen_layer5_idx = idx
        if ot == "proxy" and "Steam登录/CM" in remarks:
            seen_steam_proxy_idx = idx
        if ot == "direct" and "geosite:cn-strict" in domains:
            seen_cn_strict_idx = idx
        if ot == "proxy" and r"regexp:\.[a-zA-Z]" in domains:
            seen_unknown_dom_idx = idx
        if ot == "direct" and "geoip:cn" in ips:
            seen_geoip_cn_idx = idx

    if auto_ad_rules_found != 1:
        raise RuntimeError(f"{name} must contain exactly 1 auto pure-ad rule, found {auto_ad_rules_found}")
    order_seq = [
        ("pure_ad", seen_ad_idx),
        ("steam_cn_dl", seen_steam_dl_idx),
        ("layer5_forced_overseas", seen_layer5_idx),
        ("layer6a_steam_proxy", seen_steam_proxy_idx),
        ("layer7_cn_strict", seen_cn_strict_idx),
        ("layer8_unknown_domain", seen_unknown_dom_idx),
        ("layer9_native_geoip_cn", seen_geoip_cn_idx),
    ]
    if any(i < 0 for _, i in order_seq) or [i for _, i in order_seq] != sorted(i for _, i in order_seq):
        raise RuntimeError(f"Policy v1.0 strict layer ordering violated: {order_seq}")

    print(f"[OK] Policy v{policy['policy_version']} strict layer order, zero-DNS-overlap (ruleType=1), and hygiene audit passed")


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
        "routing": {"domainStrategy": "AsIs", "rules": xray_rules},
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
            raise RuntimeError(f"Xray config test failed for whitelist.json:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        print("[OK] Xray validated unified Policy v1.0 whitelist.json (domainStrategy=AsIs)")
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
    """Exact 1:1 mirror of v2rayN 7.25.6 SingboxDnsService BuildMultiRules serial evaluate/respond across ALL servers."""
    out: list[dict] = []
    for tag in dns_tags:
        er = copy.deepcopy(rule)
        er["action"] = "evaluate"
        er["server"] = tag
        etag = f"{tag}-{item_id}"
        er["tag"] = etag
        out.append(er)
        rr: dict = {"action": "respond", "match_response": etag}
        if respond_rule_set:
            rr["rule_set"] = list(respond_rule_set)
        out.append(rr)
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
    """1:1 mirror of v2rayN 7.25.6 SingboxDnsService + SingboxRoutingService (dual-server serial & parallel DNS)."""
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
                    if parallel_query:
                        dns_rules.extend(_build_parallel_dns_rules(drule, item_id, direct_tags))
                    else:
                        dns_rules.extend(_build_serial_dns_rules(drule, item_id, direct_tags))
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
    final_tags = direct_tags if use_direct_dns else remote_tags
    if parallel_query:
        dns_rules.extend(_build_parallel_dns_rules({}, "final", final_tags))
    else:
        dns_rules.extend(_build_serial_dns_rules({}, "final", final_tags))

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
                    domain_strategy="AsIs",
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
        f"(RealIP/FakeIP x IPv6-ON/BlockAAAA x DualSerialDNS/ParallelDNS, 0 NXDOMAIN) & {len(rule_sets)} .srs rule-sets"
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
    check_v2rayn_policy_and_dns_safety()
    test_xray(args.xray, args.asset_dir)
    if not args.skip_singbox:
        if not args.singbox or not args.srs_dir:
            raise RuntimeError("--singbox and --srs-dir are required unless --skip-singbox is set")
        test_singbox(args.singbox, args.srs_dir)


if __name__ == "__main__":
    main()
