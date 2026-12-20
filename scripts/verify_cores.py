#!/usr/bin/env python3
"""Validate generated routing presets and .dat/.srs artifacts with real Xray and sing-box binaries."""

from __future__ import annotations

import argparse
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
]

REQUIRED_GEOSITE_SRS = [
    "geosite-cn.srs",
    "geosite-tld-cn.srs",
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
    "geosite-category-ads-all.srs",
    "geosite-gfw.srs",
    "geosite-greatfire.srs",
]


def check_v2rayn_tun_dns_safety() -> None:
    """Guard against v2rayN SingboxDnsService turning port/network-scoped block+domain rules into DNS NXDOMAIN."""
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
            if not r.get("enabled", True) or r.get("outboundTag") != "block":
                continue
            domains = r.get("domain") or []
            if not domains:
                continue
            if r.get("port") or r.get("network"):
                raise RuntimeError(
                    f"{name}[{idx}] combines outboundTag=block + domain with port/network; "
                    "v2rayN sing-box TUN turns this into unconditional DNS NXDOMAIN!"
                )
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
    print("[OK] v2rayN sing-box TUN DNS & zero-false-positive strict-ad safety audit passed")


def test_xray(xray_bin: Path, asset_dir: Path) -> None:
    presets = ["whitelist.json", "whitelist-noad.json", "global.json", "blacklist.json"]
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())

    for name in presets:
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
                "domainStrategy": "IPOnDemand" if name.startswith("whitelist") else "AsIs",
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
            print(f"[OK] Xray validated {name}")
        finally:
            cfg_path.unlink(missing_ok=True)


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

    cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 10809}
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "direct", "tag": "proxy"},
        ],
        "route": {
            "rule_set": rule_sets,
            "rules": [
                {"protocol": "bittorrent", "outbound": "direct"},
                {"rule_set": ["geosite-apple-tvplus", "geosite-apple-intelligence", "geosite-icloudprivaterelay"], "outbound": "proxy"},
                {
                    "rule_set": [
                        "geosite-private",
                        "geosite-cn",
                        "geosite-tld-cn",
                        "geosite-category-games@cn",
                        "geosite-steam@cn",
                        "geosite-category-game-platforms-download@cn",
                        "geosite-category-public-tracker",
                        "geosite-microsoft@cn",
                        "geosite-apple-cn",
                    ],
                    "outbound": "direct",
                },
                {"rule_set": ["geosite-google", "geosite-category-ai-!cn", "geosite-geolocation-!cn"], "network": ["tcp"], "outbound": "proxy"},
                {"rule_set": ["geoip-private", "geoip-cn"], "outbound": "direct"},
                {"network": ["udp"], "port": [443], "action": "reject"},
            ],
            "final": "proxy",
        },
    }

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
                f"sing-box check failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        print(f"[OK] sing-box validated {len(rule_sets)} core .srs rule-sets")
    finally:
        cfg_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--singbox", type=Path, required=True)
    parser.add_argument("--asset-dir", type=Path, required=True)
    parser.add_argument("--srs-dir", type=Path, required=True)
    args = parser.parse_args()

    check_v2rayn_tun_dns_safety()
    test_xray(args.xray, args.asset_dir)
    test_singbox(args.singbox, args.srs_dir)


if __name__ == "__main__":
    main()
