#!/usr/bin/env python3
"""Generate unified Policy v1.0 v2rayN routing preset (Auto-v5.0).

Architecture (Policy v1.0 — 2026-12-29):
  - Single source of truth: scripts/policy.json (byte-identical with shadowrocket-rules-auto).
  - Exact layer priority:
      1. Custom overrides (custom-block / custom-direct / custom-proxy; conflict-checked, aborts on contradiction)
      2. Local LAN devices (geosite:private + CN public DNS hostnames) & BitTorrent protocol exception
      3. Strict domestic + foreign pure-ad block (ruleType=1, zero DNS NXDOMAIN, 0 e-commerce/core-app false positives)
      4. Steam China Mainland game content/patch download nodes ONLY (12 verified exact full: hostnames, direct + CN DNS)
      5. Four fixed overseas sites + Apple ALL (incl. captive/time/.cn) + Microsoft ALL (zero CN CDN exceptions) + Google ALL
      6. Steam remaining services (login/CM/store/community/overseas download/mixed CDN) + geosite:overseas-strict
      7. Confirmed domestic allowlist (geosite:cn-strict — mathematically disjoint from all overseas/ad domains, zero bare .cn)
      8. Unknown public domains (regexp:\\.[a-zA-Z] -> UDP/443 block + proxy; NEVER falls through to geoip:cn even if CN IP)
      9. Native raw IP independent judgment (geoip:private -> CN DNS IPs -> explicit overseas IPs -> geoip:cn -> overseas UDP/443 block)
     10. Final outboundTag = proxy (domainStrategy = AsIs)
  - Strict zero-fallback DNS isolation (even on v2rayN 7.25.6 SimpleDNS):
      * ALL proxy and block rules set ruleType=1 (routing-only -> zero ProxyDomainList DNS overlap).
      * ONLY disjoint direct rules (geosite:private, CN_DNS_DOMAINS, 12 Steam CN download hosts, geosite:cn-strict)
        carry ruleType=0 so DirectDNS (skipFallback=true) NEVER matches any overseas or unknown domain under any fault mode.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "v2rayN"
UPSTREAM_CACHE_DIR = ROOT / "upstream"
UPSTREAM_ADS_CACHE = UPSTREAM_CACHE_DIR / "awavenue-only-ads.list"
UPSTREAM_ADS_HEALTH = UPSTREAM_CACHE_DIR / "adblock-health.json"
POLICY_PATH = ROOT / "scripts" / "policy.json"
RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/v2rayN"

MIN_ADBLOCK_RULES = 500
MAX_ADBLOCK_SHRINK_PCT = 20.0
MAX_ADBLOCK_FALLBACK_AGE_HOURS = 168.0
AUTO_ADBLOCK_REMARKS_PREFIX = "国内外精准纯广告拦截("

AWAVENUE_ONLY_ADS_URL = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/"
    "AWAvenue-Ads-Rule-Surge-RULE-SET-Only.Ads.list"
)

DOMAIN_TOKEN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

CN_DNS_DOMAINS = [
    "domain:alidns.com",
    "domain:doh.pub",
    "domain:dot.pub",
    "full:doh.360.cn",
    "full:dot.360.cn",
    "full:sdns.360.cn",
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

# Explicit non-shared overseas IP blocks (Apple AS714 + Telegram official CIDRs; zero broad AWS/GCP/Akamai/Vultr blocks)
EXPLICIT_OVERSEAS_NATIVE_IPS = [
    "17.0.0.0/8",
    "91.105.192.0/23",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "149.154.160.0/20",
    "185.76.151.0/24",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:b28:f23f::/48",
    "2a0a:f280::/32",
]


def load_policy() -> dict:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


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


def _norm_rule_target(item: str) -> str:
    s = item.strip().lower()
    return s.split(":", 1)[1].strip(".") if ":" in s else s.strip(".")


def validate_custom_proxy_syntax(custom_proxy: list[str]) -> list[str]:
    """Strictly restrict custom-proxy.txt to verifiable full:<fqdn> or domain:<fqdn> (no keyword/regexp/geosite)."""
    normalized: list[str] = []
    bad: list[str] = []
    for raw in custom_proxy:
        s = raw.strip()
        if ":" in s:
            prefix, rest = s.split(":", 1)
            prefix = prefix.strip().lower()
            if prefix not in ("full", "domain"):
                bad.append(f"  {s!r}: only 'full:<fqdn>' and 'domain:<fqdn>' allowed (keyword/regexp/geosite forbidden)")
                continue
        else:
            prefix, rest = "domain", s
        if "*" in rest or "/" in rest or " " in rest:
            bad.append(f"  {s!r}: wildcards/CIDRs/spaces forbidden")
            continue
        try:
            host = rest.strip().rstrip(".").lower()
            if not host.isascii():
                host = host.encode("idna").decode("ascii")
        except Exception:
            bad.append(f"  {s!r}: invalid domain encoding")
            continue
        if not host or "." not in host or IPV4_LITERAL_RE.match(host) or not DOMAIN_TOKEN_RE.match(host):
            bad.append(f"  {s!r}: must be a valid multi-label FQDN (no bare TLD or IP literal)")
            continue
        normalized.append(f"{prefix}:{host}")
    if bad:
        raise RuntimeError(
            "INVALID_CUSTOM_PROXY_SYNTAX: custom-proxy.txt only permits verifiable full:<fqdn> or domain:<fqdn> "
            "so DNS isolation cannot be bypassed by keyword/regexp/geosite rules:\n" + "\n".join(bad)
        )
    return normalized


def validate_custom_conflicts(
    custom_direct: list[str],
    custom_proxy: list[str],
    custom_block: list[str],
    policy: dict,
) -> None:
    """Abort build immediately on contradictory custom rules or custom-proxy DNS parent leaks."""
    sets = {
        "custom-direct.txt": {_norm_rule_target(x): x for x in custom_direct},
        "custom-proxy.txt": {_norm_rule_target(x): x for x in custom_proxy},
        "custom-block.txt": {_norm_rule_target(x): x for x in custom_block},
    }
    conflicts: list[str] = []
    names = list(sets.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            overlap = sorted(set(sets[a]) & set(sets[b]))
            for dom in overlap:
                conflicts.append(f"  {dom}: {a} ({sets[a][dom]}) <-> {b} ({sets[b][dom]})")
    if conflicts:
        raise RuntimeError(
            "Conflicting custom rules detected (same target assigned contradictory actions); aborting build:\n"
            + "\n".join(conflicts)
        )

    # Early fail-fast DNS leak check against domestic suffixes & split domestic suffixes
    dom_parents = {
        d.lower().strip(".")
        for d in (*policy.get("domestic_independent_cn_suffixes", []), *policy.get("domestic_split_cn_suffixes", []))
    }
    dns_leaks: list[str] = []
    for raw_item in custom_proxy:
        dom = _norm_rule_target(raw_item)
        parts = dom.split(".")
        strict_parents = [".".join(parts[i:]) for i in range(1, len(parts))]
        hit = [p for p in strict_parents if p in dom_parents]
        if hit:
            dns_leaks.append(f"  {raw_item} is a subdomain of domestic parent {hit[0]}")
    if dns_leaks:
        raise RuntimeError(
            "CUSTOM_PROXY_DNS_CONFLICT: custom-proxy.txt entry falls under a broad domestic DNS parent; "
            "routing would proxy it while v2rayN SimpleDNS would still send DNS to domestic DNS:\n"
            + "\n".join(dns_leaks)
        )


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (v2ray-rules-auto/5.0)"})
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


def is_covered_by_suffix(domain: str, suffixes: set[str]) -> bool:
    if domain in suffixes:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffixes:
            return True
    return False


def collapse_suffixes(domains: set[str]) -> list[str]:
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if not any(".".join(parts[i:]) in kept for i in range(1, len(parts))):
            kept.add(d)
    return sorted(kept)


def _parse_awavenue_text(txt: str) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for raw in txt.replace("\r\n", "\n").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2:
            continue
        rtype = parts[0].upper()
        val = parts[1].lower().strip(".")
        if not DOMAIN_TOKEN_RE.match(val) or IPV4_LITERAL_RE.match(val):
            continue
        if rtype == "DOMAIN":
            exact.add(val)
        elif rtype == "DOMAIN-SUFFIX":
            suffix.add(val)
    return exact, suffix


def is_auto_adblock_rule(rule: dict) -> bool:
    return (
        rule.get("outboundTag") == "block"
        and bool(rule.get("domain"))
        and not rule.get("port")
        and not rule.get("network")
        and str(rule.get("remarks") or "").startswith(AUTO_ADBLOCK_REMARKS_PREFIX)
    )


def _previous_published_ad_count() -> int:
    wl_path = OUT_DIR / "whitelist.json"
    if not wl_path.is_file():
        return 0
    try:
        rules = json.loads(wl_path.read_text(encoding="utf-8"))
        for r in rules:
            if is_auto_adblock_rule(r):
                return len(r["domain"])
    except Exception:
        return 0
    return 0


def compile_strict_adblock_domains(
    policy: dict,
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[str]:
    """Compile surgical domestic + foreign pure-ad domains with cache fallback, first_failure_at 168h guard & shrinkage check."""
    ad_cfg = policy["adblock"]
    protected_exact = {d.lower().strip(".") for d in ad_cfg["protected_exact"]}
    protected_suffixes = tuple(d.lower().strip(".") for d in ad_cfg["protected_suffixes"])
    protected_substrings = tuple(d.lower() for d in ad_cfg["protected_substrings"])

    def _is_protected(domain: str) -> bool:
        d = domain.lower().strip(".")
        if d in protected_exact:
            return True
        if any(d == s or d.endswith("." + s) for s in protected_suffixes):
            return True
        return any(sub in d for sub in protected_substrings)

    override_exact: set[str] = set()
    override_suffix: set[str] = set()
    for item in (*custom_direct, *custom_proxy):
        s = item.strip()
        if s.startswith("full:"):
            override_exact.add(s[5:].lower().strip("."))
        elif s.startswith("domain:"):
            override_suffix.add(s[7:].lower().strip("."))
        elif ":" not in s:
            override_suffix.add(s.lower().strip("."))

    def _is_user_overridden(d: str) -> bool:
        return d in override_exact or is_covered_by_suffix(d, override_suffix)

    suffix_set: set[str] = {d.lower().strip(".") for d in ad_cfg["strict_foreign_ad_suffixes"]}
    exact_set: set[str] = {d.lower().strip(".") for d in ad_cfg["strict_cn_ad_fallback_exact"]}

    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    now_dt = datetime.now(timezone.utc)
    now_utc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    prev_health = {}
    if UPSTREAM_ADS_HEALTH.is_file():
        try:
            prev_health = json.loads(UPSTREAM_ADS_HEALTH.read_text(encoding="utf-8"))
        except Exception:
            prev_health = {}

    loaded_from = "none"
    used_fallback = False
    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_URL)
        ex, sf = _parse_awavenue_text(txt)
        if len(ex) + len(sf) < 450:
            raise RuntimeError(f"Upstream AWAvenue Only.Ads suspiciously small ({len(ex) + len(sf)} entries)")
        UPSTREAM_ADS_CACHE.write_text(txt.replace("\r\n", "\n"), encoding="utf-8")
        exact_set |= ex
        suffix_set |= sf
        loaded_from = f"upstream({len(ex) + len(sf)})"
    except Exception as exc:
        used_fallback = True
        print(f"[WARN] Could not fetch valid AWAvenue Only.Ads ({exc}); checking local verified cache...")
        if UPSTREAM_ADS_CACHE.is_file():
            cached_txt = UPSTREAM_ADS_CACHE.read_text(encoding="utf-8", errors="replace")
            ex, sf = _parse_awavenue_text(cached_txt)
            if len(ex) + len(sf) >= 450:
                exact_set |= ex
                suffix_set |= sf
                loaded_from = f"cache({len(ex) + len(sf)})"
                print(f"[WARN] Reused verified local cache {UPSTREAM_ADS_CACHE.name} ({len(ex) + len(sf)} entries).")

    clean_suffix = {
        d for d in suffix_set
        if not _is_user_overridden(d) and not _is_protected(d)
    }
    collapsed_suffix = collapse_suffixes(clean_suffix)
    collapsed_suffix_set = set(collapsed_suffix)

    clean_exact = sorted(
        d for d in exact_set
        if not _is_user_overridden(d)
        and not _is_protected(d)
        and not is_covered_by_suffix(d, collapsed_suffix_set)
    )

    compiled = [f"domain:{d}" for d in collapsed_suffix] + [f"full:{d}" for d in clean_exact]

    if len(compiled) < MIN_ADBLOCK_RULES:
        raise RuntimeError(
            f"AdBlock rule count {len(compiled)} fell below hard minimum {MIN_ADBLOCK_RULES} (source={loaded_from}); aborting!"
        )
    prev_count = _previous_published_ad_count()
    if prev_count >= MIN_ADBLOCK_RULES:
        shrink_pct = (prev_count - len(compiled)) / prev_count * 100.0
        if shrink_pct > MAX_ADBLOCK_SHRINK_PCT:
            raise RuntimeError(
                f"AdBlock rule count shrank abnormally: {prev_count} -> {len(compiled)} (-{shrink_pct:.1f}% > {MAX_ADBLOCK_SHRINK_PCT}%); aborting!"
            )

    if used_fallback:
        first_fail = prev_health.get("first_failure_at") or now_utc
        last_ok = prev_health.get("last_success_at") or now_utc
        try:
            fail_dt = datetime.strptime(first_fail, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            age_hours = round(max(0.0, (now_dt - fail_dt).total_seconds() / 3600.0), 2)
        except Exception:
            age_hours = 0.0
        consec_fails = int(prev_health.get("consecutive_failures", 0)) + 1
        last_ok_count = int(prev_health.get("last_success_rule_count", len(compiled)))
        health_record = {
            "source": AWAVENUE_ONLY_ADS_URL,
            "status": "fallback",
            "first_failure_at": first_fail,
            "last_success_at": last_ok,
            "consecutive_failures": consec_fails,
            "fallback_age_hours": age_hours,
            "max_fallback_age_hours": MAX_ADBLOCK_FALLBACK_AGE_HOURS,
            "compiled_rule_count": len(compiled),
            "last_success_rule_count": last_ok_count,
        }
        UPSTREAM_ADS_HEALTH.write_text(json.dumps(health_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        age_hours = 0.0
        is_already_clean = (
            prev_health.get("status") == "ok"
            and prev_health.get("first_failure_at") is None
            and "checked_at_utc" not in prev_health
            and int(prev_health.get("compiled_rule_count", -1)) == len(compiled)
            and prev_health.get("source") == AWAVENUE_ONLY_ADS_URL
        )
        if not is_already_clean:
            health_record = {
                "source": AWAVENUE_ONLY_ADS_URL,
                "status": "ok",
                "first_failure_at": None,
                "last_success_at": now_utc,
                "consecutive_failures": 0,
                "fallback_age_hours": 0.0,
                "max_fallback_age_hours": MAX_ADBLOCK_FALLBACK_AGE_HOURS,
                "compiled_rule_count": len(compiled),
                "last_success_rule_count": len(compiled),
            }
            UPSTREAM_ADS_HEALTH.write_text(json.dumps(health_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if age_hours > MAX_ADBLOCK_FALLBACK_AGE_HOURS:
        raise RuntimeError(
            f"AWAvenue adblock cache fallback exceeded {MAX_ADBLOCK_FALLBACK_AGE_HOURS:.0f}h "
            f"(fallback_age_hours={age_hours}, first_failure_at={prev_health.get('first_failure_at')}); aborting publish!"
        )

    print(
        f"[OK] Compiled strict pure-ad rules: {len(compiled)} "
        f"({len(collapsed_suffix)} suffix + {len(clean_exact)} exact, source={loaded_from}, fallback_age_hours={age_hours})"
    )
    return compiled


def build_whitelist(
    *,
    policy: dict,
    strict_ads: list[str],
    custom_block: list[str],
    custom_direct: list[str],
    custom_proxy: list[str],
) -> list[dict]:
    rules: list[dict] = []

    # --- Layer 1: Exact Custom Overrides (conflict-checked) ---
    if custom_block:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "1.自定义拦截(仅路由层TCP RST秒拒，零DNS NXDOMAIN)",
            "domain": custom_block,
        })
    if custom_direct:
        _append_safe_direct_rules(rules, custom_direct, "1.自定义直连")
    if custom_proxy:
        rules.append({
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "1.自定义代理QUIC(UDP443)阻断",
            "domain": custom_proxy,
            "port": "443",
            "network": "udp",
        })
        rules.append({
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "1.自定义代理（继承海外DNS与UDP保护）",
            "domain": custom_proxy,
        })

    # --- Layer 2: Local Devices (strictly private/LAN hostnames & domestic DNS domains) + BT protocol ---
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "ruleType": 1,
            "remarks": "2.BitTorrent协议直连例外（仅Windows协议级支持）",
            "protocol": ["bittorrent"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "2.本地与局域网设备域名直连（仅明确内网名称）",
            "domain": ["geosite:private"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "remarks": "2.中国公共DNS域名直连",
            "domain": CN_DNS_DOMAINS,
        },
    ])

    # --- Layer 3: Strict Domestic + Foreign Pure-Ad Block (ahead of brands, Steam & domestic allowlist) ---
    rules.append({
        "outboundTag": "block",
        "enabled": True,
        "ruleType": 1,
        "remarks": f"{AUTO_ADBLOCK_REMARKS_PREFIX}{len(strict_ads)}条；零电商/支付/功能误杀，仅路由TCP RST秒拒)",
        "domain": strict_ads,
    })

    # --- Layer 4: Steam China Mainland Game Content & Patch Download Nodes ONLY (sole overseas download exception) ---
    steam_cn_dl_domains = [f"full:{x['host'].lower()}" for x in policy["steam_cn_download_hosts"]]
    rules.append({
        "outboundTag": "direct",
        "enabled": True,
        "remarks": f"4.Steam中国大陆游戏内容下载与更新节点直连（仅{len(steam_cn_dl_domains)}个经核实精确主机，使用国内DNS）",
        "domain": steam_cn_dl_domains,
    })

    # --- Layer 5: Four Fixed Overseas Sites + Apple ALL + Microsoft ALL + Google ALL (all ruleType=1 -> default RemoteDNS) ---
    layer5_domains = list(dict.fromkeys([
        *[f"full:{h.lower()}" for h in policy["four_fixed_overseas"]],
        *[f"full:{h.lower()}" for h in policy["apple_force_proxy_exact"]],
        *[f"domain:{d.lower()}" for d in policy["apple_force_proxy_suffixes"]],
        *[f"full:{h.lower()}" for h in policy["microsoft_force_proxy_exact"]],
        *[f"domain:{d.lower()}" for d in policy["microsoft_force_proxy_suffixes"]],
        *[f"domain:{d.lower()}" for d in policy["google_force_proxy_suffixes"]],
    ]))
    rules.extend([
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "5.阻断四固定站点/Apple/Microsoft/Google QUIC(UDP443)",
            "domain": layer5_domains,
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "5.四固定海外站点及Apple/Microsoft/Google全系强制代理（含captive/time/微软全系/Google CN）",
            "domain": layer5_domains,
        },
    ])

    # --- Layer 6: Steam Remaining Services + All Other Confirmed Overseas Services (geosite:overseas-strict) ---
    steam_proxy_domains = list(dict.fromkeys([
        *[f"full:{h.lower()}" for h in policy["steam_overseas_and_core_proxy_exact"]],
        *[f"domain:{d.lower()}" for d in policy["steam_overseas_and_core_proxy_suffixes"]],
    ]))
    rules.extend([
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "6a.阻断Steam其余全业务QUIC(UDP443)",
            "domain": steam_proxy_domains,
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "6a.Steam登录/CM/商店/社区/云存档/海外下载及混合CDN全代理",
            "domain": steam_proxy_domains,
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "6b.阻断其余已知海外业务QUIC(UDP443)",
            "domain": ["geosite:overseas-strict"],
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "6b.其余明确海外业务代理（AI/GitHub/TikTok/CapCut/PS/Nintendo/Xbox/Epic/流媒体/海外补集）",
            "domain": ["geosite:overseas-strict"],
        },
    ])

    # --- Layer 7: Confirmed Domestic Allowlist (geosite:cn-strict: 0 overlap with overseas/ads, 0 bare .cn) ---
    rules.append({
        "outboundTag": "direct",
        "enabled": True,
        "remarks": "7.已确认国内业务白名单直连（geosite:cn-strict；零海外重叠、不含裸.cn，保留国内QUIC）",
        "domain": ["geosite:cn-strict"],
    })

    # --- Layer 8: Unknown Public Domains -> Overseas DNS & Proxy (NEVER falls into geoip:cn or geoip:private) ---
    # regexp:\.[a-zA-Z] matches every public FQDN (incl. unknown .cn & IDN punycode) and NEVER matches raw IPv4/IPv6.
    rules.extend([
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "8.阻断未知公网域名QUIC(UDP443)",
            "domain": [r"regexp:\.[a-zA-Z]"],
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "8.未知公网域名（含陌生.cn）默认代理（绝不按解析出的中国或私有IP改直连）",
            "domain": [r"regexp:\.[a-zA-Z]"],
        },
    ])

    # --- Layer 9: Native Raw IP Independent Judgment (ONLY reached by domain-less raw IP connections) ---
    explicit_ov_ips = list(dict.fromkeys(EXPLICIT_OVERSEAS_NATIVE_IPS))
    rules.extend([
        {
            "outboundTag": "direct",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9a.原生局域网IP直连",
            "ip": ["geoip:private"],
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9a.中国公共DNS原生IP直连",
            "ip": CN_DNS_IPS,
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9b.阻断明确海外原生IP的QUIC(UDP443)",
            "ip": explicit_ov_ips,
            "port": "443",
            "network": "udp",
        },
        {
            "outboundTag": "proxy",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9b.明确海外原生IP代理（Apple/Telegram等非共享云段）",
            "ip": explicit_ov_ips,
        },
        {
            "outboundTag": "direct",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9c.已确认中国大陆原生IP直连（仅无域名原生IP生效）",
            "ip": ["geoip:cn"],
        },
        {
            "outboundTag": "block",
            "enabled": True,
            "ruleType": 1,
            "remarks": "9d.阻断其余海外原生IP的QUIC(UDP443)",
            "ip": ["0.0.0.0/0", "::/0"],
            "port": "443",
            "network": "udp",
        },
    ])

    return rules


def build_template(policy: dict) -> dict:
    """Single unified Policy v1.2 v2rayN smart routing preset (Auto-v5.2)."""
    return {
        "policyVersion": policy["policy_version"],
        "routingItems": [
            {
                "domainStrategy": "AsIs",
                "finalOutboundTag": "proxy",
                "remarks": "智能分流（严格海外优先·双端同源·Steam国内下载例外·精准去广告）",
                "url": f"{RAW_BASE}/whitelist.json",
            }
        ],
        "version": "Auto-v5.2",
    }


def write_json(path: Path, data: object) -> None:
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    policy = load_policy()
    custom_direct = load_custom(ROOT / "custom-direct.txt")
    custom_proxy = validate_custom_proxy_syntax(load_custom(ROOT / "custom-proxy.txt"))
    custom_block = load_custom(ROOT / "custom-block.txt")
    validate_custom_conflicts(custom_direct, custom_proxy, custom_block, policy)

    strict_ads = compile_strict_adblock_domains(policy, custom_direct, custom_proxy)

    write_json(
        OUT_DIR / "whitelist.json",
        build_whitelist(
            policy=policy,
            strict_ads=strict_ads,
            custom_block=custom_block,
            custom_direct=custom_direct,
            custom_proxy=custom_proxy,
        ),
    )
    write_json(OUT_DIR / "template.json", build_template(policy))
    print(f"Generated unified Auto-v5.2 (Policy v{policy['policy_version']}) v2rayN preset successfully.")


if __name__ == "__main__":
    main()
