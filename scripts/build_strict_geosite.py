#!/usr/bin/env python3
"""Build mathematically disjoint strict geosite categories (CN-STRICT & OVERSEAS-STRICT) into geosite.dat.

Policy v1.0 guarantee:
  - Preserves 100% of original upstream Loyalsoldier geosite.dat categories untouched for backward compatibility.
  - Appends two verified Policy v1.0 categories:
      1. OVERSEAS-STRICT (geosite:overseas-strict -> geosite-overseas-strict.srs):
         Apple (ALL incl. captive/time/.cn), Microsoft (ALL incl. @cn/Office/WinUpdate/NCSI/oneclient.sfx.ms),
         Google (ALL incl. google-cn/googleapis.cn/gstatic.cn/ggpht.cn), Steam (ALL non-download & overseas download,
         excluding the 12 verified China Mainland download hosts and independent CN Perfect World servers),
         PlayStation/Nintendo/Xbox/Epic/Sony/GitHub/AI/TikTok/CapCut/Streaming/geolocation-!cn (excluding verified
         independent CN domestic businesses).
      2. CN-STRICT (geosite:cn-strict -> geosite-cn-strict.srs):
         Confirmed Chinese domestic allowlist ONLY. Zero bare TLDs (no .cn), zero overlap with ANY domain in
         OVERSEAS-STRICT or any overseas pure-ad domain, and zero suffix that is a parent of any protected domain.
         Because CN-STRICT is mathematically disjoint from all protected overseas domains and does not end in -cn/@cn,
         even v2rayN 7.25.6 SimpleDNS achieves 0 domestic DNS leaks across all remote DNS fault modes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "scripts" / "policy.json"

VALID_FQDN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

OVERSEAS_BRAND_GEOSITES_FULL = (
    "apple",
    "apple-cn",
    "apple-tvplus",
    "apple-intelligence",
    "icloudprivaterelay",
    "microsoft",
    "google",
    "google-cn",
    "github",
    "category-ai-!cn",
    "geolocation-!cn",
    "netflix",
    "tiktok",
    "telegram",
    "twitter",
    "facebook",
    "spotify",
    "hbo",
    "xbox",
    "epicgames",
    "playstation",
)

# Brand geosites that also contain independent Chinese domestic operations (excluded via domestic_independent_cn_suffixes)
OVERSEAS_BRAND_GEOSITES_FILTERED = (
    "steam",
    "sony",
    "nintendo",
    "disney",
    "amazon",
    "paypal",
    "category-cn-expat",
)

# Protobuf Domain.Type enum in v2ray/xray geosite.dat
TYPE_PLAIN = 0
TYPE_REGEX = 1
TYPE_DOMAIN = 2
TYPE_FULL = 3


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _encode_bytes_field(field_num: int, data: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(data)) + data


def _encode_varint_field(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _iter_fields(buf: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            yield fn, wt, v
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            yield fn, wt, (pos, pos + ln)
            pos += ln
        elif wt == 5:
            yield fn, wt, (pos, pos + 4)
            pos += 4
        elif wt == 1:
            yield fn, wt, (pos, pos + 8)
            pos += 8
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wt}")


def decode_geosite_dat(path: Path) -> tuple[dict[str, list[tuple[int, str, list[str]]]], list[tuple[str, bytes]]]:
    """Decode geosite.dat into {code_lower: [(dtype, val_lower, [attrs])]} and raw per-entry blobs."""
    buf = path.read_bytes()
    decoded: dict[str, list[tuple[int, str, list[str]]]] = {}
    raw_entries: list[tuple[str, bytes]] = []

    for fn, wt, val in _iter_fields(buf, 0, len(buf)):
        if fn == 1 and wt == 2:
            s, e = val
            entry_blob = buf[s:e]
            code = ""
            doms: list[tuple[int, str, list[str]]] = []
            for fn2, wt2, val2 in _iter_fields(buf, s, e):
                if fn2 == 1 and wt2 == 2:
                    code = buf[val2[0]:val2[1]].decode("utf-8").lower()
                elif fn2 == 2 and wt2 == 2:
                    ds, de = val2
                    dtype, dval, attrs = 0, "", []
                    for fn3, wt3, val3 in _iter_fields(buf, ds, de):
                        if fn3 == 1 and wt3 == 0:
                            dtype = val3
                        elif fn3 == 2 and wt3 == 2:
                            dval = buf[val3[0]:val3[1]].decode("utf-8").lower().strip(".")
                        elif fn3 == 3 and wt3 == 2:
                            for fn4, wt4, val4 in _iter_fields(buf, val3[0], val3[1]):
                                if fn4 == 1 and wt4 == 2:
                                    attrs.append(buf[val4[0]:val4[1]].decode("utf-8").lower())
                    if dval:
                        doms.append((dtype, dval, attrs))
            if code:
                decoded[code] = doms
                raw_entries.append((code, entry_blob))
    return decoded, raw_entries


def encode_geosite_entry(country_code: str, domains: list[tuple[int, str]]) -> bytes:
    """Encode a GeoSite message (country_code=1, repeated Domain=2)."""
    parts = [_encode_bytes_field(1, country_code.upper().encode("utf-8"))]
    for dtype, dval in domains:
        d_parts = bytearray()
        if dtype != 0:
            d_parts.extend(_encode_varint_field(1, dtype))
        d_parts.extend(_encode_bytes_field(2, dval.encode("utf-8")))
        parts.append(_encode_bytes_field(2, bytes(d_parts)))
    return b"".join(parts)


def _norm_host(d: str) -> str:
    d = d.strip().rstrip(".").lower()
    if not d:
        return ""
    if not d.isascii():
        d = d.encode("idna").decode("ascii")
    return d


def _suffixes(d: str) -> list[str]:
    parts = d.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def _covered(d: str, exact_set: set[str], suffix_set: set[str]) -> bool:
    if d in exact_set or d in suffix_set:
        return True
    parts = d.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def _collapse_suffixes(domains: set[str]) -> list[str]:
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if not any(".".join(parts[i:]) in kept for i in range(1, len(parts))):
            kept.add(d)
    return sorted(kept)


def _load_custom_proxy_domains() -> tuple[set[str], set[str]]:
    """Strictly parse custom-proxy.txt: ONLY verifiable full:<fqdn> or domain:<fqdn> allowed (no keyword/regexp/geosite)."""
    path = ROOT / "custom-proxy.txt"
    exact: set[str] = set()
    suffix: set[str] = set()
    if not path.is_file():
        return exact, suffix
    bad: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        if ":" in s:
            prefix, rest = s.split(":", 1)
            prefix = prefix.strip().lower()
            if prefix not in ("full", "domain"):
                bad.append(f"  line {idx}: {s!r} (only 'full:<fqdn>' and 'domain:<fqdn>' are allowed; keyword/regexp/geosite forbidden)")
                continue
        else:
            prefix, rest = "domain", s
        if "*" in rest or "/" in rest or " " in rest:
            bad.append(f"  line {idx}: {s!r} (wildcards/CIDRs/spaces forbidden in custom-proxy.txt)")
            continue
        try:
            d = _norm_host(rest)
        except Exception:
            bad.append(f"  line {idx}: {s!r} (invalid domain encoding)")
            continue
        if not d or "." not in d or IPV4_LITERAL_RE.match(d) or not VALID_FQDN_RE.match(d):
            bad.append(f"  line {idx}: {s!r} (must be a valid multi-label FQDN, not bare TLD or IP)")
            continue
        if prefix == "full":
            exact.add(d)
        else:
            suffix.add(d)
    if bad:
        raise RuntimeError(
            "INVALID_CUSTOM_PROXY_SYNTAX: custom-proxy.txt only permits verifiable full:<fqdn> or domain:<fqdn> "
            "so DNS isolation cannot be bypassed by keyword/regexp/geosite rules:\n" + "\n".join(bad)
        )
    return exact, suffix


def build_strict_categories(
    gs: dict[str, list[tuple[int, str, list[str]]]],
    policy: dict,
) -> tuple[list[tuple[int, str]], list[tuple[int, str]], dict]:
    """Compute strictly disjoint CN-STRICT and OVERSEAS-STRICT domain lists."""
    steam_cn_dl = {_norm_host(x["host"]) for x in policy["steam_cn_download_hosts"]}
    dom_indep_suffix = {_norm_host(x) for x in policy["domestic_independent_cn_suffixes"]}
    dom_split_suffix = {_norm_host(x) for x in policy.get("domestic_split_cn_suffixes", [])}
    dom_split_exact = {_norm_host(x) for x in policy.get("domestic_split_cn_exact", [])}
    cn_noise_strip = {_norm_host(x) for x in policy.get("cn_noise_strip_exact", [])}
    custom_proxy_exact, custom_proxy_suffix = _load_custom_proxy_domains()

    # 1. Build OVERSEAS-STRICT
    ov_suffix: set[str] = set()
    ov_exact: set[str] = set()

    for h in policy["four_fixed_overseas"]:
        ov_exact.add(_norm_host(h))
    for key in (
        "apple_force_proxy_suffixes",
        "microsoft_force_proxy_suffixes",
        "google_force_proxy_suffixes",
        "steam_overseas_and_core_proxy_suffixes",
        "tiktok_overseas_suffixes",
        "overseas_core_supplement_suffixes",
    ):
        for d in policy[key]:
            ov_suffix.add(_norm_host(d))
    for key in (
        "apple_force_proxy_exact",
        "microsoft_force_proxy_exact",
        "steam_overseas_and_core_proxy_exact",
        "overseas_core_supplement_exact",
    ):
        for d in policy[key]:
            ov_exact.add(_norm_host(d))

    # Keep Windows-only custom-proxy.txt out of shared canonical OVERSEAS-STRICT so Shadowrocket does not
    # unilaterally inherit Windows custom-proxy.txt without custom-direct.txt / custom-block.txt.
    # (Windows Layer 1 emits custom-proxy rules directly in whitelist.json; below we still enforce the
    # CUSTOM_PROXY_DNS_CONFLICT gate and ensure CN-STRICT never contains custom-proxy entries.)

    # Full overseas brand geosites (Apple, Microsoft, Google, GitHub, AI, geolocation-!cn, etc.)
    for tag in OVERSEAS_BRAND_GEOSITES_FULL:
        for dtype, dval, _ in gs.get(tag, []):
            d = _norm_host(dval)
            if not d or "." not in d:
                continue
            if d in steam_cn_dl:
                continue
            # Do not pull verified domestic independent CN ops from broad geolocation-!cn
            if tag == "geolocation-!cn" and _covered(d, set(), dom_indep_suffix):
                continue
            if dtype == TYPE_DOMAIN:
                ov_suffix.add(d)
            elif dtype == TYPE_FULL:
                ov_exact.add(d)

    # Filtered overseas brand geosites (Steam, Sony, Nintendo, Disney, Amazon, PayPal, category-cn-expat)
    for tag in OVERSEAS_BRAND_GEOSITES_FILTERED:
        for dtype, dval, _ in gs.get(tag, []):
            d = _norm_host(dval)
            if not d or "." not in d:
                continue
            if d in steam_cn_dl:
                continue
            if _covered(d, set(), dom_indep_suffix):
                continue
            if dtype == TYPE_DOMAIN:
                ov_suffix.add(d)
            elif dtype == TYPE_FULL:
                ov_exact.add(d)

    # Remove shared infra bare suffixes that must NEVER be blanket-proxied as suffixes
    for bad_suf in ("akadns.net", "edgesuite.net", "amazonaws.com", "cloudfront.net"):
        ov_suffix.discard(bad_suf)
    # Remove any domestic independent CN suffix that could conflict with verified domestic ops
    for d in list(ov_suffix):
        if _covered(d, set(), dom_indep_suffix) and d not in {
            _norm_host(x) for x in (
                *policy["apple_force_proxy_suffixes"],
                *policy["microsoft_force_proxy_suffixes"],
                *policy["google_force_proxy_suffixes"],
            )
        } and d not in custom_proxy_suffix:
            ov_suffix.discard(d)
    for d in list(ov_exact):
        if d in steam_cn_dl:
            ov_exact.discard(d)

    ov_suffix_collapsed = _collapse_suffixes(ov_suffix)
    ov_suffix_set = set(ov_suffix_collapsed)
    ov_exact_clean = sorted(d for d in ov_exact if not _covered(d, set(), ov_suffix_set))

    # Build ancestor set of ALL protected overseas domains + overseas pure-ad suffixes
    # (Any domestic suffix that is an ancestor of an overseas domain MUST NOT enter CN-STRICT domestic DNS!)
    overseas_ad_suffixes = {_norm_host(x) for x in policy["adblock"]["strict_foreign_ad_suffixes"]}
    protected_exact = set(ov_exact_clean)
    protected_suffix = set(ov_suffix_set) | overseas_ad_suffixes
    protected_ancestors: set[str] = set()
    for d in protected_exact | protected_suffix:
        for s in _suffixes(d):
            protected_ancestors.add(s)

    # 2. Build CN-STRICT from BOTH gs["cn"] AND gs["geolocation-cn"] (recovers 1,200+ explicit .cn banks/gov
    #    that Loyalsoldier deduplicated out of `cn` in favor of bare `tld-cn`, while NEVER allowing bare `.cn`!)
    cn_suffix: set[str] = set()
    cn_exact: set[str] = set()

    for d in dom_indep_suffix | dom_split_suffix:
        if d and "." in d:
            cn_suffix.add(d)
    for d in dom_split_exact:
        if d and "." in d:
            cn_exact.add(d)

    for tag in ("cn", "geolocation-cn"):
        for dtype, dval, _ in gs.get(tag, []):
            d = _norm_host(dval)
            if not d or "." not in d:
                continue
            if d in cn_noise_strip:
                continue
            if dtype == TYPE_DOMAIN:
                cn_suffix.add(d)
            elif dtype == TYPE_FULL:
                cn_exact.add(d)

    # Hard DNS-isolation gate for custom-proxy.txt:
    # If a user adds a subdomain of a broad domestic parent (e.g. full:foo.baidu.com under baidu.com),
    # v2rayN SimpleDNS cannot isolate its DNS without breaking all of baidu.com -> FAIL FAST instead of silently leaking!
    custom_dns_conflicts: list[str] = []
    for cd in sorted(custom_proxy_exact | custom_proxy_suffix):
        parts = cd.split(".")
        strict_parents = [".".join(parts[i:]) for i in range(1, len(parts))]
        hit_parents = [p for p in strict_parents if p in cn_suffix and p not in protected_suffix]
        if hit_parents:
            custom_dns_conflicts.append(f"  {cd} is covered by domestic CN-STRICT parent {hit_parents[0]}")
    if custom_dns_conflicts:
        raise RuntimeError(
            "CUSTOM_PROXY_DNS_CONFLICT: custom-proxy.txt contains subdomain(s) under broad domestic CN-STRICT parent(s); "
            "under v2rayN SimpleDNS this would send their DNS to domestic DNS. Split the parent explicitly in policy.json "
            "or remove the conflicting custom-proxy entry:\n" + "\n".join(custom_dns_conflicts)
        )

    # Enforce strict mathematical disjointness on CN-STRICT
    withheld_parents: list[str] = []
    safe_cn_suffix: set[str] = set()
    for d in cn_suffix:
        if d in steam_cn_dl or d in cn_noise_strip:
            continue
        if _covered(d, protected_exact | custom_proxy_exact, protected_suffix | custom_proxy_suffix):
            continue
        if d in protected_ancestors:
            withheld_parents.append(d)
            continue
        safe_cn_suffix.add(d)

    cn_suffix_collapsed = _collapse_suffixes(safe_cn_suffix)
    cn_suffix_set = set(cn_suffix_collapsed)

    safe_cn_exact = sorted(
        d for d in cn_exact
        if d not in steam_cn_dl
        and d not in cn_noise_strip
        and not _covered(d, protected_exact | custom_proxy_exact, protected_suffix | custom_proxy_suffix)
        and not _covered(d, set(), cn_suffix_set)
    )

    # Hard mathematical zero-overlap assertions
    for d in protected_exact | protected_suffix:
        if _covered(d, set(safe_cn_exact), cn_suffix_set):
            raise AssertionError(f"CRITICAL: Protected overseas domain {d} overlapped CN-STRICT!")
    # Also verify ZERO geolocation-!cn or category-cn-expat entries (except verified independent CN ops/Steam CN DL) leak into CN-STRICT
    for tag in ("geolocation-!cn", "category-cn-expat"):
        for dtype, dval, _ in gs.get(tag, []):
            if dtype not in (TYPE_DOMAIN, TYPE_FULL):
                continue
            d = _norm_host(dval)
            if not d or "." not in d or d in steam_cn_dl or _covered(d, set(), dom_indep_suffix):
                continue
            if _covered(d, set(safe_cn_exact), cn_suffix_set):
                raise AssertionError(f"CRITICAL: Upstream {tag} overseas domain {d} leaked into CN-STRICT!")
    for d in cn_suffix_set:
        if "." not in d:
            raise AssertionError(f"CRITICAL: Bare TLD {d} leaked into CN-STRICT!")

    cn_entries = [(TYPE_DOMAIN, d) for d in cn_suffix_collapsed] + [(TYPE_FULL, d) for d in safe_cn_exact]
    ov_entries = [(TYPE_DOMAIN, d) for d in ov_suffix_collapsed] + [(TYPE_FULL, d) for d in ov_exact_clean]

    stats = {
        "policy_version": policy["policy_version"],
        "cn_strict_suffix": len(cn_suffix_collapsed),
        "cn_strict_exact": len(safe_cn_exact),
        "cn_strict_total": len(cn_entries),
        "overseas_strict_suffix": len(ov_suffix_collapsed),
        "overseas_strict_exact": len(ov_exact_clean),
        "overseas_strict_total": len(ov_entries),
        "withheld_mixed_parents": sorted(set(withheld_parents)),
    }
    return cn_entries, ov_entries, stats


def write_srs_source_json(out_dir: Path, name: str, entries: list[tuple[int, str]]) -> Path:
    """Write sing-box rule-set source JSON (version 3) for local `sing-box rule-set compile`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dom_exact = [v for t, v in entries if t == TYPE_FULL]
    dom_suffix = [v for t, v in entries if t == TYPE_DOMAIN]
    rule: dict[str, list[str]] = {}
    if dom_exact:
        rule["domain"] = dom_exact
    if dom_suffix:
        rule["domain_suffix"] = dom_suffix
    payload = {"version": 3, "rules": [rule]}
    out_path = out_dir / f"{name}.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Append Policy v1.0 CN-STRICT & OVERSEAS-STRICT into geosite.dat")
    parser.add_argument("--in", dest="in_path", type=Path, required=True)
    parser.add_argument("--out", dest="out_path", type=Path, required=True)
    parser.add_argument("--write-sha256", type=Path, default=None)
    parser.add_argument("--write-srs-json-dir", type=Path, default=None)
    parser.add_argument("--write-stats", type=Path, default=None)
    args = parser.parse_args()

    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    gs, raw_entries = decode_geosite_dat(args.in_path)
    cn_entries, ov_entries, stats = build_strict_categories(gs, policy)

    if len(cn_entries) < 30_000:
        raise RuntimeError(f"CN-STRICT unexpectedly small: {len(cn_entries)}")
    if len(ov_entries) < 20_000:
        raise RuntimeError(f"OVERSEAS-STRICT unexpectedly small: {len(ov_entries)}")

    # Preserve all original entries (drop prior custom entries if re-running on already enriched dat)
    kept_blobs = [
        _encode_bytes_field(1, blob)
        for code, blob in raw_entries
        if code not in ("cn-strict", "overseas-strict")
    ]
    kept_blobs.append(_encode_bytes_field(1, encode_geosite_entry("CN-STRICT", cn_entries)))
    kept_blobs.append(_encode_bytes_field(1, encode_geosite_entry("OVERSEAS-STRICT", ov_entries)))

    out_bytes = b"".join(kept_blobs)
    args.out_path.parent.mkdir(parents=True, exist_ok=True)
    args.out_path.write_bytes(out_bytes)
    sha = hashlib.sha256(out_bytes).hexdigest()

    if args.write_sha256:
        args.write_sha256.write_text(f"{sha}  {args.out_path.name}\n", encoding="utf-8")

    if args.write_srs_json_dir:
        write_srs_source_json(args.write_srs_json_dir, "geosite-cn-strict", cn_entries)
        write_srs_source_json(args.write_srs_json_dir, "geosite-overseas-strict", ov_entries)

    if args.write_stats:
        args.write_stats.write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"[OK] Built Policy v{policy['policy_version']} geosite.dat ({len(out_bytes)} B, sha256={sha[:16]}...): "
        f"CN-STRICT={stats['cn_strict_total']} (withheld_parents={len(stats['withheld_mixed_parents'])}), "
        f"OVERSEAS-STRICT={stats['overseas_strict_total']}"
    )


if __name__ == "__main__":
    main()
