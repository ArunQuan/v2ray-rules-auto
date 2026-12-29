#!/usr/bin/env python3
"""Guard against unexpected upstream shrinkage in geoip/geosite .dat and .srs outputs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HARD_MINIMUMS = {
    "geoip_dat_bytes": 5_000_000,
    "geosite_dat_bytes": 5_000_000,
    "srs_geoip_count": 200,
    "srs_geosite_count": 1500,
    "geoip-cn.srs": 10_000,
    "geosite-cn.srs": 100_000,
    "geosite-geolocation-!cn.srs": 100_000,
    "geosite-google.srs": 1_000,
    "geosite-apple.srs": 5_000,
    "geosite-apple-cn.srs": 500,
    "geosite-category-ai-!cn.srs": 500,
    "geosite-microsoft@cn.srs": 500,
    "geosite-steam@cn.srs": 200,
}


def collect_metrics(publish_dir: Path, srs_dir: Path) -> dict[str, int]:
    geoip_dir = srs_dir / "rule-set-geoip"
    geosite_dir = srs_dir / "rule-set-geosite"
    metrics: dict[str, int] = {
        "geoip_dat_bytes": (publish_dir / "geoip.dat").stat().st_size,
        "geosite_dat_bytes": (publish_dir / "geosite.dat").stat().st_size,
        "srs_geoip_count": len(list(geoip_dir.glob("*.srs"))),
        "srs_geosite_count": len(list(geosite_dir.glob("*.srs"))),
    }
    for name in ("geoip-cn.srs",):
        p = geoip_dir / name
        metrics[name] = p.stat().st_size if p.is_file() else 0
    for name in (
        "geosite-cn.srs",
        "geosite-geolocation-!cn.srs",
        "geosite-google.srs",
        "geosite-apple.srs",
        "geosite-apple-cn.srs",
        "geosite-category-ai-!cn.srs",
        "geosite-microsoft@cn.srs",
        "geosite-steam@cn.srs",
    ):
        p = geosite_dir / name
        metrics[name] = p.stat().st_size if p.is_file() else 0
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publish-dir", type=Path, required=True)
    parser.add_argument("--srs-dir", type=Path, required=True)
    parser.add_argument("--prev-manifest", type=Path, default=None)
    parser.add_argument("--threshold", type=float, default=20.0, help="Max allowed shrinkage percent")
    parser.add_argument("--write-metrics", type=Path, default=None)
    args = parser.parse_args()

    cur = collect_metrics(args.publish_dir, args.srs_dir)
    if args.write_metrics:
        args.write_metrics.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")

    errors: list[str] = []
    # 1. Hard minimum floor checks
    for key, floor in HARD_MINIMUMS.items():
        val = cur.get(key, 0)
        if val < floor:
            errors.append(f"Hard minimum violated for {key}: current={val} < min={floor}")
        else:
            print(f"[OK] {key}: {val} (floor >= {floor})")

    # 2. Relative shrinkage check against previous manifest
    if args.prev_manifest and args.prev_manifest.is_file():
        prev_data = json.loads(args.prev_manifest.read_text(encoding="utf-8"))
        prev_metrics = prev_data.get("metrics") or {
            "srs_geoip_count": prev_data.get("srs_geoip_count", 0),
            "srs_geosite_count": prev_data.get("srs_geosite_count", 0),
        }
        for key, prev_val in prev_metrics.items():
            if not isinstance(prev_val, int) or prev_val <= 0 or key not in cur:
                continue
            cur_val = cur[key]
            shrink_pct = (prev_val - cur_val) / prev_val * 100.0
            if shrink_pct > args.threshold:
                errors.append(
                    f"Shrinkage alert for {key}: prev={prev_val} -> cur={cur_val} (-{shrink_pct:.1f}% > {args.threshold}%)"
                )
            else:
                delta_pct = (cur_val - prev_val) / prev_val * 100.0
                print(f"[OK] {key} delta vs prev: {prev_val} -> {cur_val} ({delta_pct:+.1f}%)")
    else:
        print("[INFO] No previous manifest metrics found; only hard minimums checked.")

    if errors:
        print("[FAIL] Upstream shrinkage guard triggered:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)

    print("[ALL PASS] Upstream shrinkage guard passed.")


if __name__ == "__main__":
    main()
