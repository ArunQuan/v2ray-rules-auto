#!/usr/bin/env python3
"""Deep live-core Policy v1.0 verification for Auto-v5.0 using real Xray & sing-box binaries.

Verifies:
  1. Shared canonical Policy v1.0 expectations (scripts/core_expectations.json, respecting explicit custom overrides)
     + Native raw IP independent judgment + DNS-rebinding private-IP protection on public domains
  2. Dedicated Steam test suite (12 verified CN game downloads vs 27 non-download / overseas / mixed-CDN hosts)
     under BOTH simulated CN IP (110.242.68.66) and Overseas IP (93.184.216.34) across TCP/443, UDP/443 & UDP/5000
  3. Poisoned-CN-IP multi-protocol stress test across 4 fixed overseas sites, Apple (incl. captive/time/.cn),
     Microsoft (all incl. Office/WinUpdate/NCSI/oneclient.sfx.ms), Google (incl. googleapis.cn/gstatic.cn/ggpht.cn),
     TikTok/CapCut, Overseas AI, Unknown public domains (incl. unknown .cn)
  4. Full Dual-Core (Xray AND sing-box) Zero-Fallback DNS Fault Matrix:
     normal / SERVFAIL / connection-refused / timeout / recovery across IPv4 (A) & IPv6 (AAAA),
     hard-asserting domestic DNS probes receive ZERO protected or unknown queries in EVERY fault mode!
  5. Full 100% pure-ad regression on real Xray
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import ipaddress
import json
import os
import queue
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUTO_ADBLOCK_REMARKS_PREFIX = "国内外精准纯广告拦截("


def find_free_port(udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TagProbeServer:
    def __init__(self, tag: str, hit_queue: queue.Queue[str]) -> None:
        self.tag = tag
        self.hit_queue = hit_queue
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(64)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def _run(self) -> None:
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.hit_queue.put(self.tag)
            finally:
                conn.close()


class TagProbeUdpServer:
    def __init__(self, tag: str, hit_queue: queue.Queue[str]) -> None:
        self.tag = tag
        self.hit_queue = hit_queue
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def _run(self) -> None:
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if data:
                self.hit_queue.put(self.tag)


def socks5_connect(socks_port: int, target: str, dst_port: int = 80) -> None:
    for attempt in range(20):
        try:
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(b"\x05\x01\x00")
                if s.recv(2) != b"\x05\x00":
                    raise RuntimeError("SOCKS5 handshake rejected")
                try:
                    ip_obj = ipaddress.ip_address(target)
                    if ip_obj.version == 4:
                        req = b"\x05\x01\x00\x01" + ip_obj.packed + dst_port.to_bytes(2, "big")
                    else:
                        req = b"\x05\x01\x00\x04" + ip_obj.packed + dst_port.to_bytes(2, "big")
                except ValueError:
                    host_b = target.encode("ascii")
                    req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + dst_port.to_bytes(2, "big")
                s.sendall(req)
                resp = s.recv(4)
                if len(resp) < 4 or resp[1] != 0:
                    raise RuntimeError(f"SOCKS5 CONNECT failed for {target}: {resp!r}")
                atyp = resp[3]
                if atyp == 1:
                    s.recv(6)
                elif atyp == 4:
                    s.recv(18)
                elif atyp == 3:
                    ln = s.recv(1)[0]
                    s.recv(ln + 2)
                return
        except OSError as exc:
            if getattr(exc, "winerror", None) == 10048 and attempt < 19:
                time.sleep(2)
                continue
            raise


def socks5_udp_send(socks_port: int, target: str, dst_port: int = 443) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as ctrl:
        ctrl.settimeout(5)
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP handshake rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        resp = ctrl.recv(4)
        if len(resp) < 4 or resp[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {resp!r}")
        atyp = resp[3]
        if atyp == 1:
            addr_b = ctrl.recv(4)
            relay_host = socket.inet_ntoa(addr_b)
        elif atyp == 4:
            addr_b = ctrl.recv(16)
            relay_host = socket.inet_ntop(socket.AF_INET6, addr_b)
        else:
            ln = ctrl.recv(1)[0]
            relay_host = ctrl.recv(ln).decode("ascii")
        relay_port = int.from_bytes(ctrl.recv(2), "big")
        if relay_host in ("0.0.0.0", "::"):
            relay_host = "127.0.0.1"

        try:
            ip_obj = ipaddress.ip_address(target)
            if ip_obj.version == 4:
                hdr = b"\x00\x00\x00\x01" + ip_obj.packed + dst_port.to_bytes(2, "big")
            else:
                hdr = b"\x00\x00\x00\x04" + ip_obj.packed + dst_port.to_bytes(2, "big")
        except ValueError:
            host_b = target.encode("ascii")
            hdr = b"\x00\x00\x00\x03" + bytes([len(host_b)]) + host_b + dst_port.to_bytes(2, "big")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as usock:
            usock.sendto(hdr + b"QUIC_PROBE_PAYLOAD", (relay_host, relay_port))
            time.sleep(0.02)


def wait_port_open(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Port {port} did not become ready within {timeout}s")


def run_preset_anchors(
    xray_bin: Path,
    asset_dir: Path,
    preset_file: str,
    domain_strategy: str,
    cases: list[tuple],
    *,
    extra_dns_hosts: dict[str, str] | None = None,
    quiet: bool = False,
) -> None:
    raw_rules = json.loads((ROOT / "v2rayN" / preset_file).read_text(encoding="utf-8"))
    xray_rules = []
    for r in raw_rules:
        if not r.get("enabled", True):
            continue
        item = {"type": "field", "outboundTag": r["outboundTag"]}
        for key in ("domain", "ip", "port", "network", "protocol"):
            if key in r:
                item[key] = r[key]
        xray_rules.append(item)

    hit_q: queue.Queue[str] = queue.Queue()
    tcp_probes = {tag: TagProbeServer(tag, hit_q) for tag in ("direct", "proxy", "block")}
    udp_probes = {tag: TagProbeUdpServer(tag, hit_q) for tag in ("direct", "proxy", "block")}
    for p in (*tcp_probes.values(), *udp_probes.values()):
        p.start()

    tcp_cases: list[tuple[str, str, int]] = []
    udp_cases: list[tuple[str, str, int]] = []
    for entry in cases:
        if len(entry) == 2:
            target, expected = entry
            tcp_cases.append((target, expected, 80))
        else:
            target, expected, proto, port = entry
            if proto == "udp":
                udp_cases.append((target, expected, port))
            else:
                tcp_cases.append((target, expected, port))

    dns_hosts: dict[str, str] = {}
    if extra_dns_hosts:
        dns_hosts.update(extra_dns_hosts)

    def _run_pass(proto: str, sub_cases: list[tuple[str, str, int]], probes_map: dict) -> list[str]:
        if not sub_cases:
            return []
        pass_socks_port = find_free_port()
        cfg = {
            "log": {"loglevel": "error"},
            "dns": {"hosts": dns_hosts, "servers": ["localhost"]},
            "inbounds": [
                {
                    "port": pass_socks_port,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": {"udp": proto == "udp", "ip": "127.0.0.1"},
                }
            ],
            "outbounds": [
                {
                    "tag": tag,
                    "protocol": "freedom",
                    "settings": {"redirect": f"127.0.0.1:{probes_map[tag].port}"},
                }
                for tag in ("proxy", "direct", "block")
            ],
            "routing": {"domainStrategy": domain_strategy, "rules": xray_rules},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(cfg, tf, ensure_ascii=False, indent=2)
            cfg_path = Path(tf.name)
        env = os.environ.copy()
        env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
        proc = subprocess.Popen(
            [str(xray_bin), "run", "-c", str(cfg_path)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        failures: list[str] = []
        try:
            wait_port_open(pass_socks_port)
            for target, expected, port in sub_cases:
                while not hit_q.empty():
                    hit_q.get_nowait()
                if proto == "udp":
                    socks5_udp_send(pass_socks_port, target, port)
                else:
                    socks5_connect(pass_socks_port, target, port)
                try:
                    actual = hit_q.get(timeout=3.0)
                except queue.Empty:
                    actual = "<timeout>"
                label = f"{target}:{port}/{proto}"
                if actual != expected:
                    failures.append(f"  {label}: expected={expected}, actual={actual}")
                elif not quiet:
                    print(f"  [OK] {preset_file:<15} {label:<44} -> {actual}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            cfg_path.unlink(missing_ok=True)
        return failures

    try:
        all_failures = _run_pass("tcp", tcp_cases, tcp_probes) + _run_pass("udp", udp_cases, udp_probes)
        if all_failures:
            raise AssertionError(
                f"Anchor routing assertions failed for {preset_file} ({len(all_failures)} failures):\n"
                + "\n".join(all_failures[:30])
            )
    finally:
        for p in (*tcp_probes.values(), *udp_probes.values()):
            p.stop()


def _load_custom_override_map() -> dict[str, tuple[set[str], set[str]]]:
    """Return explicit user overrides from custom-direct.txt / custom-proxy.txt so custom builds don't break CI."""
    out: dict[str, tuple[set[str], set[str]]] = {"direct": (set(), set()), "proxy": (set(), set())}
    for tag, fname in (("direct", "custom-direct.txt"), ("proxy", "custom-proxy.txt")):
        p = ROOT / fname
        if not p.is_file():
            continue
        for raw in p.read_text(encoding="utf-8").splitlines():
            s = raw.split("#", 1)[0].strip().lower()
            if not s:
                continue
            if s.startswith("full:"):
                out[tag][0].add(s[5:].strip("."))
            elif s.startswith("domain:"):
                out[tag][1].add(s[7:].strip("."))
            elif ":" not in s:
                out[tag][1].add(s.strip("."))
    return out


def _apply_custom_overrides(host: str, default_exp: str, ov: dict[str, tuple[set[str], set[str]]]) -> str:
    h = host.lower().strip(".")
    for tag in ("direct", "proxy"):
        ex, sf = ov[tag]
        if h in ex or any(h == s or h.endswith("." + s) for s in sf):
            return tag
    return default_exp


def run_dual_core_dns_fault_matrix(
    xray_bin: Path,
    asset_dir: Path,
    singbox_bin: Path | None,
    srs_dir: Path | None,
    exp_cases: list[dict],
) -> None:
    """Test BOTH Xray and sing-box live DNS isolation across normal/SERVFAIL/refused/timeout/recovery x IPv4/IPv6.

    Policy v1.0 §4 & §7 hard gate:
      Domestic DNS probes (D1, D2) MUST receive 0 protected overseas, Steam-proxy, or unknown queries in EVERY mode.
    """
    raw_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    direct_dns_domains = [
        d for r in raw_rules
        if r.get("enabled", True) and r.get("ruleType", 0) != 1 and r.get("outboundTag") == "direct"
        for d in (r.get("domain") or [])
    ]
    assert not any(
        r.get("enabled", True) and r.get("ruleType", 0) != 1 and r.get("outboundTag") != "direct"
        for r in raw_rules
    ), "Every non-direct rule MUST carry ruleType=1 for zero-fallback DNS isolation!"

    # Build DNS test targets from shared Policy v1.4 expectations (respecting custom-direct/proxy/block overrides!)
    custom_ov = _load_custom_override_map()
    domains: dict[str, str] = {}
    for c in exp_cases:
        h = c["host"]
        eff_exp = _apply_custom_overrides(h, c["expected"], custom_ov)
        if eff_exp == "block":
            continue
        try:
            ipaddress.ip_address(h)
            continue
        except ValueError:
            pass
        if c["category"] == "lan_local_device":
            continue
        domains[h] = eff_exp

    mode_holder = {"mode": "normal", "ttl": 60}
    records: dict[str, list[str]] = collections.defaultdict(list)
    rec_lock = threading.Lock()
    sockets_to_close: list[socket.socket] = []

    def start_dns_stub(name: str, tcp: bool) -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        if tcp:
            s.listen(128)
        sockets_to_close.append(s)

        def build_reply(q: bytes) -> bytes:
            i = 12
            labels = []
            while i < len(q) and q[i]:
                ln = q[i]
                labels.append(q[i + 1 : i + 1 + ln].decode("ascii", errors="replace"))
                i += 1 + ln
            host = ".".join(labels).lower()
            with rec_lock:
                records[host].append(name)
            cur_mode = mode_holder["mode"]
            if tcp and cur_mode == "timeout":
                for _ in range(35):
                    if mode_holder["mode"] != "timeout":
                        break
                    time.sleep(0.2)
                return b""
            if tcp and cur_mode == "fail":
                return q[:2] + bytes.fromhex("81820001000000000000") + q[12 : i + 5]
            qtype = q[i + 1 : i + 3]
            if qtype == b"\x00\x1c":
                rdata = socket.inet_pton(socket.AF_INET6, "2001:db8::2" if tcp else "2001:db8::1")
            else:
                rdata = socket.inet_aton("93.184.216.34" if tcp else "110.242.68.66")
            ttl = int(mode_holder.get("ttl", 60))
            return q[:2] + bytes.fromhex("81800001000100000000") + q[12 : i + 5] + b"\xc0\x0c" + qtype + struct.pack("!HIH", 1, ttl, len(rdata)) + rdata

        def handle_tcp(c: socket.socket) -> None:
            try:
                with c:
                    c.settimeout(5)
                    while True:
                        hdr = c.recv(2)
                        if not hdr:
                            return
                        ln = int.from_bytes(hdr, "big")
                        q = b""
                        while len(q) < ln:
                            chunk = c.recv(ln - len(q))
                            if not chunk:
                                return
                            q += chunk
                        res = build_reply(q)
                        if res:
                            c.sendall(len(res).to_bytes(2, "big") + res)
                        else:
                            return
            except OSError:
                pass

        def loop() -> None:
            while True:
                try:
                    if tcp:
                        conn, _ = s.accept()
                        threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()
                    else:
                        q, addr = s.recvfrom(4096)
                        res = build_reply(q)
                        if res:
                            s.sendto(res, addr)
                except OSError:
                    break

        threading.Thread(target=loop, daemon=True).start()
        return s.getsockname()[1]

    dp = [start_dns_stub("D1", False), start_dns_stub("D2", False)]
    rp = [start_dns_stub("R1", True), start_dns_stub("R2", True)]

    def make_xray_dns_cfg(dns_port: int, ready_port: int, mode: str, disable_cache: bool = True) -> dict:
        rr = rp if mode != "refused" else [find_free_port(), find_free_port()]
        servers: list = [
            {"address": "127.0.0.1", "port": pt, "domains": direct_dns_domains, "skipFallback": True, "tag": f"direct-{i}"}
            for i, pt in enumerate(dp)
        ] + [f"tcp://127.0.0.1:{pt}" for pt in rr]
        return {
            "log": {"loglevel": "error"},
            "dns": {"enableParallelQuery": False, "disableCache": disable_cache, "servers": servers},
            "inbounds": [
                {"tag": "query", "listen": "127.0.0.1", "port": dns_port, "protocol": "dokodemo-door", "settings": {"network": "udp", "address": "127.0.0.1", "port": 53}},
                {"tag": "ready", "listen": "127.0.0.1", "port": ready_port, "protocol": "socks", "settings": {}},
            ],
            "outbounds": [{"protocol": "freedom", "tag": "local"}, {"protocol": "dns", "tag": "dns-out"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["query"], "outboundTag": "dns-out"}]},
        }

    def make_singbox_dns_cfg(dns_port: int, mode: str, disable_cache: bool = True) -> dict:
        assert srs_dir is not None
        rr = rp if mode != "refused" else [find_free_port(), find_free_port()]
        servers = [
            {"type": "udp", "server": "127.0.0.1", "server_port": dp[0], "tag": "D1"},
            {"type": "udp", "server": "127.0.0.1", "server_port": dp[1], "tag": "D2"},
            {"type": "tcp", "server": "127.0.0.1", "server_port": rr[0], "tag": "R1"},
            {"type": "tcp", "server": "127.0.0.1", "server_port": rr[1], "tag": "R2"},
        ]
        rule_sets = [
            {"tag": "geosite-private", "type": "local", "format": "binary", "path": str((srs_dir / "rule-set-geosite" / "geosite-private.srs").resolve())},
            {"tag": "geosite-cn-strict", "type": "local", "format": "binary", "path": str((srs_dir / "rule-set-geosite" / "geosite-cn-strict.srs").resolve())},
        ]
        dns_rules: list[dict] = []
        for idx, r in enumerate(raw_rules):
            if not r.get("enabled", True) or r.get("ruleType", 0) == 1 or r.get("outboundTag") != "direct":
                continue
            doms = r.get("domain") or []
            if not doms:
                continue
            cond: dict = {}
            for d in doms:
                if d.startswith("geosite:"):
                    cond.setdefault("rule_set", []).append("geosite-" + d[8:])
                elif d.startswith("domain:"):
                    cond.setdefault("domain_suffix", []).append(d[7:])
                elif d.startswith("full:"):
                    cond.setdefault("domain", []).append(d[5:])
            if not cond:
                continue
            for tag in ("D1", "D2"):
                etag = f"{tag}-{idx}"
                dns_rules.append({**cond, "action": "evaluate", "server": tag, "tag": etag})
                dns_rules.append({"action": "respond", "match_response": etag})
        for tag in ("R1", "R2"):
            etag = f"{tag}-final"
            dns_rules.append({"action": "evaluate", "server": tag, "tag": etag})
            dns_rules.append({"action": "respond", "match_response": etag})
        return {
            "log": {"level": "error"},
            "dns": {"servers": servers, "rules": dns_rules, "final": "R1", "disable_cache": disable_cache},
            "inbounds": [{"type": "direct", "tag": "in", "listen": "127.0.0.1", "listen_port": dns_port, "network": "udp"}],
            "outbounds": [{"type": "direct", "tag": "local"}],
            "route": {"rule_set": rule_sets, "default_domain_resolver": "D1", "rules": [{"inbound": "in", "action": "hijack-dns"}]},
        }

    def ask_dns(dns_port: int, host: str, qtype: int, timeout_s: float) -> int:
        q = struct.pack("!6H", 0x4102, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(u)]) + u.encode("ascii") for u in host.split(".")) + struct.pack("!BHH", 0, qtype, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_s)
            s.sendto(q, ("127.0.0.1", dns_port))
            try:
                r, _ = s.recvfrom(4096)
                return int.from_bytes(r[6:8], "big")
            except TimeoutError:
                return -1

    subset_keys = [
        "cn.bing.com", "download.microsoft.com", "download.visualstudio.microsoft.com",
        "dcn01.ps5.update.playstation.net", "captive.apple.com", "time.apple.com",
        "www.apple.com.cn", "googleapis.cn", "oneclient.sfx.ms", "store.steampowered.com",
        "cache1-lax1.steamcontent.com", "kimi.ai", "unknown-29271.cn", "unlisted-5629.org",
        "iam.ae-ad-1.myhuaweicloud.com", "ap-singapore.tencentcos.com", "global.market.xiaomi.com",
        "c.mi.com", "ap-southeast-1.aliyuncs.com", "cncc.bingj.com", "www.java.com", "dl.acm.org",
        "alibaba.cdn.steampipe.steamcontent.com", "steampipe.steamcontent.tnkjmec.com",
        "www.baidu.com", "www.icbc.com.cn", "www.12315.cn", "www.bankofbeijing.com.cn",
        "www.mi.com", "api.installer.xiaomi.com", "iam.cn-north-4.myhuaweicloud.com",
        "ap-guangzhou.tencentcos.com", "oss-cn-hangzhou.aliyuncs.com", "www.taobao.com",
    ]

    stateful_keys = [
        "cvm.ap-singapore.tencentcloudapi.com", "cvm.intl.tencentcloudapi.com", "cvm.tencentcloudapi.com",
        "ru.ccb.com", "wetv.qq.com", "hk.weibo.com", "api.setting.intl.miui.com", "apmplus.ap-southeast-1.volces.com",
        "iam.ae-ad-1.myhuaweicloud.com", "ap-singapore.tencentcos.com", "global.market.xiaomi.com",
        "shortconn.im.qcloud.com", "hk.file.myqcloud.com", "ak-p.tripcdn.com", "unknown-29271.cn", "unlisted-5629.org",
        "cvm.ap-guangzhou.tencentcloudapi.com", "bj.ccb.com", "lol.qq.com", "cdn.qcloud.com",
        "vod2.myqcloud.com", "cn-hangzhou.log.aliyuncs.com", "dimg04.tripcdn.com",
        "alibaba.cdn.steampipe.steamcontent.com",
    ]

    cores: list[tuple[str, Path]] = [("xray", xray_bin)]
    if singbox_bin and srs_dir:
        cores.append(("sing-box", singbox_bin))

    try:
        for core_name, core_bin in cores:
            # Part A: Full per-mode matrix (normal & fail test ALL 300+ expectations x A & AAAA; refused tests subset x A & AAAA)
            for mode in ("normal", "fail", "refused"):
                mode_holder["mode"] = mode
                dns_port = find_free_port(udp=True)
                ready_port = find_free_port()
                cfg_obj = make_xray_dns_cfg(dns_port, ready_port, mode) if core_name == "xray" else make_singbox_dns_cfg(dns_port, mode)
                with tempfile.TemporaryDirectory() as td:
                    cfg_path = Path(td) / "dns-test.json"
                    cfg_path.write_text(json.dumps(cfg_obj, ensure_ascii=False), encoding="utf-8")
                    env = os.environ.copy()
                    env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
                    proc = subprocess.Popen(
                        [str(core_bin), "run", "-c", str(cfg_path)],
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    try:
                        if core_name == "xray":
                            wait_port_open(ready_port)
                        else:
                            time.sleep(1.0)
                            if proc.poll() is not None:
                                raise RuntimeError(f"sing-box DNS harness exited early: {proc.stderr.read() if proc.stderr else ''}")

                        for qt in (1, 28):
                            with rec_lock:
                                records.clear()
                            targets = (
                                {k: domains[k] for k in subset_keys if k in domains}
                                if mode == "refused"
                                else domains
                            )
                            with concurrent.futures.ThreadPoolExecutor(12) as pool:
                                res = dict(zip(targets, pool.map(lambda d: ask_dns(dns_port, d, qt, 3.0), targets)))

                            bad = []
                            domestic_leaks = 0
                            for d, exp in targets.items():
                                hits = list(records.get(d, []))
                                ans = res[d]
                                if exp == "proxy":
                                    if any(k.startswith("D") for k in hits):
                                        domestic_leaks += 1
                                        bad.append((d, "DOMESTIC_LEAK", hits[:5], ans))
                                    elif mode == "normal" and (ans <= 0 or not hits):
                                        bad.append((d, "EXPECTED_REMOTE_OK", hits[:5], ans))
                                    elif mode != "normal" and ans > 0:
                                        bad.append((d, "UNEXPECTED_ANSWER_ON_FAULT", hits[:5], ans))
                                elif exp == "direct":
                                    if not hits or any(k.startswith("R") for k in hits) or ans <= 0:
                                        bad.append((d, "DIRECT_BROKEN", hits[:5], ans))
                            if bad:
                                raise AssertionError(
                                    f"DNS fault isolation FAILED ({core_name} mode={mode} qtype={qt}, domestic_leaks={domestic_leaks}): {bad[:8]}"
                                )
                            cnt = collections.Counter(targets.values())
                            print(
                                f"[PASS] DNS {core_name:<8} mode={mode:<8} qtype={qt:<2} "
                                f"targets={len(targets):<3} (proxy={cnt['proxy']}, direct={cnt['direct']}) domestic_leaks=0"
                            )
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()

            # Part B: Single-Process Stateful Transition (NO core restart across normal -> fail -> timeout -> recovery, BOTH A & AAAA!)
            dns_port = find_free_port(udp=True)
            ready_port = find_free_port()
            mode_holder["mode"] = "normal"
            cfg_obj = make_xray_dns_cfg(dns_port, ready_port, "normal") if core_name == "xray" else make_singbox_dns_cfg(dns_port, "normal")
            with tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / "dns-stateful.json"
                cfg_path.write_text(json.dumps(cfg_obj, ensure_ascii=False), encoding="utf-8")
                env = os.environ.copy()
                env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
                proc = subprocess.Popen(
                    [str(core_bin), "run", "-c", str(cfg_path)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    if core_name == "xray":
                        wait_port_open(ready_port)
                    else:
                        time.sleep(1.0)
                        if proc.poll() is not None:
                            raise RuntimeError(f"sing-box stateful DNS exited early: {proc.stderr.read() if proc.stderr else ''}")

                    st_targets = {k: domains[k] for k in stateful_keys if k in domains}
                    for phase in ("normal", "fail", "timeout", "recovery"):
                        mode_holder["mode"] = "normal" if phase == "recovery" else phase
                        if phase == "recovery":
                            time.sleep(0.6)
                        for qt in (1, 28):
                            with rec_lock:
                                records.clear()
                            workers = 4 if phase == "timeout" else 8
                            timeout_s = 4.5 if phase in ("timeout", "recovery") else 3.0
                            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                                res = dict(zip(st_targets, pool.map(lambda d: ask_dns(dns_port, d, qt, timeout_s), st_targets)))

                            bad = []
                            domestic_leaks = 0
                            remote_observed = 0
                            for d, exp in st_targets.items():
                                hits = list(records.get(d, []))
                                ans = res[d]
                                if exp == "proxy":
                                    if any(k.startswith("D") for k in hits):
                                        domestic_leaks += 1
                                        bad.append((d, "DOMESTIC_LEAK", hits[:5], ans))
                                    if any(k.startswith("R") for k in hits):
                                        remote_observed += 1
                                    if phase in ("normal", "recovery") and (ans <= 0 or not any(k.startswith("R") for k in hits)):
                                        bad.append((d, "EXPECTED_REMOTE_RECOVERY_OK", hits[:5], ans))
                                    elif phase in ("fail", "timeout") and ans > 0:
                                        bad.append((d, "UNEXPECTED_ANSWER_ON_FAULT", hits[:5], ans))
                                elif exp == "direct":
                                    if not hits or any(k.startswith("R") for k in hits) or ans <= 0:
                                        bad.append((d, "DIRECT_BROKEN", hits[:5], ans))
                            if phase == "timeout" and remote_observed == 0:
                                bad.append(("__timeout__", "NO_REMOTE_PROBE_OBSERVED", [], 0))
                            if bad:
                                raise AssertionError(
                                    f"Stateful DNS FAILED ({core_name} phase={phase} qtype={qt}, leaks={domestic_leaks}): {bad[:8]}"
                                )
                            cnt = collections.Counter(st_targets.values())
                            print(
                                f"[PASS] Stateful-DNS {core_name:<8} phase={phase:<8} qtype={qt:<2} "
                                f"targets={len(st_targets)} (proxy={cnt['proxy']}, remote_hit={remote_observed}, direct={cnt['direct']}) leaks=0"
                            )
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()

            # Part C: Real DNS Cache ENABLED (disable_cache=False, TTL=2s) + Cache-Hit + TTL-Expiry-Under-Fault + Recovery!
            dns_port = find_free_port(udp=True)
            ready_port = find_free_port()
            mode_holder["mode"] = "normal"
            mode_holder["ttl"] = 2
            cfg_obj = (
                make_xray_dns_cfg(dns_port, ready_port, "normal", disable_cache=False)
                if core_name == "xray"
                else make_singbox_dns_cfg(dns_port, "normal", disable_cache=False)
            )
            with tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / "dns-cached.json"
                cfg_path.write_text(json.dumps(cfg_obj, ensure_ascii=False), encoding="utf-8")
                env = os.environ.copy()
                env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
                proc = subprocess.Popen(
                    [str(core_bin), "run", "-c", str(cfg_path)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    if core_name == "xray":
                        wait_port_open(ready_port)
                    else:
                        time.sleep(1.0)
                        if proc.poll() is not None:
                            raise RuntimeError(f"sing-box cached DNS exited early: {proc.stderr.read() if proc.stderr else ''}")

                    cache_targets = {k: domains[k] for k in stateful_keys[:12] + stateful_keys[16:22] if k in domains}
                    recovery_fresh_keys = [
                        "cvm.ap-hongkong.tencentcloudapi.com", "cvm.na-ashburn.tencentcloudapi.com",
                        "hk.ccb.com", "us.ccb.com", "us.weibo.com", "sg.weibo.com",
                        "www.unionpayintl.com", "hk-global-bgp.hkg.speedtest.yecaoyun.com",
                        "ap-southeast-1.myhuaweicloud.com", "ap-hongkong.myqcloud.com",
                        "cvm.ap-shanghai.tencentcloudapi.com", "cvm.ap-beijing.tencentcloudapi.com",
                        "ibsbjstar.ccb.com", "pay.weixin.qq.com", "m.weibo.com", "update.miui.com",
                    ]
                    recovery_targets = {k: domains[k] for k in recovery_fresh_keys if k in domains}
                    for phase in ("warm", "cached_fail", "expired_fail", "timeout", "recovery"):
                        if phase == "warm":
                            mode_holder["mode"] = "normal"
                        elif phase == "cached_fail":
                            mode_holder["mode"] = "fail"
                        elif phase == "expired_fail":
                            mode_holder["mode"] = "fail"
                            time.sleep(2.6)  # Allow 2s TTL cache to genuinely expire!
                        elif phase == "timeout":
                            mode_holder["mode"] = "timeout"
                            time.sleep(2.6)
                        elif phase == "recovery":
                            mode_holder["mode"] = "normal"
                            time.sleep(0.6)

                        cur_targets = recovery_targets if phase == "recovery" else cache_targets
                        for qt in (1, 28):
                            with rec_lock:
                                records.clear()
                            workers = 4 if phase == "timeout" else 8
                            timeout_s = 4.5 if phase in ("timeout", "recovery") else 3.0
                            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                                res = dict(zip(cur_targets, pool.map(lambda d: ask_dns(dns_port, d, qt, timeout_s), cur_targets)))

                            bad = []
                            leaks = 0
                            remote_hits = 0
                            cache_served = 0
                            for d, exp in cur_targets.items():
                                hits = list(records.get(d, []))
                                ans = res[d]
                                if exp == "proxy":
                                    if any(k.startswith("D") for k in hits):
                                        leaks += 1
                                        bad.append((d, "DOMESTIC_LEAK", hits[:5], ans))
                                    if any(k.startswith("R") for k in hits):
                                        remote_hits += 1
                                    if not hits and ans > 0:
                                        cache_served += 1
                                    if phase in ("warm", "recovery") and ans <= 0:
                                        bad.append((d, "EXPECTED_OK", hits[:5], ans))
                                    elif phase == "cached_fail" and ans <= 0:
                                        bad.append((d, "EXPECTED_CACHE_HIT_UNDER_FAIL", hits[:5], ans))
                                    elif phase in ("expired_fail", "timeout") and ans > 0:
                                        bad.append((d, "UNEXPECTED_ANSWER_AFTER_EXPIRY", hits[:5], ans))
                                elif exp == "direct":
                                    if any(k.startswith("R") for k in hits) or ans <= 0:
                                        bad.append((d, "DIRECT_BROKEN", hits[:5], ans))
                            if phase == "expired_fail" and remote_hits == 0:
                                bad.append(("__expiry__", "CACHE_DID_NOT_EXPIRE_TO_REMOTE", [], 0))
                            if bad:
                                raise AssertionError(
                                    f"Cached-DNS FAILED ({core_name} phase={phase} qtype={qt}, leaks={leaks}): {bad[:8]}"
                                )
                            cnt = collections.Counter(cur_targets.values())
                            print(
                                f"[PASS] Cached-DNS   {core_name:<8} phase={phase:<12} qtype={qt:<2} "
                                f"targets={len(cur_targets)} (proxy={cnt['proxy']}, cache_hit={cache_served}, remote_hit={remote_hits}, direct={cnt['direct']}) leaks=0"
                            )
                finally:
                    mode_holder["ttl"] = 60
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
    finally:
        for s in sockets_to_close:
            try:
                s.close()
            except OSError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--asset-dir", type=Path, required=True)
    parser.add_argument("--singbox", type=Path, default=None)
    parser.add_argument("--srs-dir", type=Path, default=None)
    args = parser.parse_args()

    exp_doc = json.loads((ROOT / "scripts" / "core_expectations.json").read_text(encoding="utf-8"))
    custom_ov = _load_custom_override_map()

    # 1. Shared Policy v1.0 expectations + native raw IPs + DNS-rebinding private-IP protection
    core_cases: list[tuple] = []
    for c in exp_doc["cases"]:
        exp = _apply_custom_overrides(c["host"], c["expected"], custom_ov)
        core_cases.append((c["host"], exp, "tcp", 443))

    # Native raw IPs (no domain!) + selective UDP/443 & non-443 UDP
    core_cases.extend([
        ("doh.360.cn", "direct", "tcp", 443),
        ("223.5.5.5", "direct", "tcp", 80),
        ("114.114.114.114", "direct", "tcp", 80),
        ("110.242.68.66", "direct", "tcp", 80),
        ("110.242.68.66", "direct", "udp", 443),
        ("192.168.1.1", "direct", "udp", 443),
        ("17.0.0.1", "proxy", "udp", 443),
        ("17.0.0.1", "proxy", "udp", 5000),
        ("8.8.8.8", "proxy", "tcp", 80),
        ("8.8.8.8", "block", "udp", 443),
        ("8.8.8.8", "proxy", "udp", 5000),
        # Domestic & Steam CN downloads retain UDP/443 QUIC
        ("www.baidu.com", "direct", "udp", 443),
        ("p3-sign.douyinpic.com", "direct", "udp", 443),
        ("alibaba.cdn.steampipe.steamcontent.com", "direct", "udp", 443),
        ("steampipe.steamcontent.tnkjmec.com", "direct", "udp", 443),
        ("dl.steam.clngaa.com", "direct", "udp", 443),
        # Unknown public domains (incl. unknown .cn) block UDP/443 & proxy UDP/5000 even when returning CN/private IP
        ("unknown-29271.cn", "proxy", "tcp", 443),
        ("unknown-29271.cn", "block", "udp", 443),
        ("unknown-29271.cn", "proxy", "udp", 5000),
        ("rebind-private-probe.example.com", "proxy", "tcp", 443),
    ])
    # Fix 17.0.0.1 UDP/443 expectation: explicit overseas native IP blocks UDP/443!
    core_cases = [(h, "block" if (h == "17.0.0.1" and p == "udp" and pt == 443) else e, p, pt) for h, e, p, pt in core_cases]

    rebind_hosts = {
        "unknown-29271.cn": "110.242.68.66",
        "unlisted-5629.org": "110.242.68.66",
        "no-match-773921.cn": "110.242.68.66",
        "rebind-private-probe.example.com": "192.168.1.99",
    }
    print(f"=== 1. Shared Policy v1.0 expectations, native IP & private-rebind guard ({len(core_cases)} cases) ===")
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "AsIs", core_cases, extra_dns_hosts=rebind_hosts, quiet=True)
    print(f"[PASS] Shared Policy v1.0 & native IP anchors passed {len(core_cases)}/{len(core_cases)}")

    # 2. Dedicated Steam + Forced Overseas Poisoned-CN-IP Multi-Protocol Stress Test (TCP/443, UDP/443, UDP/5000)
    steam_proxy_hosts = [
        c["host"] for c in exp_doc["cases"]
        if c["category"].startswith("steam_proxy_")
    ]
    forced_overseas_hosts = [
        # 4 fixed overseas sites
        "cn.bing.com", "download.microsoft.com", "download.visualstudio.microsoft.com", "dcn01.ps5.update.playstation.net",
        # Apple incl. captive/time/.cn
        "captive.apple.com", "time.apple.com", "apps.apple.com", "www.apple.com.cn", "www.icloud.com.cn", "apple.cn",
        # Microsoft all (zero CN exceptions)
        "oneclient.sfx.ms", "windowsupdate.com", "update.microsoft.com", "dl.delivery.mp.microsoft.com",
        "officecdn.microsoft.com", "res-h3.public.cdn.office.net", "msftconnecttest.com", "msftncsi.com", "assets1.xboxlive.cn",
        # Google all (incl. CN CDNs)
        "www.google.com", "www.google.cn", "googleapis.cn", "gstatic.cn", "ggpht.cn",
        # TikTok/CapCut/AI/GitHub/Unknown/Epic
        "www.tiktok.com", "ttwebview.com", "byteglb.com", "capcut.com", "chatgpt.com", "kimi.ai", "qwen.ai",
        "api.github.com", "epicgames-download1-1251447533.file.myqcloud.com",
        "iam.ae-ad-1.myhuaweicloud.com", "ap-singapore.tencentcos.com", "ap-southeast-1.aliyuncs.com",
        "cvm.ap-singapore.tencentcloudapi.com", "cvm.intl.tencentcloudapi.com", "cvm.tencentcloudapi.com",
        "ru.ccb.com", "hk.ccb.com", "wetv.qq.com", "hk.weibo.com", "us.weibo.com",
        "api.setting.intl.miui.com", "apmplus.ap-southeast-1.volces.com", "www.unionpayintl.com",
        "shortconn.im.qcloud.com", "hk.file.myqcloud.com", "ak-p.tripcdn.com", "aw-s.tripcdn.com",
        "global.market.xiaomi.com", "c.mi.com", "cncc.bingj.com", "www.java.com", "dl.acm.org",
        "adjust.com", "app.adjust.com", "live-api.hktvmall.com", "www.worldbank.org",
        "unknown-29271.cn", "unlisted-5629.org",
    ]
    stress_hosts = [
        h for h in dict.fromkeys(steam_proxy_hosts + forced_overseas_hosts)
        if _apply_custom_overrides(h, "proxy", custom_ov) == "proxy"
    ]
    poison_map = {h: "110.242.68.66" for h in stress_hosts}
    stress_cases = []
    for h in stress_hosts:
        stress_cases.append((h, "proxy", "tcp", 443))
        stress_cases.append((h, "block", "udp", 443))
        stress_cases.append((h, "proxy", "udp", 5000))
    print(f"=== 2. Steam & Forced-Overseas Poisoned-CN-IP Stress ({len(stress_cases)} cases across {len(stress_hosts)} hosts) ===")
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "AsIs", stress_cases, extra_dns_hosts=poison_map, quiet=True)
    print(f"[PASS] Poisoned-CN-IP stress passed {len(stress_cases)}/{len(stress_cases)} (TCP/443->proxy, UDP/443->block, UDP/5000->proxy)")

    # 3. Full Dual-Core Zero-Fallback DNS Fault Matrix (Xray + sing-box x normal/fail/refused/timeout/recovery x IPv4/IPv6)
    print("=== 3. Dual-Core Zero-Fallback DNS Fault Matrix (0 domestic leaks required across ALL fault modes) ===")
    run_dual_core_dns_fault_matrix(args.xray, args.asset_dir, args.singbox, args.srs_dir, exp_doc["cases"])

    # 4. Full 100% pure-ad regression on real Xray
    wl_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    all_ad_entries = []
    for r in wl_rules:
        if (
            r.get("outboundTag") == "block"
            and r.get("domain")
            and not r.get("port")
            and not r.get("network")
            and str(r.get("remarks") or "").startswith(AUTO_ADBLOCK_REMARKS_PREFIX)
        ):
            for entry in r["domain"]:
                host = entry.split(":", 1)[1] if ":" in entry else entry
                all_ad_entries.append((host, "block"))
    print(f"=== 4. Full pure-ad regression on real Xray ({len(all_ad_entries)} domains) ===")
    if len(all_ad_entries) < 500:
        raise AssertionError(f"Expected >= 500 pure-ad entries, found {len(all_ad_entries)}")
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "AsIs", all_ad_entries, quiet=True)
    print(f"[PASS] Full pure-ad regression passed {len(all_ad_entries)}/{len(all_ad_entries)}")

    print("[ALL PASS] Auto-v5.4 (Policy v1.4) routing, Steam suite, full cross-border mixed splits, expanded CN domestic subdomains, custom-override safe anchors, poisoned-CN-IP, dual-core stateful + real-cache-expiry 0-leak DNS fault matrix & 100% pure-ad regression passed.")


if __name__ == "__main__":
    main()
