#!/usr/bin/env python3
"""Run real Xray routing anchor assertions against all 4 v2rayN presets (zero external network dependency)."""

from __future__ import annotations

import argparse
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


class TagProbeServer:
    """Local TCP listener that records which Xray outbound tag received the connection."""

    def __init__(self, tag: str, hit_queue: queue.Queue[str]) -> None:
        self.tag = tag
        self.hit_queue = hit_queue
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(32)
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.hit_queue.put(self.tag)
                conn.sendall(b"OK")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


class TagProbeUdpServer:
    """Local UDP listener that records which Xray outbound tag received the UDP packet."""

    def __init__(self, tag: str, hit_queue: queue.Queue[str]) -> None:
        self.tag = tag
        self.hit_queue = hit_queue
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if data:
                self.hit_queue.put(self.tag)
                try:
                    self.sock.sendto(b"OK", addr)
                except OSError:
                    pass


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _encode_socks5_addr(target: str) -> bytes:
    try:
        ip_obj = ipaddress.ip_address(target)
        if ip_obj.version == 4:
            return b"\x01" + ip_obj.packed
        return b"\x04" + ip_obj.packed
    except ValueError:
        raw_host = target.encode("ascii")
        return b"\x03" + bytes([len(raw_host)]) + raw_host


def socks5_connect(socks_port: int, target: str, target_port: int = 80) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
        s.settimeout(5)
        # Greeting: SOCKS5, 1 method, no-auth
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        if resp != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 handshake failed: {resp!r}")

        addr_part = _encode_socks5_addr(target)
        req = b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port)
        s.sendall(req)
        reply = s.recv(10)
        if len(reply) < 2 or reply[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed for {target}: {reply!r}")
        # Trigger payload exchange so freedom redirect connects to probe listener
        try:
            s.sendall(b"PING")
            s.recv(16)
        except OSError:
            pass


def socks5_udp_send(socks_port: int, target: str, target_port: int = 443) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as ctrl:
        ctrl.settimeout(5)
        ctrl.sendall(b"\x05\x01\x00")
        resp = ctrl.recv(2)
        if resp != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 UDP handshake failed: {resp!r}")
        # CMD=0x03 (UDP ASSOCIATE), 0.0.0.0:0
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = ctrl.recv(10)
        if len(reply) < 10 or reply[1] != 0x00:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {reply!r}")
        relay_port = struct.unpack("!H", reply[8:10])[0]
        pkt = b"\x00\x00\x00" + _encode_socks5_addr(target) + struct.pack("!H", target_port) + b"QUIC-PING"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.settimeout(1.5)
            udp_sock.sendto(pkt, ("127.0.0.1", relay_port))
            try:
                udp_sock.recvfrom(64)
            except OSError:
                pass


def wait_port_open(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Xray SOCKS port {port} did not become ready within {timeout}s")


def run_preset_anchors(
    xray_bin: Path,
    asset_dir: Path,
    preset_file: str,
    domain_strategy: str,
    cases: list[tuple[str, str]] | list[tuple[str, str, str, int]],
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

    socks_port = find_free_port()
    # Bind separate outbounds with TCP/UDP redirect via freedom; for UDP probes we route via udp-specific port
    # Note: Xray freedom redirect supports both TCP and UDP on the same port number; bind same port if available or test in two passes.
    # For reliability across Windows/Linux, run TCP cases with TCP probe ports and UDP cases with UDP probe ports.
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

    def _run_pass(proto: str, sub_cases: list[tuple[str, str, int]], probes_map: dict) -> list[str]:
        if not sub_cases:
            return []
        pass_socks_port = find_free_port()
        cfg = {
            "log": {"loglevel": "error"},
            "dns": {
                "hosts": {
                    "cn-ip-fallback-probe.unlisted-test-99173.com": "110.242.68.66",
                    "us-ip-fallback-probe.unlisted-test-99173.com": "93.184.216.34",
                },
                "servers": ["localhost"],
            },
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
                    "tag": "proxy",
                    "protocol": "freedom",
                    "settings": {"redirect": f"127.0.0.1:{probes_map['proxy'].port}"},
                },
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {"redirect": f"127.0.0.1:{probes_map['direct'].port}"},
                },
                {
                    "tag": "block",
                    "protocol": "freedom",
                    "settings": {"redirect": f"127.0.0.1:{probes_map['block'].port}"},
                },
            ],
            "routing": {
                "domainStrategy": domain_strategy,
                "rules": xray_rules,
            },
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
                else:
                    print(f"  [OK] {preset_file:<19} {label:<42} -> {actual}")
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
                f"Anchor routing assertions failed for {preset_file}:\n" + "\n".join(all_failures)
            )
    finally:
        for p in (*tcp_probes.values(), *udp_probes.values()):
            p.stop()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--asset-dir", type=Path, required=True)
    args = parser.parse_args()

    suites = [
        (
            "whitelist.json",
            "IPIfNonMatch",
            [
                # Confirmed pure foreign ads MUST be blocked
                ("doubleclick.net", "block"),
                ("pagead2.googlesyndication.com", "block"),
                ("googleadservices.com", "block"),
                ("cdn.taboola.com", "block"),
                ("widgets.outbrain.com", "block"),
                # Confirmed pure domestic ads MUST be blocked (including 360 ads — never shadowed by CN DNS rule)
                ("ad.12306.cn", "block"),
                ("ad.qq.com", "block"),
                ("c2.gdt.qq.com", "block"),
                ("ads-img-al.xhscdn.com", "block"),
                ("ad.api.3g.youku.com", "block"),
                ("pos.baidu.com", "block"),
                ("ad.iot.360.cn", "block"),
                ("ad.jia.360.cn", "block"),
                ("doh.360.cn", "direct"),
                # E-commerce ordering, payment, image CDNs & domestic sites MUST go direct (0% false positive)
                ("img2.360buyimg.com", "direct"),
                ("mapi.m.jd.com", "direct"),
                ("kepler.jd.com", "direct"),
                ("hybrid.miniapp.taobao.com", "direct"),
                ("wcp.taobao.com", "direct"),
                ("p3-sign.douyinpic.com", "direct"),
                ("p3-tt.byteimg.com", "direct"),
                ("sf1-cdn-tos.ibytedtos.com", "direct"),
                ("sns-img-bd.xhscdn.com", "direct"),
                ("tx2.a.kwimgs.com", "direct"),
                ("www.baidu.com", "direct"),
                ("www.taobao.com", "direct"),
                ("www.jd.com", "direct"),
                ("www.gov.cn", "direct"),
                # Domestic accelerated CDNs (Steam CN, Microsoft CN, CN games, Google CN CDN) MUST go direct
                ("dl.steam.clngaa.com", "direct"),
                ("steamcontent.com", "direct"),
                ("steampowered.com.8686c.com", "direct"),
                ("msftconnecttest.com", "direct"),
                ("update.microsoft.com", "direct"),
                ("officecdnmac.microsoft.com", "direct"),
                ("biligame.com", "direct"),
                ("googleapis.cn", "direct"),
                ("gstatic.cn", "direct"),
                # ALL Apple servers (including CN Apple/iCloud domains & CDNs) MUST go proxy
                ("apps.apple.com", "proxy"),
                ("swscan.apple.com", "proxy"),
                ("mzstatic.com", "proxy"),
                ("www.icloud.com", "proxy"),
                ("www.icloud.com.cn", "proxy"),
                ("icloud-content.com.cn", "proxy"),
                ("www.apple.com.cn", "proxy"),
                ("apple.cn", "proxy"),
                ("apple.com.cdn20.com", "proxy"),
                ("appleid.apple.com", "proxy"),
                ("idmsa.apple.com", "proxy"),
                ("buy.itunes.apple.com", "proxy"),
                ("tv.apple.com", "proxy"),
                ("guzzoni.apple.com", "proxy"),
                ("podcasts.apple.com", "proxy"),
                # Overseas checkout/payment/captcha/analytics/GitHub/AI MUST go proxy (NEVER blocked!)
                ("static.cloudflareinsights.com", "proxy"),
                ("challenges.cloudflare.com", "proxy"),
                ("collector.github.com", "proxy"),
                ("www.googletagmanager.com", "proxy"),
                ("www.google-analytics.com", "proxy"),
                ("api.stripe.com", "proxy"),
                ("www.paypal.com", "proxy"),
                ("www.google.com", "proxy"),
                ("www.google.cn", "proxy"),
                ("chatgpt.com", "proxy"),
                ("claude.ai", "proxy"),
                ("github.com", "proxy"),
                ("api.github.com", "proxy"),
                ("raw.githubusercontent.com", "proxy"),
                ("github.githubassets.com", "proxy"),
                ("objects.githubusercontent.com", "proxy"),
                ("login.microsoftonline.com", "proxy"),
                ("www.tiktok.com", "proxy"),
                ("tiktokd.net", "proxy"),
                ("tiktokd.org", "proxy"),
                ("tik-tokapi.com", "proxy"),
                ("tiktokrow-cdn.com", "proxy"),
                ("ttwebview.com", "proxy"),
                ("www.youtube.com", "proxy"),
                # IP & unknown-domain secondary routing
                ("192.168.1.1", "direct"),
                ("223.5.5.5", "direct"),
                ("114.114.114.114", "direct"),
                ("110.242.68.66", "direct"),
                ("8.8.8.8", "proxy"),
                ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct"),
                ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy"),
                # Selective QUIC (UDP/443): allow CN direct QUIC, block foreign/Apple/TikTok/Google.cn QUIC (ZERO CN leak)
                ("p3-sign.douyinpic.com", "direct", "udp", 443),
                ("www.baidu.com", "direct", "udp", 443),
                ("cn-ip-fallback-probe.unlisted-test-99173.com", "block", "udp", 443),
                ("www.apple.com.cn", "block", "udp", 443),
                ("www.icloud.com.cn", "block", "udp", 443),
                ("apps.apple.com", "block", "udp", 443),
                ("tik-tokapi.com", "block", "udp", 443),
                ("tiktokrow-cdn.com", "block", "udp", 443),
                ("ttwebview.com", "block", "udp", 443),
                ("www.google.cn", "block", "udp", 443),
                ("www.youtube.com", "block", "udp", 443),
                ("www.google.com", "block", "udp", 443),
                ("github.com", "block", "udp", 443),
                ("us-ip-fallback-probe.unlisted-test-99173.com", "block", "udp", 443),
                # Overseas non-443 UDP (e.g. games/voice/Telegram) MUST still go proxy
                ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy", "udp", 5000),
            ],
        ),
        (
            "whitelist-noad.json",
            "IPIfNonMatch",
            [
                ("doubleclick.net", "proxy"),
                ("www.baidu.com", "direct"),
                ("dl.steam.clngaa.com", "direct"),
                ("googleapis.cn", "direct"),
                ("gstatic.cn", "direct"),
                ("apps.apple.com", "proxy"),
                ("www.apple.com.cn", "proxy"),
                ("www.icloud.com.cn", "proxy"),
                ("swscan.apple.com", "proxy"),
                ("mzstatic.com", "proxy"),
                ("appleid.apple.com", "proxy"),
                ("buy.itunes.apple.com", "proxy"),
                ("tv.apple.com", "proxy"),
                ("www.google.com", "proxy"),
                ("www.google.cn", "proxy"),
                ("tiktokd.net", "proxy"),
                ("tik-tokapi.com", "proxy"),
                ("tiktokrow-cdn.com", "proxy"),
                ("ttwebview.com", "proxy"),
                ("biligame.com", "direct"),
                ("steamcontent.com", "direct"),
                ("www.apple.com.cn", "block", "udp", 443),
                ("tik-tokapi.com", "block", "udp", 443),
                ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct"),
                ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy"),
                ("p3-sign.douyinpic.com", "direct", "udp", 443),
                ("www.youtube.com", "block", "udp", 443),
            ],
        ),
        (
            "global.json",
            "AsIs",
            [
                ("doubleclick.net", "block"),
                ("192.168.1.1", "direct"),
                ("www.baidu.com", "proxy"),
                ("www.google.com", "proxy"),
                ("www.youtube.com", "block", "udp", 443),
            ],
        ),
        (
            "blacklist.json",
            "AsIs",
            [
                ("doubleclick.net", "block"),
                ("ad.12306.cn", "block"),
                ("ad.qq.com", "block"),
                ("img2.360buyimg.com", "direct"),
                ("www.baidu.com", "direct"),
                ("tv.apple.com", "proxy"),
                ("www.apple.com.cn", "proxy"),
                ("tik-tokapi.com", "proxy"),
                ("ttwebview.com", "proxy"),
                ("chatgpt.com", "proxy"),
                ("www.google.com", "proxy"),
                ("192.168.1.1", "direct"),
                ("8.8.8.8", "proxy"),
                ("p3-sign.douyinpic.com", "direct", "udp", 443),
            ],
        ),
    ]

    for preset_file, strategy, cases in suites:
        print(f"=== Testing real Xray routing anchors: {preset_file} ({strategy}) ===")
        run_preset_anchors(args.xray, args.asset_dir, preset_file, strategy, cases)

    # Full 100% pure-ad regression check against real Xray (verifies every single ad entry hits block)
    wl_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    all_ad_entries = []
    for r in wl_rules:
        if r.get("outboundTag") == "block" and r.get("domain") and not r.get("port") and not r.get("network"):
            for entry in r["domain"]:
                host = entry.split(":", 1)[1] if ":" in entry else entry
                all_ad_entries.append((host, "block"))
    print(f"=== Testing FULL pure-ad regression on real Xray: whitelist.json ({len(all_ad_entries)} domains) ===")
    if len(all_ad_entries) < 500:
        raise AssertionError(f"Expected >= 500 pure-ad entries, found {len(all_ad_entries)}")
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "IPIfNonMatch", all_ad_entries)

    print("[ALL PASS] All real Xray routing anchors + full 100% pure-ad regression passed.")


if __name__ == "__main__":
    main()
