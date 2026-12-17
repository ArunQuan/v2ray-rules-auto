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


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def socks5_connect(socks_port: int, target: str, target_port: int = 80) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
        s.settimeout(5)
        # Greeting: SOCKS5, 1 method, no-auth
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        if resp != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 handshake failed: {resp!r}")

        try:
            ip_obj = ipaddress.ip_address(target)
            if ip_obj.version == 4:
                addr_part = b"\x01" + ip_obj.packed
            else:
                addr_part = b"\x04" + ip_obj.packed
        except ValueError:
            raw_host = target.encode("ascii")
            addr_part = b"\x03" + bytes([len(raw_host)]) + raw_host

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
    cases: list[tuple[str, str]],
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
    probes = {tag: TagProbeServer(tag, hit_q) for tag in ("direct", "proxy", "block")}
    for p in probes.values():
        p.start()

    socks_port = find_free_port()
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
                "port": socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{probes['proxy'].port}"},
            },
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{probes['direct'].port}"},
            },
            {
                "tag": "block",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{probes['block'].port}"},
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
    try:
        wait_port_open(socks_port)
        failures: list[str] = []
        for target, expected in cases:
            while not hit_q.empty():
                hit_q.get_nowait()
            socks5_connect(socks_port, target, 80)
            try:
                actual = hit_q.get(timeout=3.0)
            except queue.Empty:
                actual = "<timeout>"
            if actual != expected:
                failures.append(f"  {target}: expected={expected}, actual={actual}")
            else:
                print(f"  [OK] {preset_file:<19} {target:<28} -> {actual}")
        if failures:
            raise AssertionError(
                f"Anchor routing assertions failed for {preset_file}:\n" + "\n".join(failures)
            )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        cfg_path.unlink(missing_ok=True)
        for p in probes.values():
            p.stop()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--asset-dir", type=Path, required=True)
    args = parser.parse_args()

    suites = [
        (
            "whitelist.json",
            "IPOnDemand",
            [
                # Foreign ads MUST be blocked
                ("doubleclick.net", "block"),
                ("pagead2.googlesyndication.com", "block"),
                # Domestic sites & former ad-false-positive CN domains MUST go direct (zero CN disruption)
                ("eclick.baidu.com", "direct"),
                ("mobads.baidu.com", "direct"),
                ("ad.12306.cn", "direct"),
                ("p3-sign.douyinpic.com", "direct"),
                ("www.baidu.com", "direct"),
                ("www.taobao.com", "direct"),
                ("www.gov.cn", "direct"),
                ("swscan.apple.com", "direct"),
                # Foreign sites & Google CN redirect MUST go proxy
                ("www.google.com", "proxy"),
                ("www.google.cn", "proxy"),
                ("chatgpt.com", "proxy"),
                ("github.com", "proxy"),
                ("www.tiktok.com", "proxy"),
                ("www.youtube.com", "proxy"),
                # IP & unknown-domain secondary routing
                ("192.168.1.1", "direct"),
                ("223.5.5.5", "direct"),
                ("114.114.114.114", "direct"),
                ("110.242.68.66", "direct"),
                ("8.8.8.8", "proxy"),
                ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct"),
                ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy"),
            ],
        ),
        (
            "whitelist-noad.json",
            "IPOnDemand",
            [
                ("doubleclick.net", "proxy"),
                ("www.baidu.com", "direct"),
                ("www.google.com", "proxy"),
                ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct"),
                ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy"),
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
            ],
        ),
        (
            "blacklist.json",
            "AsIs",
            [
                ("doubleclick.net", "block"),
                ("eclick.baidu.com", "direct"),
                ("ad.12306.cn", "direct"),
                ("www.baidu.com", "direct"),
                ("www.google.com", "proxy"),
                ("192.168.1.1", "direct"),
                ("8.8.8.8", "proxy"),
            ],
        ),
    ]

    for preset_file, strategy, cases in suites:
        print(f"=== Testing real Xray routing anchors: {preset_file} ({strategy}) ===")
        run_preset_anchors(args.xray, args.asset_dir, preset_file, strategy, cases)
    print("[ALL PASS] All real Xray routing anchor assertions passed.")


if __name__ == "__main__":
    main()
