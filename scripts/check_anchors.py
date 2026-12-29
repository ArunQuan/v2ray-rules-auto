#!/usr/bin/env python3
"""Deep real-Xray verification suite for unified Auto-v4.5 whitelist.json (zero external network dependency).

Suites executed:
  1. Shared canonical core business expectations (scripts/core_expectations.json) + UDP/443 + IP fallback
  2. Poisoned-CN-IP multi-protocol stress test across 28 core overseas hosts (all 12 newly pinned services +
     Apple/TikTok/AI/GitHub/Payment/Steam CM): TCP/443->proxy, UDP/443->block, UDP/5000->proxy (84 cases)
  3. Real Xray DNS inbound verification:
     3a. Normal operation (ParallelQuery=false): 32/32 hit ONLY their single expected DNS group (0 cross-leaks)
     3b. Remote DNS SERVFAIL fault test: explicitly audits v2rayN 7.25.6 simple-DNS known limitation AND
         verifies Xray native finalQuery=true stops all 5 overseas-to-direct fallbacks when enabled
  4. Full 100% pure-ad regression on real Xray (every compiled pure-ad domain -> block)
"""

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
AUTO_ADBLOCK_REMARKS_PREFIX = "国内外精准纯广告拦截("


class TagProbeServer:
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


def _parse_dns_qname(pkt: bytes) -> tuple[str, int]:
    idx = 12
    labels = []
    while idx < len(pkt):
        ln = pkt[idx]
        if ln == 0:
            idx += 1
            break
        labels.append(pkt[idx + 1 : idx + 1 + ln].decode("ascii", errors="replace"))
        idx += 1 + ln
    return ".".join(labels).lower(), idx + 4


def _build_dns_reply(req: bytes, ip_str: str | None, *, servfail: bool = False) -> bytes:
    _, q_end = _parse_dns_qname(req)
    txid = req[:2]
    question = req[12:q_end]
    if servfail or not ip_str:
        # Flags: QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL), ANCOUNT=0
        return txid + b"\x81\x82\x00\x01\x00\x00\x00\x00\x00\x00" + question
    header = txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip_str)
    return header + question + answer


def _build_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


class MockDnsUdpServer:
    def __init__(self, group: str, reply_ip: str | None, delay_ms: int, log_list: list[tuple[str, str]], *, servfail: bool = False) -> None:
        self.group, self.reply_ip, self.delay_ms, self.log_list, self.servfail = group, reply_ip, delay_ms, log_list, servfail
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.3)
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._t.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._t.join(timeout=2)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            qname, _ = _parse_dns_qname(data)
            self.log_list.append((self.group, qname))
            if self.delay_ms:
                time.sleep(self.delay_ms / 1000.0)
            try:
                self.sock.sendto(_build_dns_reply(data, self.reply_ip, servfail=self.servfail), addr)
            except OSError:
                pass


class MockDnsTcpServer:
    def __init__(self, group: str, reply_ip: str | None, delay_ms: int, log_list: list[tuple[str, str]], *, servfail: bool = False) -> None:
        self.group, self.reply_ip, self.delay_ms, self.log_list, self.servfail = group, reply_ip, delay_ms, log_list, servfail
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(32)
        self.sock.settimeout(0.3)
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._t.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._t.join(timeout=2)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            while True:
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    break
                ln = struct.unpack("!H", hdr)[0]
                buf = b""
                while len(buf) < ln:
                    chunk = conn.recv(ln - len(buf))
                    if not chunk:
                        break
                    buf += chunk
                if len(buf) < ln:
                    break
                qname, _ = _parse_dns_qname(buf)
                self.log_list.append((self.group, qname))
                if self.delay_ms:
                    time.sleep(self.delay_ms / 1000.0)
                rep = _build_dns_reply(buf, self.reply_ip, servfail=self.servfail)
                conn.sendall(struct.pack("!H", len(rep)) + rep)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()


def find_free_port(udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _encode_socks5_addr(target: str) -> bytes:
    try:
        ip_obj = ipaddress.ip_address(target)
        return (b"\x01" if ip_obj.version == 4 else b"\x04") + ip_obj.packed
    except ValueError:
        raw_host = target.encode("ascii")
        return b"\x03" + bytes([len(raw_host)]) + raw_host


def socks5_connect(socks_port: int, target: str, target_port: int = 80) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 handshake failed")
        s.sendall(b"\x05\x01\x00" + _encode_socks5_addr(target) + struct.pack("!H", target_port))
        reply = s.recv(10)
        if len(reply) < 2 or reply[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed for {target}: {reply!r}")
        try:
            s.sendall(b"PING")
            s.recv(16)
        except OSError:
            pass


def socks5_udp_send(socks_port: int, target: str, target_port: int = 443) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as ctrl:
        ctrl.settimeout(5)
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP handshake failed")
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
    raise RuntimeError(f"Xray port {port} did not become ready within {timeout}s")


def run_preset_anchors(
    xray_bin: Path,
    asset_dir: Path,
    preset_file: str,
    domain_strategy: str,
    cases: list[tuple[str, str]] | list[tuple[str, str, str, int]],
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

    dns_hosts = {
        "cn-ip-fallback-probe.unlisted-test-99173.com": "110.242.68.66",
        "lan-ip-fallback-probe.unlisted-test-99173.com": "192.168.1.1",
        "us-ip-fallback-probe.unlisted-test-99173.com": "93.184.216.34",
    }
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
                f"Anchor routing assertions failed for {preset_file}:\n" + "\n".join(all_failures)
            )
    finally:
        for p in (*tcp_probes.values(), *udp_probes.values()):
            p.stop()


def _run_dns_matrix(
    xray_bin: Path,
    asset_dir: Path,
    *,
    remote_servfail: bool,
    enable_final_query: bool,
    cases: list[tuple[str, str]],
) -> dict[str, tuple[list[str], int, str]]:
    """Run real Xray DNS inbound queries and return {domain: (groups_hit, rcode, ip)}."""
    raw_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
    proxy_explicit, direct_explicit, proxy_geo, direct_geo = [], [], [], []
    for r in raw_rules:
        if not r.get("enabled", True) or r.get("ruleType") == 1:
            continue
        ot = r.get("outboundTag")
        for d in r.get("domain") or []:
            if ot == "proxy":
                (proxy_geo if d.startswith("geosite:") else proxy_explicit).append(d)
            elif ot == "direct":
                (direct_geo if d.startswith("geosite:") else direct_explicit).append(d)

    query_log: list[tuple[str, str]] = []
    dir_srv1 = MockDnsUdpServer("direct", "110.242.68.66", 3, query_log)
    dir_srv2 = MockDnsUdpServer("direct", "110.242.68.66", 5, query_log)
    rem_srv1 = MockDnsTcpServer("remote", "93.184.216.34", 8, query_log, servfail=remote_servfail)
    rem_srv2 = MockDnsTcpServer("remote", "93.184.216.34", 10, query_log, servfail=remote_servfail)
    for s in (dir_srv1, dir_srv2, rem_srv1, rem_srv2):
        s.start()

    dns_port = find_free_port(udp=True)
    tcp_ready_port = find_free_port()

    r_exp1 = {"address": f"tcp://127.0.0.1:{rem_srv1.port}", "domains": proxy_explicit, "skipFallback": True}
    r_exp2 = {"address": f"tcp://127.0.0.1:{rem_srv2.port}", "domains": proxy_explicit, "skipFallback": True}
    r_geo1 = {"address": f"tcp://127.0.0.1:{rem_srv1.port}", "domains": proxy_geo, "skipFallback": True}
    r_geo2 = {"address": f"tcp://127.0.0.1:{rem_srv2.port}", "domains": proxy_geo, "skipFallback": True}
    if enable_final_query:
        r_exp2["finalQuery"] = True
        r_geo2["finalQuery"] = True

    servers = [
        r_exp1,
        r_exp2,
        {"address": "127.0.0.1", "port": dir_srv1.port, "domains": direct_explicit, "skipFallback": True},
        {"address": "127.0.0.1", "port": dir_srv2.port, "domains": direct_explicit, "skipFallback": True},
        r_geo1,
        r_geo2,
        {"address": "127.0.0.1", "port": dir_srv1.port, "domains": direct_geo, "skipFallback": True},
        {"address": "127.0.0.1", "port": dir_srv2.port, "domains": direct_geo, "skipFallback": True},
        {"address": f"tcp://127.0.0.1:{rem_srv1.port}"},
        {"address": f"tcp://127.0.0.1:{rem_srv2.port}"},
    ]

    cfg = {
        "log": {"loglevel": "error"},
        "dns": {"enableParallelQuery": False, "serveStale": True, "disableCache": True, "servers": servers},
        "inbounds": [
            {"tag": "dns-in", "port": dns_port, "listen": "127.0.0.1", "protocol": "dokodemo-door", "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"}},
            {"tag": "ready-socks", "port": tcp_ready_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {}},
        ],
        "outbounds": [
            {"tag": "dns-out", "protocol": "dns"},
            {"tag": "direct", "protocol": "freedom"},
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}]},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf, ensure_ascii=False, indent=2)
        cfg_path = Path(tf.name)
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
    proc = subprocess.Popen([str(xray_bin), "run", "-c", str(cfg_path)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    results: dict[str, tuple[list[str], int, str]] = {}
    try:
        wait_port_open(tcp_ready_port)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            cli.settimeout(3.0)
            for idx, (dom, _) in enumerate(cases, 1):
                query_log.clear()
                cli.sendto(_build_dns_query(dom, txid=0x3000 + idx), ("127.0.0.1", dns_port))
                resp, _ = cli.recvfrom(4096)
                rcode = resp[3] & 0x0F
                ancount = struct.unpack("!H", resp[6:8])[0]
                got_ip = socket.inet_ntoa(resp[-4:]) if ancount > 0 else ""
                groups_hit = sorted({g for g, q in query_log if q == dom})
                results[dom] = (groups_hit, rcode, got_ip)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        cfg_path.unlink(missing_ok=True)
        for s in (dir_srv1, dir_srv2, rem_srv1, rem_srv2):
            s.stop()
    return results


def run_xray_dns_normal_and_fault_tests(xray_bin: Path, asset_dir: Path) -> None:
    dns_cases = [
        ("www.apple.com.cn", "remote"),
        ("www.icloud.com.cn", "remote"),
        ("apple.cn", "remote"),
        ("www.google.cn", "remote"),
        ("ttwebview.com", "remote"),
        ("www.google.com", "remote"),
        ("api.github.com", "remote"),
        ("chatgpt.com", "remote"),
        ("api.openai.com", "remote"),
        ("www.tiktok.com", "remote"),
        ("tiktokd.net", "remote"),
        ("tik-tokapi.com", "remote"),
        ("capcut.com", "remote"),
        ("appstore.com", "remote"),
        ("grokcli.io", "remote"),
        ("zed.dev", "remote"),
        ("kimi.ai", "remote"),
        ("qwen.ai", "remote"),
        ("api.stripe.com", "remote"),
        ("www.youtube.com", "remote"),
        ("www.apple.com", "remote"),
        ("www.icloud.com", "remote"),
        ("apps.apple.com", "remote"),
        ("www.microsoft.com", "remote"),
        ("login.microsoftonline.com", "remote"),
        ("www.xbox.com", "remote"),
        ("api.telegram.org", "remote"),
        ("www.baidu.com", "direct"),
        ("www.taobao.com", "direct"),
        ("www.douyin.com", "direct"),
        ("www.bilibili.com", "direct"),
        ("googleapis.cn", "direct"),
        ("gstatic.cn", "direct"),
        ("ggpht.cn", "direct"),
        ("steamcontent.com", "direct"),
        ("officecdn.microsoft.com", "direct"),
        ("res-h3.public.cdn.office.net", "direct"),
        ("ibytedtos.com", "direct"),
        ("www.hellogithub.com", "direct"),
        ("www.paypal.com.cn", "direct"),
        ("kimi.com", "direct"),
        ("tongyi.aliyun.com", "direct"),
    ]

    # 3a. Normal operation: 42/42 MUST hit ONLY their single expected DNS group (0 cross-leaks)
    normal_res = _run_dns_matrix(xray_bin, asset_dir, remote_servfail=False, enable_final_query=False, cases=dns_cases)
    norm_fails = []
    for dom, exp in dns_cases:
        groups, rcode, ip = normal_res[dom]
        exp_ip = "110.242.68.66" if exp == "direct" else "93.184.216.34"
        if groups != [exp] or rcode != 0 or ip != exp_ip:
            norm_fails.append(f"  {dom}: expected=[{exp}]({exp_ip}) got={groups}(rcode={rcode}, ip={ip})")
    if norm_fails:
        raise AssertionError("Normal Xray DNS isolation test FAILED:\n" + "\n".join(norm_fails))
    print(f"[PASS] Normal Xray DNS isolation (ParallelQuery=false): {len(dns_cases)}/{len(dns_cases)} hit ONLY expected group (0 cross-leaks)")

    # 3b. Remote DNS SERVFAIL fault test (observing current v2rayN 7.25.6 simple-DNS behavior + Xray finalQuery=true proof)
    fault_subset = [
        ("www.apple.com.cn", "remote"),
        ("www.icloud.com.cn", "remote"),
        ("apple.cn", "remote"),
        ("www.google.cn", "remote"),
        ("ttwebview.com", "remote"),
        ("kimi.ai", "remote"),
        ("qwen.ai", "remote"),
        ("www.google.com", "remote"),
        ("api.github.com", "remote"),
        ("www.baidu.com", "direct"),
    ]
    v2rayn_fault = _run_dns_matrix(xray_bin, asset_dir, remote_servfail=True, enable_final_query=False, cases=fault_subset)
    leaked_without_fq = [d for d, exp in fault_subset if exp == "remote" and "direct" in v2rayn_fault[d][0]]
    print(
        f"[AUDIT] Remote DNS SERVFAIL under v2rayN 7.25.6 simple DNS (no finalQuery): "
        f"{len(leaked_without_fq)} overlapping CN-set domains fell back to direct -> {leaked_without_fq}"
    )

    fq_fault = _run_dns_matrix(xray_bin, asset_dir, remote_servfail=True, enable_final_query=True, cases=fault_subset)
    fq_fails = []
    for dom, exp in fault_subset:
        groups, rcode, _ = fq_fault[dom]
        if exp == "remote" and ("direct" in groups or rcode == 0):
            fq_fails.append(f"  {dom}: leaked to direct or succeeded under finalQuery=true -> {groups}, rcode={rcode}")
        elif exp == "direct" and groups != ["direct"]:
            fq_fails.append(f"  {dom}: domestic query broken under finalQuery=true -> {groups}")
    if fq_fails:
        raise AssertionError("Xray finalQuery=true remote-SERVFAIL isolation test FAILED:\n" + "\n".join(fq_fails))
    print(f"[PASS] Xray native finalQuery=true control test: 0/{len([x for x in fault_subset if x[1]=='remote'])} remote-SERVFAIL fallbacks leaked to direct (domestic unaffected)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--asset-dir", type=Path, required=True)
    args = parser.parse_args()

    # 1. Shared canonical core business expectations + extra UDP/443 & IP fallback anchors
    exp_doc = json.loads((ROOT / "scripts" / "core_expectations.json").read_text(encoding="utf-8"))
    core_cases: list[tuple] = [(c["host"], c["expected"], "tcp", 443) for c in exp_doc["cases"]]
    core_cases.extend([
        ("doh.360.cn", "direct", "tcp", 443),
        ("223.5.5.5", "direct", "tcp", 80),
        ("114.114.114.114", "direct", "tcp", 80),
        ("110.242.68.66", "direct", "tcp", 80),
        ("8.8.8.8", "proxy", "tcp", 80),
        ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct", "tcp", 443),
        ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy", "tcp", 443),
        # Selective QUIC (UDP/443) & non-443 UDP:
        # Unlisted CN/private domains MUST resolve to direct even on UDP/443 (fixes IPIfNonMatch preemption),
        # while unlisted overseas domains STILL block UDP/443 and proxy UDP/5000.
        ("p3-sign.douyinpic.com", "direct", "udp", 443),
        ("www.baidu.com", "direct", "udp", 443),
        ("googleapis.cn", "direct", "udp", 443),
        ("cn-ip-fallback-probe.unlisted-test-99173.com", "direct", "udp", 443),
        ("lan-ip-fallback-probe.unlisted-test-99173.com", "direct", "udp", 443),
        ("us-ip-fallback-probe.unlisted-test-99173.com", "block", "udp", 443),
        ("us-ip-fallback-probe.unlisted-test-99173.com", "proxy", "udp", 5000),
    ])
    print(f"=== 1. Shared core business expectations & UDP/IP anchors ({len(core_cases)} cases) ===")
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "IPIfNonMatch", core_cases, quiet=True)
    print(f"[PASS] Shared core business expectations & UDP/IP anchors passed {len(core_cases)}/{len(core_cases)}")

    # 2. Poisoned-CN-IP multi-protocol stress test (all 12 newly pinned overseas domains + core overseas services)
    stress_hosts = [
        # 12 newly pinned overseas services + blocked/intl services
        "appstore.com", "cdn-apple-mapkit.com", "capcut.com", "capcutapi.com",
        "capcutapi.us", "capcutcdn-us.com", "capcutstatic.com", "tiktokmusic.app",
        "openai-api.arkoselabs.com", "grokcli.io", "grokusercontent.com", "zed.dev",
        "pikpak.me", "sci-hub.ee", "hoyoverse.com", "genshinimpact.com",
        "alibabacloud.com", "byteglb.com", "byteoversea.net", "gryphline.net",
        # International AI & core overseas services (Apple, TikTok, AI, GitHub, Payment, Steam CM)
        "kimi.ai", "moonshot.ai", "qwen.ai", "qwenlm.ai", "minimax.io", "qoder.com", "lovart.ai",
        "www.google.com", "www.google.cn", "chatgpt.com", "claude.ai", "api.anthropic.com",
        "api.github.com", "api.telegram.org", "www.tiktok.com", "tik-tokapi.com", "ttwebview.com",
        "apps.apple.com", "www.apple.com.cn", "www.icloud.com.cn", "api.stripe.com",
        "www.paypal.com", "www.xbox.com", "cm.steampowered.com",
    ]
    poison_map = {h: "110.242.68.66" for h in stress_hosts}
    stress_cases = []
    for h in stress_hosts:
        stress_cases.append((h, "proxy", "tcp", 443))
        stress_cases.append((h, "block", "udp", 443))
        stress_cases.append((h, "proxy", "udp", 5000))
    print(f"=== 2. Poisoned-CN-IP multi-protocol stress test ({len(stress_cases)} cases across {len(stress_hosts)} hosts) ===")
    run_preset_anchors(
        args.xray, args.asset_dir, "whitelist.json", "IPIfNonMatch",
        stress_cases, extra_dns_hosts=poison_map, quiet=True,
    )
    print(f"[PASS] Poisoned-CN-IP stress test passed {len(stress_cases)}/{len(stress_cases)} (TCP/443->proxy, UDP/443->block, UDP/5000->proxy)")

    # 3. Normal DNS isolation + remote DNS SERVFAIL fault audit & finalQuery proof
    print("=== 3. Real Xray DNS normal isolation + remote SERVFAIL fault audit ===")
    run_xray_dns_normal_and_fault_tests(args.xray, args.asset_dir)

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
    run_preset_anchors(args.xray, args.asset_dir, "whitelist.json", "IPIfNonMatch", all_ad_entries, quiet=True)
    print(f"[PASS] Full pure-ad regression passed {len(all_ad_entries)}/{len(all_ad_entries)}")

    print("[ALL PASS] Auto-v4.6 deep real-Xray routing, IPIfNonMatch CN/LAN UDP/443 direct, poisoned-IP UDP/5000, DNS normal+fault audit & 100% pure-ad regression passed.")


if __name__ == "__main__":
    main()
