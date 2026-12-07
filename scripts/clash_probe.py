#!/usr/bin/env python3
"""Live Mihomo delay probing, peer VPS Hysteria2 fallback, HTTP egress, SOCKS5 UDP/XUDP, and benchmarks."""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from ruamel.yaml import YAML as _RuamelYAML
except ImportError:  # pragma: no cover - fallback for py3-yaml-only CI containers
    _RuamelYAML = None
    import yaml as _pyyaml

from sops_io import load_cluster_and_endpoints


def _yaml_load(text: str) -> Any:
    return _RuamelYAML().load(text) if _RuamelYAML else _pyyaml.safe_load(text)


def _yaml_dump(data: Any, stream: Any) -> None:
    if _RuamelYAML:
        _RuamelYAML().dump(data, stream)
    else:
        _pyyaml.safe_dump(data, stream, sort_keys=False, allow_unicode=True)


MIHOMO_CANDIDATES = [
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
    str(Path.home() / "Library/Application Support/com.metacubex.ClashX.meta/.private_core/com.metacubex.ClashX.ProxyConfigHelper.meta"),
    shutil.which("mihomo") or "",
    shutil.which("verge-mihomo") or "",
]


def find_mihomo() -> str:
    for candidate in MIHOMO_CANDIDATES:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit("Unable to locate verge-mihomo or mihomo binary")


def detect_physical_interface() -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(["route", "-n", "get", "default"], text=True, timeout=3)
    except Exception:
        return None
    for line in out.splitlines():
        if "interface:" in line:
            iface = line.split("interface:", 1)[1].strip()
            if iface and not iface.startswith("utun"):
                return iface
    return None


def yaml_image(name: str) -> str:
    imgs = _yaml_load((Path(__file__).resolve().parent.parent / "inventory/group_vars/all/images.yml").read_text())
    return imgs["images"][name]


def socks5_udp_dns_probe(socks_port: int, timeout: float = 4.0, attempts: int = 2) -> tuple[bool, int]:
    """Verify real UDP/XUDP transport via RFC1928 SOCKS5 UDP ASSOCIATE DNS query to 1.1.1.1:53."""
    for _ in range(max(1, attempts)):
        tcp = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        try:
            tcp.sendall(b"\x05\x01\x00")
            if tcp.recv(2) != b"\x05\x00":
                continue
            tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            hdr = tcp.recv(4)
            if len(hdr) < 4 or hdr[1] != 0x00:
                continue
            atyp = hdr[3]
            if atyp == 1:
                addr = socket.inet_ntoa(tcp.recv(4))
            elif atyp == 3:
                ln = tcp.recv(1)[0]
                addr = tcp.recv(ln).decode()
            else:
                addr = socket.inet_ntop(socket.AF_INET6, tcp.recv(16))
            port = struct.unpack("!H", tcp.recv(2))[0]
            if addr in ("0.0.0.0", "::"):
                addr = "127.0.0.1"
            dns_q = (
                b"\xbe\xef\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x07example\x03com\x00\x00\x01\x00\x01"
            )
            pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_q
            t0 = time.monotonic()
            udp.sendto(pkt, (addr, port))
            resp, _ = udp.recvfrom(2048)
            rtt = int((time.monotonic() - t0) * 1000)
            if len(resp) > 22 and resp[10:12] == b"\xbe\xef" and (resp[13] & 0x0F) == 0:
                ancount = struct.unpack("!H", resp[16:18])[0]
                if ancount >= 1:
                    return True, rtt
        except Exception:
            pass
        finally:
            udp.close()
            tcp.close()
    return False, 0


def peer_probe_hy2(hy2_proxies: list[dict[str, Any]], hosts_map: dict[str, str], check_egress: bool = False) -> None:
    """Verify Hysteria2 proxies via peer VPS nodes (euleader <-> euworker_1) if local ISP blocks QUIC UDP."""
    cfg, endpoints = load_cluster_and_endpoints()
    hy2_image = yaml_image("hysteria")
    leader_name = cfg["cluster"]["leader_node"]
    leader_ip = endpoints[leader_name]["public_ip"]
    worker_ip = endpoints[next(n for n in endpoints if n != leader_name)]["public_ip"]

    failures: list[str] = []
    for p in hy2_proxies:
        fqdn = str(p["server"])
        exp_ip = hosts_map.get(fqdn, "")
        src_ip = worker_ip if exp_ip == leader_ip else leader_ip
        ports_to_test = [int(p["port"])] + ([20005] if check_egress else [])
        for port in ports_to_test:
            script = (
                f"cat >/tmp/hy2p.yaml <<'EOF'\n"
                f"server: {exp_ip}:{port}\n"
                f"tls:\n  sni: {fqdn}\n"
                f"auth: {p['password']}\n"
                f"obfs:\n  type: salamander\n  salamander:\n    password: {p['obfs-password']}\n"
                f"socks5:\n  listen: 127.0.0.1:18089\nEOF\n"
                f"docker run --rm --network host -v /tmp/hy2p.yaml:/tmp/hy2p.yaml:ro {hy2_image} "
                f"client -c /tmp/hy2p.yaml >/dev/null 2>&1 &\n"
                f"pid=$!; sleep 2.5\n"
                f"ip4=$(curl -fsS --max-time 6 -x socks5h://127.0.0.1:18089 https://api64.ipify.org 2>/dev/null || echo ERR)\n"
                f"ip6=$(curl -fsS --max-time 4 -x socks5h://127.0.0.1:18089 https://api6.ipify.org 2>/dev/null || echo '')\n"
                f"kill $pid 2>/dev/null || true; rm -f /tmp/hy2p.yaml\n"
                f"printf '%s|%s\\n' \"$ip4\" \"$ip6\""
            )
            res = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", f"root@{src_ip}", script],
                capture_output=True, text=True, check=False,
            )
            last = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "ERR|"
            ip4, _, ip6 = last.partition("|")
            ok = ip4 == exp_ip and not ip6
            ip6_lbl = f"LEAK({ip6})" if ip6 else "BLOCKED"
            print(f"{'PEER OK  ' if ok else 'PEER FAIL'} {p['name']:18s} port={port:<5d} ipv4={ip4:16s} ipv6={ip6_lbl}")
            if not ok:
                failures.append(f"{p['name']}@{port}: ipv4={ip4} expected={exp_ip} ipv6={ip6_lbl}")
    if failures:
        raise RuntimeError("Peer Hysteria2 verification failed:\n  " + "\n  ".join(failures))


def probe_proxies_live(mihomo_bin: str, hosts_map: dict[str, str], proxies: list[dict[str, Any]]) -> set[str]:
    phys_if = detect_physical_interface()
    probe_proxies = [{**dict(p), "interface-name": phys_if} if phys_if else dict(p) for p in proxies]
    locally_reachable: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="mihomo-probe-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "mixed-port": 17895,
            "ipv6": False,
            "mode": "rule",
            "log-level": "warning",
            "unified-delay": True,
            "tcp-concurrent": True,
            "external-controller": "127.0.0.1:19095",
            "hosts": hosts_map,
            "dns": {"enable": True, "ipv6": False, "use-hosts": True, "nameserver": ["119.29.29.29", "223.5.5.5"]},
            "proxies": probe_proxies,
            "proxy-groups": [{"name": "TEST", "type": "select", "proxies": [p["name"] for p in probe_proxies]}],
            "rules": ["MATCH,TEST"],
        }
        cfg_file = tmp / "config.yaml"
        with cfg_file.open("w") as f:
            _yaml_dump(cfg, f)

        proc = subprocess.Popen([mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(30):
                try:
                    urllib.request.urlopen("http://127.0.0.1:19095/version", timeout=1).read()
                    break
                except Exception:
                    time.sleep(0.3)
            else:
                raise RuntimeError(f"Mihomo controller failed to start: {proc.stdout.read() if proc.stdout else ''}")

            if phys_if:
                print(f"Direct ISP probe interface: {phys_if}")
            vless_failures: list[str] = []
            hy2_failed_objs: list[dict[str, Any]] = []
            for p in probe_proxies:
                name = p["name"]
                url = (
                    "http://127.0.0.1:19095/proxies/" + urllib.parse.quote(name, safe="")
                    + "/delay?url=" + urllib.parse.quote("https://www.gstatic.com/generate_204", safe="") + "&timeout=2500"
                )
                last_exc: Exception | None = None
                for attempt in range(3):
                    try:
                        with urllib.request.urlopen(url, timeout=5) as resp:
                            delay = int(json.loads(resp.read().decode()).get("delay", 0))
                            if delay <= 0:
                                raise RuntimeError(f"invalid delay {delay}")
                            print(f"PROBE OK  {name:<18} {delay} ms (attempt {attempt + 1}/3)")
                            locally_reachable.add(name)
                            last_exc = None
                            break
                    except Exception as exc:
                        last_exc = exc
                        if attempt < 2:
                            time.sleep(1)
                if last_exc is not None:
                    print(f"PROBE ERR {name:<18} {last_exc}")
                    if p.get("type") == "hysteria2":
                        hy2_failed_objs.append(p)
                    else:
                        vless_failures.append(f"{name}: {last_exc}")

            if vless_failures:
                raise RuntimeError("Live VLESS verification failed:\n  " + "\n  ".join(vless_failures))
            if hy2_failed_objs:
                print("Local UDP QUIC blocked by ISP; falling back to peer VPS Hysteria2 verification...")
                peer_probe_hy2(hy2_failed_objs, hosts_map, check_egress=False)
            return locally_reachable
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def _load_target_proxies(cfg_path: Path, prefix: str) -> tuple[dict[str, str], list[dict[str, Any]], str | None]:
    data = _yaml_load(cfg_path.read_text())
    prefix_re = re.compile(rf"^{re.escape(prefix)}\d+\.")
    hosts_map = {str(k): str(v) for k, v in (data.get("hosts") or {}).items() if prefix_re.match(str(k))}
    proxies = [p for p in data.get("proxies", []) if isinstance(p, dict) and str(p.get("name", "")).startswith(prefix)]
    if not proxies:
        raise SystemExit(f"No {prefix}* proxies found in {cfg_path}")
    phys_if = detect_physical_interface()
    probe_proxies = [{**dict(p), "interface-name": phys_if} if phys_if else dict(p) for p in proxies]
    return hosts_map, probe_proxies, phys_if


def _expected_ip(proxy: dict[str, Any], hosts_map: dict[str, str]) -> str:
    """Resolve expected public egress IP by proxy base name (works even when routed via a relay node)."""
    name = str(proxy.get("name", ""))
    base = name[:-4] if name.endswith("-hy2") else name
    for fqdn, ip in hosts_map.items():
        if fqdn.startswith(f"{base}."):
            return ip
    return hosts_map.get(str(proxy.get("server", "")), "")


def verify_egress_live(mihomo_bin: str, cfg_path: Path, prefix: str) -> None:
    hosts_map, probe_proxies, _ = _load_target_proxies(cfg_path, prefix)
    listeners = [
        {"name": f"egress-{i}", "type": "mixed", "port": 19120 + i, "listen": "127.0.0.1", "udp": True, "proxy": p["name"]}
        for i, p in enumerate(probe_proxies)
    ]
    with tempfile.TemporaryDirectory(prefix="mihomo-egress-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "log-level": "silent",
            "ipv6": False,
            "hosts": hosts_map,
            "dns": {"enable": True, "ipv6": False, "use-hosts": True, "enhanced-mode": "normal", "nameserver": ["223.5.5.5", "1.1.1.1"]},
            "listeners": listeners,
            "proxies": probe_proxies,
        }
        cfg_file = tmp / "egress.yaml"
        with cfg_file.open("w") as f:
            _yaml_dump(cfg, f)

        proc = subprocess.Popen([mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            vless_failures: list[str] = []
            hy2_failed_objs: list[dict[str, Any]] = []
            for idx, p in enumerate(probe_proxies):
                port = 19120 + idx
                expected_ip = _expected_ip(p, hosts_map)
                r4 = subprocess.run(["curl", "-fsS", "--max-time", "10", "-x", f"http://127.0.0.1:{port}", "https://api64.ipify.org"], capture_output=True, text=True, check=False)
                r6 = subprocess.run(["curl", "-fsS", "--max-time", "6", "-x", f"http://127.0.0.1:{port}", "https://api6.ipify.org"], capture_output=True, text=True, check=False)
                ip4 = r4.stdout.strip() if r4.returncode == 0 else f"ERR({r4.returncode})"
                ip6_leaked = r6.returncode == 0 and bool(r6.stdout.strip())
                udp_ok, udp_ms = socks5_udp_dns_probe(port) if r4.returncode == 0 else (False, 0)
                ok = r4.returncode == 0 and (not expected_ip or ip4 == expected_ip) and not ip6_leaked and udp_ok
                ip6_label = f"LEAK({r6.stdout.strip()})" if ip6_leaked else "BLOCKED"
                udp_label = f"OK({udp_ms}ms)" if udp_ok else "FAIL"
                print(f"{'OK  ' if ok else 'FAIL'} {p['name']:16s} ipv4={ip4:16s} ipv6={ip6_label:8s} udp={udp_label}")
                if not ok:
                    if p.get("type") == "hysteria2":
                        hy2_failed_objs.append(p)
                    else:
                        vless_failures.append(f"{p['name']}: ipv4={ip4} expected={expected_ip} ipv6={ip6_label} udp={udp_label}")
            if vless_failures:
                raise SystemExit("VLESS TCP/XUDP verification failed:\n  " + "\n  ".join(vless_failures))
            if hy2_failed_objs:
                print("Running peer VPS Hysteria2 egress verification for failed local Hy2 probes...")
                peer_probe_hy2(hy2_failed_objs, hosts_map, check_egress=True)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def benchmark_proxies_live(mihomo_bin: str, cfg_path: Path, prefix: str) -> None:
    """Run 3 concurrent ClashX-Meta-style 2500ms delay rounds + 5MB download throughput per proxy."""
    hosts_map, probe_proxies, phys_if = _load_target_proxies(cfg_path, prefix)
    listeners = [
        {"name": f"bench-{i}", "type": "mixed", "port": 19320 + i, "listen": "127.0.0.1", "udp": True, "proxy": p["name"]}
        for i, p in enumerate(probe_proxies)
    ]
    with tempfile.TemporaryDirectory(prefix="mihomo-bench-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "log-level": "warning",
            "ipv6": False,
            "mode": "rule",
            "unified-delay": True,
            "tcp-concurrent": True,
            "external-controller": "127.0.0.1:19097",
            "hosts": hosts_map,
            "dns": {"enable": True, "ipv6": False, "use-hosts": True, "nameserver": ["119.29.29.29", "223.5.5.5"]},
            "listeners": listeners,
            "proxies": probe_proxies,
            "proxy-groups": [{"name": "BENCH", "type": "select", "proxies": [p["name"] for p in probe_proxies]}],
            "rules": ["MATCH,BENCH"],
        }
        cfg_file = tmp / "bench.yaml"
        with cfg_file.open("w") as f:
            _yaml_dump(cfg, f)

        proc = subprocess.Popen([mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(30):
                try:
                    urllib.request.urlopen("http://127.0.0.1:19097/version", timeout=1).read()
                    break
                except Exception:
                    time.sleep(0.25)
            else:
                raise RuntimeError("Mihomo benchmark controller failed to start")

            if phys_if:
                print(f"Benchmark interface: {phys_if} (unified-delay=true, timeout=2500ms)")
            qurl = urllib.parse.quote("https://www.gstatic.com/generate_204", safe="")
            rounds: dict[str, list[int]] = {str(p["name"]): [] for p in probe_proxies}
            for _ in range(3):
                with urllib.request.urlopen(f"http://127.0.0.1:19097/group/BENCH/delay?url={qurl}&timeout=2500", timeout=10) as resp:
                    res = json.loads(resp.read().decode())
                for name in rounds:
                    rounds[name].append(int(res.get(name, 0) or 0))
                time.sleep(0.3)

            def _hit_one(pname: str) -> tuple[str, int]:
                url = f"http://127.0.0.1:19097/proxies/{urllib.parse.quote(pname, safe='')}/delay?url={qurl}&timeout=2500"
                try:
                    with urllib.request.urlopen(url, timeout=4) as r:
                        return pname, int(json.loads(r.read().decode()).get("delay", 0) or 0)
                except Exception:
                    return pname, 0

            storm_names = [str(p["name"]) for p in probe_proxies] * 3
            storm: dict[str, list[int]] = {str(p["name"]): [] for p in probe_proxies}
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(storm_names)) as ex:
                for pname, dly in ex.map(_hit_one, storm_names):
                    storm[pname].append(dly)

            failures: list[str] = []
            for idx, p in enumerate(probe_proxies):
                name = str(p["name"])
                port = 19320 + idx
                r = subprocess.run(
                    ["curl", "-o", "/dev/null", "-sS", "--max-time", "12", "-x", f"http://127.0.0.1:{port}",
                     "-w", "%{speed_download}", "https://speed.cloudflare.com/__down?bytes=5000000"],
                    capture_output=True, text=True, check=False,
                )
                mbps = (float(r.stdout.strip() or "0") * 8 / 1_000_000) if r.returncode == 0 else 0.0
                delays = rounds[name]
                s_delays = storm[name]
                ok = sum(1 for d in delays if d > 0) >= 2 and any(d > 0 for d in s_delays) and mbps >= 4.0
                print(f"{'OK  ' if ok else 'FAIL'} {name:16s} delays_ms={str(delays):18s} storm_ms={str(s_delays):18s} dl={mbps:6.2f} Mbps")
                if not ok:
                    failures.append(f"{name}: delays={delays} storm={s_delays} dl={mbps:.2f} Mbps")
            if failures:
                raise SystemExit("Proxy benchmark failed:\n  " + "\n  ".join(failures))
        finally:
            proc.terminate()
            proc.wait(timeout=5)
