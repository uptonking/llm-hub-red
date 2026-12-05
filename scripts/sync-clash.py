#!/usr/bin/env python3
"""Live-probe all euverge* proxies via Mihomo and update Clash Verge YAML."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedSeq

MIHOMO_CANDIDATES = [
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
    shutil.which("mihomo") or "",
    shutil.which("verge-mihomo") or "",
]


def find_mihomo() -> str:
    for candidate in MIHOMO_CANDIDATES:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit("Unable to locate verge-mihomo or mihomo binary")


def build_proxy_entries(payload: dict[str, Any]) -> tuple[dict[str, str], list[dict[str, Any]], list[str]]:
    cluster = payload["cluster"]
    nodes = payload["nodes"]
    psec = payload["proxy_secrets"]
    domain = cluster["domain"]
    pdef = cluster["proxy_defaults"]

    hosts_map: dict[str, str] = {}
    proxies: list[dict[str, Any]] = []
    direct_domains: list[str] = []

    for nname, node in nodes.items():
        pname = node["proxy_name"]
        fqdn = f"{pname}.{domain}"
        sec = psec[nname]
        hosts_map[fqdn] = node["public_ip"]
        direct_domains.append(fqdn)

        if node["proxies"].get("vless"):
            p = {
                "name": pname,
                "type": "vless",
                "server": fqdn,
                "port": int(pdef["vless_port"]),
                "uuid": sec["vless_uuid"],
                "network": "tcp",
                "udp": True,
                "packet-encoding": "xudp",
                "tls": True,
                "servername": pdef["reality_servername"],
                "flow": "xtls-rprx-vision",
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": sec["reality_public_key"],
                    "short-id": sec["reality_short_id"],
                },
                "ip-version": "ipv4",
                "tfo": False,
            }
            proxies.append(p)

        if node["proxies"].get("hy2"):
            hop_range = node.get("hy2_hop_range", pdef["hy2_hop_range"])
            hy2_port = int(pdef["hy2_port"])
            p = {
                "name": f"{pname}-hy2",
                "type": "hysteria2",
                "server": fqdn,
                "port": hy2_port,
                "ports": f"{hy2_port},{hop_range}",
                "hop-interval": 120,
                "password": sec["hy2_password"],
                "obfs": "salamander",
                "obfs-password": sec["hy2_obfs_password"],
                "alpn": inline_seq(["h3"]),
                "skip-cert-verify": False,
                "udp-mtu": 1200,
                "udp": True,
                "ip-version": "ipv4",
                "sni": fqdn,
            }
            proxies.append(p)

    return hosts_map, proxies, direct_domains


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


def probe_proxies_live(mihomo_bin: str, hosts_map: dict[str, str], proxies: list[dict[str, Any]]) -> None:
    phys_if = detect_physical_interface()
    probe_proxies = []
    for p in proxies:
        cp = dict(p)
        if phys_if:
            cp["interface-name"] = phys_if
        probe_proxies.append(cp)

    with tempfile.TemporaryDirectory(prefix="mihomo-probe-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "mixed-port": 17895,
            "ipv6": False,
            "mode": "rule",
            "log-level": "warning",
            "external-controller": "127.0.0.1:19095",
            "hosts": hosts_map,
            "dns": {
                "enable": True,
                "ipv6": False,
                "use-hosts": True,
                "nameserver": ["119.29.29.29", "223.5.5.5"],
            },
            "proxies": probe_proxies,
            "proxy-groups": [
                {"name": "TEST", "type": "select", "proxies": [p["name"] for p in probe_proxies]}
            ],
            "rules": ["MATCH,TEST"],
        }
        cfg_file = tmp / "config.yaml"
        yaml = YAML()
        with cfg_file.open("w") as f:
            yaml.dump(cfg, f)

        proc = subprocess.Popen(
            [mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            for _ in range(30):
                try:
                    urllib.request.urlopen("http://127.0.0.1:19095/version", timeout=1).read()
                    break
                except Exception:
                    time.sleep(0.3)
            else:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"Mihomo controller failed to start: {out}")

            if phys_if:
                print(f"Direct ISP probe interface: {phys_if}")
            failures = []
            for p in probe_proxies:
                name = p["name"]
                url = (
                    "http://127.0.0.1:19095/proxies/"
                    + urllib.parse.quote(name, safe="")
                    + "/delay?url="
                    + urllib.parse.quote("http://cp.cloudflare.com/generate_204", safe="")
                    + "&timeout=2500"
                )
                last_exc: Exception | None = None
                for attempt in range(3):
                    try:
                        with urllib.request.urlopen(url, timeout=5) as resp:
                            data = json.loads(resp.read().decode())
                            delay = int(data.get("delay", 0))
                            if delay <= 0:
                                raise RuntimeError(f"invalid delay {data}")
                            print(f"PROBE OK  {name:<16} {delay} ms (attempt {attempt + 1}/3)")
                            last_exc = None
                            break
                    except Exception as exc:
                        last_exc = exc
                        if attempt < 2:
                            time.sleep(1)
                if last_exc is not None:
                    print(f"PROBE ERR {name:<16} {last_exc}")
                    failures.append(f"{name}: {last_exc}")

            if failures:
                raise RuntimeError("Live proxy verification failed:\n  " + "\n  ".join(failures))
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def inline_seq(items: list[Any]) -> CommentedSeq:
    seq = CommentedSeq(items)
    seq.fa.set_flow_style()
    return seq


def update_clash_yaml(
    cfg_path: Path, mihomo_bin: str, hosts_map: dict[str, str], proxies: list[dict[str, Any]], direct_domains: list[str]
) -> str:
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.width = 4096
    data = yaml.load(cfg_path.read_text())
    data["ipv6"] = False
    data.setdefault("dns", {})["ipv6"] = False

    hosts = data.setdefault("hosts", {})
    for key in [k for k in list(hosts.keys()) if re.match(r"^euverge\d+\.", str(k)) and k not in hosts_map]:
        del hosts[key]
    for fqdn, ip in hosts_map.items():
        hosts[fqdn] = ip

    existing_proxies = data.setdefault("proxies", [])
    by_name = {item["name"]: idx for idx, item in enumerate(existing_proxies) if isinstance(item, dict) and "name" in item}
    new_names = [p["name"] for p in proxies]
    for p in proxies:
        if p["name"] in by_name:
            existing_proxies[by_name[p["name"]]] = p
        else:
            existing_proxies.append(p)

    preferred = [
        "euverge0-hy2", "euverge1-hy2", "euverge2-hy2", "euverge3-hy2",
        "euverge0", "euverge1", "euverge2", "euverge3",
        "euverge4-hy2", "euverge4",
    ]
    ordered_names = [n for n in preferred if n in new_names] + [n for n in new_names if n not in preferred]

    groups = data.setdefault("proxy-groups", [])
    eu_fallback_group = {
        "name": "EU-Fallback",
        "type": "fallback",
        "proxies": inline_seq(ordered_names + ["DIRECT"]),
        "url": "http://cp.cloudflare.com/generate_204",
        "interval": 180,
    }
    group_idx = {g["name"]: i for i, g in enumerate(groups) if isinstance(g, dict) and "name" in g}
    if "EU-Fallback" in group_idx:
        groups[group_idx["EU-Fallback"]] = eu_fallback_group
    else:
        insert_pos = group_idx.get("FastBack", 1) + 1
        groups.insert(insert_pos, eu_fallback_group)

    target_groups = {"Verge", "故障转移", "FastBack", "自动选择", "AI服务", "流媒体", "社交媒体", "谷歌服务", "苹果服务", "电报消息", "游戏平台", "广告拦截"}
    for g in groups:
        gname = g.get("name")
        if gname not in target_groups:
            continue
        plist = list(g.get("proxies", []))
        if "EU-Fallback" not in plist and gname in {"Verge", "AI服务", "流媒体", "社交媒体", "谷歌服务", "苹果服务", "电报消息", "游戏平台"}:
            idx = 1 if len(plist) > 0 else 0
            plist.insert(idx, "EU-Fallback")
        for pname in new_names:
            if pname not in plist:
                if "DIRECT" in plist:
                    plist.insert(plist.index("DIRECT"), pname)
                else:
                    plist.append(pname)
        g["proxies"] = inline_seq(plist)

    rules = [
        r
        for r in data.get("rules", [])
        if not (
            isinstance(r, str)
            and re.match(r"^DOMAIN,euverge\d+\.[^,]+,DIRECT$", r)
            and r.split(",")[1] not in direct_domains
        )
    ]
    for fqdn in reversed(direct_domains):
        rule = f"DOMAIN,{fqdn},DIRECT"
        if rule not in rules:
            rules.insert(0, rule)
    data["rules"] = rules

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak = cfg_path.with_name(f"{cfg_path.name}.bak.{stamp}")
    shutil.copy2(cfg_path, bak)

    tmp_out = cfg_path.with_suffix(".yaml.tmp")
    with tmp_out.open("w") as f:
        yaml.dump(data, f)

    subprocess.run(
        [mihomo_bin, "-t", "-d", str(cfg_path.parent), "-f", str(tmp_out)],
        check=True,
    )
    os.replace(tmp_out, cfg_path)
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:9090/configs?force=true",
            data=json.dumps({"path": str(cfg_path)}).encode(),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urllib.request.urlopen(req, timeout=3):
            pass
    except Exception:
        pass
    return f"UPDATED {cfg_path} (backup: {bak.name})"


def verify_egress_live(mihomo_bin: str, cfg_path: Path) -> None:
    yaml = YAML()
    data = yaml.load(cfg_path.read_text())
    hosts_map = {str(k): str(v) for k, v in (data.get("hosts") or {}).items() if re.match(r"^euverge\d+\.", str(k))}
    eu_proxies = [p for p in data.get("proxies", []) if isinstance(p, dict) and str(p.get("name", "")).startswith("euverge")]
    if not eu_proxies:
        raise SystemExit(f"No euverge* proxies found in {cfg_path}")

    phys_if = detect_physical_interface()
    probe_proxies = [{**dict(p), "interface-name": phys_if} if phys_if else dict(p) for p in eu_proxies]
    listeners = [
        {"name": f"egress-{i}", "type": "http", "port": 19120 + i, "listen": "127.0.0.1", "proxy": p["name"]}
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
            yaml.dump(cfg, f)

        proc = subprocess.Popen(
            [mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(1.5)
            failures: list[str] = []
            for idx, p in enumerate(probe_proxies):
                port = 19120 + idx
                expected_ip = hosts_map.get(str(p.get("server", "")), "")
                r4 = subprocess.run(
                    ["curl", "-fsS", "--max-time", "8", "-x", f"http://127.0.0.1:{port}", "https://api64.ipify.org"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                r6 = subprocess.run(
                    ["curl", "-fsS", "--max-time", "6", "-x", f"http://127.0.0.1:{port}", "https://api6.ipify.org"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                ip4 = r4.stdout.strip() if r4.returncode == 0 else f"ERR({r4.returncode})"
                ip6_leaked = r6.returncode == 0 and bool(r6.stdout.strip())
                ok = r4.returncode == 0 and (not expected_ip or ip4 == expected_ip) and not ip6_leaked
                ip6_label = f"LEAK({r6.stdout.strip()})" if ip6_leaked else f"BLOCKED({r6.returncode})"
                print(f"{'OK  ' if ok else 'FAIL'} {p['name']:14s} ipv4={ip4:16s} ipv6={ip6_label}")
                if not ok:
                    failures.append(f"{p['name']}: ipv4={ip4} expected={expected_ip} ipv6={ip6_label}")
            if failures:
                raise SystemExit("Proxy egress verification failed:\n  " + "\n  ".join(failures))
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--verify-egress", action="store_true")
    args = parser.parse_args()

    mihomo_bin = find_mihomo()
    if args.verify_egress:
        verify_egress_live(mihomo_bin, Path(args.config))
        return 0

    payload = json.load(sys.stdin)
    hosts_map, proxies, direct_domains = build_proxy_entries(payload)
    probe_proxies_live(mihomo_bin, hosts_map, proxies)
    if args.probe_only:
        print("PROBE ONLY SUCCEEDED")
        return 0
    msg = update_clash_yaml(Path(args.config), mihomo_bin, hosts_map, proxies, direct_domains)
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
