#!/usr/bin/env python3
"""Verify live public HTTPS endpoints, WireGuard mesh, firewall, containers, and bindings."""
from __future__ import annotations

import concurrent.futures
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"


def check_https(name: str, url: str) -> tuple[str, bool, str]:
    t0 = time.monotonic()
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "curl/8.16.0"})
    opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
    try:
        with opener.open(req, timeout=10) as resp:
            code = resp.getcode()
            ok = 200 <= code < 400
            return name, ok, f"HTTP {code} ({time.monotonic() - t0:.2f}s) {url}"
    except urllib.error.HTTPError as exc:
        ok = 200 <= exc.code < 400
        return name, ok, f"HTTP {exc.code} ({time.monotonic() - t0:.2f}s) {url}"
    except Exception as exc:
        return name, False, f"ERR {exc} {url}"


def check_node(node: str, meta: dict[str, Any], restricted_ports: list[tuple[str, int]]) -> tuple[str, bool, str]:
    ip = meta["public_ip"]
    port_checks = " ".join(
        f"ss -tlnH '( sport = :{p} )' | awk '{{print $4}}' | grep -vE '^{meta['wg_ip'].replace('.', r'\.')}:{p}$|^127\\.' && {{ echo 'EXPOSED_PORT:{s}:{p}'; exit 1; }} || true;"
        for s, p in restricted_ports
    )
    script = (
        "set -e;"
        "ip link show wg0 >/dev/null;"
        "ufw status | grep -q 'Status: active';"
        "iptables -nL LLM_HUB_RED_EDGE >/dev/null;"
        "bad=$(docker ps -a --filter 'name=llm-hub-red-' --format '{{.Names}}={{.Status}}' | grep -iE 'unhealthy|restarting|exited|dead' || true);"
        "[ -z \"$bad\" ] || { echo \"BAD_CONTAINERS:$bad\"; exit 1; };"
        "df_pct=$(df -P / | awk 'NR==2 {gsub(\"%\",\"\",$5); print $5}');"
        "[ \"$df_pct\" -lt 85 ] || { echo \"HIGH_DISK:${df_pct}%\"; exit 1; };"
        f"{port_checks}"
        "cnt=$(docker ps -q --filter 'name=llm-hub-red-' | wc -l | tr -d ' ');"
        "echo \"containers=${cnt} disk=${df_pct}%\""
    )
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", f"root@{ip}", script],
        capture_output=True,
        text=True,
        check=False,
    )
    out = (res.stdout + " " + res.stderr).strip()
    return node, res.returncode == 0, out


def main() -> int:
    cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    domain = cfg["cluster"]["domain"]
    nodes: dict[str, dict[str, Any]] = cfg["nodes"]
    services: dict[str, dict[str, Any]] = cfg["services"]

    http_targets: list[tuple[str, str]] = []
    node_restricted: dict[str, list[tuple[str, int]]] = {n: [] for n in nodes}
    for sname, svc in services.items():
        if not svc.get("enabled"):
            continue
        if svc.get("subdomain"):
            path = svc.get("health_path") or "/"
            if sname == "auther":
                path = "/api/health"
            http_targets.append((sname, f"https://{svc['subdomain']}.{domain}{path}"))
        if svc.get("exposure") == "internal_wg":
            node_restricted[svc["node"]].append((sname, int(svc["port"])))

    failed = False
    print("=== Public HTTPS Health Checks ===")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for name, ok, msg in pool.map(lambda item: check_https(*item), http_targets):
            tag = "OK  " if ok else "FAIL"
            print(f"{tag} {name:12s} {msg}")
            if not ok:
                failed = True

    print("\n=== Node Health, WireGuard, Firewall & Binding Checks ===")
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(check_node, n, meta, node_restricted[n]) for n, meta in nodes.items()]
        for fut in futs:
            name, ok, msg = fut.result()
            tag = "OK  " if ok else "FAIL"
            print(f"{tag} {name:12s} {msg}")
            if not ok:
                failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
