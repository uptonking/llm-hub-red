#!/usr/bin/env python3
"""Verify live public HTTPS endpoints, OIDC flows, Mail TLS/DNS, WireGuard mesh, and bindings."""
from __future__ import annotations

import concurrent.futures
import json
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"
UA_HEADER = {"User-Agent": "curl/8.16.0"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def check_https(name: str, url: str) -> tuple[str, bool, str]:
    t0 = time.monotonic()
    req = urllib.request.Request(url, method="GET", headers=UA_HEADER)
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


def _fetch_text(url: str, follow_redirects: bool = True) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, method="GET", headers=UA_HEADER)
    handler = urllib.request.HTTPRedirectHandler() if follow_redirects else _NoRedirect()
    opener = urllib.request.build_opener(handler)
    try:
        with opener.open(req, timeout=10) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.getcode(), hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, exc.read().decode("utf-8", errors="replace")


def check_oidc_integrations(domain: str, services: dict[str, Any]) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    auther_svc = services.get("auther", {})
    if not auther_svc.get("enabled"):
        return results

    auther_base = f"https://{auther_svc['subdomain']}.{domain}"
    try:
        code, _, body = _fetch_text(f"{auther_base}/.well-known/openid-configuration")
        issuer = json.loads(body).get("issuer") if code == 200 else None
        ok = code == 200 and issuer == auther_base
        results.append(("auther-oidc", ok, f"HTTP {code} issuer={issuer}"))
    except Exception as exc:
        results.append(("auther-oidc", False, f"ERR {exc}"))

    filer_svc = services.get("filer", {})
    if filer_svc.get("enabled"):
        try:
            code, hdrs, _ = _fetch_text(
                f"https://{filer_svc['subdomain']}.{domain}/api/auth/oidc/login",
                follow_redirects=False,
            )
            loc = hdrs.get("location", "")
            ok = 300 <= code < 400 and loc.startswith(f"{auther_base}/")
            results.append(("filer-oidc", ok, f"HTTP {code} location={loc[:80]}"))
        except Exception as exc:
            results.append(("filer-oidc", False, f"ERR {exc}"))

    gtea_svc = services.get("gtea", {})
    if gtea_svc.get("enabled"):
        try:
            code, _, body = _fetch_text(f"https://{gtea_svc['subdomain']}.{domain}/user/login")
            ok = code == 200 and "auther" in body
            results.append(("gtea-oidc", ok, f"HTTP {code} has_auther={'auther' in body}"))
        except Exception as exc:
            results.append(("gtea-oidc", False, f"ERR {exc}"))
    return results


def _doh_lookup(name: str, rtype: str) -> list[str]:
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(
        f"https://1.1.1.1/dns-query?{q}",
        method="GET",
        headers={**UA_HEADER, "Accept": "application/dns-json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return [str(ans.get("data", "")) for ans in payload.get("Answer", [])]


def check_mail_tls_and_dns(
    domain: str,
    nodes: dict[str, Any],
    mail_svc: dict[str, Any],
) -> list[tuple[str, bool, str]]:
    if not mail_svc.get("enabled"):
        return []

    results: list[tuple[str, bool, str]] = []
    mail_fqdn = f"{mail_svc['subdomain']}.{domain}"
    mail_ip = nodes[mail_svc["node"]]["public_ip"]

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((mail_ip, 465), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=mail_fqdn) as ssock:
                cert = ssock.getpeercert() or {}
        results.append(("mail-tls-465", True, f"{mail_ip}:465 cert verified notAfter={cert.get('notAfter')}"))
    except Exception as exc:
        results.append(("mail-tls-465", False, f"ERR {mail_ip}:465 {exc}"))

    dns_checks: list[tuple[str, str, str, str]] = [
        ("dns-mx", domain, "MX", mail_fqdn),
        ("dns-spf", domain, "TXT", f"ip4:{mail_ip}"),
        ("dns-dmarc", f"_dmarc.{domain}", "TXT", "v=DMARC1"),
    ]
    for i, rec in enumerate(mail_svc.get("dkim_records", []), start=1):
        dns_checks.append((f"dns-dkim-{i}", f"{rec['selector']}.{domain}", "TXT", "v=DKIM1"))

    for label, qname, qtype, needle in dns_checks:
        try:
            answers = _doh_lookup(qname, qtype)
            normalized = [a.replace('" "', "").strip('"') for a in answers]
            ok = any(needle in entry for entry in normalized)
            if label == "dns-spf":
                ok = any("v=spf1" in entry and f"ip4:{mail_ip}" in entry for entry in normalized)
            results.append((label, ok, f"{qtype} {qname} -> {len(normalized)} record(s)"))
        except Exception as exc:
            results.append((label, False, f"ERR {qtype} {qname}: {exc}"))
    return results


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

    print("\n=== OIDC & Auth Integration Checks ===")
    for name, ok, msg in check_oidc_integrations(domain, services):
        tag = "OK  " if ok else "FAIL"
        print(f"{tag} {name:12s} {msg}")
        if not ok:
            failed = True

    mail_results = check_mail_tls_and_dns(domain, nodes, services.get("mail", {}))
    if mail_results:
        print("\n=== Mail TLS & Public DNS Checks ===")
        for name, ok, msg in mail_results:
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
