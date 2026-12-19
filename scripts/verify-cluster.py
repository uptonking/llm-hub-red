#!/usr/bin/env python3
"""Verify live public HTTPS endpoints, OIDC flows, Mail TLS/DNS, WireGuard mesh, control plane, and bindings."""
from __future__ import annotations

import concurrent.futures
import json
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from sops_io import load_cluster_and_endpoints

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
            return name, 200 <= code < 400, f"HTTP {code} ({time.monotonic() - t0:.2f}s) {url}"
    except urllib.error.HTTPError as exc:
        return name, 200 <= exc.code < 400, f"HTTP {exc.code} ({time.monotonic() - t0:.2f}s) {url}"
    except Exception as exc:
        return name, False, f"ERR {exc} {url}"


def _fetch_text(url: str, follow_redirects: bool = True) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, method="GET", headers=UA_HEADER)
    opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler() if follow_redirects else _NoRedirect())
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.getcode(), {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", errors="replace")


def check_oidc_integrations(domain: str, services: dict[str, Any]) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    auther_svc = services.get("auther", {})
    if not auther_svc.get("enabled"):
        return results

    auther_base = f"https://{auther_svc['subdomain']}.{domain}"
    try:
        code, _, body = _fetch_text(f"{auther_base}/.well-known/openid-configuration")
        issuer = json.loads(body).get("issuer") if code == 200 else None
        results.append(("auther-oidc", code == 200 and issuer == auther_base, f"HTTP {code} issuer={issuer}"))
    except Exception as exc:
        results.append(("auther-oidc", False, f"ERR {exc}"))

    filer_svc = services.get("filer", {})
    if filer_svc.get("enabled"):
        try:
            code, hdrs, _ = _fetch_text(f"https://{filer_svc['subdomain']}.{domain}/api/auth/oidc/login", follow_redirects=False)
            loc = hdrs.get("location", "")
            ok = 300 <= code < 400 and (loc.startswith(f"{auther_base}/") or "auther" in loc)
            results.append(("filer-oidc", ok, f"HTTP {code} location={loc[:80]}"))
        except Exception as exc:
            results.append(("filer-oidc", False, f"ERR {exc}"))

    gtea_svc = services.get("gtea", {})
    if gtea_svc.get("enabled"):
        try:
            code, _, body = _fetch_text(f"https://{gtea_svc['subdomain']}.{domain}/user/login")
            results.append(("gtea-oidc", code == 200 and "auther" in body, f"HTTP {code} has_auther={'auther' in body}"))
        except Exception as exc:
            results.append(("gtea-oidc", False, f"ERR {exc}"))
    return results


def _doh_lookup(name: str, rtype: str) -> list[str]:
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(f"https://1.1.1.1/dns-query?{q}", method="GET", headers={**UA_HEADER, "Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return [str(ans.get("data", "")) for ans in json.loads(resp.read().decode("utf-8")).get("Answer", [])]


def check_mail_tls_and_dns(domain: str, endpoints: dict[str, dict[str, str]], mail_svc: dict[str, Any]) -> list[tuple[str, bool, str]]:
    if not mail_svc.get("enabled"):
        return []
    results: list[tuple[str, bool, str]] = []
    mail_fqdn = f"{mail_svc['subdomain']}.{domain}"
    mail_ip = endpoints[mail_svc["node"]]["public_ip"]

    for tls_port, label in ((465, "mail-tls-465"), (993, "mail-tls-993")):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((mail_ip, tls_port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=mail_fqdn) as ssock:
                    cert = ssock.getpeercert() or {}
            results.append((label, True, f"{mail_ip}:{tls_port} cert verified notAfter={cert.get('notAfter')}"))
        except Exception as exc:
            results.append((label, False, f"ERR {mail_ip}:{tls_port} {exc}"))
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(mail_ip, 587, timeout=10) as smtp:
            smtp._host = mail_fqdn
            smtp.ehlo()
            smtp.starttls(context=ctx)
            cert = smtp.sock.getpeercert() or {}
        results.append(("mail-tls-587", True, f"{mail_ip}:587 STARTTLS verified notAfter={cert.get('notAfter')}"))
    except Exception as exc:
        results.append(("mail-tls-587", False, f"ERR {mail_ip}:587 {exc}"))

    dns_checks: list[tuple[str, str, str, str]] = [
        ("dns-mx", domain, "MX", mail_fqdn),
        ("dns-spf", domain, "TXT", f"ip4:{mail_ip}"),
        ("dns-dmarc", f"_dmarc.{domain}", "TXT", "v=DMARC1"),
    ]
    for i, rec in enumerate(mail_svc.get("dkim_records", []), start=1):
        dns_checks.append((f"dns-dkim-{i}", f"{rec['selector']}.{domain}", "TXT", "v=DKIM1"))

    for label, qname, qtype, needle in dns_checks:
        try:
            normalized = [a.replace('" "', "").strip('"') for a in _doh_lookup(qname, qtype)]
            ok = any(needle in entry for entry in normalized)
            if label == "dns-spf":
                ok = any("v=spf1" in entry and f"ip4:{mail_ip}" in entry for entry in normalized)
            results.append((label, ok, f"{qtype} {qname} -> {len(normalized)} record(s)"))
        except Exception as exc:
            results.append((label, False, f"ERR {qtype} {qname}: {exc}"))
    return results


def _run_ssh(ip: str, script: str, connect_timeout: int = 8) -> subprocess.CompletedProcess[str]:
    cmd = [
        "ssh", "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "ConnectionAttempts=2",
        f"root@{ip}", script,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode == 255:
        time.sleep(1)
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return res


def check_control_plane(cfg: dict[str, Any], endpoints: dict[str, dict[str, str]]) -> list[tuple[str, bool, str]]:
    """Verify Beszel agents, Woodpecker state, and WireGuard mesh data-plane TCP reachability on leader."""
    cname = cfg["cluster"]["name"]
    leader_name = cfg["cluster"]["leader_node"]
    leader_ip = endpoints[leader_name]["public_ip"]
    nodes = set(cfg["nodes"])
    services = cfg["services"]
    results: list[tuple[str, bool, str]] = []

    dp_checks = ""
    checked_worker_caddy: set[str] = set()
    worker_http_port = int(cfg["cluster"]["worker_http_port"])
    for sname, svc in services.items():
        if not svc.get("enabled"):
            continue
        if svc.get("exposure") == "internal_wg":
            wg_dst = endpoints[svc["node"]]["wg_ip"]
            dp_checks += (
                f"if timeout 3 bash -c '</dev/tcp/{wg_dst}/{svc['port']}' 2>/dev/null; then "
                f"echo '{sname}|ok|{wg_dst}:{svc['port']}'; else echo '{sname}|fail|{wg_dst}:{svc['port']}'; fi;"
            )
        elif svc["node"] != leader_name and svc.get("exposure") in ("leader_proxy", "direct_and_proxy"):
            wnode = svc["node"]
            if wnode not in checked_worker_caddy:
                checked_worker_caddy.add(wnode)
                wg_dst = endpoints[wnode]["wg_ip"]
                dp_checks += (
                    f"if timeout 3 bash -c '</dev/tcp/{wg_dst}/{worker_http_port}' 2>/dev/null; then "
                    f"echo 'caddy-{wnode}|ok|{wg_dst}:{worker_http_port}'; else echo 'caddy-{wnode}|fail|{wg_dst}:{worker_http_port}'; fi;"
                )
    if services.get("mail", {}).get("enabled"):
        mail_wg = endpoints[services["mail"]["node"]]["wg_ip"]
        dp_checks += (
            f"banner=$(python3 -c \"import socket; s=socket.create_connection(('{mail_wg}', 25), 4); print(s.recv(512).decode('utf-8', 'replace').splitlines()[0].strip()); s.sendall(b'QUIT\\\\r\\\\n'); s.close()\" 2>/dev/null || true);"
            f"if printf '%s' \"$banner\" | grep -q '^220 '; then "
            f"echo \"mail-smtp-25|ok|{mail_wg}:25 ($banner)\"; else echo \"mail-smtp-25|fail|{mail_wg}:25 ($banner)\"; fi;"
        )

    remote_script = (
        "set -e;"
        f"if [ -f /opt/{cname}/data/beszel-hub/data.db ]; then "
        f"echo '__BESZEL__'; sqlite3 -separator '|' /opt/{cname}/data/beszel-hub/data.db 'SELECT name, status FROM systems;'; "
        "fi;"
        f"if [ -f /opt/{cname}/data/woodpecker/woodpecker.sqlite ]; then "
        f"echo '__WP_REPOS__'; sqlite3 /opt/{cname}/data/woodpecker/woodpecker.sqlite 'SELECT full_name FROM repos WHERE active = 1;'; "
        "fi;"
        "echo '__WP_SHA__';"
        f"cat /opt/{cname}/state/last-deployed-sha 2>/dev/null || true; echo '';"
        f"echo '__DATA_PLANE__'; {dp_checks}"
    )
    res = _run_ssh(leader_ip, remote_script)
    if res.returncode != 0:
        return [("control-plane", False, f"ERR ssh leader: {res.stderr.strip()}")]

    sections: dict[str, list[str]] = {}
    cur_sec = ""
    for line in res.stdout.splitlines():
        if line in ("__BESZEL__", "__WP_REPOS__", "__WP_SHA__", "__DATA_PLANE__"):
            cur_sec = line
            sections[cur_sec] = []
        elif cur_sec:
            sections[cur_sec].append(line)

    if services.get("status", {}).get("enabled"):
        beszel_map = {}
        for row in sections.get("__BESZEL__", []):
            if "|" in row:
                name, status = row.split("|", 1)
                beszel_map[name] = status
        missing_or_down = sorted(n for n in nodes if beszel_map.get(n) != "up")
        ok = not missing_or_down
        msg = f"{len(nodes) - len(missing_or_down)}/{len(nodes)} up" + (f" (bad={missing_or_down})" if missing_or_down else "")
        results.append(("beszel-systems", ok, msg))

    if services.get("woodpecker", {}).get("enabled"):
        repos = [r.strip() for r in sections.get("__WP_REPOS__", []) if r.strip()]
        sha = "".join(sections.get("__WP_SHA__", [])).strip()
        sha_ok = bool(re.fullmatch(r"[0-9a-f]{40}", sha))
        results.append(("woodpecker-ci", bool(repos) and sha_ok, f"active_repos={repos} last_sha={sha[:12] or 'missing'}"))

    for row in sections.get("__DATA_PLANE__", []):
        if "|" in row:
            sname, st, ep_str = row.split("|", 2)
            results.append((f"wg-{sname}", st == "ok", f"mesh {ep_str} -> {st}"))

    return results


def check_node(
    node: str,
    cluster_cfg: dict[str, Any],
    endpoint: dict[str, str],
    restricted_ports: list[tuple[str, int]],
    mail_wg: str = "",
) -> tuple[str, bool, str]:
    cname = cluster_cfg["cluster"]["name"]
    chain = f"{cluster_cfg['cluster']['chain_prefix']}_EDGE"
    pdef = cluster_cfg["cluster"]["proxy_defaults"]
    proxy_gid = int(pdef.get("proxy_gid", 65532))
    node_meta = cluster_cfg["nodes"][node]
    vless_port = int(node_meta.get("vless_port", pdef["vless_port"]))
    hy2_port = int(pdef["hy2_port"])
    node_proxies = node_meta.get("proxies", {})
    ip = endpoint["public_ip"]
    wg_ip = endpoint["wg_ip"]
    port_checks = " ".join(
        f"ss -tlnH '( sport = :{p} )' | awk '{{print $4}}' | grep -vE '^{wg_ip.replace('.', r'\.')}:{p}$|^127\\.' && {{ echo 'EXPOSED_PORT:{s}:{p}'; exit 1; }} || true;"
        for s, p in restricted_ports
    )
    proxy_checks = ""
    if node_proxies.get("vless"):
        proxy_checks += (
            f"ss -tlnH '( sport = :{vless_port} )' | grep -q . || {{ echo 'MISSING_VLESS:{vless_port}'; exit 1; }};"
            f"[ \"$(docker inspect -f '{{{{.Config.User}}}}' {cname}-proxy-vless)\" = '{proxy_gid}:{proxy_gid}' ] || {{ echo 'BAD_VLESS_GID'; exit 1; }};"
            f"! docker logs --tail 25 {cname}-proxy-vless 2>&1 | grep -q 'Choosing apple' || {{ echo 'BAD_REALITY_SNI'; exit 1; }};"
        )
    if any((nd.get("relay") or {}).get("via") == node for nd in cluster_cfg["nodes"].values()):
        proxy_checks += (
            f"iptables -t nat -S PREROUTING | grep -q '{cname}-mesh-relay' || {{ echo 'MISSING_RELAY_DNAT'; exit 1; }};"
            f"iptables -t nat -S POSTROUTING | grep -q '{cname}-mesh-relay' || {{ echo 'MISSING_RELAY_MASQ'; exit 1; }};"
        )
    if node_proxies.get("hy2"):
        proxy_checks += (
            f"ss -ulnH '( sport = :{hy2_port} )' | grep -q . || {{ echo 'MISSING_HY2:{hy2_port}'; exit 1; }};"
            f"[ \"$(docker inspect -f '{{{{.Config.User}}}}' {cname}-proxy-hy2)\" = '0:{proxy_gid}' ] || {{ echo 'BAD_HY2_GID'; exit 1; }};"
        )
    pigeon_svc = cluster_cfg["services"].get("pigeon", {})
    pigeon_mail_checks = ""
    if pigeon_svc.get("enabled") and node == pigeon_svc.get("node") and mail_wg:
        pigeon_mail_checks = " ".join(
            f"timeout 4 bash -c '</dev/tcp/{mail_wg}/{p}' 2>/dev/null || {{ echo 'PIGEON_MAIL_BLOCKED:{p}'; exit 1; }};"
            for p in (465, 587, 993)
        )
    script = (
        "set -e;"
        "ip link show wg0 >/dev/null;"
        "ufw status | grep -q 'Status: active';"
        f"iptables -nL {chain} >/dev/null;"
        f"iptables -C OUTPUT -o wg0 -m owner --gid-owner {proxy_gid} -j REJECT >/dev/null;"
        f"{proxy_checks}"
        f"bad=$(docker ps -a --filter 'name={cname}-' --format '{{{{.Names}}}}={{{{.Status}}}}' | grep -iE 'unhealthy|restarting|exited|dead' || true);"
        "[ -z \"$bad\" ] || { echo \"BAD_CONTAINERS:$bad\"; exit 1; };"
        "df_pct=$(df -P / | awk 'NR==2 {gsub(\"%\",\"\",$5); print $5}');"
        "[ \"$df_pct\" -lt 85 ] || { echo \"HIGH_DISK:${df_pct}%\"; exit 1; };"
        "iptables -S ufw-user-forward | grep -q -- '-i wg0 -o wg0 -j ACCEPT' || { echo 'MISSING_WG_TRANSIT'; exit 1; };"
        f"{port_checks}"
        f"{pigeon_mail_checks}"
        f"cnt=$(docker ps -q --filter 'name={cname}-' | wc -l | tr -d ' ');"
        "echo \"containers=${cnt} disk=${df_pct}%\""
    )
    res = _run_ssh(ip, script)
    return node, res.returncode == 0, (res.stdout + " " + res.stderr).strip()


def main() -> int:
    cfg, endpoints = load_cluster_and_endpoints()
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
        if svc["node"] != cfg["cluster"]["leader_node"] and svc.get("exposure") in ("leader_proxy", "direct_and_proxy"):
            node_restricted[svc["node"]].append(("caddy-worker", int(cfg["cluster"]["worker_http_port"])))

    failed = False
    print("=== Public HTTPS Health Checks ===")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for name, ok, msg in pool.map(lambda item: check_https(*item), http_targets):
            print(f"{'OK  ' if ok else 'FAIL'} {name:12s} {msg}")
            failed = failed or (not ok)

    print("\n=== OIDC & Auth Integration Checks ===")
    for name, ok, msg in check_oidc_integrations(domain, services):
        print(f"{'OK  ' if ok else 'FAIL'} {name:12s} {msg}")
        failed = failed or (not ok)

    mail_results = check_mail_tls_and_dns(domain, endpoints, services.get("mail", {}))
    if mail_results:
        print("\n=== Mail TLS & Public DNS Checks ===")
        for name, ok, msg in mail_results:
            print(f"{'OK  ' if ok else 'FAIL'} {name:12s} {msg}")
            failed = failed or (not ok)

    print("\n=== Control Plane: Beszel, Woodpecker & WireGuard Mesh Checks ===")
    for name, ok, msg in check_control_plane(cfg, endpoints):
        print(f"{'OK  ' if ok else 'FAIL'} {name:14s} {msg}")
        failed = failed or (not ok)

    print("\n=== Node Health, WireGuard, Firewall & Binding Checks ===")
    mail_wg = endpoints[services["mail"]["node"]]["wg_ip"] if services.get("mail", {}).get("enabled") else ""
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(check_node, n, cfg, endpoints[n], node_restricted[n], mail_wg) for n in nodes]
        for fut in futs:
            name, ok, msg = fut.result()
            print(f"{'OK  ' if ok else 'FAIL'} {name:12s} {msg}")
            failed = failed or (not ok)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
