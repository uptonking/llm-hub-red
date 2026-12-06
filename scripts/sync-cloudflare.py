#!/usr/bin/env python3
"""Idempotently sync Cloudflare DNS, SSL mode, and scanner WAF from cluster.yml + nodes.sops.yml."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from typing import Any

import yaml

from sops_io import CF_FILE, SECRETS_FILE, load_cluster_and_endpoints, load_sops_or_empty


class CfClient:
    def __init__(self, domain: str, token: str = "") -> None:
        self.domain = domain
        self.token = token
        self.use_cli = not self.token and bool(shutil.which("cf"))
        if not self.token and not self.use_cli:
            raise SystemExit("Need either authenticated `cf` CLI or CLOUDFLARE_API_TOKEN")
        self.zone_id = self._resolve_zone_id()

    def _run_cli(self, args: list[str]) -> Any:
        res = subprocess.run(["cf", "-q", *args], capture_output=True, text=True, check=True)
        return json.loads(res.stdout) if res.stdout.strip() else {}

    def _api(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"https://api.cloudflare.com/client/v4{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            parsed = json.loads(resp.read().decode())
        if not parsed.get("success", False):
            raise RuntimeError(f"Cloudflare API error on {method} {path}: {parsed.get('errors')}")
        return parsed.get("result")

    def _resolve_zone_id(self) -> str:
        if self.use_cli:
            for z in self._run_cli(["zones", "list"]):
                if z.get("name") == self.domain:
                    return z["id"]
        else:
            zones = self._api("GET", f"/zones?name={self.domain}")
            if zones:
                return zones[0]["id"]
        raise SystemExit(f"Cloudflare zone not found: {self.domain}")

    def list_dns(self) -> list[dict[str, Any]]:
        if self.use_cli:
            return self._run_cli(["-z", self.zone_id, "dns", "records", "list", "--per-page", "100"])
        return self._api("GET", f"/zones/{self.zone_id}/dns_records?per_page=100")

    def create_dns(self, payload: dict[str, Any]) -> None:
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "dns", "records", "create", "--body", json.dumps(payload)])
        else:
            self._api("POST", f"/zones/{self.zone_id}/dns_records", payload)

    def update_dns(self, rec_id: str, payload: dict[str, Any]) -> None:
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "dns", "records", "update", rec_id, "--body", json.dumps(payload)])
        else:
            self._api("PUT", f"/zones/{self.zone_id}/dns_records/{rec_id}", payload)

    def delete_dns(self, rec_id: str) -> None:
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "dns", "records", "delete", rec_id, "--force"])
        else:
            self._api("DELETE", f"/zones/{self.zone_id}/dns_records/{rec_id}")

    def set_ssl_full(self) -> None:
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "zones", "settings", "edit", "ssl", "--body", json.dumps({"value": "full"})])
            self._run_cli(["-z", self.zone_id, "zones", "settings", "edit", "always_use_https", "--body", json.dumps({"value": "off"})])
        else:
            self._api("PATCH", f"/zones/{self.zone_id}/settings/ssl", {"value": "full"})
            self._api("PATCH", f"/zones/{self.zone_id}/settings/always_use_https", {"value": "off"})

    def set_waf_rules(self, rules: list[dict[str, Any]], cname: str) -> None:
        body = {"description": f"{cname} edge scanner protection", "rules": rules}
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "rulesets", "entrypoint", "update", "http_request_firewall_custom", "--body", json.dumps(body)])
        else:
            self._api("PUT", f"/zones/{self.zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint", body)

    def check_universal_ssl(self) -> list[dict[str, Any]]:
        if self.use_cli:
            return self._run_cli(["-z", self.zone_id, "ssl", "certificate-packs", "list"])
        return self._api("GET", f"/zones/{self.zone_id}/ssl/certificate_packs")


def build_desired_records(
    cfg: dict[str, Any], endpoints: dict[str, dict[str, str]], dkim_entries: list[str] | None = None
) -> list[dict[str, Any]]:
    cluster = cfg["cluster"]
    domain = cluster["domain"]
    nodes = cfg["nodes"]
    leader_ip = endpoints[cluster["leader_node"]]["public_ip"]
    records: list[dict[str, Any]] = []

    for nname, node in nodes.items():
        if node["proxies"].get("vless") or node["proxies"].get("hy2"):
            records.append(
                {"type": "A", "name": f"{node['proxy_name']}.{domain}", "content": endpoints[nname]["public_ip"], "proxied": False, "ttl": 120}
            )

    for svc in cfg["services"].values():
        if not svc.get("enabled") or not svc.get("subdomain"):
            continue
        fqdn = f"{svc['subdomain']}.{domain}"
        if svc["exposure"] in ("direct_and_proxy", "direct_only"):
            records.append(
                {"type": "A", "name": fqdn, "content": endpoints[svc["node"]]["public_ip"], "proxied": False, "ttl": 120}
            )
        elif svc["exposure"] in ("leader_local", "leader_proxy"):
            records.append({"type": "A", "name": fqdn, "content": leader_ip, "proxied": True, "ttl": 1})

    mail_svc = cfg["services"].get("mail", {})
    if mail_svc.get("enabled"):
        mail_fqdn = f"{mail_svc['subdomain']}.{domain}"
        mail_ip = endpoints[mail_svc["node"]]["public_ip"]
        records.extend(
            [
                {"type": "MX", "name": domain, "content": mail_fqdn, "priority": 10, "ttl": 300},
                {"type": "TXT", "name": domain, "content": f"v=spf1 mx ip4:{mail_ip} -all", "ttl": 300},
                {"type": "TXT", "name": f"_dmarc.{domain}", "content": f"v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain}", "ttl": 300},
            ]
        )
        for rec in mail_svc.get("dkim_records", []):
            records.append({"type": "TXT", "name": f"{rec['selector']}.{domain}", "content": rec["value"], "ttl": 300})
        for dkim_txt in dkim_entries or []:
            sel, val = dkim_txt.split("=", 1)
            records.append({"type": "TXT", "name": f"{sel}.{domain}", "content": val, "ttl": 300})

    return records


def sync_dns(
    client: CfClient,
    cfg: dict[str, Any],
    endpoints: dict[str, dict[str, str]],
    dry_run: bool,
    prune: bool,
    dkim_entries: list[str] | None,
) -> None:
    if not dry_run:
        client.set_ssl_full()
    existing = client.list_dns()
    desired = build_desired_records(cfg, endpoints, dkim_entries=dkim_entries)
    domain = cfg["cluster"]["domain"]

    idx: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in existing:
        if rec["type"] == "TXT" and rec["name"] == domain and not str(rec.get("content", "")).startswith("v=spf1"):
            continue
        idx[(rec["type"], rec["name"])] = rec

    desired_keys = {(rec["type"], rec["name"]) for rec in desired}
    desired_a_names = {rec["name"] for rec in desired if rec["type"] == "A"}
    if prune:
        disabled_fqdns = {f"{s['subdomain']}.{domain}" for s in cfg["services"].values() if not s.get("enabled") and s.get("subdomain")}
        proxy_prefix = re.escape(cfg["cluster"]["clash"]["proxy_prefix"])
        has_dkim = any(k[0] == "TXT" and "._domainkey." in k[1] for k in desired_keys)
        for rec in existing:
            rname = rec["name"]
            stale_a = rec["type"] == "A" and rname not in desired_a_names and (
                rname in disabled_fqdns or re.match(rf"^{proxy_prefix}\d+\.", rname)
            )
            stale_dkim = has_dkim and rec["type"] == "TXT" and "._domainkey." in rname and ("TXT", rname) not in desired_keys
            if stale_a or stale_dkim:
                print(f"DELETE {rec['type']} {rname} -> {rec['content']}")
                if not dry_run:
                    client.delete_dns(rec["id"])

    for rec in desired:
        cur = idx.get((rec["type"], rec["name"]))
        if cur is None:
            print(f"CREATE {rec['type']} {rec['name']} -> {rec['content']} (proxied={rec.get('proxied', False)})")
            if not dry_run:
                client.create_dns(rec)
        else:
            changed = (
                cur.get("content") != rec["content"]
                or (rec["type"] == "A" and bool(cur.get("proxied")) != bool(rec.get("proxied")))
                or (rec["type"] == "MX" and int(cur.get("priority", 0)) != int(rec["priority"]))
            )
            if changed:
                print(f"UPDATE {rec['type']} {rec['name']} -> {rec['content']} (proxied={rec.get('proxied', False)})")
                if not dry_run:
                    client.update_dns(cur["id"], rec)
            else:
                print(f"OK     {rec['type']} {rec['name']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["dns", "waf", "all"])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--prune", action="store_true", help="Delete stale disabled/proxy A records and old DKIM TXT records")
    parser.add_argument("--dkim", action="append", default=[], help="Optional selector._domainkey=v=DKIM1... TXT entry")
    args = parser.parse_args()

    cfg, endpoints = load_cluster_and_endpoints()
    cf_cfg = yaml.safe_load(CF_FILE.read_text())
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    if not token and SECRETS_FILE.exists():
        sec_token = (load_sops_or_empty(SECRETS_FILE).get("cloudflare") or {}).get("api_token", "")
        if sec_token and sec_token != "PENDING_SET_VIA_SOPS":
            token = sec_token
    client = CfClient(cfg["cluster"]["domain"], token=token)

    if args.action in ("dns", "all"):
        sync_dns(client, cfg, endpoints, args.dry_run, args.prune, args.dkim)
    if args.action in ("waf", "all"):
        print(f"APPLY WAF ({len(cf_cfg['cloudflare_waf_rules'])} rules) on {cfg['cluster']['domain']}")
        if not args.dry_run:
            client.set_waf_rules(cf_cfg["cloudflare_waf_rules"], cfg["cluster"]["name"])
            active = [p for p in client.check_universal_ssl() if p.get("status") == "active"]
            for p in active:
                print(f"SSL OK pack={p.get('id')} ca={p.get('certificate_authority')}")
            if not active:
                print(f"WARN: no active Universal SSL certificate packs on {cfg['cluster']['domain']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
