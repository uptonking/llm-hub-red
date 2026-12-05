#!/usr/bin/env python3
"""Idempotently sync Cloudflare DNS, SSL mode, and scanner WAF from cluster.yml."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"
CF_FILE = ROOT / "inventory/group_vars/all/cloudflare.yml"


class CfClient:
    def __init__(self, domain: str) -> None:
        self.domain = domain
        self.token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
        self.use_cli = not self.token and bool(shutil.which("cf"))
        if not self.token and not self.use_cli:
            raise SystemExit("Need either authenticated `cf` CLI or CLOUDFLARE_API_TOKEN")
        self.zone_id = self._resolve_zone_id()

    def _run_cli(self, args: list[str]) -> Any:
        cmd = ["cf", "-q", *args]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return json.loads(res.stdout) if res.stdout.strip() else {}

    def _api(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"https://api.cloudflare.com/client/v4{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            parsed = json.loads(resp.read().decode())
        if not parsed.get("success", False):
            raise RuntimeError(f"Cloudflare API error on {method} {path}: {parsed.get('errors')}")
        return parsed.get("result")

    def _resolve_zone_id(self) -> str:
        if self.use_cli:
            zones = self._run_cli(["zones", "list"])
            for z in zones:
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
            self._run_cli(["-z", self.zone_id, "dns", "records", "delete", rec_id])
        else:
            self._api("DELETE", f"/zones/{self.zone_id}/dns_records/{rec_id}")

    def set_ssl_full(self) -> None:
        if self.use_cli:
            self._run_cli(["-z", self.zone_id, "zones", "settings", "edit", "ssl", "--body", json.dumps({"value": "full"})])
            self._run_cli(
                ["-z", self.zone_id, "zones", "settings", "edit", "always_use_https", "--body", json.dumps({"value": "off"})]
            )
        else:
            self._api("PATCH", f"/zones/{self.zone_id}/settings/ssl", {"value": "full"})
            self._api("PATCH", f"/zones/{self.zone_id}/settings/always_use_https", {"value": "off"})

    def set_waf_rules(self, rules: list[dict[str, Any]]) -> None:
        body = {"description": "llm-hub-red edge scanner protection", "rules": rules}
        if self.use_cli:
            self._run_cli(
                ["-z", self.zone_id, "rulesets", "entrypoint", "update", "http_request_firewall_custom", "--body", json.dumps(body)]
            )
        else:
            self._api("PUT", f"/zones/{self.zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint", body)

    def check_universal_ssl(self) -> list[dict[str, Any]]:
        if self.use_cli:
            return self._run_cli(["-z", self.zone_id, "ssl", "certificate-packs", "list"])
        return self._api("GET", f"/zones/{self.zone_id}/ssl/certificate_packs")


def build_desired_records(cfg: dict[str, Any], dkim_entries: list[str] | None = None) -> list[dict[str, Any]]:
    cluster = cfg["cluster"]
    domain = cluster["domain"]
    nodes = cfg["nodes"]
    leader_ip = nodes[cluster["leader_node"]]["public_ip"]
    records: list[dict[str, Any]] = []

    for node in nodes.values():
        if node["proxies"].get("vless") or node["proxies"].get("hy2"):
            records.append(
                {
                    "type": "A",
                    "name": f"{node['proxy_name']}.{domain}",
                    "content": node["public_ip"],
                    "proxied": False,
                    "ttl": 120,
                }
            )

    for sname, svc in cfg["services"].items():
        if not svc.get("enabled") or not svc.get("subdomain"):
            continue
        fqdn = f"{svc['subdomain']}.{domain}"
        if svc["exposure"] == "direct_and_proxy":
            records.append(
                {
                    "type": "A",
                    "name": fqdn,
                    "content": nodes[svc["node"]]["public_ip"],
                    "proxied": False,
                    "ttl": 120,
                }
            )
        else:
            records.append(
                {
                    "type": "A",
                    "name": fqdn,
                    "content": leader_ip,
                    "proxied": True,
                    "ttl": 1,
                }
            )

    mail_svc = cfg["services"].get("mail", {})
    if mail_svc.get("enabled"):
        mail_fqdn = f"{mail_svc['subdomain']}.{domain}"
        mail_ip = nodes[mail_svc["node"]]["public_ip"]
        records.extend(
            [
                {"type": "MX", "name": domain, "content": mail_fqdn, "priority": 10, "ttl": 300},
                {"type": "TXT", "name": domain, "content": f"v=spf1 mx ip4:{mail_ip} -all", "ttl": 300},
                {"type": "TXT", "name": f"_dmarc.{domain}", "content": f"v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain}", "ttl": 300},
            ]
        )
        for rec in mail_svc.get("dkim_records", []):
            records.append(
                {"type": "TXT", "name": f"{rec['selector']}.{domain}", "content": rec["value"], "ttl": 300}
            )
        for dkim_txt in dkim_entries or []:
            sel, val = dkim_txt.split("=", 1)
            records.append({"type": "TXT", "name": f"{sel}.{domain}", "content": val, "ttl": 300})

    return records


def sync_dns(
    client: CfClient,
    cfg: dict[str, Any],
    dry_run: bool,
    prune: bool,
    dkim_entries: list[str] | None,
) -> None:
    if not dry_run:
        client.set_ssl_full()
    existing = client.list_dns()
    desired = build_desired_records(cfg, dkim_entries=dkim_entries)
    domain = cfg["cluster"]["domain"]

    idx: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in existing:
        key = (rec["type"], rec["name"])
        if rec["type"] == "TXT" and rec["name"] == domain:
            if not str(rec.get("content", "")).startswith("v=spf1"):
                continue
        idx[key] = rec

    desired_a_names = {rec["name"] for rec in desired if rec["type"] == "A"}
    if prune:
        disabled_fqdns = {
            f"{svc['subdomain']}.{domain}"
            for svc in cfg["services"].values()
            if not svc.get("enabled") and svc.get("subdomain")
        }
        for rec in existing:
            if rec["type"] == "A" and rec["name"] in disabled_fqdns and rec["name"] not in desired_a_names:
                print(f"DELETE A {rec['name']} -> {rec['content']}")
                if not dry_run:
                    client.delete_dns(rec["id"])

    for rec in desired:
        key = (rec["type"], rec["name"])
        cur = idx.get(key)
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
    parser.add_argument("--prune", action="store_true", help="Delete stale A records for disabled services")
    parser.add_argument("--dkim", action="append", default=[], help="Optional selector._domainkey=v=DKIM1... TXT entry")
    args = parser.parse_args()

    cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    cf_cfg = yaml.safe_load(CF_FILE.read_text())
    client = CfClient(cfg["cluster"]["domain"])

    if args.action in ("dns", "all"):
        sync_dns(client, cfg, args.dry_run, args.prune, args.dkim)
    if args.action in ("waf", "all"):
        print(f"APPLY WAF ({len(cf_cfg['cloudflare_waf_rules'])} rules) on {cfg['cluster']['domain']}")
        if not args.dry_run:
            client.set_waf_rules(cf_cfg["cloudflare_waf_rules"])
            packs = client.check_universal_ssl()
            active = [p for p in packs if p.get("status") == "active"]
            if active:
                for p in active:
                    print(f"SSL OK pack={p.get('id')} ca={p.get('certificate_authority')}")
            else:
                print(f"WARN: no active Universal SSL certificate packs found on {cfg['cluster']['domain']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
