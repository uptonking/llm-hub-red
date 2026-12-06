#!/usr/bin/env python3
"""Validate Cloudflare DNS/prune logic and rendered bash operational templates."""
from __future__ import annotations

import contextlib
import copy
import io
import re
import subprocess
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent


def load_mod(name: str, rel: str):
    spec = spec_from_file_location(name, ROOT / rel)
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeCfClient:
    """In-memory Cloudflare client for testing sync_dns and --prune safety."""

    def __init__(self, initial: list[dict]) -> None:
        self.records = list(initial)
        self.deleted: list[str] = []
        self.created: list[dict] = []
        self.updated: list[tuple[str, dict]] = []
        self.ssl_set = False

    def set_ssl_full(self) -> None:
        self.ssl_set = True

    def list_dns(self) -> list[dict]:
        return list(self.records)

    def create_dns(self, payload: dict) -> None:
        self.created.append(payload)

    def update_dns(self, rec_id: str, payload: dict) -> None:
        self.updated.append((rec_id, payload))

    def delete_dns(self, rec_id: str) -> None:
        self.deleted.append(rec_id)


def test_cloudflare_sync() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    cf_mod = load_mod("sync_cloudflare", "scripts/sync-cloudflare.py")
    cfg = copy.deepcopy(yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text()))
    cfg["services"]["filer"]["enabled"] = False
    domain = cfg["cluster"]["domain"]
    ep = {n: {"public_ip": f"203.0.113.{10 + i}", "wg_ip": f"10.77.0.{10 + i}"} for i, n in enumerate(cfg["nodes"])}

    desired = cf_mod.build_desired_records(cfg, ep)
    by_type_name = {(r["type"], r["name"]): r for r in desired}
    assert ("A", f"filer.{domain}") not in by_type_name
    assert by_type_name[("A", f"auther.{domain}")]["proxied"] is True
    assert by_type_name[("A", f"mail.{domain}")]["proxied"] is False
    assert by_type_name[("A", f"euverge0.{domain}")]["proxied"] is False
    assert ("MX", domain) in by_type_name and ("TXT", f"_dmarc.{domain}") in by_type_name
    assert "ip4:" in by_type_name[("TXT", domain)]["content"]

    existing = [
        {"id": "stale-filer", "type": "A", "name": f"filer.{domain}", "content": "203.0.113.14", "proxied": True},
        {"id": "stale-node", "type": "A", "name": f"euverge99.{domain}", "content": "203.0.113.99", "proxied": False},
        {"id": "keep-other-prefix", "type": "A", "name": f"bayverge0.{domain}", "content": "203.0.113.88", "proxied": False},
        {"id": "stale-dkim", "type": "TXT", "name": f"old._domainkey.{domain}", "content": "v=DKIM1; p=old"},
        {"id": "keep-txt", "type": "TXT", "name": domain, "content": "google-site-verification=keep"},
    ]
    fake = FakeCfClient(existing)
    with contextlib.redirect_stdout(io.StringIO()):
        cf_mod.sync_dns(fake, cfg, ep, dry_run=False, prune=True, dkim_entries=None)
    assert set(fake.deleted) == {"stale-filer", "stale-node", "stale-dkim"}
    assert "keep-other-prefix" not in fake.deleted
    assert "keep-txt" not in fake.deleted
    assert fake.ssl_set is True


def test_rendered_bash_templates() -> None:
    cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text())
    env = jinja2.Environment()
    env.filters["dict2items"] = lambda d: [{"key": k, "value": v} for k, v in d.items()]
    rendered_map: dict[str, str] = {}
    for tmpl_rel in (
        "roles/host_base/templates/llm-hub-red-recover.sh.j2",
        "roles/host_base/templates/llm-hub-red-cert-sync.sh.j2",
        "roles/firewall/templates/firewall.sh.j2",
        "roles/woodpecker/templates/woodpecker-repair.sh.j2",
    ):
        rendered = env.from_string((ROOT / tmpl_rel).read_text()).render(
            inventory_hostname="euworker_3",
            cluster=cfg["cluster"],
            nodes=cfg["nodes"],
            services=cfg["services"],
        )
        res = subprocess.run(["bash", "-n"], input=rendered, text=True, capture_output=True, check=False)
        assert res.returncode == 0, f"bash -n failed for rendered {tmpl_rel}: {res.stderr}"
        rendered_map[tmpl_rel] = rendered

    m = re.search(r"ordered_stacks=\(([^)]+)\)", rendered_map["roles/host_base/templates/llm-hub-red-recover.sh.j2"])
    assert m, "ordered_stacks array missing in llm-hub-red-recover.sh.j2"
    order = m.group(1).split()
    assert order.index("caddy") < order.index("postgres") < order.index("auther")
    assert order.index("redis") < order.index("gtea")
    assert "ensure_proxy_listener proxy-vless" in rendered_map["roles/host_base/templates/llm-hub-red-recover.sh.j2"]

    fw_rendered = rendered_map["roles/firewall/templates/firewall.sh.j2"]
    assert "--gid-owner" in fw_rendered and "--dst-type LOCAL" in fw_rendered

    cert_sync_rendered = rendered_map["roles/host_base/templates/llm-hub-red-cert-sync.sh.j2"]
    assert "szlottery.eu.org" in cert_sync_rendered


def main() -> int:
    test_cloudflare_sync()
    test_rendered_bash_templates()
    print("OK: Cloudflare DNS/prune logic and rendered bash scripts passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
