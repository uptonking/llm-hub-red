#!/usr/bin/env python3
"""Validate proxy templates, CI tag selection, and Clash config generation/coexistence."""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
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


def main() -> int:
    cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text())
    env = jinja2.Environment()
    dummy_ep = {n: {"public_ip": f"203.0.113.{10 + i}", "wg_ip": f"10.77.0.{10 + i}"} for i, n in enumerate(cfg["nodes"])}

    # Proxy config validation
    hy2_out = yaml.safe_load(
        env.from_string((ROOT / "roles/proxy/templates/hy2-config.yaml.j2").read_text()).render(
            cluster=cfg["cluster"],
            proxy_node=cfg["nodes"]["euworker_1"],
            proxy_fqdn="euverge1.szlottery.eu.org",
            proxy_sec={"hy2_password": "pw", "hy2_obfs_password": "obfs"},
        )
    )
    assert hy2_out["obfs"]["type"] == "salamander"
    assert hy2_out["congestion"]["bbrProfile"] == "aggressive"
    assert hy2_out["quic"]["disablePathMTUDiscovery"] is False
    assert hy2_out["outbounds"][0]["direct"]["fastOpen"] is True
    assert hy2_out["outbounds"][0]["direct"]["mode"] == 4
    assert "reject(10.0.0.0/8)" in hy2_out["acl"]["inline"]
    assert "reject(::1/128)" in hy2_out["acl"]["inline"]

    vless_raw = env.from_string((ROOT / "roles/proxy/templates/vless-config.json.j2").read_text()).render(
        cluster=cfg["cluster"],
        proxy_node=cfg["nodes"]["euleader"],
        proxy_sec={"vless_uuid": "uuid", "reality_private_key": "pk", "reality_short_id": "sid"},
    )
    vless_out = json.loads(vless_raw)
    assert "yahoo.com" not in vless_raw and "apple.com" not in vless_raw
    assert vless_out["log"]["access"] == "none"
    assert vless_out["inbounds"][0]["port"] == 8443
    assert vless_out["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"][0] == "www.amd.com"
    assert vless_out["inbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"] is True
    assert vless_out["outbounds"][0]["settings"]["domainStrategy"] == "UseIPv4"
    assert vless_out["dns"]["queryStrategy"] == "UseIPv4"
    assert vless_out["dns"]["serveStale"] is True
    assert vless_out["policy"]["levels"]["0"]["handshake"] >= 10
    assert vless_out["routing"]["domainStrategy"] == "IPIfNonMatch"
    assert "::/0" in vless_out["routing"]["rules"][0]["ip"]

    vless_w1 = json.loads(
        env.from_string((ROOT / "roles/proxy/templates/vless-config.json.j2").read_text()).render(
            cluster=cfg["cluster"],
            proxy_node=cfg["nodes"]["euworker_1"],
            proxy_sec={"vless_uuid": "uuid", "reality_private_key": "pk", "reality_short_id": "sid"},
        )
    )
    assert vless_w1["inbounds"][0]["port"] == 443

    # CI tag mapping
    ci_mod = load_mod("ci_select_tags", "scripts/ci-select-tags.py")
    assert ci_mod.select_tags(["stacks/aichorouter/compose.yml.j2"]) == "aichorouter,caddy_routes"
    assert ci_mod.select_tags(["stacks/postgres/compose.yml.j2"]) == "postgres"
    assert ci_mod.select_tags(["stacks/filer/compose.yml.j2"]) == "caddy_routes,filer"
    assert ci_mod.select_tags(["stacks/pigeon/compose.yml.j2"]) == "caddy_routes,pigeon"
    assert ci_mod.select_tags(["roles/proxy/tasks/main.yml"]) == "proxy"
    assert ci_mod.select_tags(["roles/host_base/tasks/main.yml"]) == "host_base"
    assert ci_mod.select_tags(["inventory/group_vars/all/cluster.yml"]) == "all"
    assert ci_mod.select_tags(["roles/wireguard/templates/wg0.conf.j2"]) == "all,wireguard"
    assert ci_mod.select_tags(["scripts/clash_probe.py"]) == "none"
    assert ci_mod.select_tags(["scripts/sops_io.py"]) == "none"

    # Clash build_proxy_entries check (10 proxies across 5 nodes, coexistence with bayverge*)
    sys.path.insert(0, str(ROOT / "scripts"))
    clash_mod = load_mod("sync_clash", "scripts/sync-clash.py")
    psec = {n: {"vless_uuid": "u", "reality_public_key": "pk", "reality_short_id": "sid", "hy2_password": "hp", "hy2_obfs_password": "op"} for n in cfg["nodes"]}
    payload = {"cluster": cfg["cluster"], "nodes": cfg["nodes"], "node_endpoints": dummy_ep, "proxy_secrets": psec}
    hosts_map, proxies, direct_domains = clash_mod.build_proxy_entries(payload)
    priority_names = clash_mod.build_priority_names(payload, proxies)
    by_name_new = {p["name"]: p for p in proxies}
    assert len(hosts_map) == 5 and len(proxies) == 10 and len(direct_domains) == 5
    assert by_name_new["euverge0"]["port"] == 6443 and by_name_new["euverge0"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge0"]["client-fingerprint"] == "firefox"
    assert by_name_new["euverge0-hy2"]["sni"] == "euverge0.szlottery.eu.org"
    assert by_name_new["euverge1"]["port"] == 7443 and by_name_new["euverge1"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge2"]["port"] == 443 and by_name_new["euverge2"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge3"]["port"] == 8443 and by_name_new["euverge3"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge3-hy2"]["port"] == 8443 and by_name_new["euverge3-hy2"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge3-hy2"]["sni"] == "euverge3.szlottery.eu.org"
    assert by_name_new["euverge4"]["port"] == 9443 and by_name_new["euverge4"]["server"] == "euverge2.szlottery.eu.org"
    assert by_name_new["euverge4-hy2"]["port"] == 9443 and by_name_new["euverge4-hy2"]["sni"] == "euverge4.szlottery.eu.org"
    assert priority_names.index("euverge2-hy2") < priority_names.index("euverge3-hy2") < priority_names.index("euverge4-hy2") < priority_names.index("euverge0-hy2") < priority_names.index("euverge1-hy2")
    assert all("udp-mtu" not in p for p in proxies)

    with tempfile.TemporaryDirectory() as td:
        cfg_file = Path(td) / "clash.yaml"
        seed = {
            "hosts": {},
            "proxies": [
                {"name": "bayverge0", "type": "vless", "uuid": "bu"},
                {"name": "bayverge0-hy2", "type": "hysteria2", "password": "bp"},
                {"name": "euverge0", "type": "vless", "uuid": "old-u"},
            ],
            "proxy-groups": [
                {"name": "Verge", "type": "select", "proxies": ["BAY-Relay", "BAY-Fallback", "bayverge0", "DIRECT"]},
                {"name": "Fallbackx", "type": "fallback", "proxies": ["bayverge0-hy2", "euverge0-hy2", "DIRECT"]},
                {"name": "自动选择", "type": "url-test", "proxies": ["bayverge0-hy2", "euverge0", "DIRECT"]},
                {"name": "BAY-Fallback", "type": "fallback", "proxies": ["bayverge0-hy2", "DIRECT"]},
                {"name": "故障转移", "type": "fallback", "proxies": ["bayverge0-hy2", "DIRECT"]},
            ],
            "rules": [
                "DOMAIN,bayverge0.aichorage.dpdns.org,DIRECT",
                "DOMAIN-SUFFIX,aichorage.dpdns.org,Verge",
                "DOMAIN,euverge99.old.example,DIRECT",
                "GEOIP,CN,DIRECT",
                "MATCH,Verge",
            ],
        }
        cfg_file.write_text(yaml.safe_dump(copy.deepcopy(seed), sort_keys=False))
        clash_mod.update_clash_yaml(cfg_file, shutil.which("true") or "/bin/true", cfg["cluster"], hosts_map, proxies, direct_domains, priority_names)
        updated = yaml.safe_load(cfg_file.read_text())

        pnames = [p["name"] for p in updated["proxies"]]
        assert pnames.index("bayverge0-hy2") < pnames.index("euverge0")
        gnames = [g["name"] for g in updated["proxy-groups"]]
        assert gnames.index("BAY-Fallback") < gnames.index("EU-Auto") < gnames.index("EU-Fallback")
        by_group = {g["name"]: g["proxies"] for g in updated["proxy-groups"]}
        assert by_group["Verge"].index("BAY-Fallback") < by_group["Verge"].index("EU-Auto") < by_group["Verge"].index("EU-Fallback")
        assert by_group["Verge"].index("bayverge0") < by_group["Verge"].index("euverge0") < by_group["Verge"].index("DIRECT")
        assert "EU-Fallback" in by_group["Fallbackx"] and "euverge0-hy2" not in by_group["Fallbackx"]
        assert "EU-Auto" in by_group["自动选择"] and "euverge0" not in by_group["自动选择"]
        assert by_group["EU-Fallback"][0] == "euverge2-hy2"
        assert by_group["EU-Auto"][0] == "euverge2-hy2"
        rules = updated["rules"]
        for ep in dummy_ep.values():
            assert rules.count(f"IP-CIDR,{ep['public_ip']}/32,DIRECT,no-resolve") == 1
        assert f"IP-CIDR,{cfg['cluster']['wg_subnet']},DIRECT,no-resolve" in rules
        assert f"DOMAIN-SUFFIX,{cfg['cluster']['domain']},Verge" in rules
        assert "DOMAIN,euverge99.old.example,DIRECT" not in rules
        assert "DOMAIN-SUFFIX,aichorage.dpdns.org,Verge" in rules

    print("OK: proxy config, CI tag, and 10-proxy Clash coexistence tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
