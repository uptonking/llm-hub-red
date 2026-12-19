#!/usr/bin/env python3
"""Validate cluster schema, dynamic inventory, port conflicts, domain/node portability, and Compose guards."""
from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent


def load_dyn_inventory():
    spec = importlib.util.spec_from_file_location("hosts_inv", ROOT / "inventory/hosts.py")
    mod = module_from_spec = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return module_from_spec.build_inventory()


def main() -> int:
    cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text())
    cf = yaml.safe_load((ROOT / "inventory/group_vars/all/cloudflare.yml").read_text())
    imgs = yaml.safe_load((ROOT / "inventory/group_vars/all/images.yml").read_text())["images"]
    inv = load_dyn_inventory()

    nodes = cfg["nodes"]
    leader_node = cfg["cluster"]["leader_node"]
    assert leader_node in nodes
    assert set(inv["leader"]["hosts"]) | set(inv["workers"]["hosts"]) == set(nodes)
    assert len({n["proxy_name"] for n in nodes.values()}) == len(nodes)

    pdef = cfg["cluster"]["proxy_defaults"]
    wg_port = int(cfg["cluster"]["wg_port"])
    hy2_port = int(pdef["hy2_port"])
    for nname, nd in nodes.items():
        vport = int(nd.get("vless_port", pdef["vless_port"]))
        hop_lo, hop_hi = (int(x) for x in str(nd.get("hy2_hop_range", pdef["hy2_hop_range"])).split("-"))
        assert 1024 < hop_lo <= hop_hi < 32768, f"{nname} hy2_hop_range {hop_lo}-{hop_hi} out of safe bounds"
        assert not (hop_lo <= wg_port <= hop_hi), f"{nname} hy2_hop_range overlaps wg_port {wg_port}"
        assert not (hop_lo <= vport <= hop_hi), f"{nname} hy2_hop_range overlaps vless_port {vport}"
        if nd.get("proxies", {}).get("vless") and vport == 443:
            assert nname != leader_node, f"{nname} cannot bind VLESS 443/tcp on leader_node"
            for sname, svc in cfg["services"].items():
                if svc.get("enabled") and svc.get("node") == nname and "443/tcp" in (svc.get("direct_ports") or []):
                    raise AssertionError(f"{nname} VLESS 443/tcp conflicts with {sname} direct_ports")

        rel = nd.get("relay") or {}
        if rel:
            via = rel["via"]
            assert via in nodes and via != nname, f"{nname} invalid relay via={via}"
            via_nd = nodes[via]
            via_vport = int(via_nd.get("vless_port", pdef["vless_port"]))
            via_lo, via_hi = (int(x) for x in str(via_nd.get("hy2_hop_range", pdef["hy2_hop_range"])).split("-"))
            rv = int(rel["vless_port"])
            rh = int(rel["hy2_port"])
            assert rv not in (wg_port, via_vport) and not (via_lo <= rv <= via_hi), f"{nname} relay vless_port {rv} collides on {via}"
            assert rh not in (wg_port, hy2_port) and not (via_lo <= rh <= via_hi), f"{nname} relay hy2_port {rh} collides on {via}"
            r_lo, r_hi = (int(x) for x in str(rel["hy2_hop_range"]).split("-"))
            assert 1024 < r_lo <= r_hi < 32768 and (r_hi < via_lo or r_lo > via_hi), f"{nname} relay hop_range overlaps {via}"
            rwg = rel.get("wg_port")
            if rwg is not None:
                rwg = int(rwg)
                assert 1024 < rwg < 32768
                assert rwg not in (wg_port, via_vport, hy2_port, rv, rh) and not (via_lo <= rwg <= via_hi) and not (r_lo <= rwg <= r_hi), f"{nname} relay wg_port {rwg} collides on {via}"

    # Verify pairwise disjointness across all relays sharing a hub node
    relays_by_via: dict[str, list[tuple[str, int, int, int, int, int | None]]] = {}
    for nname, nd in nodes.items():
        rel = nd.get("relay") or {}
        if rel:
            r_lo, r_hi = (int(x) for x in str(rel["hy2_hop_range"]).split("-"))
            rwg = int(rel["wg_port"]) if rel.get("wg_port") is not None else None
            relays_by_via.setdefault(rel["via"], []).append((nname, int(rel["vless_port"]), int(rel["hy2_port"]), r_lo, r_hi, rwg))
    for via, items in relays_by_via.items():
        assert len({x[1] for x in items}) == len(items), f"duplicate relay vless_port on {via}"
        udp_singles = [x[2] for x in items] + [x[5] for x in items if x[5] is not None]
        assert len(set(udp_singles)) == len(udp_singles), f"duplicate relay UDP port on {via}"
        ranges = sorted((x[3], x[4], x[0]) for x in items)
        for i in range(len(ranges) - 1):
            assert ranges[i][1] < ranges[i + 1][0], f"overlapping relay hop ranges on {via}: {ranges[i]} vs {ranges[i + 1]}"
            for _, _, _, _, _, rwg in items:
                if rwg is not None:
                    assert not (ranges[i][0] <= rwg <= ranges[i][1]) and not (ranges[i + 1][0] <= rwg <= ranges[i + 1][1]), f"relay wg_port {rwg} overlaps hop range on {via}"

    leader_hub = (nodes[leader_node].get("relay") or {}).get("via")
    for nname, nd in nodes.items():
        if nd.get("wg_via_leader_relay"):
            assert leader_hub and leader_hub in nodes, "wg_via_leader_relay requires leader relay.via"
            assert nname not in (leader_node, leader_hub), f"{nname} cannot use wg_via_leader_relay"

    seen_subs: set[str] = set()
    for sname, svc in cfg["services"].items():
        assert svc["node"] in nodes, f"{sname} references unknown node"
        sub = svc.get("subdomain") or ""
        if sub:
            assert sub not in seen_subs, f"duplicate subdomain {sub}"
            seen_subs.add(sub)

    for k, v in imgs.items():
        assert "@sha256:" in v, f"image {k} must be digest-pinned: {v}"

    # Domain swap + 5->6 node scalability check
    alt = copy.deepcopy(cfg)
    alt["cluster"]["domain"] = "swap-test.example.org"
    alt["cluster"]["acme_email"] = "admin@swap-test.example.org"
    alt["nodes"]["euworker_5"] = {
        "role": "worker", "provider": "test-node", "proxy_name": "euverge5",
        "ram_mb": 2048, "low_resource_profile": False, "proxies": {"vless": True, "hy2": True},
    }
    dummy_ep = {n: {"public_ip": f"203.0.113.{10 + i}", "wg_ip": f"10.77.0.{10 + i}"} for i, n in enumerate(alt["nodes"])}

    env = jinja2.Environment()
    for tmpl_path in ("roles/caddy/templates/Caddyfile.leader.j2", "roles/caddy/templates/Caddyfile.worker.j2"):
        rendered = env.from_string((ROOT / tmpl_path).read_text()).render(
            inventory_hostname="euworker_3",
            cluster=alt["cluster"],
            nodes=alt["nodes"],
            node_endpoints=dummy_ep,
            services=alt["services"],
            cloudflare_ipv4_ranges=cf["cloudflare_ipv4_ranges"],
            cloudflare_ipv6_ranges=cf["cloudflare_ipv6_ranges"],
        )
        assert cfg["cluster"]["domain"] not in rendered, f"Hardcoded domain leaked in {tmpl_path}"
        assert "swap-test.example.org" in rendered, f"Swapped domain missing in {tmpl_path}"
        assert "protocols h1 h2" in rendered, f"Caddy HTTP/3 guard missing in {tmpl_path}"

    w4_caddy = env.from_string((ROOT / "roles/caddy/templates/Caddyfile.worker.j2").read_text()).render(
        inventory_hostname="euworker_4",
        cluster=alt["cluster"],
        nodes=alt["nodes"],
        node_endpoints=dummy_ep,
        services=alt["services"],
    )
    assert "header_up Host aichor.swap-test.example.org:443" in w4_caddy
    assert "import common_proxy" not in w4_caddy

    dummy_sec = {
        "wg_keys": {n: {"private_key": "k", "public_key": "p"} for n in alt["nodes"]},
        "deploy_ssh": {"private_key": "k", "public_key": "p"},
        "beszel": {"agent_token": "t", "admin_email": "a@b", "admin_password": "p"},
        "auther": {"session_secret": "s", "storage_encryption_key": "k", "jwt_secret": "j", "oidc_hmac_secret": "o", "admin_password": "p", "oidc_gtea_secret": "g", "oidc_filer_secret": "f"},
        "filer": {"admin_password": "p"},
        "postgres": {"superuser_password": "p", "aichorouter_password": "p"},
        "redis": {"password": "p"},
        "gtea": {"secret_key": "s", "internal_token": "t", "admin_password": "p"},
        "aichorouter": {"session_secret": "s", "crypto_secret": "c"},
        "cpapi": {"api_key": "k", "management_key": "m"},
        "cpamp": {"admin_key": "k"},
        "mail": {"admin_password": "p"},
        "woodpecker": {"agent_secret": "a", "github_client": "c", "github_secret": "s"},
        "aichor": {"password": "p"},
        "pigeon": {"secret_key": "s", "login_password": "p"},
    }
    templates = list((ROOT / "stacks").glob("*/compose.yml.j2")) + list((ROOT / "roles").glob("*/templates/*compose.yml.j2"))
    for yml_tmpl in templates:
        for host in ("euleader", "euworker_3"):
            out = env.from_string(yml_tmpl.read_text()).render(
                inventory_hostname=host,
                cluster=alt["cluster"],
                nodes=alt["nodes"],
                node_endpoints=dummy_ep,
                services=alt["services"],
                images=imgs,
                proxy_node=alt["nodes"][host],
                proxy_fqdn=f"{alt['nodes'][host]['proxy_name']}.swap-test.example.org",
                **dummy_sec,
            )
            parsed = yaml.safe_load(out)
            assert parsed and parsed.get("services"), f"Invalid compose output in {yml_tmpl} ({host})"
            for svc_name, svc_def in parsed["services"].items():
                for req in ("mem_limit", "cpus", "pids_limit"):
                    assert req in svc_def, f"{yml_tmpl.name}:{svc_name} ({host}) missing {req}"
                if yml_tmpl.name in ("vless-compose.yml.j2", "hy2-compose.yml.j2"):
                    assert str(svc_def.get("user", "")).endswith(f":{alt['cluster']['proxy_defaults']['proxy_gid']}"), f"{yml_tmpl.name} missing proxy_gid user"
                assert svc_def.get("restart") == "unless-stopped", f"{yml_tmpl.name}:{svc_name} missing restart policy"
                env_map = svc_def.get("environment") or {}
                has_hc = "healthcheck" in svc_def or str(env_map.get("X_AUTHELIA_HEALTHCHECK", "")).lower() == "true"
                assert has_hc, f"{yml_tmpl.name}:{svc_name} ({host}) missing healthcheck"

    filer_cfg = yaml.safe_load(
        env.from_string((ROOT / "stacks/filer/config.yaml.j2").read_text()).render(cluster=alt["cluster"], services=alt["services"])
    )
    assert "office" not in filer_cfg.get("integrations", {})
    assert alt["cluster"]["wg_subnet"] in (filer_cfg["http"].get("trustedProxies") or [])
    assert "AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET" in (ROOT / "stacks/auther/compose.yml.j2").read_text()

    pigeon_compose_raw = env.from_string((ROOT / "stacks/pigeon/compose.yml.j2").read_text()).render(
        cluster=alt["cluster"],
        node_endpoints=dummy_ep,
        services=alt["services"],
        images=imgs,
    )
    assert f"mail.swap-test.example.org:{dummy_ep[alt['services']['mail']['node']]['wg_ip']}" in pigeon_compose_raw
    assert "/var/run/docker.sock" not in pigeon_compose_raw
    assert 'SESSION_COOKIE_SECURE: "true"' in pigeon_compose_raw
    assert "pigeon.swap-test.example.org" in w4_caddy

    sys.path.insert(0, str(ROOT / "docker/pigeon"))
    import pigeon_smtp  # noqa: PLC0415

    custom_smtp = pigeon_smtp.resolve_imap_smtp_settings(
        {"email": "support@swap-test.example.org", "provider": "custom", "imap_host": "mail.swap-test.example.org", "imap_password": "pw"}
    )
    assert custom_smtp["host"] == "mail.swap-test.example.org" and custom_smtp["port"] == 465 and custom_smtp["use_ssl"] is True
    qq_smtp = pigeon_smtp.resolve_imap_smtp_settings(
        {"email": "123@qq.com", "provider": "qq", "imap_host": "imap.qq.com", "imap_password": "pw"}
    )
    assert qq_smtp["host"] == "smtp.qq.com" and qq_smtp["port"] == 465 and qq_smtp["use_ssl"] is True

    wg_tmpl = env.from_string((ROOT / "roles/wireguard/templates/wg0.conf.j2").read_text())
    wg_w4 = wg_tmpl.render(inventory_hostname="euworker_4", cluster=alt["cluster"], nodes=alt["nodes"], node_endpoints=dummy_ep, **dummy_sec)
    assert "# euleader" not in wg_w4
    assert f"AllowedIPs = {dummy_ep['euworker_2']['wg_ip']}/32, {dummy_ep['euleader']['wg_ip']}/32" in wg_w4
    assert f"Endpoint = {dummy_ep['euworker_2']['public_ip']}:{alt['cluster']['wg_port']}" in wg_w4
    assert f"Endpoint = {dummy_ep['euworker_3']['public_ip']}:{alt['cluster']['wg_port']}" in wg_w4
    wg_leader = wg_tmpl.render(inventory_hostname="euleader", cluster=alt["cluster"], nodes=alt["nodes"], node_endpoints=dummy_ep, **dummy_sec)
    assert "# euworker_4" not in wg_leader
    assert f"AllowedIPs = {dummy_ep['euworker_2']['wg_ip']}/32, {dummy_ep['euworker_4']['wg_ip']}/32" in wg_leader
    assert f"Endpoint = {dummy_ep['euworker_2']['public_ip']}:{alt['cluster']['wg_port']}" in wg_leader
    wg_w3 = wg_tmpl.render(inventory_hostname="euworker_3", cluster=alt["cluster"], nodes=alt["nodes"], node_endpoints=dummy_ep, **dummy_sec)
    assert f"Endpoint = {dummy_ep['euleader']['public_ip']}:{alt['cluster']['wg_port']}" in wg_w3
    assert f"Endpoint = {dummy_ep['euworker_4']['public_ip']}:{alt['cluster']['wg_port']}" in wg_w3

    print("OK: schema, dynamic inventory, port conflict, domain swap, and Compose caps/healthchecks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
