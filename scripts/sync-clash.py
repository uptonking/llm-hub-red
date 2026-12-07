#!/usr/bin/env python3
"""Build cluster proxies, refresh cross-cluster relays, and update Clash Verge YAML non-destructively."""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from ruamel.yaml import YAML as _RuamelYAML
    from ruamel.yaml.comments import CommentedSeq as _CommentedSeq
except ImportError:  # pragma: no cover - fallback for py3-yaml-only CI containers
    _RuamelYAML = None
    _CommentedSeq = None
    import yaml as _pyyaml

from clash_probe import benchmark_proxies_live, find_mihomo, probe_proxies_live, verify_egress_live
from sops_io import PROXIES_FILE, load_cluster_and_endpoints, load_sops_or_empty

ROOT = Path(__file__).resolve().parent.parent
SURGE_ROOT = ROOT.parent / "surge"


def inline_seq(items: list[Any]) -> Any:
    if _CommentedSeq is None:
        return list(items)
    seq = _CommentedSeq(items)
    seq.fa.set_flow_style()
    return seq


def build_proxy_entries(
    payload: dict[str, Any], relay_disabled_nodes: set[str] | None = None
) -> tuple[dict[str, str], list[dict[str, Any]], list[str]]:
    cluster = payload["cluster"]
    nodes = payload["nodes"]
    endpoints = payload["node_endpoints"]
    psec = payload["proxy_secrets"]
    domain = cluster["domain"]
    pdef = cluster["proxy_defaults"]
    fp = str(pdef.get("client_fingerprint", "firefox"))
    disabled = relay_disabled_nodes or set()

    hosts_map: dict[str, str] = {}
    proxies: list[dict[str, Any]] = []
    direct_domains: list[str] = []

    for nname, node in nodes.items():
        pname = node["proxy_name"]
        fqdn = f"{pname}.{domain}"
        sec = psec[nname]
        hosts_map[fqdn] = endpoints[nname]["public_ip"]
        direct_domains.append(fqdn)

        relay = node.get("relay") if (node.get("relay") and nname not in disabled) else None
        server_fqdn = fqdn
        if relay:
            via_name = str(relay["via"])
            server_fqdn = f"{nodes[via_name]['proxy_name']}.{domain}"

        if node["proxies"].get("vless"):
            vport = int(relay["vless_port"]) if relay else int(node.get("vless_port", pdef["vless_port"]))
            proxies.append(
                {
                    "name": pname,
                    "type": "vless",
                    "server": server_fqdn,
                    "port": vport,
                    "uuid": sec["vless_uuid"],
                    "network": "tcp",
                    "udp": True,
                    "packet-encoding": "xudp",
                    "tls": True,
                    "servername": pdef["reality_servername"],
                    "flow": "xtls-rprx-vision",
                    "client-fingerprint": fp,
                    "reality-opts": {"public-key": sec["reality_public_key"], "short-id": sec["reality_short_id"]},
                    "ip-version": "ipv4",
                    "tfo": False,
                }
            )

        if node["proxies"].get("hy2"):
            hy2_port = int(relay["hy2_port"]) if relay else int(pdef["hy2_port"])
            hop_range = str(relay.get("hy2_hop_range", "") if relay else node.get("hy2_hop_range", pdef["hy2_hop_range"])).strip()
            entry: dict[str, Any] = {
                "name": f"{pname}-hy2",
                "type": "hysteria2",
                "server": server_fqdn,
                "port": hy2_port,
                "password": sec["hy2_password"],
                "obfs": "salamander",
                "obfs-password": sec["hy2_obfs_password"],
                "alpn": inline_seq(["h3"]),
                "skip-cert-verify": False,
                "udp": True,
                "ip-version": "ipv4",
                "sni": fqdn,
            }
            if hop_range:
                entry["ports"] = f"{hy2_port},{hop_range}"
                entry["hop-interval"] = int(pdef.get("hy2_hop_interval", 45))
            proxies.append(entry)

    return hosts_map, proxies, direct_domains


def build_priority_names(
    payload: dict[str, Any], proxies: list[dict[str, Any]], locally_reachable: set[str] | None = None
) -> list[str]:
    nodes = payload["nodes"]
    prio_by_pname = {
        node["proxy_name"]: (int(node.get("clash_priority", 10)), idx)
        for idx, node in enumerate(nodes.values())
    }

    def sort_key(proxy: dict[str, Any]) -> tuple[int, int, int, int]:
        name = str(proxy["name"])
        is_hy2 = name.endswith("-hy2")
        base = name[:-4] if is_hy2 else name
        prio, node_idx = prio_by_pname.get(base, (10, 999))
        reach_rank = 0 if (not locally_reachable or name in locally_reachable) else 1
        return (reach_rank, prio, 0 if is_hy2 else 1, node_idx)

    return [str(p["name"]) for p in sorted(proxies, key=sort_key)]


def discover_surge_relay_targets(prefix: str, surge_root: Path = SURGE_ROOT) -> dict[str, str]:
    """Read sibling surge/nodes/*.env RELAYS to map RelayName -> euvergeX target name."""
    mapping: dict[str, str] = {}
    if not (surge_root / "nodes").is_dir():
        return mapping
    for p in sorted((surge_root / "nodes").glob("*.env")):
        env_kv: dict[str, str] = {}
        for tok in shlex.split(p.read_text(), comments=True, posix=True):
            if "=" in tok:
                k, v = tok.split("=", 1)
                env_kv[k] = v
        for line in env_kv.get("RELAYS", "").splitlines():
            line = re.sub(r"#.*", "", line).strip()
            for item in line.split():
                parts = item.split("|")
                if len(parts) != 5:
                    continue
                rname, _, _, _, tspec = parts
                if tspec.startswith("@"):
                    alias = tspec[1:].split(":", 1)[0]
                    if alias.startswith(prefix):
                        mapping[rname] = alias
                else:
                    sub = tspec.split(".", 1)[0]
                    if sub.startswith(prefix):
                        mapping[rname] = sub
    return mapping


def refresh_cross_cluster_relays(
    existing_proxies: list[dict[str, Any]],
    new_proxies: list[dict[str, Any]],
    prefix: str,
    surge_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Keep *-Relay* proxies targeting euverge* in sync when secrets, SNI, port, or domain change."""
    new_by_name = {str(p["name"]): p for p in new_proxies}
    old_uuid_to_pname: dict[str, str] = {}
    for p in existing_proxies:
        if isinstance(p, dict) and str(p.get("name", "")).startswith(prefix) and p.get("type") == "vless" and p.get("uuid"):
            old_uuid_to_pname[str(p["uuid"])] = str(p["name"])

    relay_map = surge_map if surge_map is not None else discover_surge_relay_targets(prefix)
    for p in existing_proxies:
        if not isinstance(p, dict):
            continue
        rname = str(p.get("name", ""))
        if "Relay" not in rname:
            continue
        ptype = str(p.get("type", ""))
        target_base = relay_map.get(rname, "")
        if not target_base:
            if ptype == "hysteria2":
                sni_sub = str(p.get("sni", "")).split(".", 1)[0]
                if sni_sub.startswith(prefix):
                    target_base = sni_sub
            elif ptype == "vless":
                target_base = old_uuid_to_pname.get(str(p.get("uuid", "")), "")
        if not target_base:
            continue

        if ptype == "vless" and target_base in new_by_name:
            src = new_by_name[target_base]
            p["port"] = src["port"]
            p["uuid"] = src["uuid"]
            p["servername"] = src["servername"]
            p["client-fingerprint"] = src["client-fingerprint"]
            p["udp"] = True
            p["packet-encoding"] = "xudp"
            p["reality-opts"] = dict(src["reality-opts"])
        elif ptype == "hysteria2" and f"{target_base}-hy2" in new_by_name:
            src = new_by_name[f"{target_base}-hy2"]
            p["password"] = src["password"]
            p["obfs"] = "salamander"
            p["obfs-password"] = src["obfs-password"]
            p["sni"] = src["sni"]
            if "ports" in p:
                p["hop-interval"] = src["hop-interval"]
    return existing_proxies


def update_clash_yaml(
    cfg_path: Path,
    mihomo_bin: str,
    cluster: dict[str, Any],
    hosts_map: dict[str, str],
    proxies: list[dict[str, Any]],
    direct_domains: list[str],
    priority_names: list[str] | None = None,
    surge_map: dict[str, str] | None = None,
) -> str:
    prefix = cluster["clash"]["proxy_prefix"]
    group_name = cluster["clash"]["group_name"]
    auto_group_name = cluster["clash"].get("auto_group_name", "EU-Auto")
    domain = cluster["domain"]
    wg_subnet = str(cluster.get("wg_subnet") or "").strip()
    prefix_re = re.compile(rf"^{re.escape(prefix)}\d+\.")
    rule_re = re.compile(rf"^DOMAIN,{re.escape(prefix)}\d+\.[^,]+,DIRECT$")

    if _RuamelYAML is not None:
        yaml = _RuamelYAML()
        yaml.preserve_quotes = True
        yaml.width = 4096
        data = yaml.load(cfg_path.read_text())
    else:
        yaml = None
        data = _pyyaml.safe_load(cfg_path.read_text())
    data["ipv6"] = False
    data.setdefault("dns", {})["ipv6"] = False

    hosts = data.setdefault("hosts", {})
    for key in [k for k in list(hosts.keys()) if prefix_re.match(str(k)) and k not in hosts_map]:
        del hosts[key]
    for fqdn, ip in hosts_map.items():
        hosts[fqdn] = ip

    existing_proxies = refresh_cross_cluster_relays(list(data.setdefault("proxies", [])), proxies, prefix, surge_map=surge_map)
    new_names = [str(p["name"]) for p in proxies]
    new_name_set = set(new_names)
    filtered_proxies = [
        item for item in existing_proxies
        if not (isinstance(item, dict) and str(item.get("name", "")) in new_name_set)
    ]
    bay_last_idx = max(
        (i for i, item in enumerate(filtered_proxies)
         if isinstance(item, dict) and str(item.get("name", "")).startswith("bayverge")),
        default=-1,
    )
    if bay_last_idx >= 0:
        ins = bay_last_idx + 1
        data["proxies"] = filtered_proxies[:ins] + proxies + filtered_proxies[ins:]
    else:
        data["proxies"] = filtered_proxies + proxies

    if priority_names is None:
        priority_names = [n for n in new_names if n.endswith("-hy2")] + [n for n in new_names if not n.endswith("-hy2")]

    groups = [
        g for g in data.setdefault("proxy-groups", [])
        if not (isinstance(g, dict) and g.get("name") in (group_name, auto_group_name))
    ]
    eu_auto_group = {
        "name": auto_group_name,
        "type": "url-test",
        "proxies": inline_seq(priority_names),
        "url": "https://www.gstatic.com/generate_204",
        "interval": 300,
        "tolerance": 25,
        "lazy": True,
    }
    eu_group = {
        "name": group_name,
        "type": "fallback",
        "proxies": inline_seq(priority_names + ["DIRECT"]),
        "url": "https://www.gstatic.com/generate_204",
        "interval": 300,
        "lazy": True,
    }
    group_idx = {g["name"]: i for i, g in enumerate(groups) if isinstance(g, dict) and "name" in g}
    if "BAY-Fallback" in group_idx:
        ins_g = group_idx["BAY-Fallback"] + 1
    elif "FastBack" in group_idx:
        ins_g = group_idx["FastBack"] + 1
    else:
        ins_g = len(groups)
    groups[ins_g:ins_g] = [eu_auto_group, eu_group]
    data["proxy-groups"] = groups

    select_fallback_groups = {"Verge", "AI服务", "流媒体", "社交媒体", "谷歌服务", "苹果服务", "电报消息", "游戏平台"}
    auto_global_groups = {"故障转移", "Fallbackx", "FastBack", "自动选择"}
    target_groups = select_fallback_groups | auto_global_groups | {"广告拦截"}
    for g in groups:
        gname = g.get("name")
        if gname not in target_groups:
            continue
        plist = [x for x in g.get("proxies", []) if x not in (group_name, auto_group_name) and not str(x).startswith(prefix)]
        if gname in select_fallback_groups:
            if "BAY-Fallback" in plist:
                idx = plist.index("BAY-Fallback") + 1
            elif "BAY-Relay" in plist:
                idx = plist.index("BAY-Relay") + 1
            else:
                idx = 1 if len(plist) > 0 else 0
            plist[idx:idx] = [auto_group_name, group_name]
            insert_list = new_names
        elif gname in auto_global_groups:
            # Keep one deduplicated EU group reference in global auto/fallback pools to prevent ClashX Meta benchmark storms.
            insert_list = [auto_group_name] if g.get("type") == "url-test" else [group_name]
        else:
            insert_list = new_names

        bay_member_last = max((i for i, x in enumerate(plist) if str(x).startswith("bayverge")), default=-1)
        if bay_member_last >= 0:
            pos = bay_member_last + 1
            plist[pos:pos] = insert_list
        elif "DIRECT" in plist:
            d_idx = plist.index("DIRECT")
            plist[d_idx:d_idx] = insert_list
        else:
            plist.extend(insert_list)
        g["proxies"] = inline_seq(plist)

    top_rules = [f"DOMAIN,{fqdn},DIRECT" for fqdn in direct_domains]
    ip_rules = [f"IP-CIDR,{ip}/32,DIRECT,no-resolve" for ip in hosts_map.values()]
    if wg_subnet:
        ip_rules.append(f"IP-CIDR,{wg_subnet},DIRECT,no-resolve")
    domain_rule = f"DOMAIN-SUFFIX,{domain},Verge"
    eu_block = top_rules + ip_rules + [domain_rule]
    managed_exact = set(eu_block) | {f"IP-CIDR,{ip}/32,DIRECT" for ip in hosts_map.values()}
    cleaned_rules = [
        r for r in data.get("rules", [])
        if not (isinstance(r, str) and (rule_re.match(r) or r in managed_exact))
    ]
    anchor_idx = next(
        (i + 1 for i, r in enumerate(cleaned_rules) if isinstance(r, str) and "aichorage.de" in r),
        None,
    )
    if anchor_idx is None:
        anchor_idx = next(
            (i + 1 for i, r in enumerate(cleaned_rules) if isinstance(r, str) and "aichorage.dpdns.org" in r),
            0,
        )
    while anchor_idx < len(cleaned_rules) and isinstance(cleaned_rules[anchor_idx], str) and "aichorage.de" in cleaned_rules[anchor_idx]:
        anchor_idx += 1
    data["rules"] = cleaned_rules[:anchor_idx] + eu_block + cleaned_rules[anchor_idx:]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak = cfg_path.with_name(f"{cfg_path.name}.bak.{stamp}")
    shutil.copy2(cfg_path, bak)
    for old_bak in sorted(cfg_path.parent.glob(f"{cfg_path.name}.bak.20*"), key=lambda p: p.stat().st_mtime, reverse=True)[3:]:
        old_bak.unlink(missing_ok=True)

    tmp_out = cfg_path.with_suffix(".yaml.tmp")
    with tmp_out.open("w") as f:
        if yaml is not None:
            yaml.dump(data, f)
        else:
            _pyyaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)

    subprocess.run([mihomo_bin, "-t", "-d", str(cfg_path.parent), "-f", str(tmp_out)], check=True)
    os.replace(tmp_out, cfg_path)
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:9090/configs?force=true",
            data=json.dumps({"path": str(cfg_path)}).encode(),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        urllib.request.urlopen(req, timeout=3).read()
    except Exception:
        pass
    return f"UPDATED {cfg_path} (backup: {bak.name})"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--verify-egress", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--from-sops", action="store_true")
    args = parser.parse_args()

    mihomo_bin = find_mihomo()
    if args.verify_egress or args.benchmark:
        cfg, _ = load_cluster_and_endpoints()
        prefix = cfg["cluster"]["clash"]["proxy_prefix"]
        if args.verify_egress:
            verify_egress_live(mihomo_bin, Path(args.config), prefix)
        if args.benchmark:
            benchmark_proxies_live(mihomo_bin, Path(args.config), prefix)
        return 0

    if args.from_sops:
        cfg, eps = load_cluster_and_endpoints()
        psec = (load_sops_or_empty(PROXIES_FILE).get("proxy_secrets") or {})
        payload = {"cluster": cfg["cluster"], "nodes": cfg["nodes"], "node_endpoints": eps, "proxy_secrets": psec}
    else:
        payload = json.load(sys.stdin)
    hosts_map, proxies, direct_domains = build_proxy_entries(payload)
    try:
        locally_reachable = probe_proxies_live(mihomo_bin, hosts_map, proxies)
    except Exception as exc:
        relayed = {
            nname: node["proxy_name"]
            for nname, node in payload["nodes"].items()
            if node.get("relay")
        }
        failed_relays = {n for n, pn in relayed.items() if pn in str(exc)}
        if not failed_relays:
            raise
        print(f"WARN: relay probe failed ({sorted(failed_relays)}); falling back to direct endpoints...", file=sys.stderr)
        hosts_map, proxies, direct_domains = build_proxy_entries(payload, relay_disabled_nodes=failed_relays)
        locally_reachable = probe_proxies_live(mihomo_bin, hosts_map, proxies)
    priority_names = build_priority_names(payload, proxies, locally_reachable=locally_reachable)
    if args.probe_only:
        print("PROBE ONLY SUCCEEDED")
        return 0
    print(update_clash_yaml(Path(args.config), mihomo_bin, payload["cluster"], hosts_map, proxies, direct_domains, priority_names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
