#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
CI_MODE=0
[[ "${1:-}" == "--ci" ]] && CI_MODE=1

cd "$ROOT"

./scripts/tests/check-code-size.sh

# 1. Bash syntax check
while IFS= read -r shfile; do
	bash -n "$shfile"
done < <(find "$ROOT" -type f -name '*.sh' -not -path '*/.git/*' -not -path '*/.venv/*' | sort)
printf 'OK: bash -n syntax checks passed.\n'

# 2. Verify SOPS files are actually encrypted (no plaintext secrets)
for sf in inventory/group_vars/all/secrets.sops.yml inventory/group_vars/all/proxies.sops.yml; do
	grep -q '^sops:' "$sf" || {
		printf 'FAIL: %s missing sops metadata\n' "$sf" >&2
		exit 1
	}
	grep -q 'ENC\[AES256_GCM,' "$sf" || {
		printf 'FAIL: %s is not encrypted\n' "$sf" >&2
		exit 1
	}
done
printf 'OK: SOPS secret encryption check passed.\n'

# 3. Validate cluster schema, uniqueness, and domain-swap template portability
PY_CMD=(python3)
if command -v uv >/dev/null 2>&1 && [[ -d "$ROOT/.venv" ]]; then
	PY_CMD=(uv run python3)
fi
"${PY_CMD[@]}" - <<'PY'
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import jinja2, yaml

cfg = yaml.safe_load(Path("inventory/group_vars/all/cluster.yml").read_text())
hosts_inv = yaml.safe_load(Path("inventory/hosts.yml").read_text())
cf = yaml.safe_load(Path("inventory/group_vars/all/cloudflare.yml").read_text())
imgs = yaml.safe_load(Path("inventory/group_vars/all/images.yml").read_text())["images"]

nodes = cfg["nodes"]
assert cfg["cluster"]["leader_node"] in nodes
inv_children = hosts_inv["all"]["children"]["cluster_nodes"]["children"]
inv_nodes = set(inv_children["leader"]["hosts"]) | set(inv_children["workers"]["hosts"])
assert inv_nodes == set(nodes), f"inventory/hosts.yml mismatch: {inv_nodes ^ set(nodes)}"
for field in ("public_ip", "wg_ip", "proxy_name"):
    vals = [n[field] for n in nodes.values()]
    assert len(vals) == len(set(vals)), f"duplicate {field} in nodes"

seen_subs = set()
for sname, svc in cfg["services"].items():
    assert svc["node"] in nodes, f"{sname} references unknown node"
    sub = svc.get("subdomain") or ""
    if sub:
        assert sub not in seen_subs, f"duplicate subdomain {sub}"
        seen_subs.add(sub)

for k, v in imgs.items():
    assert "@sha256:" in v, f"image {k} must be digest-pinned: {v}"

# Domain-swap and protocol-guard Jinja render test
alt_cfg = yaml.safe_load(Path("inventory/group_vars/all/cluster.yml").read_text())
alt_cfg["cluster"]["domain"] = "swap-test.example.org"
alt_cfg["cluster"]["acme_email"] = "admin@swap-test.example.org"
env = jinja2.Environment()
for tmpl_path in ("roles/caddy/templates/Caddyfile.leader.j2", "roles/caddy/templates/Caddyfile.worker.j2"):
    rendered = env.from_string(Path(tmpl_path).read_text()).render(
        inventory_hostname="euworker_3",
        cluster=alt_cfg["cluster"],
        nodes=alt_cfg["nodes"],
        services=alt_cfg["services"],
        cloudflare_ipv4_ranges=cf["cloudflare_ipv4_ranges"],
        cloudflare_ipv6_ranges=cf["cloudflare_ipv6_ranges"],
    )
    assert cfg["cluster"]["domain"] not in rendered, f"Hardcoded domain leaked in {tmpl_path}"
    assert "swap-test.example.org" in rendered, f"Swapped domain missing in {tmpl_path}"
    assert "protocols h1 h2" in rendered, f"Caddy HTTP/3 guard missing in {tmpl_path}"

# Validate rendered YAML, resource caps, restart policy, and healthchecks under low & standard profiles
dummy_sec = {
    "wg_keys": {n: {"private_key": "k", "public_key": "p"} for n in nodes},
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
}
for yml_tmpl in list(Path("stacks").glob("*/compose.yml.j2")) + list(Path("roles").glob("*/templates/*compose.yml.j2")):
    for host in ("euleader", "euworker_3"):
        out = env.from_string(yml_tmpl.read_text()).render(
            inventory_hostname=host,
            cluster=alt_cfg["cluster"],
            nodes=alt_cfg["nodes"],
            services=alt_cfg["services"],
            images=imgs,
            proxy_node=alt_cfg["nodes"][host],
            proxy_fqdn=f"{alt_cfg['nodes'][host]['proxy_name']}.swap-test.example.org",
            **dummy_sec,
        )
        parsed = yaml.safe_load(out)
        assert "services" in parsed and parsed["services"], f"Invalid compose output in {yml_tmpl} ({host})"
        for svc_name, svc_def in parsed["services"].items():
            for req in ("mem_limit", "cpus", "pids_limit"):
                assert req in svc_def, f"{yml_tmpl}:{svc_name} ({host}) missing {req}"
            assert svc_def.get("restart") == "unless-stopped", f"{yml_tmpl}:{svc_name} missing restart policy"
            env_map = svc_def.get("environment") or {}
            has_hc = "healthcheck" in svc_def or str(env_map.get("X_AUTHELIA_HEALTHCHECK", "")).lower() == "true"
            assert has_hc, f"{yml_tmpl}:{svc_name} ({host}) missing healthcheck"

# Validate rendered proxy templates
hy2_out = yaml.safe_load(
    env.from_string(Path("roles/proxy/templates/hy2-config.yaml.j2").read_text()).render(
        cluster=alt_cfg["cluster"],
        proxy_node=alt_cfg["nodes"]["euworker_1"],
        proxy_fqdn="euverge1.swap-test.example.org",
        proxy_sec={"hy2_password": "pw", "hy2_obfs_password": "obfs"},
    )
)
assert hy2_out["obfs"]["type"] == "salamander"
assert hy2_out["quic"]["disablePathMTUDiscovery"] is True
assert hy2_out["congestion"]["bbrProfile"] == "conservative"
assert hy2_out["outbounds"][0]["direct"]["fastOpen"] is False
assert hy2_out["outbounds"][0]["direct"]["mode"] == 4
assert "reject(::/0)" not in hy2_out["acl"]["inline"]
assert "reject(::1/128)" in hy2_out["acl"]["inline"]

import json
vless_raw = env.from_string(Path("roles/proxy/templates/vless-config.json.j2").read_text()).render(
    cluster=alt_cfg["cluster"],
    proxy_sec={"vless_uuid": "uuid", "reality_private_key": "pk", "reality_short_id": "sid"},
)
vless_out = json.loads(vless_raw)
assert "https+local://" not in vless_raw
assert vless_out["dns"]["queryStrategy"] == "UseIPv4"
assert vless_out["outbounds"][0]["settings"]["domainStrategy"] == "ForceIPv4"
assert vless_out["policy"]["levels"]["0"]["handshake"] >= 8
assert "::/0" in vless_out["routing"]["rules"][0]["ip"]

# Validate ci-select-tags mapping
spec = spec_from_file_location("ci_select_tags", "scripts/ci-select-tags.py")
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod.select_tags(["stacks/aichorouter/compose.yml.j2"]) == "aichorouter,caddy_routes"
assert mod.select_tags(["roles/proxy/tasks/main.yml"]) == "proxy"
assert mod.select_tags(["roles/host_base/tasks/main.yml"]) == "host_base"
assert mod.select_tags(["inventory/group_vars/all/cluster.yml"]) == "all"
assert mod.select_tags(["inventory/group_vars/all/cluster.yml", "roles/host_base/tasks/main.yml"]) == "all,host_base"
assert mod.select_tags(["roles/wireguard/templates/wg0.conf.j2"]) == "all,wireguard"
assert mod.select_tags(["roles/wireguard/tasks/main.yml", "roles/host_base/tasks/main.yml"]) == "all,host_base,wireguard"
assert mod.select_tags(["roles/woodpecker/tasks/main.yml"]) == "caddy_routes,woodpecker"
assert mod.select_tags(["stacks/filer/compose.yml.j2"]) == "caddy_routes,filer"
assert mod.select_tags(["scripts/verify-cluster.py"]) == "none"
assert mod.select_tags(["scripts/ci-deploy.py"]) == "none"
assert mod.select_tags([".woodpecker/deploy.yml"]) == "none"
assert mod.select_tags(["scripts/sync-clash.py"]) == "none"
assert mod.select_tags(["README.md"]) == "none"

# Validate filer config (no OnlyOffice, OIDC enabled, domain swap) and worker Caddy aichor route
filer_cfg = yaml.safe_load(
    env.from_string(Path("stacks/filer/config.yaml.j2").read_text()).render(
        cluster=alt_cfg["cluster"],
        services=alt_cfg["services"],
    )
)
assert "office" not in filer_cfg.get("integrations", {}), "filer must not configure OnlyOffice"
assert filer_cfg["auth"]["methods"]["oidc"]["enabled"] is True
assert "172.16.0.0/12" in (filer_cfg["http"].get("trustedProxies") or [])
assert "swap-test.example.org" in filer_cfg["http"]["externalUrl"]
assert "swap-test.example.org" in filer_cfg["auth"]["methods"]["oidc"]["issuerUrl"]

auther_compose = Path("stacks/auther/compose.yml.j2").read_text()
assert "AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET" in auther_compose
assert "AUTHELIA_JWT_SECRET:" not in auther_compose

cpapi_rendered = yaml.safe_load(
    env.from_string(Path("stacks/cpapi/compose.yml.j2").read_text()).render(
        services=alt_cfg["services"],
        images=imgs,
        cluster=alt_cfg["cluster"],
    )
)
assert set(cpapi_rendered["services"]) == {"cpapi"}

cert_sync_rendered = env.from_string(Path("roles/host_base/templates/llm-hub-red-cert-sync.sh.j2").read_text()).render(
    inventory_hostname="euworker_3",
    cluster=alt_cfg["cluster"],
    nodes=alt_cfg["nodes"],
    services=alt_cfg["services"],
)
assert "swap-test.example.org" in cert_sync_rendered
assert cfg["cluster"]["domain"] not in cert_sync_rendered

w4_services = {k: dict(v) for k, v in alt_cfg["services"].items()}
w4_services["aichor"]["enabled"] = True
w4_caddy = env.from_string(Path("roles/caddy/templates/Caddyfile.worker.j2").read_text()).render(
    inventory_hostname="euworker_4",
    cluster=alt_cfg["cluster"],
    nodes=alt_cfg["nodes"],
    services=w4_services,
)
assert "header_up Host aichor.swap-test.example.org:443" in w4_caddy
assert "header_up Host filer.swap-test.example.org\n" in w4_caddy
assert "import common_proxy" not in w4_caddy
w3_caddy = env.from_string(Path("roles/caddy/templates/Caddyfile.worker.j2").read_text()).render(
    inventory_hostname="euworker_3",
    cluster=alt_cfg["cluster"],
    nodes=alt_cfg["nodes"],
    services=w4_services,
)
assert w3_caddy.count("import common_proxy") == 1
for blk in w3_caddy.split("\nhttp://"):
    if ":8080 {" in blk:
        assert "import common_proxy" not in blk.split("\n}\n\n", 1)[0]

print("OK: inventory, schema, Caddy, compose caps/healthchecks, and CI tag tests passed.")
PY

# 4. Local-only SOPS decrypt test (CI has no private age key)
if ((CI_MODE == 0)); then
	export SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/keys.txt}"
	sops -d inventory/group_vars/all/secrets.sops.yml >/dev/null
	sops -d inventory/group_vars/all/proxies.sops.yml >/dev/null
	printf 'OK: local SOPS decryption check passed.\n'
fi
