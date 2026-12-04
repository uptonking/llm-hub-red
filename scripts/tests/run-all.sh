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
from pathlib import Path
import jinja2, yaml

cfg = yaml.safe_load(Path("inventory/group_vars/all/cluster.yml").read_text())
cf = yaml.safe_load(Path("inventory/group_vars/all/cloudflare.yml").read_text())
imgs = yaml.safe_load(Path("inventory/group_vars/all/images.yml").read_text())["images"]

nodes = cfg["nodes"]
assert cfg["cluster"]["leader_node"] in nodes
seen_subs = set()
for sname, svc in cfg["services"].items():
    assert svc["node"] in nodes, f"{sname} references unknown node"
    sub = svc.get("subdomain") or ""
    if sub:
        assert sub not in seen_subs, f"duplicate subdomain {sub}"
        seen_subs.add(sub)

for k, v in imgs.items():
    if k != "ansible_runner":
        assert "@sha256:" in v, f"image {k} must be digest-pinned: {v}"

# Domain-swap Jinja render test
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
    assert "aichorage.dpdns.org" not in rendered, f"Hardcoded domain leaked in {tmpl_path}"
    assert "swap-test.example.org" in rendered, f"Swapped domain missing in {tmpl_path}"

# Validate rendered YAML syntax across all compose templates
dummy_sec = {
    "wg_keys": {n: {"private_key": "k", "public_key": "p"} for n in nodes},
    "deploy_ssh": {"private_key": "k", "public_key": "p"},
    "beszel": {"agent_token": "t", "admin_email": "a@b", "admin_password": "p"},
    "auther": {"session_secret": "s", "storage_encryption_key": "k", "jwt_secret": "j", "oidc_hmac_secret": "o", "admin_password": "p", "oidc_gtea_secret": "g"},
    "postgres": {"superuser_password": "p", "aichorouter_password": "p"},
    "redis": {"password": "p"},
    "gtea": {"secret_key": "s", "internal_token": "t", "admin_password": "p"},
    "aichorouter": {"session_secret": "s", "crypto_secret": "c"},
    "cpapi": {"api_key": "k", "management_key": "m"},
    "cpamp": {"admin_key": "k"},
    "mail": {"admin_password": "p"},
    "woodpecker": {"agent_secret": "a", "grpc_secret": "g", "github_client": "c", "github_secret": "s"},
    "aichor": {"password": "p"},
}
for yml_tmpl in list(Path("stacks").glob("*/compose.yml.j2")) + list(Path("roles").glob("*/templates/*compose.yml.j2")):
    out = env.from_string(yml_tmpl.read_text()).render(
        inventory_hostname="euleader",
        cluster=alt_cfg["cluster"],
        nodes=alt_cfg["nodes"],
        services=alt_cfg["services"],
        images=imgs,
        proxy_node=alt_cfg["nodes"]["euleader"],
        proxy_fqdn="euverge0.swap-test.example.org",
        **dummy_sec,
    )
    parsed = yaml.safe_load(out)
    assert "services" in parsed, f"Invalid compose output in {yml_tmpl}"
print("OK: schema, digest-pinning, domain-swap, and compose YAML render tests passed.")
PY

# 4. Local-only SOPS decrypt test (CI has no private age key)
if ((CI_MODE == 0)); then
	export SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/keys.txt}"
	sops -d inventory/group_vars/all/secrets.sops.yml >/dev/null
	sops -d inventory/group_vars/all/proxies.sops.yml >/dev/null
	printf 'OK: local SOPS decryption check passed.\n'
fi
