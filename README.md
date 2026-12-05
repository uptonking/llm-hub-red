# llm-hub-red

Ansible + `uv` + SOPS/`age` + WireGuard + Docker Compose v2 + Woodpecker CI/CD infrastructure for the 5-node `llm-hub-red` cluster (`aichorage.dpdns.org`).

## Cluster Topology & Service Map

All inter-node traffic traverses the Kernel WireGuard mesh (`10.77.0.0/24`, UDP `20000`, `MTU 1280` with TCP MSS clamping). Node IPs and metadata live in a single source of truth ([`inventory/group_vars/all/cluster.yml`](inventory/group_vars/all/cluster.yml)), referenced dynamically by [`inventory/hosts.yml`](inventory/hosts.yml). Public HTTPS ingress terminates on Cloudflare -> `euleader` Caddy (`h1`/`h2`, IPv4 + IPv6 `DOCKER-USER` & UFW edge filtering) -> per-node services, while direct proxy and mail ports are exposed on the owning nodes.

| Node | Public IP | WireGuard IP | RAM | Role & Services |
| :--- | :--- | :--- | :--- | :--- |
| `euleader` | `151.242.127.35` | `10.77.0.10` | 929 MiB | Edge Caddy (`80/443`), `euverge0` (VLESS `8443/tcp`), `euverge0-hy2` (`443/udp`, hop `20001-20022/udp`), `status` (Beszel Hub/Agent), `auther` (Authelia OIDC), `woodpecker` (`ci`, Server + Agent) |
| `euworker_1` | `37.114.48.113` | `10.77.0.11` | 1971 MiB | Caddy, `euverge1`, `euverge1-hy2` (hop `20001-30000/udp`), Beszel Agent, `postgres` (bound strictly to `10.77.0.11:5432`) |
| `euworker_2` | `185.45.194.24` | `10.77.0.12` | 1964 MiB | Caddy, `euverge2`, `euverge2-hy2` (hop `20001-30000/udp`), Beszel Agent, `redis` (bound strictly to `10.77.0.12:6379`), `gtea` (Gitea SQLite + Authelia OIDC SSO) |
| `euworker_3` | `195.170.172.228` | `10.77.0.13` | 1973 MiB | Caddy, `euverge3`, `euverge3-hy2` (hop `20001-30000/udp`), Beszel Agent, `aichorouter`, `cpapi`, `cpamp`, `mail` (Stalwart Mail: direct `25,443,465,587,993,4190/tcp`) |
| `euworker_4` | `62.105.222.178` | `10.77.0.14` | 3922 MiB | Caddy, `euverge4`, `euverge4-hy2` (hop `20001-30000/udp`), Beszel Agent, `filer` (FileBrowser Quantum + Authelia OIDC), `aichor` (Paseo `v0.19.1` + bundled agent CLIs) |

## Operational Guardrails

- **Firewall & IPv6 Isolation**: `/usr/local/sbin/llm-hub-red-firewall` resets and rebuilds UFW deterministically on policy/script changes and enforces both IPv4 (`LLM_HUB_RED_EDGE`) and IPv6 (`LLM_HUB_RED_EDGE6`) `DOCKER-USER` chains.
- **Boot Recovery & Teardown**: `llm-hub-red-recover.service` and `llm-hub-red-recover.timer` recover only services marked `/opt/llm-hub-red/state/<name>.enabled` with valid `state_paths` (`--pull never`); disabled/moved services are torn down cleanly without deleting `/opt/llm-hub-red/data/<name>`.
- **TLS Certificate Renewal Sync**: `llm-hub-red-cert-sync.timer` checks Caddy ACME certificates daily (`04:15:00`) and restarts `llm-hub-red-proxy-hy2` and `llm-hub-red-mail` (refreshing `/opt/llm-hub-red/data/mail/config/certs/tls.{crt,key}`) whenever a renewed cert hash changes.
- **SSO & Healthchecks**: Every deployed container (including `llm-hub-red-proxy-hy2`) defines resource caps, `restart: unless-stopped`, and an active healthcheck; Gitea auto-registers `auther` OIDC SSO via `stacks/gtea/entrypoint.sh`.

## Prerequisites & Initial Setup (macOS & Linux)

1. Place your private `age` key at `~/.config/sops/age/keys.txt` (override with `SOPS_AGE_KEY_FILE` if stored elsewhere).
2. Install system CLI tools (`uv`, `sops`, `age`), Python environment, and Ansible collections:

```bash
make setup
```

## Day-2 Operations

```bash
make lint                       # Code size (<600 LOC for .sh/tests), ansible-lint, playbook syntax checks
make test                       # Offline schema, inventory, compose caps/healthchecks, CI tag, and SOPS tests
make dns                        # Reconcile Cloudflare DNS records, SSL mode (full), MX/SPF/DMARC/DKIM
make waf                        # Apply Cloudflare Free-tier scanner/exploit WAF rules
make bootstrap                  # Bootstrap OS baseline (BBR, zram, cert-sync, WireGuard, IPv4/IPv6 firewall)
make deploy                     # Reconcile firewall, Caddy, Beszel, databases, apps, proxies, and Woodpecker staging
make deploy TAGS=aichorouter    # Deploy a specific service/role tag (optionally add LIMIT=euworker_3)
make clash                      # Probe all 10 live proxies via verge-mihomo and update local Clash Verge YAML
make recover                    # Trigger local container recovery across nodes
make verify                     # Verify live HTTPS endpoints, WireGuard, firewall, and ports
```

## Customization & Secrets Management

- **Toggle a service**: Set `services.<name>.enabled: true` or `false` in `inventory/group_vars/all/cluster.yml`, then run `make deploy` and `make dns`.
- **Change root domain**: Update `cluster.domain` and `cluster.acme_email` in `inventory/group_vars/all/cluster.yml`, then run `make test && make dns && make deploy`.
- **Add or replace a VPS**: Add or edit the node entry under `nodes` in `inventory/group_vars/all/cluster.yml` and matching host key in `inventory/hosts.yml`, regenerate node keys via `make init-secrets`, then run `make dns && make bootstrap && make deploy`.
- **Edit encrypted secrets**:
  ```bash
  sops inventory/group_vars/all/secrets.sops.yml
  sops inventory/group_vars/all/proxies.sops.yml
  ```

## Woodpecker CI/CD & Image Builds

- `.github/workflows/aichor-image.yml` and `.github/workflows/runner-image.yml` publish digest-pinnable multi-tool container images (`llm-hub-red-aichor` and `llm-hub-red-runner`) to GHCR.
- Woodpecker CI (`https://ci.aichorage.dpdns.org`) runs on `euleader`, decodes SOPS/`age` inside the runner, maps `git diff` paths via `scripts/ci-select-tags.py`, and deploys changed roles/services over WireGuard.
