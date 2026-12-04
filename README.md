# llm-hub-red

Ansible + `uv` + SOPS/`age` + WireGuard + Docker Compose v2 + Woodpecker CI/CD infrastructure for the 5-node `llm-hub-red` cluster (`aichorage.dpdns.org`).

## Cluster Topology & Service Map

All inter-node traffic traverses the Kernel WireGuard mesh (`10.77.0.0/24`, UDP `20000`, `MTU 1280` with TCP MSS clamping). Public HTTPS ingress terminates on Cloudflare -> `euleader` Caddy -> per-node services, while direct proxy and mail ports are exposed on the owning nodes.

| Node | Public IP | WireGuard IP | RAM | Role & Services |
| :--- | :--- | :--- | :--- | :--- |
| `euleader` | `151.242.127.35` | `10.77.0.10` | 929 MiB | Edge Caddy (`80/443`), `euverge0` (VLESS `8443/tcp`), `euverge0-hy2` (`443/udp`, hop `20001-20022/udp`), `status` (Beszel Hub/Agent), `auther` (Authelia), `woodpecker` (`ci`, Server + Agent) |
| `euworker_1` | `37.114.48.113` | `10.77.0.11` | 1971 MiB | Caddy, `euverge1`, `euverge1-hy2` (hop `20001-30000/udp`), Beszel Agent, `postgres` (bound strictly to `10.77.0.11:5432`) |
| `euworker_2` | `185.45.194.24` | `10.77.0.12` | 1964 MiB | Caddy, `euverge2`, `euverge2-hy2` (hop `20001-30000/udp`), Beszel Agent, `redis` (bound strictly to `10.77.0.12:6379`), `gtea` (Gitea SQLite) |
| `euworker_3` | `195.170.172.228` | `10.77.0.13` | 1973 MiB | Caddy, `euverge3`, `euverge3-hy2` (hop `20001-30000/udp`), Beszel Agent, `aichorouter`, `cpapi`, `cpamp`, `mail` (Stalwart Mail: direct `25,443,465,587,993,4190/tcp`) |
| `euworker_4` | `62.105.222.178` | `10.77.0.14` | 3922 MiB | Caddy, `euverge4`, `euverge4-hy2` (hop `20001-30000/udp`), Beszel Agent (`aichor` scaffolded, `enabled: false`) |

## Prerequisites & Initial Setup (macOS & Linux)

1. Place your private `age` key at `~/.config/sops/age/keys.txt` (override with `SOPS_AGE_KEY_FILE` if stored elsewhere).
2. Install system CLI tools (`uv`, `sops`, `age`), Python environment, and Ansible collections:

```bash
make setup
```

## Day-2 Operations

```bash
make lint                       # Code size (<600 LOC for .sh/tests), ansible-lint, playbook syntax checks
make test                       # Offline schema, digest-pinning, domain-swap, compose render, and local SOPS decrypt tests
make dns                        # Reconcile Cloudflare DNS records, SSL mode (full), MX/SPF/DMARC/DKIM
make waf                        # Apply Cloudflare Free-tier scanner/exploit WAF rules
make bootstrap                  # Bootstrap OS baseline (BBR, zram, WireGuard, firewall) across all 5 VPSes
make deploy                     # Reconcile firewall, Caddy, Beszel, databases, apps, proxies, and Woodpecker staging
make deploy TAGS=aichorouter    # Deploy a specific service/role tag (optionally add LIMIT=euworker_3)
make clash                      # Probe all 10 live proxies via verge-mihomo and update local Clash Verge YAML
make recover                    # Trigger local container recovery across nodes
```

## Customization & Secrets Management

- **Toggle a service**: Set `services.<name>.enabled: true` or `false` in `inventory/group_vars/all/cluster.yml`, then run `make deploy` and `make dns`.
- **Change root domain**: Update `cluster.domain` and `cluster.acme_email` in `inventory/group_vars/all/cluster.yml`, then run `make test && make dns && make deploy`.
- **Add or replace a VPS**: Add or edit the entry under `nodes` in `inventory/group_vars/all/cluster.yml` and `inventory/hosts.yml`, regenerate any new node keys via `make init-secrets`, then run `make dns && make bootstrap && make deploy`.
- **Edit encrypted secrets**:
  ```bash
  sops inventory/group_vars/all/secrets.sops.yml
  sops inventory/group_vars/all/proxies.sops.yml
  ```

## Activating Woodpecker GitHub OAuth

1. Create a GitHub OAuth App with callback URL `https://ci.aichorage.dpdns.org/authorize`.
2. Edit `inventory/group_vars/all/secrets.sops.yml` (`sops inventory/group_vars/all/secrets.sops.yml`) and replace `woodpecker.github_client` and `woodpecker.github_secret` (currently `PENDING_GITHUB_OAUTH`).
3. Run `make deploy TAGS=woodpecker`, then push any commit to `main` (or run a manual pipeline) to trigger automated CI/CD deploys from `euleader`.
