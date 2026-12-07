# llm-hub-red

Ansible + `uv` + SOPS/`age` + WireGuard + Docker Compose v2 + Woodpecker CI/CD infrastructure for the 5-node `llm-hub-red` cluster (`szlottery.eu.org`).

## Security & Single-Source Design

- **Zero Plaintext Node IPs in Git**: Real VPS public IPs and WireGuard IPs live exclusively inside SOPS/`age`-encrypted [`inventory/group_vars/all/nodes.sops.yml`](inventory/group_vars/all/nodes.sops.yml).
- **Single-Source Metadata**: Cluster domain, WireGuard mesh parameters, node profiles, and service definitions live in [`inventory/group_vars/all/cluster.yml`](inventory/group_vars/all/cluster.yml), consumed dynamically by [`inventory/hosts.py`](inventory/hosts.py).
- **Kernel GID Proxy Isolation**: `proxy-vless` (`65532:65532`) and `proxy-hy2` (`0:65532`) are blocked at the Linux kernel `OUTPUT` chain (`--gid-owner 65532`) from reaching `wg0` or loopback host services (except the masquerade HTTP endpoint).

## Cluster Topology & Service Map

All inter-node traffic traverses the Kernel WireGuard mesh (`10.77.0.0/24`, UDP `20000`, `MTU 1280` with TCP MSS clamping). Public HTTPS ingress terminates on Cloudflare -> `euleader` Caddy (`h1`/`h2`, IPv4 + IPv6 `DOCKER-USER` & UFW edge filtering) -> per-node services, while direct proxy and mail ports are exposed on the owning nodes.

| Node | Provider Profile | RAM | Proxies & Ports (`Clash` Ingress) | Services (`*.szlottery.eu.org`) |
| :--- | :--- | :--- | :--- | :--- |
| `euleader` | `eugamehost-uk-1g` | 929 MiB | `euverge0` / `euverge0-hy2` (`via euworker_2` DNAT `6443`, hop `26000-27999/udp`) | Edge Caddy (`80/443`), `status` (Beszel Hub/Agent), `auther` (Authelia OIDC), `woodpecker` (`ci`, Server + Agent) |
| `euworker_1` | `synlinq-de-2g` | 1971 MiB | `euverge1` / `euverge1-hy2` (`via euworker_2` DNAT `7443`, hop `28000-29999/udp`) | Worker Caddy, Beszel Agent, `postgres` (bound strictly to `wg_ip:5432`) |
| `euworker_2` | `servitro-de-4g` | 3883 MiB | `euverge2` (`443/tcp`), `euverge2-hy2` (`443/udp`, hop `20001-21999/udp`) + DNAT relay hub | Worker Caddy, Beszel Agent, `redis` (bound strictly to `wg_ip:6379`), `gtea` (Gitea SQLite + Authelia OIDC SSO) |
| `euworker_3` | `nextgenwebs-nl-2g` | 1973 MiB | `euverge3` / `euverge3-hy2` (`via euworker_2` DNAT `8443`, hop `22000-23999/udp`) | Worker Caddy, Beszel Agent, `aichorouter`, `cpapi`, `cpamp`, `mail` (Stalwart Mail: direct `25,443,465,587,993,4190/tcp`) |
| `euworker_4` | `deluxhost-nl-4g` | 3922 MiB | `euverge4` / `euverge4-hy2` (`via euworker_2` DNAT `9443`, hop `24000-25999/udp`) | Worker Caddy, Beszel Agent, `filer` (FileBrowser Quantum + Authelia OIDC), `aichor` (Paseo `v0.19.1` + bundled agent CLIs), `pigeon` (outlookEmail + Stalwart SMTP/IMAP) |

ClashX Meta sync groups EU proxies under `EU-Auto` (`url-test`) and `EU-Fallback` (`fallback`), and references only those deduplicated groups inside global auto-test pools (`Fallbackx`, `FastBack`, `自动选择`, `故障转移`) to prevent benchmark connection storms.

## Operational Guardrails

- **Firewall & IPv6 Isolation**: `/usr/local/sbin/llm-hub-red-firewall` resets and rebuilds UFW deterministically on policy/script changes, applies `fq` + `tx-udp-segmentation off`, enforces `--gid-owner 65532` proxy isolation, and enforces `DOCKER-USER` (`LLM_HUB_RED_EDGE` / `LLM_HUB_RED_EDGE6`).
- **Boot Recovery & Teardown**: `llm-hub-red-recover.service` and `llm-hub-red-recover.timer` wait for `wg0`, recover only services marked `/opt/llm-hub-red/state/<name>.enabled` with valid `state_paths` (`--pull never`), and verify proxy listeners.
- **TLS Certificate Renewal Sync**: `llm-hub-red-cert-sync.timer` checks Caddy ACME certificates daily (`04:15:00`) and restarts `llm-hub-red-proxy-hy2` and `llm-hub-red-mail` whenever a renewed cert hash changes.

## Prerequisites & Initial Setup (macOS & Linux)

1. Place your private `age` key at `~/.config/sops/age/keys.txt` (override with `SOPS_AGE_KEY_FILE` if stored elsewhere).
2. Install system CLI tools (`uv`, `sops`, `age`), Python environment, and Ansible collections:

```bash
make setup
```

## Day-2 Operations

```bash
make lint               # Code size (<600 LOC for .sh/tests), ansible-lint, playbook syntax checks
make test               # Offline IP-leak, schema, compose caps/healthchecks, CI tag, and SOPS tests
make dns                # Reconcile Cloudflare DNS records (with --prune) and SSL mode (full)
make waf                # Apply Cloudflare Free-tier scanner/exploit WAF rules
make bootstrap          # Bootstrap OS baseline (BBR, zram, cert-sync, WireGuard, IPv4/IPv6 firewall)
make deploy             # Reconcile firewall, Caddy, Beszel, databases, apps, proxies, and Woodpecker staging
make deploy TAGS=proxy  # Deploy a specific service/role tag (optionally add LIMIT=euworker_3)
make clash              # Probe all 10 live proxies via Mihomo and update local Clash verge2609.yaml
make recover            # Trigger local container recovery across nodes
make verify             # Verify live HTTPS endpoints, OIDC, control plane, WireGuard, firewall, and ports
make verify-proxies     # Verify 10 .eu.org proxies IPv4 egress, zero IPv6 leak, and UDP/XUDP
make benchmark-proxies  # Run 2500ms ClashX-Meta delay + 5MB download benchmark on euverge* proxies
```

## Customization & Secrets Management

- **Toggle a service**: Set `services.<name>.enabled: true` or `false` in `inventory/group_vars/all/cluster.yml`, then run `make deploy && make dns`.
- **Change root domain**: Update `cluster.domain` and `cluster.acme_email` in `inventory/group_vars/all/cluster.yml`, then run `make test && make dns && make deploy`.
- **Add or replace a VPS**: Edit `nodes` in `inventory/group_vars/all/cluster.yml` and encrypted `node_endpoints` via `sops inventory/group_vars/all/nodes.sops.yml`, regenerate keys via `make init-secrets`, then run `make dns && make bootstrap && make deploy`.
- **Edit encrypted secrets**:
  ```bash
  sops inventory/group_vars/all/nodes.sops.yml
  sops inventory/group_vars/all/secrets.sops.yml
  sops inventory/group_vars/all/proxies.sops.yml
  ```

## Woodpecker CI/CD & Image Builds

- `.github/workflows/aichor-image.yml`, `.github/workflows/pigeon-image.yml`, and `.github/workflows/runner-image.yml` publish digest-pinnable multi-tool container images (`llm-hub-red-aichor`, `llm-hub-red-pigeon`, and `llm-hub-red-runner`) to GHCR.
- Woodpecker CI (`https://ci.szlottery.eu.org`) runs on `euleader`, decodes SOPS/`age` inside the runner, maps `git diff` paths via `scripts/ci-select-tags.py`, and deploys changed roles/services over WireGuard.
