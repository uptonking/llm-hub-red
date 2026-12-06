#!/usr/bin/env python3
"""Map git diff paths to minimal Ansible tags for Woodpecker deployments."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"


def _load_services() -> dict:
    if not CLUSTER_FILE.exists():
        return {}
    return (yaml.safe_load(CLUSTER_FILE.read_text()) or {}).get("services", {})


def changed_files(base_ref: str) -> list[str]:
    if not base_ref or base_ref.strip("0") == "":
        return []
    base_sha = subprocess.run(["git", "rev-parse", "--verify", f"{base_ref}^{{commit}}"], capture_output=True, text=True, check=False)
    head_sha = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], capture_output=True, text=True, check=False)
    if base_sha.returncode != 0 or head_sha.returncode != 0 or base_sha.stdout.strip() == head_sha.stdout.strip():
        return []
    res = subprocess.run(["git", "diff", "--name-only", base_ref, "HEAD"], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def select_tags(paths: list[str]) -> str:
    if not paths:
        return "all"
    full_triggers = (
        "inventory/",
        "playbooks/site.yml",
        "roles/stack_deploy/",
        "roles/firewall/",
    )
    skip_triggers = (
        "docs/",
        ".github/",
        ".woodpecker/",
        "docker/",
        "scripts/tests/",
        "scripts/clash_probe.py",
        "scripts/sync-clash.py",
        "scripts/sync-cloudflare.py",
        "scripts/init-secrets.py",
        "scripts/sops_io.py",
        "scripts/setup-deps.sh",
        "scripts/verify-cluster.py",
        "scripts/ci-deploy.py",
        "scripts/ci-select-tags.py",
        "README.md",
        "AGENTS.md",
        "Makefile",
        "pyproject.toml",
        "uv.lock",
        ".gitignore",
        ".sops.yaml",
    )
    services = _load_services()
    need_all = False
    tags: set[str] = set()
    for path in paths:
        if path.startswith("roles/host_base/"):
            tags.add("host_base")
        elif path.startswith("roles/wireguard/"):
            tags.add("wireguard")
            need_all = True
        elif path.startswith(full_triggers):
            need_all = True
        elif path.startswith("roles/caddy/"):
            tags.add("caddy")
        elif path.startswith("roles/beszel/"):
            tags.update({"beszel", "caddy_routes"})
        elif path.startswith("roles/proxy/"):
            tags.add("proxy")
        elif path.startswith("roles/woodpecker/"):
            tags.update({"woodpecker", "caddy_routes"})
        elif path.startswith("stacks/"):
            parts = path.split("/")
            if len(parts) >= 2:
                svc_name = parts[1]
                tags.add(svc_name)
                svc_meta = services.get(svc_name)
                if svc_meta is None or svc_meta.get("subdomain"):
                    tags.add("caddy_routes")
        elif path.startswith(skip_triggers):
            continue
        else:
            need_all = True
    if need_all:
        return ",".join(["all"] + sorted(tags & {"host_base", "wireguard"}))
    if not tags:
        return "none"
    return ",".join(sorted(tags))


def main() -> int:
    base_ref = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else "HEAD~1"
    print(select_tags(changed_files(base_ref)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
