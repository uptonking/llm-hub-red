#!/usr/bin/env python3
"""Map git diff paths to minimal Ansible tags for Woodpecker deployments."""
from __future__ import annotations

import subprocess
import sys


def changed_files(base_ref: str) -> list[str]:
    res = subprocess.run(
        ["git", "diff", "--name-only", base_ref, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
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
        "roles/host_base/",
        "roles/wireguard/",
        "roles/firewall/",
    )
    tags: set[str] = set()
    for path in paths:
        if path.startswith(full_triggers):
            return "all"
        if path.startswith("roles/caddy/"):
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
                tags.update({parts[1], "caddy_routes"})
        elif path.startswith(("docs/", ".github/", "scripts/tests/", "README.md", "AGENTS.md")):
            continue
        else:
            return "all"
    if not tags:
        return "none"
    return ",".join(sorted(tags))


def main() -> int:
    base_ref = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else "HEAD~1"
    print(select_tags(changed_files(base_ref)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
