#!/usr/bin/env python3
"""Run incremental or full Ansible deployment inside Woodpecker CI safely."""
from __future__ import annotations

import os
import re
import subprocess
import sys

from sops_io import ROOT, SECRETS_FILE, load_cluster_and_endpoints, load_sops_or_empty


def ssh_leader(leader_wg_ip: str, key_file: str, remote_cmd: str, check: bool = True) -> str:
    res = subprocess.run(
        [
            "ssh", "-n", "-i", key_file, "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8",
            f"root@{leader_wg_ip}", remote_cmd,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=check,
    )
    return res.stdout.strip()


def select_tags(last_ok_sha: str) -> str:
    override = os.environ.get("ANSIBLE_TAGS", "").strip()
    if override:
        return override
    if os.environ.get("CI_PIPELINE_EVENT", "").strip() == "manual" or not last_ok_sha:
        return "all"
    res = subprocess.run(
        [sys.executable, str(ROOT / "scripts/ci-select-tags.py"), last_ok_sha],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip() or "all"


def maybe_sync_cloudflare(last_ok_sha: str) -> None:
    if not last_ok_sha:
        return
    diff = subprocess.run(
        ["git", "diff", "--name-only", last_ok_sha, "HEAD"],
        capture_output=True, text=True, check=False,
    )
    changed = diff.stdout.splitlines()
    if not any(p.startswith(("inventory/group_vars/all/cluster.yml", "inventory/group_vars/all/nodes.sops.yml")) for p in changed):
        return
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    if not token and SECRETS_FILE.exists():
        token = (load_sops_or_empty(SECRETS_FILE).get("cloudflare") or {}).get("api_token", "")
    if token and token != "PENDING_SET_VIA_SOPS":
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/sync-cloudflare.py"), "dns", "--prune"],
            stdin=subprocess.DEVNULL,
            check=True,
        )


def main() -> int:
    os.chdir(ROOT)
    os.environ["ANSIBLE_CONFIG"] = str(ROOT / "ansible.cfg")

    cfg, endpoints = load_cluster_and_endpoints()
    cname = cfg["cluster"]["name"]
    state_path = f"/opt/{cname}/state/last-deployed-sha"
    leader_name = cfg["cluster"]["leader_node"]
    leader_wg_ip = endpoints[leader_name]["wg_ip"]
    key_file = os.environ.get("ANSIBLE_PRIVATE_KEY_FILE", "/run/ci-secrets/deploy_id_ed25519")

    last_ok_sha = ssh_leader(leader_wg_ip, key_file, f"cat {state_path} 2>/dev/null || true", check=False)
    if last_ok_sha and not re.fullmatch(r"[0-9a-f]{40}", last_ok_sha):
        last_ok_sha = ""

    maybe_sync_cloudflare(last_ok_sha)
    tags = select_tags(last_ok_sha)
    print(f"Base SHA={last_ok_sha or 'initial'} -> Selected Ansible tags={tags}", flush=True)

    if tags != "none":
        subprocess.run(
            ["ansible-playbook", "playbooks/site.yml", "-e", "ci_on_leader=true", "--tags", tags],
            stdin=subprocess.DEVNULL,
            check=True,
        )
    else:
        print("No deployable changes detected; skipping playbook run.", flush=True)

    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise SystemExit(f"Invalid HEAD SHA: {head_sha!r}")

    ssh_leader(leader_wg_ip, key_file, f"printf '%s\\n' '{head_sha}' >{state_path} && chmod 600 {state_path}", check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
