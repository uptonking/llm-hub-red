#!/usr/bin/env python3
"""Run incremental or full Ansible deployment inside Woodpecker CI safely."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"
STATE_PATH = "/opt/llm-hub-red/state/last-deployed-sha"


def ssh_leader(leader_wg_ip: str, key_file: str, remote_cmd: str, check: bool = True) -> str:
    res = subprocess.run(
        [
            "ssh",
            "-n",
            "-i",
            key_file,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "ConnectTimeout=8",
            f"root@{leader_wg_ip}",
            remote_cmd,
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


def main() -> int:
    os.chdir(ROOT)
    os.environ["ANSIBLE_CONFIG"] = str(ROOT / "ansible.cfg")

    cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    leader_name = cfg["cluster"]["leader_node"]
    leader_wg_ip = cfg["nodes"][leader_name]["wg_ip"]
    key_file = os.environ.get("ANSIBLE_PRIVATE_KEY_FILE", "/run/ci-secrets/deploy_id_ed25519")

    last_ok_sha = ssh_leader(leader_wg_ip, key_file, f"cat {STATE_PATH} 2>/dev/null || true", check=False)
    if last_ok_sha and not re.fullmatch(r"[0-9a-f]{40}", last_ok_sha):
        last_ok_sha = ""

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

    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        stdin=subprocess.DEVNULL,
        text=True,
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise SystemExit(f"Invalid HEAD SHA: {head_sha!r}")

    ssh_leader(
        leader_wg_ip,
        key_file,
        f"printf '%s\\n' '{head_sha}' >{STATE_PATH} && chmod 600 {STATE_PATH}",
        check=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
