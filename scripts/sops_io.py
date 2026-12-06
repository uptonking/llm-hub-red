#!/usr/bin/env python3
"""Shared SOPS and cluster YAML helpers."""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"
NODES_FILE = ROOT / "inventory/group_vars/all/nodes.sops.yml"
SECRETS_FILE = ROOT / "inventory/group_vars/all/secrets.sops.yml"
PROXIES_FILE = ROOT / "inventory/group_vars/all/proxies.sops.yml"
CF_FILE = ROOT / "inventory/group_vars/all/cloudflare.yml"


def load_sops_or_empty(path: Path) -> dict[str, Any]:
    """Decrypt a SOPS YAML file in memory, or return empty dict if absent."""
    if not path.exists():
        return {}
    res = subprocess.run(["sops", "-d", str(path)], cwd=ROOT, capture_output=True, text=True, check=True)
    return yaml.safe_load(res.stdout) or {}


def write_sops(path: Path, data: dict[str, Any]) -> None:
    """Encrypt and atomically write a SOPS YAML file."""
    rel = path.relative_to(ROOT)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, suffix=".sops.yml", delete=False) as tmp:
        yaml.safe_dump(data, tmp, sort_keys=False, default_flow_style=False)
        tmp_path = Path(tmp.name)
    try:
        enc = subprocess.run(
            ["sops", "--filename-override", str(rel), "-e", str(tmp_path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        path.write_text(enc.stdout)
        os.chmod(path, 0o600)
    finally:
        tmp_path.unlink(missing_ok=True)


def load_cluster_and_endpoints() -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Load plaintext cluster metadata and SOPS-decrypted node endpoints."""
    cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    nodes_doc = load_sops_or_empty(NODES_FILE)
    return cfg, nodes_doc.get("node_endpoints", {})
