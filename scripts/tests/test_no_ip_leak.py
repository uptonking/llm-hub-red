#!/usr/bin/env python3
"""Ensure no real VPS IPs, WireGuard host IPs, or plaintext secrets appear outside *.sops.yml files."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
ALLOWED_PUBLIC_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "119.29.29.29", "223.5.5.5"}
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
WG_HOST_IP_RE = re.compile(r"\b10\.77\.0\.(?!0/24\b)\d+\b")
SKIP_DIRS = {".git", ".venv", ".cache", ".ansible", "__pycache__"}


def iter_repo_files() -> list[Path]:
    out: list[Path] = []
    for p in ROOT.rglob("*"):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.name.endswith(".sops.yml") or p.name == "uv.lock":
            continue
        out.append(p)
    return out


def is_allowed_ip(ip_str: str, cf_nets: list[ipaddress.IPv4Network]) -> bool:
    if ip_str in ALLOWED_PUBLIC_IPS:
        return True
    addr = ipaddress.IPv4Address(ip_str)
    if addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local:
        return True
    if addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return True
    return any(addr in net for net in cf_nets)


def main() -> int:
    ci_mode = "--ci" in sys.argv[1:]
    cf_cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cloudflare.yml").read_text())
    cf_nets = [ipaddress.IPv4Network(c) for c in cf_cfg["cloudflare_ipv4_ranges"]]

    secret_literals: list[str] = []
    if not ci_mode:
        for sfile in ("inventory/group_vars/all/nodes.sops.yml", "inventory/group_vars/all/secrets.sops.yml"):
            raw = subprocess.check_output(["sops", "-d", str(ROOT / sfile)], text=True)
            doc = yaml.safe_load(raw) or {}
            for ep in (doc.get("node_endpoints") or {}).values():
                for key in ("public_ip", "wg_ip"):
                    val = str(ep.get(key, ""))
                    if val and not val.startswith("PENDING_"):
                        secret_literals.append(val)
            wp = doc.get("woodpecker") or {}
            for key in ("github_client", "github_secret"):
                val = str(wp.get(key, ""))
                if val and val != "PENDING_GITHUB_OAUTH":
                    secret_literals.append(val)

    for path in iter_repo_files():
        text = path.read_text(errors="ignore")
        rel = path.relative_to(ROOT)
        if path.name != "cloudflare.yml":
            for match in IPV4_RE.findall(text):
                if not is_allowed_ip(match, cf_nets):
                    raise AssertionError(f"Unexpected public IPv4 {match} in {rel}")
            if WG_HOST_IP_RE.search(text):
                raise AssertionError(f"Hardcoded WireGuard host IP in {rel}")
        for lit in secret_literals:
            if lit in text:
                raise AssertionError(f"Encrypted secret/IP literal leaked in {rel}")

    print("OK: zero plaintext VPS IP, WireGuard host IP, or secret leaks found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
