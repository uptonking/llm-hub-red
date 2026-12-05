#!/usr/bin/env python3
"""Idempotently generate and SOPS-encrypt secrets.sops.yml and proxies.sops.yml."""
from __future__ import annotations

import base64
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

ROOT = Path(__file__).resolve().parent.parent
CLUSTER_FILE = ROOT / "inventory/group_vars/all/cluster.yml"
SECRETS_FILE = ROOT / "inventory/group_vars/all/secrets.sops.yml"
PROXIES_FILE = ROOT / "inventory/group_vars/all/proxies.sops.yml"


def load_sops_or_empty(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    res = subprocess.run(["sops", "-d", str(path)], capture_output=True, text=True, check=True)
    return yaml.safe_load(res.stdout) or {}


def write_sops(path: Path, data: dict[str, Any]) -> None:
    rel = path.relative_to(ROOT)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, suffix=".sops.yml", delete=False) as tmp:
        yaml.safe_dump(data, tmp, sort_keys=False, default_flow_style=False)
        tmp_path = Path(tmp.name)
    try:
        enc = subprocess.run(
            ["sops", "--filename-override", str(rel), "-e", str(tmp_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        path.write_text(enc.stdout)
        os.chmod(path, 0o600)
    finally:
        tmp_path.unlink(missing_ok=True)


def gen_x25519(urlsafe: bool) -> tuple[str, str]:
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    priv = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if urlsafe:
        return (
            base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("="),
            base64.urlsafe_b64encode(pub_bytes).decode().rstrip("="),
        )
    return (
        base64.b64encode(bytes(raw)).decode(),
        base64.b64encode(pub_bytes).decode(),
    )


def gen_ed25519_ssh() -> tuple[str, str]:
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub_ssh = priv.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode() + " llm-hub-red-deploy"
    return priv_pem, pub_ssh


def gen_uuid_v4() -> str:
    b = bytearray(secrets.token_bytes(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def ensure(d: dict[str, Any], key: str, default_fn: Any) -> Any:
    if key not in d or d[key] in (None, ""):
        d[key] = default_fn()
    return d[key]


def main() -> int:
    cluster_cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    nodes = list(cluster_cfg["nodes"].keys())

    sec = load_sops_or_empty(SECRETS_FILE)
    wg = ensure(sec, "wg_keys", dict)
    for node in nodes:
        node_wg = ensure(wg, node, dict)
        if not node_wg.get("private_key") or not node_wg.get("public_key"):
            priv, pub = gen_x25519(urlsafe=False)
            node_wg["private_key"] = priv
            node_wg["public_key"] = pub

    ssh = ensure(sec, "deploy_ssh", dict)
    if not ssh.get("private_key") or not ssh.get("public_key"):
        ssh["private_key"], ssh["public_key"] = gen_ed25519_ssh()

    cf = ensure(sec, "cloudflare", dict)
    ensure(cf, "api_token", lambda: os.environ.get("CLOUDFLARE_API_TOKEN", "PENDING_SET_VIA_SOPS"))

    beszel = ensure(sec, "beszel", dict)
    beszel.pop("hub_ssh_private_key", None)
    beszel.pop("hub_ssh_public_key", None)
    ensure(beszel, "agent_token", lambda: secrets.token_hex(16))
    ensure(beszel, "admin_email", lambda: cluster_cfg["cluster"]["acme_email"])
    ensure(beszel, "admin_password", lambda: secrets.token_hex(16))

    auther = ensure(sec, "auther", dict)
    for k in ("session_secret", "storage_encryption_key", "jwt_secret", "oidc_hmac_secret"):
        ensure(auther, k, lambda: secrets.token_hex(32))
    ensure(auther, "admin_password", lambda: secrets.token_hex(16))
    ensure(auther, "oidc_gtea_secret", lambda: secrets.token_hex(24))
    ensure(auther, "oidc_filer_secret", lambda: secrets.token_hex(24))

    pg = ensure(sec, "postgres", dict)
    ensure(pg, "superuser_password", lambda: secrets.token_hex(24))
    ensure(pg, "aichorouter_password", lambda: secrets.token_hex(24))

    rd = ensure(sec, "redis", dict)
    ensure(rd, "password", lambda: secrets.token_hex(24))

    gtea = ensure(sec, "gtea", dict)
    ensure(gtea, "secret_key", lambda: secrets.token_hex(32))
    ensure(gtea, "internal_token", lambda: secrets.token_hex(32))
    ensure(gtea, "admin_password", lambda: secrets.token_hex(16))

    ar = ensure(sec, "aichorouter", dict)
    ensure(ar, "session_secret", lambda: secrets.token_hex(32))
    ensure(ar, "crypto_secret", lambda: secrets.token_hex(32))

    cpapi = ensure(sec, "cpapi", dict)
    ensure(cpapi, "api_key", lambda: "sk-" + secrets.token_hex(24))
    ensure(cpapi, "management_key", lambda: secrets.token_hex(24))

    cpamp = ensure(sec, "cpamp", dict)
    ensure(cpamp, "admin_key", lambda: secrets.token_hex(32))

    mail = ensure(sec, "mail", dict)
    ensure(mail, "admin_password", lambda: secrets.token_hex(16))

    wp = ensure(sec, "woodpecker", dict)
    ensure(wp, "agent_secret", lambda: secrets.token_hex(32))
    ensure(wp, "grpc_secret", lambda: secrets.token_hex(32))
    ensure(wp, "github_client", lambda: os.environ.get("WOODPECKER_GITHUB_CLIENT", "PENDING_GITHUB_OAUTH"))
    ensure(wp, "github_secret", lambda: os.environ.get("WOODPECKER_GITHUB_SECRET", "PENDING_GITHUB_OAUTH"))

    aichor = ensure(sec, "aichor", dict)
    ensure(aichor, "password", lambda: secrets.token_hex(24))

    filer = ensure(sec, "filer", dict)
    ensure(filer, "admin_password", lambda: secrets.token_hex(16))

    prx = load_sops_or_empty(PROXIES_FILE)
    proxy_nodes = ensure(prx, "proxy_secrets", dict)
    for node in nodes:
        p = ensure(proxy_nodes, node, dict)
        ensure(p, "vless_uuid", gen_uuid_v4)
        ensure(p, "reality_short_id", lambda: secrets.token_hex(8))
        if not p.get("reality_private_key") or not p.get("reality_public_key"):
            p["reality_private_key"], p["reality_public_key"] = gen_x25519(urlsafe=True)
        ensure(p, "hy2_password", lambda: secrets.token_hex(24))
        ensure(p, "hy2_obfs_password", lambda: secrets.token_hex(16))

    write_sops(SECRETS_FILE, sec)
    write_sops(PROXIES_FILE, prx)
    print(f"Encrypted secrets written: {SECRETS_FILE.name}, {PROXIES_FILE.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
