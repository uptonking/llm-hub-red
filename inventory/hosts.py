#!/usr/bin/env python3
"""Dynamic Ansible inventory derived directly from inventory/group_vars/all/cluster.yml."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

CLUSTER_FILE = Path(__file__).resolve().parent / "group_vars/all/cluster.yml"


def build_inventory() -> dict:
    cfg = yaml.safe_load(CLUSTER_FILE.read_text())
    nodes = cfg.get("nodes", {})

    leaders = [name for name, meta in nodes.items() if meta.get("role") == "leader"]
    workers = [name for name, meta in nodes.items() if meta.get("role") != "leader"]

    hostvars = {
        name: {
            "ansible_host": (
                f"{{{{ node_endpoints['{name}'].wg_ip "
                f"if (ci_on_leader | default(false) | bool) "
                f"else node_endpoints['{name}'].public_ip }}}}"
            )
        }
        for name in nodes
    }

    return {
        "_meta": {"hostvars": hostvars},
        "all": {
            "vars": {
                "ansible_user": "root",
                "ansible_python_interpreter": "/usr/bin/python3",
            },
            "children": ["cluster_nodes", "local"],
        },
        "cluster_nodes": {
            "vars": {
                "ansible_ssh_common_args": "",
            },
            "children": ["leader", "workers"],
        },
        "leader": {"hosts": leaders},
        "workers": {"hosts": workers},
        "local": {
            "hosts": ["localhost"],
            "vars": {
                "ansible_connection": "local",
                "ansible_python_interpreter": "{{ ansible_playbook_python }}",
            },
        },
    }


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--host":
        print("{}")
        return 0
    print(json.dumps(build_inventory(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
