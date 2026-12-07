#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
CI_MODE=0
[[ "${1:-}" == "--ci" ]] && CI_MODE=1

cd "$ROOT"

./scripts/tests/check-code-size.sh

while IFS= read -r shfile; do
	bash -n "$shfile"
done < <(find "$ROOT" -type f -name '*.sh' -not -path '*/.git/*' -not -path '*/.venv/*' | sort)
printf 'OK: bash -n syntax checks passed.\n'

for sf in inventory/group_vars/all/nodes.sops.yml inventory/group_vars/all/secrets.sops.yml inventory/group_vars/all/proxies.sops.yml; do
	grep -q '^sops:' "$sf" || {
		printf 'FAIL: %s missing sops metadata\n' "$sf" >&2
		exit 1
	}
	grep -q 'ENC\[AES256_GCM,' "$sf" || {
		printf 'FAIL: %s is not encrypted\n' "$sf" >&2
		exit 1
	}
done
printf 'OK: SOPS secret encryption check passed.\n'

PY_CMD=(python3)
if command -v uv >/dev/null 2>&1 && [[ -d "$ROOT/.venv" ]]; then
	PY_CMD=(uv run python3)
fi

"${PY_CMD[@]}" scripts/tests/test_no_ip_leak.py $([[ "$CI_MODE" -eq 1 ]] && echo "--ci" || true)
"${PY_CMD[@]}" scripts/tests/test_schema_and_render.py
"${PY_CMD[@]}" scripts/tests/test_ci_and_clash.py
"${PY_CMD[@]}" scripts/tests/test_ops_and_recovery.py
"${PY_CMD[@]}" scripts/tests/test_pigeon.py

if ((CI_MODE == 0)); then
	export SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/keys.txt}"
	for sf in inventory/group_vars/all/nodes.sops.yml inventory/group_vars/all/secrets.sops.yml inventory/group_vars/all/proxies.sops.yml; do
		sops -d "$sf" >/dev/null
	done
	printf 'OK: local SOPS decryption check passed.\n'
fi
