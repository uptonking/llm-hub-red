#!/usr/bin/env bash
set -euo pipefail

MAX_LINES=599
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0

while IFS= read -r file; do
	[[ -n "$file" ]] || continue
	lines="$(wc -l <"$file" | tr -d '[:space:]')"
	if ((lines > MAX_LINES)); then
		printf 'FAIL: %s has %s lines (limit <= %s)\n' "$file" "$lines" "$MAX_LINES" >&2
		failed=1
	fi
done < <(find "$ROOT" -type f \( -name '*.sh' -o -path '*/tests/*' \) -not -path '*/.git/*' -not -path '*/.venv/*' | sort)

((failed == 0)) || exit 1
printf 'OK: all bash scripts and test files are under 600 lines.\n'
