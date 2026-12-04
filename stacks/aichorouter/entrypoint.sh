#!/usr/bin/env bash
set -eu

wait_tcp() {
	host="$1"
	port="$2"
	label="$3"
	i=0
	while [ "$i" -lt 45 ]; do
		if timeout 2 bash -c "exec 3<>/dev/tcp/${host}/${port} && exec 3>&-" >/dev/null 2>&1; then
			return 0
		fi
		i=$((i + 1))
		sleep 2
	done
	printf 'aichorouter-entrypoint: timed out waiting for %s (%s:%s)\n' "$label" "$host" "$port" >&2
	exit 1
}

wait_tcp "${PG_HOST}" "${PG_PORT}" "postgres"
wait_tcp "${REDIS_HOST}" "${REDIS_PORT}" "redis"

exec /new-api "$@"
