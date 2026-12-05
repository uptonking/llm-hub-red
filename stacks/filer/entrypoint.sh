#!/bin/sh
set -eu

mkdir -p /home/filebrowser/data /srv/shared /srv/personal
if [ -n "${FILER_OIDC_DISCOVERY_URL:-}" ]; then
	i=0
	while [ "$i" -lt 15 ]; do
		curl -fsS --max-time 5 "$FILER_OIDC_DISCOVERY_URL" >/dev/null 2>&1 && break
		i=$((i + 1))
		sleep 2
	done
fi

exec ./filebrowser run -c /home/filebrowser/config/config.yaml "$@"
