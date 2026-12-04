#!/bin/sh
set -eu

mkdir -p /data/gitea/conf /data/gitea/log /data/git

if [ -n "${GTEA_ADMIN_USER:-}" ] && [ -n "${GTEA_ADMIN_PASSWORD:-}" ]; then
	(
		while ! curl -fsS http://127.0.0.1:3000/api/v1/version >/dev/null 2>&1; do
			sleep 2
		done
		if ! su-exec git gitea admin user create \
			--admin \
			--username "$GTEA_ADMIN_USER" \
			--password "$GTEA_ADMIN_PASSWORD" \
			--email "${GTEA_ADMIN_EMAIL:-admin@localhost}" \
			--must-change-password=false >/dev/null 2>&1; then
			su-exec git gitea admin user change-password \
				--username "$GTEA_ADMIN_USER" \
				--password "$GTEA_ADMIN_PASSWORD" \
				--must-change-password=false >/dev/null 2>&1 || true
		fi
		if [ -n "${GTEA_OIDC_DISCOVERY_URL:-}" ] && [ -n "${GTEA_OIDC_SECRET:-}" ]; then
			for _ in 1 2 3 4 5; do
				curl -fsS --max-time 8 "$GTEA_OIDC_DISCOVERY_URL" >/dev/null 2>&1 && break
				sleep 3
			done
			if curl -fsS --max-time 8 "$GTEA_OIDC_DISCOVERY_URL" >/dev/null 2>&1; then
				auth_id="$(su-exec git gitea admin auth list 2>/dev/null | awk '$2 == "auther" {print $1; exit}')"
				if [ -z "$auth_id" ]; then
					su-exec git gitea admin auth add-oauth \
						--name auther \
						--provider openidConnect \
						--key gtea \
						--secret "$GTEA_OIDC_SECRET" \
						--auto-discover-url "$GTEA_OIDC_DISCOVERY_URL" \
						--scopes "openid email profile groups" \
						--group-claim-name groups \
						--admin-group admins >/dev/null 2>&1 || true
				else
					su-exec git gitea admin auth update-oauth \
						--id "$auth_id" \
						--name auther \
						--provider openidConnect \
						--key gtea \
						--secret "$GTEA_OIDC_SECRET" \
						--auto-discover-url "$GTEA_OIDC_DISCOVERY_URL" \
						--scopes "openid email profile groups" \
						--group-claim-name groups \
						--admin-group admins >/dev/null 2>&1 || true
				fi
			fi
		fi
	) &
fi

exec /usr/bin/entrypoint "$@"
