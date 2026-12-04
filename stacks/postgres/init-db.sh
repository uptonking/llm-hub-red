#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
	DO \$\$
	BEGIN
		IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'aichorouter') THEN
			CREATE ROLE aichorouter LOGIN PASSWORD '${AICHOROUTER_DB_PASSWORD}';
		END IF;
	END
	\$\$;
	SELECT 'CREATE DATABASE aichorouter OWNER aichorouter'
	WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'aichorouter')\gexec
	GRANT ALL PRIVILEGES ON DATABASE aichorouter TO aichorouter;
EOSQL
