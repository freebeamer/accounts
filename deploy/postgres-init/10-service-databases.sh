#!/bin/sh
# Runs once, when the postgres-data volume is first initialized.
# Creates one database and one login role per service. Each role owns
# only its own database, and PUBLIC may not connect to any of them, so
# no service can read another's tables.
set -eu

for service in accounts garage vehicles; do
	var="FREEBEAMER_$(echo "$service" | tr a-z A-Z)_DB_PASSWORD"
	eval "password=\${$var:-}"
	if [ -z "$password" ]; then
		echo "error: $var is not set" >&2
		exit 1
	fi
	psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
		-v role="$service" -v password="$password" <<'SQL'
CREATE ROLE :"role" LOGIN PASSWORD :'password';
CREATE DATABASE :"role" OWNER :"role";
REVOKE ALL ON DATABASE :"role" FROM PUBLIC;
SQL
done
