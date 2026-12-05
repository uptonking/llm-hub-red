#!/bin/sh
set -eu

mkdir -p /home/paseo/.paseo /home/paseo/.pi /workspace
chown 1000:1000 /home/paseo /workspace
chown -R 1000:1000 /home/paseo/.paseo /home/paseo/.pi

exec /usr/local/bin/paseo-docker-entrypoint "$@"
