#!/bin/sh
set -eu

mkdir -p /home/paseo/.paseo /home/paseo/.pi /home/paseo/.local/share /home/paseo/.config /home/paseo/.cache /workspace
chown -R 1000:1000 /home/paseo
chown 1000:1000 /workspace

exec /usr/local/bin/paseo-docker-entrypoint "$@"
