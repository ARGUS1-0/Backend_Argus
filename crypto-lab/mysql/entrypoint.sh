#!/bin/sh
set -eu

# The upstream entrypoint's initial mysqld checks run as root.
# Give the server ownership before those checks can create the file.
keyring=/var/lib/argus-keyring/keyring
touch "$keyring"
chown mysql:mysql "$keyring"
chmod 0600 "$keyring"

exec /usr/local/bin/docker-entrypoint.sh "$@"
