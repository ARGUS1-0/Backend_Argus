FROM mysql:8.4
COPY mysqld.my component_keyring_file.cnf /tmp/argus-keyring/
RUN set -eu; \
    binary="$(command -v mysqld)"; \
    plugin="$(find /usr -name component_keyring_file.so -print -quit)"; \
    test -n "$plugin"; \
    mv /tmp/argus-keyring/mysqld.my "$(dirname "$binary")/mysqld.my"; \
    mv /tmp/argus-keyring/component_keyring_file.cnf "$(dirname "$plugin")/component_keyring_file.cnf"; \
    install -d -o mysql -g mysql -m 0700 /var/lib/argus-keyring
COPY 10-init.sql /docker-entrypoint-initdb.d/
COPY --chmod=0755 entrypoint.sh /usr/local/bin/argus-mysql-entrypoint
ENTRYPOINT ["/usr/local/bin/argus-mysql-entrypoint"]
