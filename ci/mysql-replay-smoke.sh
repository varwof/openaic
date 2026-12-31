#!/bin/sh
# ci/mysql-replay-smoke.sh — build and run the MySQL/MariaDB replay store test
# against a live server (MYSQL_HOST/MYSQL_PORT/MYSQL_USER/MYSQL_PASSWORD/
# MYSQL_DATABASE, default localhost test credentials).
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
if command -v mariadb_config >/dev/null 2>&1; then
    MYSQL_CFLAGS="$(mariadb_config --include)"
    MYSQL_LIBS="$(mariadb_config --libs)"
elif command -v mysql_config >/dev/null 2>&1; then
    MYSQL_CFLAGS="$(mysql_config --include)"
    MYSQL_LIBS="$(mysql_config --libs)"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists mariadb; then
    MYSQL_CFLAGS="$(pkg-config --cflags mariadb)"
    MYSQL_LIBS="$(pkg-config --libs mariadb)"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists mysqlclient; then
    MYSQL_CFLAGS="$(pkg-config --cflags mysqlclient)"
    MYSQL_LIBS="$(pkg-config --libs mysqlclient)"
else
    MYSQL_CFLAGS="-I/usr/include/mysql -I/usr/include/mariadb"
    if ls /usr/lib/*/libmariadb.so /usr/lib/libmariadb.so >/dev/null 2>&1; then
        MYSQL_LIBS="-lmariadb"
    else
        MYSQL_LIBS="-lmysqlclient"
    fi
fi
# shellcheck disable=SC2086
cc -Wall -Wextra -Werror -O2 -Iexamples $MYSQL_CFLAGS -o build/replay_mysql_test \
    test/replay_mysql_test.c examples/replay_store_mysql.c $MYSQL_LIBS -pthread
./build/replay_mysql_test "${MYSQL_HOST:-127.0.0.1}" "${MYSQL_PORT:-3306}" \
    "${MYSQL_USER:-root}" "${MYSQL_PASSWORD:-testpass}" \
    "${MYSQL_DATABASE:-openaic_test}"
