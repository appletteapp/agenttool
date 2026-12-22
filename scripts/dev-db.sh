#!/usr/bin/env bash
# Project-local Postgres for dev and tests: data in .pgdata/, 127.0.0.1:54329.
# Uses Homebrew postgresql@18 (matches Compose) unless PG_BIN is set.
#   scripts/dev-db.sh start | stop | url
set -euo pipefail
cd "$(dirname "$0")/.."

PG_BIN="${PG_BIN:-$(brew --prefix postgresql@18 2>/dev/null)/bin}"
PORT=54329
DATA=.pgdata
URL="postgres://sealant@127.0.0.1:${PORT}/sealant"

case "${1:-start}" in
  start)
    if [ ! -d "$DATA" ]; then
      "$PG_BIN/initdb" -D "$DATA" -U sealant --auth=trust --encoding=UTF8 >/dev/null
    fi
    if ! "$PG_BIN/pg_ctl" -D "$DATA" status >/dev/null 2>&1; then
      "$PG_BIN/pg_ctl" -D "$DATA" -l "$DATA/server.log" -w \
        -o "-h 127.0.0.1 -p $PORT -k /tmp" start >/dev/null
    fi
    "$PG_BIN/psql" -h 127.0.0.1 -p $PORT -U sealant -d postgres -tAc \
      "select 1 from pg_database where datname='sealant'" | grep -q 1 \
      || "$PG_BIN/createdb" -h 127.0.0.1 -p $PORT -U sealant sealant
    echo "$URL"
    ;;
  stop) "$PG_BIN/pg_ctl" -D "$DATA" -w stop >/dev/null && echo stopped ;;
  url) echo "$URL" ;;
  *) echo "usage: $0 start|stop|url" >&2; exit 2 ;;
esac
