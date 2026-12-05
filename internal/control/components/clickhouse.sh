#!/usr/bin/env bash
# ClickHouse, Daru's database, run from the home folder as a user service
# (no root). Used when no ClickHouse or Docker is available. The password
# comes from CH_PASSWORD (the installer passes Daru's database password).
. "$(dirname "$0")/lib.sh"
DIR="$OPT/clickhouse"
DATA="${CH_DIR:-$HOME/.daru/clickhouse}"
HTTP_PORT="${CH_HTTP_PORT:-8123}"
TCP_PORT="${CH_TCP_PORT:-9000}"
UNIT="${CH_UNIT:-clickhouse}"
case "${1:-status}" in
install)
  [ -n "${CH_PASSWORD:-}" ] || die "set CH_PASSWORD to the database password Daru will use"
  a=$(arch)
  if [ ! -x "$DIR/clickhouse" ] || [ "${CH_UPGRADE:-0}" = 1 ]; then
    url=$(gh_asset ClickHouse/ClickHouse "^clickhouse-common-static-[0-9.]+-$a\.tgz$") || die "could not find the ClickHouse download"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    fetch "$url" "$tmp/ch.tgz"
    tar -xzf "$tmp/ch.tgz" -C "$tmp"
    bin=$(find "$tmp" -path '*/usr/bin/clickhouse' -type f | head -1)
    [ -n "$bin" ] || die "clickhouse is missing from the download"
    systemctl --user stop "daru-$UNIT.service" 2>/dev/null || true
    mkdir -p "$DIR"; install -m755 "$bin" "$DIR/clickhouse"
  fi
  mkdir -p "$DATA"/{data,tmp,user_files,format_schemas,logs}
  chmod 700 "$DATA"
  hash=$(printf '%s' "$CH_PASSWORD" | sha256sum | cut -d' ' -f1)
  nobody=$(head -c 32 /dev/urandom | sha256sum | cut -d' ' -f1)
  cat >"$DATA/config.xml" <<XML
<clickhouse>
    <logger><level>warning</level><log>$DATA/logs/clickhouse.log</log><errorlog>$DATA/logs/error.log</errorlog><size>50M</size><count>3</count></logger>
    <listen_host>127.0.0.1</listen_host>
    <http_port>$HTTP_PORT</http_port>
    <tcp_port>$TCP_PORT</tcp_port>
    <path>$DATA/data/</path>
    <tmp_path>$DATA/tmp/</tmp_path>
    <user_files_path>$DATA/user_files/</user_files_path>
    <format_schema_path>$DATA/format_schemas/</format_schema_path>
    <users_config>$DATA/users.xml</users_config>
    <default_profile>default</default_profile>
    <default_database>default</default_database>
    <mark_cache_size>268435456</mark_cache_size>
    <max_server_memory_usage_to_ram_ratio>0.4</max_server_memory_usage_to_ram_ratio>
    <mlock_executable>false</mlock_executable>
</clickhouse>
XML
  cat >"$DATA/users.xml" <<XML
<clickhouse>
    <profiles><default><max_memory_usage>4000000000</max_memory_usage></default></profiles>
    <quotas><default/></quotas>
    <users>
        <default>
            <password_sha256_hex>$nobody</password_sha256_hex>
            <networks><ip>127.0.0.1</ip></networks>
            <profile>default</profile><quota>default</quota>
        </default>
        <daru>
            <password_sha256_hex>$hash</password_sha256_hex>
            <networks><ip>127.0.0.1</ip><ip>::1</ip></networks>
            <profile>default</profile><quota>default</quota>
            <access_management>1</access_management>
        </daru>
    </users>
</clickhouse>
XML
  chmod 600 "$DATA/users.xml" "$DATA/config.xml"
  write_unit "$UNIT" "ClickHouse database for Daru" "$DIR/clickhouse server --config-file=$DATA/config.xml" "WorkingDirectory=$DATA
LimitNOFILE=262144"
  systemctl --user enable --now "daru-$UNIT.service"
  for _ in $(seq 1 60); do
    curl -fsS -m 2 "http://127.0.0.1:$HTTP_PORT/ping" >/dev/null 2>&1 && break
    sleep 1
  done
  curl -fsS -m 5 -u "daru:$CH_PASSWORD" "http://127.0.0.1:$HTTP_PORT/" --data-binary "CREATE DATABASE IF NOT EXISTS ${CH_DB:-daru}" >/dev/null || die "ClickHouse did not start; see $DATA/logs/error.log"
  say "ClickHouse $("$DIR/clickhouse" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1) is running on 127.0.0.1:$HTTP_PORT"
  ;;
uninstall)
  remove_unit "$UNIT"
  rm -rf "$DIR"
  say "ClickHouse removed (the data stays in $DATA; delete it yourself to free the space)"
  ;;
version) [ -x "$DIR/clickhouse" ] && "$DIR/clickhouse" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1 ;;
status)
  [ -x "$DIR/clickhouse" ] && echo installed=yes || echo installed=no
  unit_status "$UNIT"
  ;;
*) die "usage: $0 install|uninstall|status|version" ;;
esac
