#!/bin/sh
# 在 ImmortalWrt/OpenWrt 上安装 build.sh 生成的 PostgreSQL 18 并初始化数据目录（busybox sh）。
#
#   install.sh /path/to/switchyard-postgresql18-18.7-r0-x86_64-musl.tar.gz [tarball.sha256]
#
# 只做本机安装：展开 tarball、建 postgres 用户、initdb、写入复制所需参数。
# 不启动数据库；开机自启由 /etc/config/switchyard 的 dependency 'postgres' 段交给 procd。
# 数据目录（默认 /srv/switchyard-postgres/data，上一级可以是独立挂载点）与 /srv/switchyard 分开：后者按 0700 归 root，
# postgres 用户进不去。可重复执行；已有数据目录不会被改动。
set -eu
tarball=${1:?用法: install.sh TARBALL [SHA256FILE]}
sums=${2:-}
data=${PG_DATA:-/srv/switchyard-postgres/data}
run=/var/run/switchyard-postgres
pg=/usr/libexec/postgresql18

if [ -n "$sums" ]; then
  want=$(awk -v f="$(basename "$tarball")" '$2 == f {print $1}' "$sums")
  have=$(sha256sum "$tarball" | awk '{print $1}')
  [ -n "$want" ] && [ "$want" = "$have" ] || { echo "install.sh: 摘要不匹配" >&2; exit 1; }
fi

# zoneinfo 放在专用目录，设备上没有时才装到 /usr/share/zoneinfo（避免覆盖 zoneinfo-* 软件包）。
tar -xzf "$tarball" -C /
extra=/usr/share/swy-postgresql18-extra
if [ -d "$extra/zoneinfo" ]; then
  [ -e /usr/share/zoneinfo/UTC ] || { mkdir -p /usr/share && cp -a "$extra/zoneinfo" /usr/share/zoneinfo; }
  rm -rf "$extra"
fi

grep -q '^postgres:' /etc/group || echo 'postgres:x:5432:' >> /etc/group
if ! grep -q '^postgres:' /etc/passwd; then
  echo "postgres:x:5432:5432:postgres:$data:/bin/false" >> /etc/passwd
  grep -q '^postgres:' /etc/shadow 2>/dev/null || echo 'postgres:*:0:0:99999:7:::' >> /etc/shadow
fi

if [ ! -f "$data/PG_VERSION" ]; then
  mkdir -p "$data" "$run"
  chown postgres:postgres "$data" "$run"; chmod 0700 "$data" "$run"
  # 本地 socket 目录是 0700 postgres，所以 local 用 trust 只对 postgres 与 root 开放；TCP 一律 scram。
  # OpenWrt 的 busybox 没有 su；start-stop-daemon 不带 -b 时切换用户后直接在前台执行。
  start-stop-daemon -S -c postgres:postgres -x "$pg/initdb" -- -D "$data" -E UTF8 \
    --locale-provider=builtin --locale=C.UTF-8 --auth-local=trust --auth-host=scram-sha-256 -U postgres
  cat > "$data/switchyard.conf" <<'CONF'
# Switchyard：两站逻辑复制所需参数（见 deploy/postgres/two-site/postgresql-replication.conf）。
unix_socket_directories = '/var/run/switchyard-postgres'
listen_addresses = '127.0.0.1'
shared_buffers = 64MB
wal_level = logical
track_commit_timestamp = on
max_replication_slots = 10
max_wal_senders = 10
max_logical_replication_workers = 8
max_sync_workers_per_subscription = 2
max_slot_wal_keep_size = 1GB
CONF
  chown postgres:postgres "$data/switchyard.conf"
  echo "include_if_exists = 'switchyard.conf'" >> "$data/postgresql.conf"
fi
echo "PostgreSQL 18 已安装；数据目录 $data。启用: uci set switchyard.postgres.enabled=1 && uci commit switchyard && /etc/init.d/switchyard restart"
