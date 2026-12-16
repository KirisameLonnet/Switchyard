#!/bin/sh
# 在本机用两个一次性的 PostgreSQL 17 实例验证双向复制与冲突监控。
# 不改动任何现有实例；找不到 PostgreSQL 17 二进制时跳过（退出码 0）。
#   PG_BIN=/usr/lib/postgresql/17/bin deploy/postgres/two-site/verify-two-site.sh
# 验证内容：一站写入另一站可见（双向）、同主键并发插入使订阅停止、
# 监控给出"冲突"判定。使用 unix socket 与本机回环端口，不含任何真实地址。
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../../.." && pwd)
pg_bin=${PG_BIN:-}
if [ -z "$pg_bin" ]; then
  for d in /usr/lib/postgresql/17/bin /usr/pgsql-17/bin /usr/local/pgsql/bin; do
    [ -x "$d/initdb" ] && pg_bin=$d && break
  done
fi
if [ -z "$pg_bin" ] || [ ! -x "$pg_bin/initdb" ]; then
  echo 'SKIP: PostgreSQL 17 binaries not found (set PG_BIN)'; exit 0
fi
case $("$pg_bin/postgres" --version) in *' 17.'*) ;; *) echo 'SKIP: PG_BIN is not PostgreSQL 17'; exit 0;; esac
work=$(mktemp -d)
cleanup() {
  for s in a b; do "$pg_bin/pg_ctl" -D "$work/$s" -m immediate stop >/dev/null 2>&1 || :; done
  rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM
port_a=${PORT_A:-55431}; port_b=${PORT_B:-55432}
start() { # name port
  "$pg_bin/initdb" -D "$work/$1" -A trust -U postgres >/dev/null
  mkdir "$work/$1.sock"
  "$pg_bin/pg_ctl" -D "$work/$1" -w -o "-p $2 -k $work/$1.sock -c listen_addresses=127.0.0.1 -c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10 -c max_logical_replication_workers=8" -l "$work/$1.log" start >/dev/null
}
start a "$port_a"; start b "$port_b"
q() { # port db sql
  "$pg_bin/psql" -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$1" -U postgres -d "$2" -At -c "$3"
}
f() { # port db file [psql args]
  p=$1; d=$2; file=$3; shift 3
  "$pg_bin/psql" -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$p" -U postgres -d "$d" "$@" -f "$file"
}
for s in "a $port_a" "b $port_b"; do
  set -- $s
  q "$2" postgres "CREATE DATABASE kratos"; q "$2" postgres "CREATE DATABASE switchyard"
  f "$2" postgres "$here/00-role.sql" -v repl_password=unused
  # 与现网相同的迁移，加上 Kratos 身份表的最小替身（只含发布涉及的主键与唯一约束）。
  for m in "$root"/internal/adapters/postgres/migrations/*.sql; do f "$2" switchyard "$m"; done
  q "$2" kratos "CREATE TABLE identities(id uuid PRIMARY KEY, nid uuid NOT NULL, traits jsonb NOT NULL);
    CREATE TABLE identity_credentials(id uuid PRIMARY KEY, identity_id uuid NOT NULL, config jsonb NOT NULL);
    CREATE TABLE identity_credential_identifiers(id uuid PRIMARY KEY, identifier text NOT NULL, identity_credential_id uuid NOT NULL, UNIQUE(identifier));
    CREATE TABLE identity_verifiable_addresses(id uuid PRIMARY KEY, value text NOT NULL);
    CREATE TABLE identity_recovery_addresses(id uuid PRIMARY KEY, value text NOT NULL);
    CREATE TABLE sessions(id uuid PRIMARY KEY, identity_id uuid NOT NULL)"
  f "$2" kratos "$here/20-publication-kratos.sql"
  f "$2" switchyard "$here/20-publication-switchyard.sql"
done
conn() { echo "host=127.0.0.1 port=$1 dbname=$2 user=switchyard_repl"; }
# 初始化顺序：先 B 从 A 带数据订阅，B 此时无账户写入；再 A 从 B 订阅（copy_data=false）。
sub() { # port db subname pubname peerport peerdb copy
  f "$1" "$2" "$here/30-subscribe.sql" -v sub_name="$3" -v pub_name="$4" -v peer_conninfo="$(conn "$5" "$6")" -v copy_data="$7"
}
q "$port_a" kratos "INSERT INTO identities VALUES ('00000000-0000-0000-0000-00000000000a', gen_random_uuid(), '{}')"
sub "$port_b" kratos sub_kratos_from_peer switchyard_accounts "$port_a" kratos true
sub "$port_b" switchyard sub_switchyard_from_peer switchyard_accounts_sy "$port_a" switchyard true
wait_for() { # port db sql expected
  i=0; while [ "$(q "$1" "$2" "$3")" != "$4" ]; do
    i=$((i+1)); [ "$i" -gt 100 ] && { echo "timeout: $3"; exit 1; }; sleep .2
  done
}
wait_for "$port_b" kratos "SELECT count(*) FROM identities" 1
sub "$port_a" kratos sub_kratos_from_peer switchyard_accounts "$port_b" kratos false
sub "$port_a" switchyard sub_switchyard_from_peer switchyard_accounts_sy "$port_b" switchyard false
# 双向可见，且不回环。
q "$port_b" kratos "INSERT INTO identities VALUES ('00000000-0000-0000-0000-00000000000b', gen_random_uuid(), '{}')"
wait_for "$port_a" kratos "SELECT count(*) FROM identities" 2
q "$port_a" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-00000000000a', 'alice')"
wait_for "$port_b" switchyard "SELECT username FROM switchyard_identity.local_accounts" alice
q "$port_b" switchyard "UPDATE switchyard_identity.local_accounts SET credential_version = 2 WHERE username = 'alice'"
wait_for "$port_a" switchyard "SELECT credential_version FROM switchyard_identity.local_accounts" 2
# 站点本地表不复制。
q "$port_a" kratos "INSERT INTO sessions VALUES (gen_random_uuid(), '00000000-0000-0000-0000-00000000000a')"
sleep 1
[ "$(q "$port_b" kratos "SELECT count(*) FROM sessions")" = 0 ] || { echo 'sessions leaked to the peer'; exit 1; }
echo 'ok: bidirectional replication'
gotest() { # port subname phase
  (cd "$root" && SWITCHYARD_TWO_SITE_DSN="postgres://postgres@127.0.0.1:$1/switchyard" SWITCHYARD_TWO_SITE_SUBSCRIPTION="$2" SWITCHYARD_TWO_SITE_PHASE="$3" \
    "${GO:-go}" test -tags switchyard_isolated_test -p 1 -count=1 -run '^TestReplicationStatusIntegration$' ./internal/adapters/postgres/)
}
gotest "$port_a" sub_switchyard_from_peer healthy
# 冲突：两站在同步窗口内以同一主键插入不同内容。先让两端停止应用对方变更，
# 再各自插入，最后恢复订阅，使两条变更必然相撞。
for p in "$port_a" "$port_b"; do q "$p" switchyard "ALTER SUBSCRIPTION sub_switchyard_from_peer DISABLE"; done
q "$port_a" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-0000000000c1', 'carol')"
q "$port_b" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-0000000000c1', 'dave')"
q "$port_b" switchyard "ALTER SUBSCRIPTION sub_switchyard_from_peer ENABLE"
gotest "$port_b" sub_switchyard_from_peer conflict
[ "$(q "$port_b" switchyard "SELECT subenabled FROM pg_subscription WHERE subname='sub_switchyard_from_peer'")" = f ] || { echo 'subscription did not stop'; exit 1; }
echo 'ok: conflict stops subscription and monitor reports conflict'
