#!/bin/sh
# 在本机用两个一次性的 PostgreSQL 18 实例验证双向复制与冲突监控。
# 不改动任何现有实例；找不到 PostgreSQL 18 二进制时跳过（退出码 0）。
#   PG_BIN=/usr/lib/postgresql/18/bin deploy/postgres/two-site/verify-two-site.sh
# 验证内容：一站写入另一站可见（双向）；对端停机时监控报中断、对端恢复后自动续传且监控恢复健康；
# 两站并发 UPDATE 同一行时数据分叉、两站监控都报冲突，人工改写并重置统计后恢复健康；
# 同主键并发 INSERT 时两站监控都报冲突。使用 unix socket 与本机回环端口，不含任何真实地址。
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../../.." && pwd)
pg_bin=${PG_BIN:-}
if [ -z "$pg_bin" ]; then
  for d in /usr/lib/postgresql/18/bin /usr/pgsql-18/bin /usr/local/pgsql/bin; do
    [ -x "$d/initdb" ] && pg_bin=$d && break
  done
fi
if [ -z "$pg_bin" ] || [ ! -x "$pg_bin/initdb" ]; then
  echo 'SKIP: PostgreSQL 18 binaries not found (set PG_BIN)'; exit 0
fi
case $("$pg_bin/postgres" --version) in *' 18.'*) ;; *) echo 'SKIP: PG_BIN is not PostgreSQL 18'; exit 0;; esac
work=$(mktemp -d)
cleanup() {
  for s in a b; do "$pg_bin/pg_ctl" -D "$work/$s" -m immediate stop >/dev/null 2>&1 || :; done
  [ -n "${KEEP:-}" ] || rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM
port_a=${PORT_A:-55431}; port_b=${PORT_B:-55432}
init() { # name
  "$pg_bin/initdb" -D "$work/$1" -A trust -U postgres >/dev/null
  mkdir "$work/$1.sock"
}
start() { # name port
  "$pg_bin/pg_ctl" -D "$work/$1" -w -o "-p $2 -k $work/$1.sock -c listen_addresses=127.0.0.1 -c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10 -c max_logical_replication_workers=8 -c track_commit_timestamp=on" -l "$work/$1.log" start >/dev/null
}
init a; init b; start a "$port_a"; start b "$port_b"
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
gotest() { # port subname phase [peerport [db]]
  db=${5:-switchyard}; peer=
  [ -n "${4:-}" ] && peer="postgres://postgres@127.0.0.1:$4/$db"
  (cd "$root" && SWITCHYARD_TWO_SITE_DSN="postgres://postgres@127.0.0.1:$1/$db" SWITCHYARD_TWO_SITE_SUBSCRIPTION="$2" SWITCHYARD_TWO_SITE_PHASE="$3" SWITCHYARD_TWO_SITE_PEER_DSN="$peer" \
    "${GO:-go}" test -tags switchyard_isolated_test -p 1 -count=1 -run '^TestReplicationStatusIntegration$' ./internal/adapters/postgres/)
}
both() { # sql: run on both sites
  for p in "$port_a" "$port_b"; do q "$p" switchyard "$1"; done
}
# 先后（非并发）的跨站修改：alice 在 A 创建、随后在 B 修改，是正常使用。PostgreSQL 在创建站记了
# update_origin_differs，但它不再是告警信号；两站数据一致，监控应保持健康，无需清零计数。
[ "$(q "$port_a" switchyard "SELECT confl_update_origin_differs FROM pg_stat_subscription_stats WHERE subname='sub_switchyard_from_peer'")" -gt 0 ] || { echo 'expected the informational counter to have grown'; exit 1; }
gotest "$port_a" sub_switchyard_from_peer healthy "$port_b"
gotest "$port_b" sub_switchyard_from_peer healthy "$port_a"
gotest "$port_a" sub_kratos_from_peer healthy "$port_b" kratos
echo 'ok: sequential cross-site edits stay healthy with the origin-differs counter ignored'
# 对端停机：监控无法读对端，报中断（不是冲突）；对端恢复后订阅自动续传。
"$pg_bin/pg_ctl" -D "$work/b" -m fast -w stop >/dev/null
gotest "$port_a" sub_switchyard_from_peer interrupted "$port_b"
"$pg_bin/pg_ctl" -D "$work/b" -w -o "-p $port_b -k $work/b.sock -c listen_addresses=127.0.0.1 -c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10 -c max_logical_replication_workers=8 -c track_commit_timestamp=on" -l "$work/b.log" start >/dev/null
q "$port_b" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-0000000000d1', 'erin')"
wait_for "$port_a" switchyard "SELECT count(*) FROM switchyard_identity.local_accounts WHERE username = 'erin'" 1
gotest "$port_a" sub_switchyard_from_peer healthy "$port_b"
echo 'ok: peer outage reports interrupted, replication resumes by itself and monitor recovers'
# 并发 UPDATE 同一行：先让两端停止应用对方变更，各自改同一行，再恢复订阅。
# 两站各自得到对方的值（分叉），订阅不停止；计数器不报，由两站摘要比对报冲突。
both "ALTER SUBSCRIPTION sub_switchyard_from_peer DISABLE"
q "$port_a" switchyard "UPDATE switchyard_identity.local_accounts SET credential_version = 10 WHERE username = 'alice'"
q "$port_b" switchyard "UPDATE switchyard_identity.local_accounts SET credential_version = 20 WHERE username = 'alice'"
both "ALTER SUBSCRIPTION sub_switchyard_from_peer ENABLE"
wait_for "$port_a" switchyard "SELECT credential_version FROM switchyard_identity.local_accounts WHERE username = 'alice'" 20
wait_for "$port_b" switchyard "SELECT credential_version FROM switchyard_identity.local_accounts WHERE username = 'alice'" 10
gotest "$port_a" sub_switchyard_from_peer conflict "$port_b"
gotest "$port_b" sub_switchyard_from_peer conflict "$port_a"
[ "$(q "$port_b" switchyard "SELECT subenabled FROM pg_subscription WHERE subname='sub_switchyard_from_peer'")" = t ] || { echo 'subscription stopped on update conflict'; exit 1; }
echo 'ok: concurrent update diverges the sites and both monitors report conflict by digest comparison'
# 人工处理：在一站重写选定值（复制到对端覆盖）；两站一致后监控恢复健康，不需要重置统计。
q "$port_a" switchyard "UPDATE switchyard_identity.local_accounts SET credential_version = 30 WHERE username = 'alice'"
wait_for "$port_b" switchyard "SELECT credential_version FROM switchyard_identity.local_accounts WHERE username = 'alice'" 30
gotest "$port_a" sub_switchyard_from_peer healthy "$port_b"
gotest "$port_b" sub_switchyard_from_peer healthy "$port_a"
echo 'ok: rewriting the chosen value at one site returns both monitors to healthy'
# 同主键并发 INSERT：订阅不停止，应用进程反复重启，confl_insert_exists 增长，监控报冲突。
both "ALTER SUBSCRIPTION sub_switchyard_from_peer DISABLE"
q "$port_a" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-0000000000c1', 'carol')"
q "$port_b" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('00000000-0000-0000-0000-0000000000c1', 'dave')"
both "ALTER SUBSCRIPTION sub_switchyard_from_peer ENABLE"
gotest "$port_a" sub_switchyard_from_peer conflict
gotest "$port_b" sub_switchyard_from_peer conflict
[ "$(q "$port_b" switchyard "SELECT subenabled FROM pg_subscription WHERE subname='sub_switchyard_from_peer'")" = t ] || { echo 'subscription stopped on insert conflict'; exit 1; }
echo 'ok: concurrent insert with the same key is reported as conflict'
# 手册的插入冲突处理步骤：两站各自删除冲突行，订阅自动恢复应用，两站收敛后再按选定的值重新写入一站。
reset_stats() { # port subname
  q "$1" switchyard "SELECT pg_stat_reset_subscription_stats(oid) FROM pg_subscription WHERE subname = '$2'" >/dev/null
}
c1=00000000-0000-0000-0000-0000000000c1
both "DELETE FROM switchyard_identity.local_accounts WHERE identity_id = '$c1'"
wait_for "$port_a" switchyard "SELECT count(*) FROM switchyard_identity.local_accounts WHERE identity_id = '$c1'" 0
wait_for "$port_b" switchyard "SELECT count(*) FROM switchyard_identity.local_accounts WHERE identity_id = '$c1'" 0
# 订阅已恢复应用（应用进程在），但 confl_insert_exists 仍大于零，监控持续报冲突直到运维清零。
wait_for "$port_a" switchyard "SELECT count(*) FROM pg_stat_subscription s JOIN pg_subscription p ON p.oid = s.subid WHERE p.subname='sub_switchyard_from_peer' AND s.relid IS NULL AND s.pid IS NOT NULL" 1
wait_for "$port_b" switchyard "SELECT count(*) FROM pg_stat_subscription s JOIN pg_subscription p ON p.oid = s.subid WHERE p.subname='sub_switchyard_from_peer' AND s.relid IS NULL AND s.pid IS NOT NULL" 1
gotest "$port_a" sub_switchyard_from_peer conflict
reset_stats "$port_a" sub_switchyard_from_peer; reset_stats "$port_b" sub_switchyard_from_peer
gotest "$port_a" sub_switchyard_from_peer healthy "$port_b"
gotest "$port_b" sub_switchyard_from_peer healthy "$port_a"
q "$port_a" switchyard "INSERT INTO switchyard_identity.local_accounts(identity_id, username) VALUES ('$c1', 'carol')"
wait_for "$port_b" switchyard "SELECT username FROM switchyard_identity.local_accounts WHERE identity_id = '$c1'" carol
gotest "$port_a" sub_switchyard_from_peer healthy "$port_b"
echo 'ok: deleting the conflicting row at both sites lets both subscriptions resume; reset clears the alert; re-inserting the chosen row replicates'
