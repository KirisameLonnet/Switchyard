#!/bin/sh
# Run only against a new, networkless, disposable PostgreSQL container.
set -eu
image='docker.io/library/postgres@sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2'
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
container=''
cleanup() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null 2>&1 || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM
random=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
db="switchyard_$random"
cd "$root"
CGO_ENABLED=0 "${GO:-go}" test -c -o "$work/test" ./internal/adapters/postgres
container=$(docker run -d --network none --read-only \
  --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=128m \
  --tmpfs /var/run/postgresql:rw,nosuid,nodev,size=8m \
  --tmpfs /switchyard-socket:rw,nosuid,nodev,mode=0777,size=8m \
  --tmpfs /tmp:rw,nosuid,nodev,exec,size=64m \
  -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB="$db" -e PGHOST=/switchyard-socket \
  "$image" -c listen_addresses='' -c unix_socket_directories=/switchyard-socket,/var/run/postgresql)
case "$container" in *[!0-9a-f]*|'') echo 'invalid container id' >&2; container=''; exit 1;; esac
# Docker's explicit bind/mount/port settings are checked before the test runs.
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{len .HostConfig.Binds}}|{{len .HostConfig.Mounts}}|{{len .HostConfig.PortBindings}}|{{.HostConfig.ReadonlyRootfs}}|{{index .HostConfig.Tmpfs "/switchyard-socket"}}|{{index .HostConfig.Tmpfs "/var/run/postgresql"}}|{{index .HostConfig.Tmpfs "/var/lib/postgresql/data"}}' "$container")
if [ "$state" != 'none|0|0|0|0|true|rw,nosuid,nodev,mode=0777,size=8m|rw,nosuid,nodev,size=8m|rw,nosuid,nodev,size=128m' ]; then echo 'container isolation check failed' >&2; exit 1; fi
ready=0
for i in $(seq 1 100); do
  # The image starts a temporary init server, then restarts it. Do not race
  # that transition: PID 1 must already be the final postgres process.
  if [ "$(docker exec "$container" cat /proc/1/comm 2>/dev/null || :)" = postgres ] && docker exec "$container" pg_isready -h /switchyard-socket -d "$db" -U postgres >/dev/null 2>&1; then ready=1; break; fi
  sleep .1
done
if [ "$ready" -ne 1 ]; then echo 'isolated postgres not ready' >&2; exit 1; fi
docker exec -e DB_MARKER="$db" "$container" sh -c 'printf %s "$DB_MARKER" > /tmp/switchyard-icsm432-marker'
docker exec -i "$container" sh -c 'cat > /tmp/switchyard-pg-test && chmod 0755 /tmp/switchyard-pg-test' < "$work/test"
docker exec -e SWITCHYARD_ISOLATED_PG_ICS432=only-network-none-v1 -e SWITCHYARD_ISOLATED_DB="$db" "$container" /tmp/switchyard-pg-test -test.run '^TestIsolatedPostgres$' -test.v
