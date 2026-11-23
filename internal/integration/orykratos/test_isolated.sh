#!/bin/sh
# Disposable, no-external-network integration test. No production config.
set -eu
pgimage='docker.io/library/postgres@sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2'
oryimage='docker.io/oryd/kratos@sha256:2a13bb8d362c7a7ae33bd7c0f5168aee46921f15c916a06346db91c06dc76643'
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d); pg=''; ory=''; migration=''
cleanup() {
  if [ -n "$migration" ]; then docker rm -fv "$migration" >/dev/null 2>&1 || :; fi
  if [ -n "$ory" ]; then docker rm -fv "$ory" >/dev/null 2>&1 || :; fi
  if [ -n "$pg" ]; then docker rm -fv "$pg" >/dev/null 2>&1 || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM
umask 077
unset TEST_PASSWORD DB_PASSWORD DSN POSTGRES_PASSWORD COOKIE_SECRET CIPHER_SECRET PAGINATION_SECRET
random() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
TEST_PASSWORD=$(random)
COOKIE_SECRET=$(random); CIPHER_SECRET=$(random | cut -c1-32); PAGINATION_SECRET=$(random)
marker=$(random)
cd "$root"
CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/test" ./internal/integration/orykratos
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' >/dev/null 2>&1
printf %s "$TEST_PASSWORD" > "$work/password"
cat > "$work/identity.json" <<'SCHEMA'
{"$id":"https://switchyard.invalid/identity.schema.json","$schema":"http://json-schema.org/draft-07/schema#","title":"Local test identity","type":"object","properties":{"traits":{"type":"object","properties":{"username":{"type":"string","minLength":3,"ory.sh/kratos":{"credentials":{"password":{"identifier":true}}}}},"required":["username"],"additionalProperties":false}}}
SCHEMA
cat > "$work/kratos.yaml" <<EOF_CONFIG
version: v0.13.0
dsn: postgres://localtest@127.0.0.1:5432/localtest?sslmode=disable
serve:
  public:
    host: 127.0.0.1
    base_url: https://127.0.0.1:4433/
    tls:
      cert:
        path: /tmp/cert.pem
      key:
        path: /tmp/key.pem
  admin:
    host: 127.0.0.1
    base_url: http://127.0.0.1:4434/
selfservice:
  default_browser_return_url: https://127.0.0.1:4433/done
  allowed_return_urls: []
  methods:
    password:
      enabled: true
    oidc:
      enabled: false
    link:
      enabled: false
    code:
      enabled: false
  flows:
    login:
      ui_url: https://127.0.0.1:4433/login
      lifespan: 10m
    registration:
      enabled: false
      ui_url: https://127.0.0.1:4433/registration
    recovery:
      enabled: false
      ui_url: https://127.0.0.1:4433/recovery
    verification:
      enabled: false
      ui_url: https://127.0.0.1:4433/verification
    error:
      ui_url: https://127.0.0.1:4433/error
    settings:
      ui_url: https://127.0.0.1:4433/settings
log:
  level: error
  format: text
  leak_sensitive_values: false
secrets:
  cookie:
    - $COOKIE_SECRET
  cipher:
    - $CIPHER_SECRET
  pagination:
    - $PAGINATION_SECRET
identity:
  default_schema_id: default
  schemas:
    - id: default
      url: file:///tmp/identity.json
EOF_CONFIG
chmod 0600 "$work/kratos.yaml" "$work/key.pem" "$work/password"
chmod 0644 "$work/identity.json" "$work/cert.pem"
pg=$(docker run -d --pull=never --network none --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=128m -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=localtest -e POSTGRES_DB=localtest "$pgimage" -c listen_addresses=127.0.0.1)
case "$pg" in *[!0-9a-f]*|'') pg=''; echo 'invalid PostgreSQL container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{len .HostConfig.Binds}}|{{len .HostConfig.Mounts}}|{{len .HostConfig.PortBindings}}|{{index .HostConfig.Tmpfs "/var/lib/postgresql/data"}}' "$pg")
if [ "$state" != 'none|0|0|0|0|rw,nosuid,nodev,size=128m' ]; then echo 'PostgreSQL isolation check failed' >&2; exit 1; fi
ready=0
for i in $(seq 1 100); do
  if [ "$(docker exec "$pg" cat /proc/1/comm 2>/dev/null || :)" = postgres ] && docker exec "$pg" pg_isready -h 127.0.0.1 -U localtest -d localtest >/dev/null 2>&1; then ready=1; break; fi
  sleep .1
done
if [ "$ready" -ne 1 ]; then echo 'isolated PostgreSQL not ready' >&2; exit 1; fi
# Migrations only touch the dedicated disposable database in this namespace.
migration=$(docker create --pull=never --network "container:$pg" --tmpfs /home/ory:rw,nosuid,nodev,size=8m --tmpfs /var/lib/sqlite:rw,nosuid,nodev,size=8m "$oryimage" migrate sql -e --yes -c /tmp/kratos.yaml)
case "$migration" in *[!0-9a-f]*|'') migration=''; echo 'invalid migration container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{len .HostConfig.Binds}}|{{len .HostConfig.Mounts}}|{{len .HostConfig.PortBindings}}' "$migration")
if [ "$state" != "container:$pg|0|0|0|0" ]; then echo 'migration isolation check failed' >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$migration:/tmp"
docker start -a "$migration" >/dev/null 2>&1 || { echo 'isolated Kratos migration failed' >&2; exit 1; }
docker rm -fv "$migration" >/dev/null; migration=''
ory=$(docker create --pull=never --network "container:$pg" --tmpfs /home/ory:rw,nosuid,nodev,size=8m --tmpfs /var/lib/sqlite:rw,nosuid,nodev,size=8m "$oryimage" serve -c /tmp/kratos.yaml)
case "$ory" in *[!0-9a-f]*|'') ory=''; echo 'invalid Kratos container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{len .HostConfig.Binds}}|{{len .HostConfig.Mounts}}|{{len .HostConfig.PortBindings}}' "$ory")
if [ "$state" != "container:$pg|0|0|0|0" ]; then printf 'Kratos isolation check failed: %s\n' "$state" >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$ory:/tmp"
docker start "$ory" >/dev/null
mkdir "$work/pg"
cp "$work/cert.pem" "$work/pg/switchyard-ory-test-ca.pem"
printf %s "$marker" > "$work/pg/switchyard-ory-test-marker"
cp "$work/password" "$work/pg/switchyard-ory-test-password"
cp "$work/test" "$work/pg/switchyard-ory-test"
chmod 0644 "$work/pg/switchyard-ory-test-ca.pem"
chmod 0600 "$work/pg/switchyard-ory-test-marker" "$work/pg/switchyard-ory-test-password"
chmod 0755 "$work/pg/switchyard-ory-test"
tar -C "$work/pg" --owner=1000 --group=1000 --numeric-owner -cf - switchyard-ory-test-ca.pem switchyard-ory-test-marker switchyard-ory-test-password switchyard-ory-test | docker cp - "$pg:/"
docker exec --user 1000 "$pg" sh -c '
  test "$(stat -c "%u:%g:%a" /switchyard-ory-test-marker)" = 1000:1000:600 &&
  test "$(stat -c "%u:%g:%a" /switchyard-ory-test-password)" = 1000:1000:600 &&
  test "$(stat -c "%u:%g:%a" /switchyard-ory-test-ca.pem)" = 1000:1000:644 &&
  test "$(stat -c "%u:%g:%a" /switchyard-ory-test)" = 1000:1000:755 &&
  test -r /switchyard-ory-test-marker && test -r /switchyard-ory-test-password &&
  test -r /switchyard-ory-test-ca.pem && test -x /switchyard-ory-test
' || { echo 'test file permission check failed' >&2; exit 1; }
# All requests run inside the shared loopback-only namespace.
docker exec --user 1000 -e SWITCHYARD_ORY_ISOLATED=1 -e SWITCHYARD_ORY_MARKER="$marker" "$pg" /switchyard-ory-test -test.run '^TestIsolatedLocalAccount$' -test.v -test.timeout 60s
