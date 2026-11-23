#!/bin/sh
# Disposable, no-external-network integration test. No production config.
# Linux user/network namespaces, Docker, Node, Go, curl, OpenSSL, a built web/
# and both fixed local images are required. Set SWITCHYARD_CHROMIUM to a local
# Chromium binary and optionally SWITCHYARD_TEST_TMPDIR to a private directory.
# Chromium accepts only the ephemeral test key's SPKI; the proxy independently
# validates upstream TLS against the freshly generated test certificate.
set -eu
pgimage='docker.io/library/postgres@sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2'
oryimage='docker.io/oryd/kratos@sha256:2a13bb8d362c7a7ae33bd7c0f5168aee46921f15c916a06346db91c06dc76643'
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
test_uid=$(id -u)
test_gid=$(id -g)
if [ "$test_uid" -eq 0 ]; then echo 'test must run as a non-root user' >&2; exit 1; fi
test_tmpbase=${SWITCHYARD_TEST_TMPDIR:-${TMPDIR:-/tmp}}
work=$(mktemp -d "$test_tmpbase/orybrowser.XXXXXXXX"); pg=''; ory=''; migration=''; bridge=''
chmod 0700 "$work"
cleanup() {
  if [ -n "$bridge" ]; then docker rm -fv "$bridge" >/dev/null 2>&1 || :; fi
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
CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/helper" ./internal/integration/orybrowser
chmod 0755 "$work/helper"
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
      config:
        haveibeenpwned_enabled: false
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
hashers:
  algorithm: argon2
  argon2:
    memory: 32MB
    iterations: 2
    parallelism: 1
    salt_length: 16
    key_length: 32
ciphers:
  algorithm: xchacha20-poly1305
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
pg=$(docker run -d --pull=never --network none --memory=256m --cpus=1 --pids-limit=128 --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=128m -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=localtest -e POSTGRES_DB=localtest "$pgimage" -c listen_addresses=127.0.0.1)
case "$pg" in *[!0-9a-f]*|'') pg=''; echo 'invalid PostgreSQL container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}|{{index .HostConfig.Tmpfs "/var/lib/postgresql/data"}}' "$pg")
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
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}' "$migration")
if [ "$state" != "container:$pg|0|0|0|0" ]; then echo 'migration isolation check failed' >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$migration:/tmp"
docker start -a "$migration" >/dev/null 2>&1 || { echo 'isolated Kratos migration failed' >&2; exit 1; }
docker rm -fv "$migration" >/dev/null; migration=''
ory=$(docker create --pull=never --network "container:$pg" --memory=512m --cpus=2 --pids-limit=128 --tmpfs /home/ory:rw,nosuid,nodev,size=8m --tmpfs /var/lib/sqlite:rw,nosuid,nodev,size=8m "$oryimage" serve --sqa-opt-out -c /tmp/kratos.yaml)
case "$ory" in *[!0-9a-f]*|'') ory=''; echo 'invalid Kratos container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}' "$ory")
if [ "$state" != "container:$pg|0|0|0|0|536870912|2000000000|128" ]; then printf 'Kratos isolation check failed: %s\n' "$state" >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$ory:/tmp"
docker start "$ory" >/dev/null
# Only a dedicated 0700 socket directory is shared with the bridge, never the
# Docker socket, configuration, database or credential directory.
mkdir "$work/bridge"
chmod 0700 "$work/bridge"
bridge=$(docker create --pull=never --network "container:$pg" --user "$test_uid:$test_gid" --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 64m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m --mount "type=bind,src=$work/bridge,dst=/bridge" --entrypoint /tmp/helper "$pgimage" bridge)
case "$bridge" in *[!0-9a-f]*|'') bridge=''; echo 'invalid bridge container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{(index .Mounts 0).Source}}|{{(index .Mounts 0).Destination}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}' "$bridge")
if [ "$state" != "container:$pg|1|$work/bridge|/bridge|false|0||private" ] && [ "$state" != "container:$pg|1|$work/bridge|/bridge|false|0||" ]; then printf 'bridge isolation check failed: %s\n' "$state" >&2; exit 1; fi
docker cp "$work/helper" "$bridge:/tmp/helper"
docker start "$bridge" >/dev/null
# The copied helper and password stay within the newly created PG container.
mkdir "$work/pg"
cp "$work/helper" "$work/pg/switchyard-browser-helper"
cp "$work/cert.pem" "$work/pg/switchyard-browser-ca.pem"
cp "$work/password" "$work/pg/switchyard-browser-password"
printf %s "$marker" > "$work/pg/switchyard-browser-marker"
chmod 0755 "$work/pg/switchyard-browser-helper"
chmod 0644 "$work/pg/switchyard-browser-ca.pem"
chmod 0600 "$work/pg/switchyard-browser-password" "$work/pg/switchyard-browser-marker"
tar -C "$work/pg" --owner="$test_uid" --group="$test_gid" --numeric-owner -cf - switchyard-browser-helper switchyard-browser-ca.pem switchyard-browser-password switchyard-browser-marker | docker cp - "$pg:/"
ready=0
for i in $(seq 1 100); do
  if docker exec --user "$test_uid:$test_gid" "$pg" /switchyard-browser-helper health >/dev/null 2>&1 && [ -S "$work/bridge/ory.sock" ]; then ready=1; break; fi
  sleep .1
done
if [ "$ready" -ne 1 ]; then echo 'isolated Kratos or bridge not ready' >&2; exit 1; fi
docker exec --user "$test_uid:$test_gid" -e SWITCHYARD_ORY_MARKER="$marker" "$pg" /switchyard-browser-helper bootstrap > "$work/identity-id"
chmod 0600 "$work/identity-id"
spki=$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A)
chromium=${SWITCHYARD_CHROMIUM:-}
if [ -z "$chromium" ]; then chromium=$(command -v chromium || command -v chromium-browser || command -v google-chrome || :); fi
[ -x "$chromium" ] && [ -r "$root/web/dist/index.html" ] || { echo 'browser or built UI unavailable' >&2; exit 1; }
# The browser, test runner and frontend proxy share a fresh network namespace
# containing only loopback. The only egress is the pinned test UDS bridge.
TEST_BRIDGE_SOCKET="$work/bridge/ory.sock" TEST_CERT="$work/cert.pem" TEST_KEY="$work/key.pem" TEST_ASSETS="$root/web/dist" TEST_PASSWORD_FILE="$work/password" TEST_ID_FILE="$work/identity-id" TEST_CERT_SPKI="$spki" TEST_CHROMIUM="$chromium" TEST_HELPER="$work/helper" TEST_RUNNER="$root/internal/integration/orybrowser/browser.cjs" timeout --signal=TERM --kill-after=5s 90s unshare -Urn sh -c '
  set -eu
  ip link set lo up
  test "$(ip -o link show | wc -l)" -eq 1
  "$TEST_HELPER" proxy &
  proxy=$!
  trap '\''kill "$proxy" 2>/dev/null || :; wait "$proxy" 2>/dev/null || :'\'' EXIT HUP INT TERM
  ready=0
  for i in $(seq 1 50); do
    if curl --noproxy "*" --cacert "$TEST_CERT" --max-time 1 -fsS https://127.0.0.1:4433/login >/dev/null 2>&1; then ready=1; break; fi
    sleep .1
  done
  test "$ready" -eq 1 || { echo "isolated frontend proxy not ready" >&2; exit 1; }
  node "$TEST_RUNNER"
'
