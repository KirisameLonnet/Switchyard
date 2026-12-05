#!/bin/sh
# Disposable, no-external-network integration test. No production config.
set -eu
mode=${1:-local-account}
console_debug=${SWITCHYARD_CONSOLE_DEBUG:-0}
catalog_console=${SWITCHYARD_CATALOG_CONSOLE:-0}
case "$catalog_console:$mode" in 0:*|1:serve-object-library|1:serve-egress-target) ;; *) exit 2 ;; esac
case "$console_debug:$mode" in
  0:*) ;;
  1:serve-inventory-console) : "${SWITCHYARD_CONSOLE_DEBUG_STATE:?set private debug state directory}" ;;
  *) echo 'console debug requires serve-inventory-console' >&2; exit 2 ;;
esac
case "$mode" in
  serve-inventory-console|serve-role-binding|serve-role-binding-native|serve-object-library|serve-egress-target|serve-inventory|serve-inventory-observation|serve-inventory-openwrt|serve-inventory-opnsense|serve-linux-stage-return|serve-mixed-native) serve_mode=1 ;;
  local-account|bootstrap) serve_mode=0 ;;
  serve-retirement-step-up) serve_mode=1 ;;
  serve-large-release|serve-large-node|serve-large-node-crash|serve-large-recovery-activate|serve-opnsense-release|serve-opnsense-node|serve-openwrt-block|serve-openwrt-node|serve-mixed-release|serve-mixed-restore|serve-mixed-schedule|serve-mixed-stages|serve-mixed-stage-schedule|serve-mixed-route-recovery|serve-mixed-takeover|serve-routed-nat|serve-wireguard-release|serve-wireguard-node|serve-wireguard-interval-node|serve-wireguard-choice-node) serve_mode=1 ;;
  serve|serve-restore|serve-password|serve-reset-native|serve-reset-account|serve-local-accounts|serve-grpc|serve-quorum|serve-console|serve-release|serve-routed-release|serve-routed-authority|serve-routed-prepare|serve-routed-apply|serve-routed-upgrade|serve-routed-work|serve-routed-transport|serve-routed-range|serve-routed-choice|serve-routed-source|serve-routed-source-upgrade|serve-routed-import|serve-routed-watch|serve-routed-deps|serve-routed-schedule|serve-routed-late-receipt|serve-routed-drift|serve-routed-conflict|serve-routed-hold|serve-routed-held-upgrade|serve-routed-held-restore-upgrade|serve-node|serve-identity-maintenance|serve-identity-restore|serve-recovery-reserve|serve-recovery-grants-mismatch|serve-recovery-activate|serve-recovery-quorum|serve-recovery-password) serve_mode=1 ;;
  *) exit 2 ;;
esac
mixed_fault=${SWITCHYARD_MIXED_NATIVE_FAULT:-}
final_topology=${SWITCHYARD_FINAL_TOPOLOGY:-0}
final_results=${SWITCHYARD_FINAL_TOPOLOGY_RESULTS:-}
if [ -n "$final_results" ]; then
  test "$final_topology" = 1 && test -d "$final_results"
  final_results=$(CDPATH= cd -- "$final_results" && pwd)
fi
case "$final_topology:$mode:$mixed_fault" in
  0:*) ;;
  1:serve-mixed-native:) export SWITCHYARD_OPENWRT_TEST_APPLY=routed-lease ;;
  *) echo 'final topology uses serve-mixed-native with its normal mixed release' >&2; exit 2 ;;
esac
case "$mode:$mixed_fault" in
  serve-mixed-native:linux-unsigned|serve-mixed-native:opnsense-unsigned|serve-mixed-native:opnsense-confirmed|serve-mixed-native:linux-confirmed|serve-mixed-native:upgrade|serve-mixed-native:recovery-source|serve-mixed-native:recovery-takeover|*:) ;;
  *) echo 'unknown mixed native fault selection' >&2; exit 2 ;;
esac
routed_native=0
large_node=0
case "$mode" in serve-large-node|serve-large-node-crash|serve-large-recovery-activate) large_node=1 ;; esac
case "$mode" in serve-routed-prepare|serve-routed-apply|serve-routed-upgrade|serve-routed-work|serve-routed-transport|serve-routed-range|serve-routed-choice|serve-routed-source|serve-routed-source-upgrade|serve-routed-import|serve-routed-watch|serve-routed-deps|serve-routed-schedule|serve-routed-late-receipt|serve-routed-drift|serve-routed-conflict|serve-routed-hold|serve-routed-held-upgrade|serve-routed-held-restore-upgrade|serve-routed-nat) routed_native=1 ;; esac
routed_schedule=0
case "$mode" in serve-routed-schedule|serve-routed-late-receipt|serve-routed-drift|serve-routed-conflict|serve-routed-hold|serve-routed-held-upgrade|serve-routed-held-restore-upgrade) routed_schedule=1 ;; esac
routed_console=0
if [ "${SWITCHYARD_ROUTED_WORK_BROWSER:-0}" = 1 ]; then
  case "$mode" in serve-routed-work) routed_console=1 ;; serve-routed-conflict) routed_console=2 ;; serve-mixed-release) routed_console=3 ;; esac
  if [ "$final_topology" = 1 ]; then routed_console=4; fi
fi
recovery_mode=0
case "$mode" in
  serve-recovery-reserve|serve-recovery-grants-mismatch|serve-recovery-activate|serve-recovery-quorum|serve-recovery-password|serve-large-recovery-activate) recovery_mode=1 ;;
esac
pgimage='docker.io/library/postgres@sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2'
oryimage='docker.io/oryd/kratos@sha256:2a13bb8d362c7a7ae33bd7c0f5168aee46921f15c916a06346db91c06dc76643'
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d); pg=''; ory=''; migration=''; bridge=''; control_test=''; browser_sync=''; native_work=''; node=''; restore_pg=''; route_peers=''; opnsense=''; openwrt=''; wireguard=''
openwrt_packet_ingress_pid=''; openwrt_packet_egress_pid=''
mixed_sidecars=''; mixed_console=''; final_gns3_container=''; final_gns3_image=''; final_linux_console=''
cleanup() {
  result=$?
  if [ -n "$browser_sync" ]; then kill "$browser_sync" 2>/dev/null || :; fi
  if [ -n "$native_work" ]; then kill "$native_work" 2>/dev/null || :; fi
  if [ -n "$control_test" ]; then kill "$control_test" 2>/dev/null || :; fi
  if [ -n "$mixed_console" ]; then kill "$mixed_console" 2>/dev/null || :; fi
  if [ -n "$final_linux_console" ]; then kill "$final_linux_console" 2>/dev/null || :; fi
  if [ -n "$final_results" ]; then
    for result_file in gns3/server.log gns3/topology.json gns3/linux.serial pf-exchange/opnsense.serial openwrt-exchange/native.serial; do
      if [ -f "$work/$result_file" ]; then install -m 0600 "$work/$result_file" "$final_results/${result_file##*/}" || :; fi
    done
  fi
  if [ -n "$final_gns3_container" ]; then docker rm -fv "$final_gns3_container" >/dev/null 2>&1 || :; fi
  if [ -n "$final_gns3_image" ]; then docker image rm "$final_gns3_image" >/dev/null 2>&1 || :; fi
  if [ "$mode" = serve-mixed-native ] && [ -f "$work/pf-exchange/opnsense.serial" ]; then
    if [ -n "${SWITCHYARD_MIXED_TEST_SERIAL_COPY:-}" ]; then
      install -m 0600 "$work/pf-exchange/opnsense.serial" "$SWITCHYARD_MIXED_TEST_SERIAL_COPY" || :
    fi
    if [ "$result" -ne 0 ]; then tail -40 "$work/pf-exchange/opnsense.serial" >&2; fi
  fi
  for peer in $mixed_sidecars; do docker rm -fv "$peer" >/dev/null 2>&1 || :; done
  if [ -n "$opnsense" ]; then docker rm -fv "$opnsense" >/dev/null 2>&1 || :; fi
  if [ -n "$openwrt_packet_ingress_pid" ]; then kill "$openwrt_packet_ingress_pid" 2>/dev/null || :; fi
  if [ -n "$openwrt_packet_egress_pid" ]; then kill "$openwrt_packet_egress_pid" 2>/dev/null || :; fi
  if [ -n "$openwrt" ]; then docker rm -fv "$openwrt" >/dev/null 2>&1 || :; fi
  if [ -n "$wireguard" ]; then docker rm -fv "$wireguard" >/dev/null 2>&1 || :; fi
  if [ -n "$bridge" ]; then docker rm -fv "$bridge" >/dev/null 2>&1 || :; fi
  for peer in $route_peers; do docker rm -fv "$peer" >/dev/null 2>&1 || :; done
  if [ -n "$node" ]; then docker rm -fv "$node" >/dev/null 2>&1 || :; fi
  if [ -n "${first_node:-}" ] && [ "$first_node" != "$node" ]; then docker rm -fv "$first_node" >/dev/null 2>&1 || :; fi
  if [ -n "$restore_pg" ]; then docker rm -fv "$restore_pg" >/dev/null 2>&1 || :; fi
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
admin_host=127.0.0.1
admin_socket=''
browser_base='https://127.0.0.1:4433'
if [ "$mode" != local-account ]; then
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/switchyard" ./cmd/switchyard
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/bootstrap-test" ./cmd/switchyard
  mkdir -m 0700 "$work/kratos-bootstrap"
  admin_host='unix:/tmp/kratos-bootstrap/admin.sock'
  admin_socket='    socket:
      mode: 384'
else
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/test" ./internal/auth/oryauth
fi
if [ "$serve_mode" = 1 ]; then
  browser_base='https://127.0.0.1:8443'
  if [ "$console_debug" = 1 ]; then browser_base="https://${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-${SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP:-127.0.0.1}}:${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8443}"; fi
  : "${SWITCHYARD_ETCD_TEST_BINARY:?set SWITCHYARD_ETCD_TEST_BINARY to the verified etcd v3.6.17 binary}"
  GOPROXY=off GOSUMDB=off "${GO:-go}" run -tags switchyard_isolated_test ./internal/integration/orykratos/copytestbinary "$SWITCHYARD_ETCD_TEST_BINARY" "$work/etcd"
  chmod 0755 "$work/etcd"
fi
if [ "$mode" = serve-restore ] || [ "$mode" = serve-mixed-restore ] || [ "$mode" = serve-mixed-takeover ] || [ "$mixed_fault" = recovery-takeover ] || [ "$recovery_mode" = 1 ]; then
  : "${SWITCHYARD_ETCD_TEST_ARCHIVE:?set SWITCHYARD_ETCD_TEST_ARCHIVE to the official etcd v3.6.17 linux/amd64 tarball}"
  archive_digest=$(sha256sum < "$SWITCHYARD_ETCD_TEST_ARCHIVE" | cut -d ' ' -f 1)
  if [ "$archive_digest" != '5c6365e03d0c81f605458f3f9a115f6daaebca08d1fb42d3ab0f1a38fd30909c' ]; then
    echo 'etcd test archive digest mismatch' >&2
    exit 1
  fi
  tar -xOzf "$SWITCHYARD_ETCD_TEST_ARCHIVE" etcd-v3.6.17-linux-amd64/etcdutl > "$work/etcdutl"
  chmod 0755 "$work/etcdutl"
fi
fixture_alt_names='subjectAltName=IP:127.0.0.1'
fixture_origin_ip=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-${SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP:-127.0.0.1}}
if [ "$console_debug" = 1 ] && [ "$fixture_origin_ip" != 127.0.0.1 ]; then
  fixture_alt_names="$fixture_alt_names,IP:$fixture_origin_ip"
fi
if [ "$routed_schedule" = 1 ]; then fixture_alt_names="$fixture_alt_names,IP:198.18.254.1"; fi
fixture_cert_days=1
if [ "$console_debug" = 1 ]; then fixture_cert_days=31; fi
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -days "$fixture_cert_days" -subj '/CN=127.0.0.1' -addext "$fixture_alt_names" >/dev/null 2>&1
printf %s "$TEST_PASSWORD" > "$work/password"
settings_lifespan=1h
if [ "$mode" = serve-recovery-password ]; then settings_lifespan=4s; fi
cat > "$work/identity.json" <<'SCHEMA'
{"$id":"https://switchyard.invalid/identity.schema.json","$schema":"http://json-schema.org/draft-07/schema#","title":"Local test identity","type":"object","properties":{"traits":{"type":"object","properties":{"username":{"type":"string","minLength":3,"ory.sh/kratos":{"credentials":{"password":{"identifier":true}}}}},"required":["username"],"additionalProperties":false}}}
SCHEMA
cat > "$work/kratos.yaml" <<EOF_CONFIG
version: v0.13.0
dsn: postgres://localtest@127.0.0.1:5432/localtest?sslmode=disable
serve:
  public:
    host: 127.0.0.1
    base_url: $browser_base/
    tls:
      cert:
        path: /tmp/cert.pem
      key:
        path: /tmp/key.pem
  admin:
    host: $admin_host
    base_url: http://127.0.0.1:4434/
$admin_socket
selfservice:
  default_browser_return_url: $browser_base/done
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
      ui_url: $browser_base/login
      lifespan: 10m
    registration:
      enabled: false
      ui_url: $browser_base/registration
    recovery:
      enabled: false
      ui_url: $browser_base/recovery
    verification:
      enabled: false
      ui_url: $browser_base/verification
    error:
      ui_url: $browser_base/error
    settings:
      ui_url: $browser_base/settings
      lifespan: $settings_lifespan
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
set --
if [ "$routed_native" = 1 ] || [ "$mode" = serve-linux-stage-return ] || [ "$mode" = serve-mixed-native ] || [ "$mode" = serve-role-binding-native ]; then
  set -- --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0
fi
pg_volume=''
if [ "$console_debug" = 1 ] && [ "${SWITCHYARD_PERSONAL_EMPTY_START:-0}" != 1 ]; then
  # Keep the debug account database through a host reboot. Regular tests still
  # use disposable memory-backed storage.
  pg_volume="switchyard-console-$marker"
  set -- "$@" --mount "type=volume,source=$pg_volume,target=/var/lib/postgresql/data"
else
  set -- "$@" --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=128m
fi
pg=$(docker run -d --pull=never --network none "$@" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=localtest -e POSTGRES_DB=localtest "$pgimage" -c listen_addresses=127.0.0.1)
case "$pg" in *[!0-9a-f]*|'') pg=''; echo 'invalid PostgreSQL container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}|{{if index .HostConfig "Tmpfs"}}{{index (index .HostConfig "Tmpfs") "/var/lib/postgresql/data"}}{{end}}' "$pg")
if [ -n "${pg_volume:-}" ]; then
  mount=$(docker inspect --format '{{range .Mounts}}{{.Type}}|{{.Name}}|{{.Destination}}{{end}}' "$pg")
  if [ "$state" != 'none|1|0|1|0|' ] || [ "$mount" != "volume|$pg_volume|/var/lib/postgresql/data" ]; then
    echo 'Debug PostgreSQL isolation check failed' >&2; exit 1
  fi
elif [ "$state" != 'none|0|0|0|0|rw,nosuid,nodev,size=128m' ]; then
  echo 'PostgreSQL isolation check failed' >&2; exit 1
fi
ready=0
for i in $(seq 1 100); do
  if [ "$(docker exec "$pg" cat /proc/1/comm 2>/dev/null || :)" = postgres ] && docker exec "$pg" pg_isready -h 127.0.0.1 -U localtest -d localtest >/dev/null 2>&1; then ready=1; break; fi
  sleep .1
done
if [ "$ready" -ne 1 ]; then
  echo 'isolated PostgreSQL not ready' >&2
  docker logs --tail 30 "$pg" >&2 || :
  exit 1
fi
# Migrations only touch the dedicated disposable database in this namespace.
migration=$(docker create --pull=never --network "container:$pg" --tmpfs /home/ory:rw,nosuid,nodev,size=8m --tmpfs /var/lib/sqlite:rw,nosuid,nodev,size=8m "$oryimage" migrate sql -e --yes -c /tmp/kratos.yaml)
case "$migration" in *[!0-9a-f]*|'') migration=''; echo 'invalid migration container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}' "$migration")
if [ "$state" != "container:$pg|0|0|0|0" ]; then echo 'migration isolation check failed' >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$migration:/tmp"
docker start -a "$migration" >/dev/null 2>&1 || { echo 'isolated Kratos migration failed' >&2; exit 1; }
docker rm -fv "$migration" >/dev/null; migration=''
ory_memory=536870912
ory_cpus=2
ory_nano_cpus=2000000000
ory_pids=128
if [ "$mode" = serve-recovery-quorum ] || [ "$mode" = serve-routed-authority ] || [ "$mode" = serve-large-release ] || [ "$mode" = serve-mixed-release ] || [ "$mode" = serve-mixed-restore ] || [ "$mode" = serve-mixed-stages ] || [ "$mode" = serve-mixed-stage-schedule ] || [ "$mode" = serve-mixed-route-recovery ] || [ "$mode" = serve-mixed-takeover ] || [ "$mode" = serve-linux-stage-return ] ||
   [ "$mode" = serve-opnsense-node ] || [ "$mode" = serve-mixed-native ] || [ "$mode" = serve-role-binding-native ] || [ "$large_node" = 1 ] || [ "$routed_native" = 1 ]; then
  ory_memory=939524096
  ory_cpus=4
  ory_nano_cpus=4000000000
  ory_pids=256
fi
ory_shm=''
if [ "${SWITCHYARD_MESH_CONSOLE:-0}" = 1 ]; then ory_shm=--shm-size=256m; fi
if [ "$mode" = serve-inventory-console ] && [ "${SWITCHYARD_PERSONAL_EMPTY_START:-0}" = 1 ]; then
  ory_memory=2147483648
  ory_cpus=6
  ory_nano_cpus=6000000000
  ory_pids=256
  ory_shm=--shm-size=1536m
fi
ory=$(docker create --pull=never --network "container:$pg" -e SWITCHYARD_SPLIT_SERVE="${SWITCHYARD_SPLIT_SERVE:-0}" --memory="$ory_memory" --cpus="$ory_cpus" --pids-limit="$ory_pids" ${ory_shm:+"$ory_shm"} --tmpfs /home/ory:rw,nosuid,nodev,size=8m --tmpfs /var/lib/sqlite:rw,nosuid,nodev,size=8m "$oryimage" serve --sqa-opt-out -c /tmp/kratos.yaml)
case "$ory" in *[!0-9a-f]*|'') ory=''; echo 'invalid Kratos container id' >&2; exit 1;; esac
state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{if .Mounts}}{{len .Mounts}}{{else}}0{{end}}|{{if index .HostConfig "Binds"}}{{len (index .HostConfig "Binds")}}{{else}}0{{end}}|{{if index .HostConfig "Mounts"}}{{len (index .HostConfig "Mounts")}}{{else}}0{{end}}|{{if index .HostConfig "PortBindings"}}{{len (index .HostConfig "PortBindings")}}{{else}}0{{end}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}' "$ory")
if [ "$state" != "container:$pg|0|0|0|0|$ory_memory|$ory_nano_cpus|$ory_pids" ]; then printf 'Kratos isolation check failed: %s\n' "$state" >&2; exit 1; fi
tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos.yaml identity.json cert.pem key.pem | docker cp - "$ory:/tmp"
if [ "$mode" != local-account ]; then
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/001_bootstrap.sql
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - kratos-bootstrap password switchyard bootstrap-test | docker cp - "$ory:/tmp"
fi
if [ "$serve_mode" = 1 ]; then
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/002_login_rate_limit.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/003_authorization.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/004_local_sessions.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/005_password_changes.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/006_password_resets.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/007_retired_password_operations.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/008_audit_projection.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/009_local_account_access.sql
  docker exec -i --user postgres "$pg" psql -U localtest -d localtest -v ON_ERROR_STOP=1 -q < internal/adapters/postgres/migrations/010_session_cookie_proofs.sql
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - etcd | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-large-release ] || [ "$large_node" = 1 ]; then
  : "${SWITCHYARD_S3_TEST_BINARY:?set the verified SeaweedFS 4.55 linux/amd64 binary}"
  cp -- "$SWITCHYARD_S3_TEST_BINARY" "$work/seaweed"
  printf '%s  %s\n' b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36 "$work/seaweed" | sha256sum -c -
  chmod 0700 "$work/seaweed"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - seaweed | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-opnsense-release ]; then
  : "${SWITCHYARD_PF_TEST_EVIDENCE:?set the isolated signed guest's scoped-compile observation}"
  test -f "$SWITCHYARD_PF_TEST_EVIDENCE"
  cp -- "$SWITCHYARD_PF_TEST_EVIDENCE" "$work/pf-release-observation.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - pf-release-observation.json | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-inventory-observation ] || [ "$mode" = serve-inventory-openwrt ] || [ "$mode" = serve-inventory-opnsense ] || [ "$mode" = serve-mixed-release ] || [ "$mode" = serve-mixed-restore ] || [ "$mode" = serve-mixed-schedule ] || [ "$mode" = serve-mixed-stages ] || [ "$mode" = serve-mixed-stage-schedule ] || [ "$mode" = serve-mixed-route-recovery ] || [ "$mode" = serve-mixed-takeover ] || [ "$mode" = serve-linux-stage-return ] ||
   { [ "$mode" = serve-opnsense-node ] && [ "${SWITCHYARD_PF_TEST_APPLY:-0}" = stage-return ]; }; then
  if [ "$mode" = serve-mixed-stages ] || [ "$mode" = serve-mixed-stage-schedule ] || [ "$mode" = serve-mixed-route-recovery ] || [ "$mode" = serve-mixed-takeover ]; then
    SWITCHYARD_MIXED_V2_TEST_INPUTS="$work/mixed-inputs.json" GOPROXY=off GOSUMDB=off \
      "${GO:-go}" test -count=1 -run '^TestMixedV2SeparatesActivationFromReturnPreparation$' ./internal/compiler
  else
    SWITCHYARD_MIXED_TEST_INPUTS="$work/mixed-inputs.json" GOPROXY=off GOSUMDB=off \
      "${GO:-go}" test -count=1 -run '^TestMixedRoutesAcrossProcesses$' ./internal/compiler
  fi
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - mixed-inputs.json | docker cp - "$ory:/tmp"
  if [ "$mode" = serve-mixed-restore ]; then
    SWITCHYARD_MIXED_V2_TEST_INPUTS="$work/mixed-inputs-v2.json" GOPROXY=off GOSUMDB=off \
      "${GO:-go}" test -count=1 -run '^TestMixedV2SeparatesActivationFromReturnPreparation$' ./internal/compiler
    tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - mixed-inputs-v2.json | docker cp - "$ory:/tmp"
  fi
fi
if [ "$mode" = serve-wireguard-release ]; then
  : "${SWITCHYARD_WG_TEST_INPUTS:?set the frozen inputs exported from the signed WireGuard guest}"
  test -f "$SWITCHYARD_WG_TEST_INPUTS"
  jq -e 'type == "object" and keys == ["capabilities","intent","inventory","rule-sources"]
    and all(.[]; type == "string" and length > 0)' "$SWITCHYARD_WG_TEST_INPUTS" >/dev/null
  for input in intent inventory capabilities sources; do
    key=$input
    if [ "$input" = sources ]; then key=rule-sources; fi
    jq -er --arg key "$key" '.[$key]' "$SWITCHYARD_WG_TEST_INPUTS" | base64 -d > "$work/route-$input.json"
    jq -e 'type == "object"' "$work/route-$input.json" >/dev/null
  done
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - \
    route-inventory.json route-capabilities.json route-sources.json route-intent.json | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-opnsense-node ]; then
  . "$root/internal/integration/orykratos/opnsense_node_fixture.sh"
  prepare_formal_opnsense_node
fi
if [ "$mode" = serve-openwrt-node ]; then
  . "$root/internal/integration/orykratos/openwrt_node_fixture.sh"
  prepare_formal_openwrt_node
fi
if [ "$mode" = serve-wireguard-node ] || [ "$mode" = serve-wireguard-interval-node ] || [ "$mode" = serve-wireguard-choice-node ]; then
  . "$root/internal/integration/orykratos/wireguard_node_fixture.sh"
  prepare_formal_wireguard_node
fi
if [ "$mode" = serve-restore ] || [ "$mode" = serve-mixed-restore ] || [ "$mode" = serve-mixed-takeover ] || [ "$mixed_fault" = recovery-takeover ] || [ "$recovery_mode" = 1 ]; then
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - etcdutl | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-console ] || [ "$mode" = serve-inventory-console ] || [ "$catalog_console" = 1 ] || [ "$routed_console" != 0 ]; then
  [ "$(id -u)" -ne 0 ] && [ -r "$root/web/dist/index.html" ] || {
    echo 'requires a non-root host user and a built console' >&2
    exit 1
  }
  [ "$console_debug" = 1 ] || [ -x "${SWITCHYARD_CHROMIUM:-}" ] || {
    echo 'the browser test requires SWITCHYARD_CHROMIUM' >&2
    exit 1
  }
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/browser-helper" ./internal/integration/orybrowser
  tar -C "$root/web" --transform='s,^dist,web-dist,' --owner=10000 --group=10000 --numeric-owner -cf - dist | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-egress-target ]; then
  tar -C "$root/internal/compiler/testdata" --owner=10000 --group=10000 --numeric-owner -cf - egress-target-inputs.json | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-role-binding-native ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/routed_node_fixture.sh"
  . "$root/internal/integration/orykratos/binding_native_fixture.sh"
  prepare_binding_native
fi
if [ "$mode" = serve-inventory-observation ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/inventory_native_fixture.sh"
  prepare_inventory_native
fi
if [ "$mode" = serve-inventory-openwrt ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/inventory_openwrt_fixture.sh"
  prepare_inventory_openwrt
fi
if [ "$mode" = serve-inventory-opnsense ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/inventory_opnsense_fixture.sh"
  prepare_inventory_opnsense
fi
if [ "$mode" = serve-linux-stage-return ]; then
  . "$root/internal/integration/linux/host_route_fixture.sh"
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/routed_node_fixture.sh"
  . "$root/internal/integration/orykratos/linux_stage_return_fixture.sh"
  prepare_linux_stage_return
  if [ "${SWITCHYARD_LINUX_STAGE:-}" = protect ]; then
    . "$root/internal/integration/orykratos/linux_stage_protect_fixture.sh"
    prepare_linux_stage_protect
  fi
  case "${SWITCHYARD_LINUX_STAGE:-}" in
    follow|follow-activate)
      . "$root/internal/integration/orykratos/linux_stage_follow_fixture.sh" ;;
    activate|activate-compensate|activate-guard|activate-expiry|activate-upgrade)
      . "$root/internal/integration/orykratos/linux_stage_activation_fixture.sh"
      prepare_linux_stage_activation ;;
  esac
fi
if [ "$mode" = serve-mixed-native ]; then
  . "$root/internal/integration/linux/host_route_fixture.sh"
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/routed_node_fixture.sh"
  . "$root/internal/integration/orykratos/linux_stage_activation_fixture.sh"
  . "$root/internal/integration/orykratos/opnsense_node_fixture.sh"
  . "$root/internal/integration/orykratos/mixed_native_fixture.sh"
  . "$root/internal/integration/orykratos/mixed_guard_fault_fixture.sh"
  . "$root/internal/integration/orykratos/mixed_reverse_fixture.sh"
  if [ "$final_topology" = 1 ]; then
    . "$root/internal/integration/orykratos/openwrt_node_fixture.sh"
    . "$root/internal/integration/orykratos/final_gns3_fixture.sh"
    prepare_final_topology
  else
    prepare_formal_mixed_nodes
  fi
fi
if [ "$mode" = serve-routed-release ] || [ "$mode" = serve-routed-authority ] || [ "$routed_native" = 1 ]; then
  . "$root/internal/integration/linux/host_route_fixture.sh"
  if [ "$routed_native" = 1 ]; then
    . "$root/internal/integration/orykratos/published_node_fixture.sh"
    . "$root/internal/integration/orykratos/routed_node_fixture.sh"
    prepare_routed_node
    if [ "$mode" = serve-routed-work ] || [ "$mode" = serve-routed-deps ] || [ "$routed_schedule" = 1 ]; then
      . "$root/internal/integration/orykratos/routed_work_fixture.sh"
      prepare_routed_work
    fi
    if [ "$mode" = serve-routed-deps ] || [ "$routed_schedule" = 1 ]; then
      . "$root/internal/integration/orykratos/routed_dependencies_fixture.sh"
      prepare_routed_dependencies
    fi
    if [ "$mode" = serve-routed-watch ] || [ "$routed_schedule" = 1 ]; then
      . "$root/internal/integration/orykratos/routed_watch_fixture.sh"
    fi
    if [ "$routed_schedule" = 1 ]; then
      . "$root/internal/integration/orykratos/routed_schedule_fixture.sh"
      if [ "$mode" = serve-routed-drift ]; then . "$root/internal/integration/orykratos/routed_drift_fixture.sh"; fi
      if [ "$mode" = serve-routed-conflict ]; then . "$root/internal/integration/orykratos/routed_conflict_fixture.sh"; fi
      if [ "$mode" = serve-routed-hold ] || [ "$mode" = serve-routed-held-upgrade ] || [ "$mode" = serve-routed-held-restore-upgrade ]; then . "$root/internal/integration/orykratos/routed_hold_fixture.sh"; fi
    fi
    if [ "$mode" = serve-routed-transport ] || [ "$mode" = serve-routed-range ] || [ "$mode" = serve-routed-source ] || [ "$mode" = serve-routed-source-upgrade ] || [ "$mode" = serve-routed-choice ] || [ "$mode" = serve-routed-nat ]; then
      . "$root/internal/integration/orykratos/routed_transport_fixture.sh"
      CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/routedprobe" ./internal/integration/linux/routedprobe
      case "$mode" in
        serve-routed-transport) prepare_routed_transport ;;
        serve-routed-nat)
          . "$root/internal/integration/orykratos/routed_existing_nat_fixture.sh"
          prepare_routed_existing_nat ;;
        serve-routed-range)
          . "$root/internal/integration/orykratos/routed_range_fixture.sh"
          prepare_routed_range ;;
        serve-routed-choice)
          . "$root/internal/integration/orykratos/routed_range_fixture.sh"
          . "$root/internal/integration/orykratos/routed_choice_fixture.sh"
          prepare_routed_choice ;;
        serve-routed-source|serve-routed-source-upgrade)
          . "$root/internal/integration/orykratos/routed_range_fixture.sh"
          . "$root/internal/integration/orykratos/routed_source_fixture.sh"
          prepare_routed_source_range ;;
      esac
    fi
    if [ "$mode" = serve-routed-source-upgrade ]; then
      . "$root/internal/integration/orykratos/routed_interval_upgrade_fixture.sh"
    fi
  else
    write_host_route_compile_inputs "$(printf 'release-test classifier' | sha256sum | cut -d ' ' -f 1)" \
      "$(printf 'release-test forward guard' | sha256sum | cut -d ' ' -f 1)" v1.1.7
  fi
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - \
    route-inventory.json route-capabilities.json route-sources.json route-intent.json | docker cp - "$ory:/tmp"
fi
if [ "$mode" = serve-node ] || [ "$large_node" = 1 ] || [ "$recovery_mode" = 1 ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  prepare_published_node
fi
if [ "$mode" = serve-identity-restore ] || [ "$mode" = serve-mixed-takeover ] || [ "$mixed_fault" = recovery-takeover ] || [ "$recovery_mode" = 1 ]; then
  . "$root/internal/integration/orykratos/identity_restore_fixture.sh"
  prepare_identity_restore
fi
docker start "$ory" >/dev/null
start_control_bridge() {
  mkdir -m 0700 "$work/bridge"
  bridge_user="$(id -u):$(id -g)"
  bridge_group=0
  case "$(docker info --format '{{json .SecurityOptions}}')" in
    *'"name=rootless"'*)
      # GID 0 maps to the host user's primary GID. The containing work directory is mode 0700.
      bridge_user="$(id -u):0"
      bridge_group=1
      chmod 0770 "$work/bridge"
      ;;
  esac
  bridge_command=bridge-control
  if [ "$routed_native" = 1 ] && [ "$routed_console" != 0 ]; then
    for family in -4 -6; do
      case "$family" in -4) fallback_gateway=198.51.100.10 ;; -6) fallback_gateway=2001:db8:3::2 ;; esac
      docker exec "$first_node" "$native_ip" -j "$family" route show table main default | jq -e --arg gateway "$fallback_gateway" \
        'length == 1 and .[0].gateway == $gateway and .[0].dev == "fallback"' >/dev/null || {
          echo 'routed browser main-table default must end in the isolated fallback peer' >&2; exit 1;
        }
    done
    bridge_command=bridge-routed-control
  fi
  bridge=$(docker create --pull=never --network "container:$pg" --user "$bridge_user" -e TEST_BRIDGE_GROUP="$bridge_group" --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 32 --memory 64m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m \
    --mount "type=bind,src=$work/bridge,dst=/bridge" --entrypoint /tmp/helper "$pgimage" "$bridge_command")
  case "$bridge" in *[!0-9a-f]*|'') bridge=''; echo 'invalid control bridge container' >&2; exit 1;; esac
  state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{len .Mounts}}|{{(index .Mounts 0).Source}}|{{(index .Mounts 0).Destination}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$bridge")
  [ "$state" = "container:$pg|1|$work/bridge|/bridge|false|0" ] || { echo 'control bridge isolation failed' >&2; exit 1; }
  tar -C "$work" --owner="${bridge_user%%:*}" --group="${bridge_user#*:}" --numeric-owner \
    --transform='s,^browser-helper$,helper,' -cf - browser-helper | docker cp - "$bridge:/tmp"
  docker start "$bridge" >/dev/null
}

run_control_browser() {
  browser_timeout=65s
  if [ "${SWITCHYARD_BINDING_CONSOLE:-0}" = 1 ] || [ "${SWITCHYARD_POLICY_HISTORY_BROWSER:-0}" = 1 ]; then browser_timeout=120s; fi
  ready=0
  for attempt in $(seq 1 400); do
    if [ -S "$work/bridge/control.sock" ] && docker exec --user 10000 "$ory" test -f /tmp/console-ready; then ready=1; break; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  if [ "$ready" != 1 ]; then
    docker inspect --format 'browser bridge status={{.State.Status}} exit={{.State.ExitCode}}' "$bridge" >&2
    docker logs "$bridge" >&2
    echo 'the actual control plane was not ready for the browser' >&2
    exit 1
  fi
  spki=$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A)
  TEST_BRIDGE_SOCKET="$work/bridge/control.sock" TEST_CERT="$work/cert.pem" TEST_CERT_SPKI="$spki" \
    TEST_CHROMIUM="$SWITCHYARD_CHROMIUM" TEST_PASSWORD_FILE="$work/password" TEST_HELPER="$work/browser-helper" \
    TEST_BINDING_CONSOLE="${SWITCHYARD_BINDING_CONSOLE:-0}" TEST_POLICY_HISTORY="${SWITCHYARD_POLICY_HISTORY_BROWSER:-0}" TEST_INVENTORY_CONSOLE="$mode" TEST_ROUTED_CONSOLE="$routed_console" TEST_STAGE_DIRECTORY="$work/bridge" TEST_BRIDGE_GROUP="$bridge_group" \
    TEST_RUNNER="$root/internal/integration/orybrowser/control.cjs" timeout --signal=TERM --kill-after=5s "$browser_timeout" unshare -Urn sh -c '
      set -eu
      ip link set lo up
      test "$(ip -o link show | wc -l)" -eq 1
      "$TEST_HELPER" relay-control &
      relay=$!
      trap '\''kill "$relay" 2>/dev/null || :; wait "$relay" 2>/dev/null || :'\'' EXIT HUP INT TERM
      reachable=0
      for attempt in $(seq 1 50); do
        if curl --noproxy "*" --cacert "$TEST_CERT" --max-time 1 -fsS https://127.0.0.1:8443/login >/dev/null 2>&1; then reachable=1; break; fi
        sleep .1
      done
      [ "$reachable" = 1 ]
      NODE_EXTRA_CA_CERTS="$TEST_CERT" node "$TEST_RUNNER"
    '
}

sync_console_history_revocation() {
  for attempt in $(seq 1 600); do
    if [ -f "$work/bridge/request-history-revoke" ]; then break; fi
    if ! kill -0 "$control_test" 2>/dev/null; then return 1; fi
    sleep .1
  done
  [ -f "$work/bridge/request-history-revoke" ] || return 1
  docker exec --user 10000 "$ory" sh -c 'printf "requested\n" > /tmp/console-revoke-history'
  for attempt in $(seq 1 140); do
    if docker exec --user 10000 "$ory" test -f /tmp/console-history-revoked; then
      touch "$work/bridge/history-revoked"
      return 0
    fi
    if ! kill -0 "$control_test" 2>/dev/null; then return 1; fi
    sleep .1
  done
  return 1
}

if [ "$mode" = serve-opnsense-node ]; then
  pf_test_timeout=200s
  if [ "${SWITCHYARD_PF_TEST_APPLY:-0}" = observe-reboot ]; then pf_test_timeout=240s; fi
  case "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" in power-cut|power-cut-conflict) pf_test_timeout=290s ;; esac
  case "${SWITCHYARD_PF_TEST_APPLY:-0}" in
    observe-follow-expiry|observe-follow-conflict) pf_test_timeout=270s ;;
  esac
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_PF_TEST_GUARDED="${SWITCHYARD_PF_TEST_GUARDED:-0}" \
    -e SWITCHYARD_PF_TEST_STAGE_FOLLOW="${SWITCHYARD_PF_TEST_STAGE_FOLLOW:-0}" \
    -e SWITCHYARD_PF_TEST_STAGE_ACTIVATE="${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" \
    -e SWITCHYARD_PF_TEST_ROUTE_GUARD="${SWITCHYARD_PF_TEST_ROUTE_GUARD:-0}" \
    -e SWITCHYARD_PF_TEST_APPLY="${SWITCHYARD_PF_TEST_APPLY:-0}" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout "$pf_test_timeout" &
  control_test=$!
  exercise_formal_opnsense_node
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-openwrt-node ]; then
  openwrt_test_timeout=195s
  if [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" = successor ]; then openwrt_test_timeout=255s; fi
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_OPENWRT_TEST_APPLY="${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" \
    -e SWITCHYARD_OPENWRT_ROUTED_REBOOT="${SWITCHYARD_OPENWRT_ROUTED_REBOOT:-0}" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout "$openwrt_test_timeout" &
  control_test=$!
  exercise_formal_openwrt_node
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-wireguard-node ] || [ "$mode" = serve-wireguard-interval-node ] || [ "$mode" = serve-wireguard-choice-node ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 200s &
  control_test=$!
  exercise_formal_wireguard_node
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-mixed-native ]; then
  mixed_test_timeout=190s
  if [ "$mixed_fault" = upgrade ]; then mixed_test_timeout=270s; fi
  if [ "$mixed_fault" = recovery-takeover ]; then mixed_test_timeout=320s; fi
  if [ "$final_topology" = 1 ]; then mixed_test_timeout=300s; fi
  if [ "$routed_console" = 4 ]; then start_control_bridge; fi
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_MIXED_NATIVE_FAULT="$mixed_fault" -e SWITCHYARD_FINAL_TOPOLOGY="$final_topology" \
    -e SWITCHYARD_ROUTED_WORK_BROWSER="$routed_console" \
    -e SWITCHYARD_OPENWRT_TEST_APPLY="${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout "$mixed_test_timeout" &
  control_test=$!
  if [ "$final_topology" = 1 ]; then exercise_final_topology; else exercise_formal_mixed_nodes; fi
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-inventory-opnsense ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 160s &
  control_test=$!
  exercise_inventory_opnsense
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-inventory-openwrt ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 160s &
  control_test=$!
  exercise_inventory_openwrt
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-role-binding-native ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 160s &
  control_test=$!
  exercise_binding_native
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-inventory-observation ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  exercise_inventory_native
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-linux-stage-return ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_LINUX_STAGE="${SWITCHYARD_LINUX_STAGE:-}" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 170s &
  control_test=$!
  case "${SWITCHYARD_LINUX_STAGE:-}" in
    protect) exercise_linux_stage_protect ;;
    follow|follow-activate) exercise_linux_stage_follow ;;
    activate|activate-compensate|activate-guard|activate-expiry|activate-upgrade) exercise_linux_stage_activation ;;
    *) exercise_linux_stage_return ;;
  esac
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-inventory-console ]; then
  start_control_bridge
  if [ "${SWITCHYARD_MESH_CONSOLE:-0}" = 1 ]; then
    . "$root/internal/integration/orykratos/mesh_console_fixture.sh"
    run_mesh_console
    exit 0
  fi
  if [ "$console_debug" = 1 ]; then
    . "$root/internal/integration/orykratos/console_debug.sh"
    run_console_debug
    exit 0
  fi
  inventory_timeout=100s
  if [ "${SWITCHYARD_BINDING_CONSOLE:-0}" = 1 ]; then inventory_timeout=160s; fi
  docker exec --user 10000 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_BINDING_CONSOLE="${SWITCHYARD_BINDING_CONSOLE:-0}" -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout "$inventory_timeout" &
  control_test=$!
  (
    for attempt in $(seq 1 850); do
      if [ -f "$work/bridge/request-inventory-revoke" ] && [ ! -f "$work/bridge/inventory-revoked" ]; then
        docker exec --user 10000 "$ory" touch /tmp/inventory-console-request-revoke
        until docker exec --user 10000 "$ory" test -f /tmp/inventory-console-revoked; do
          kill -0 "$control_test" 2>/dev/null || exit 1
          sleep .1
        done
        touch "$work/bridge/inventory-revoked"
      fi
      if [ -f "$work/bridge/request-inventory-confirm-revoke" ]; then
        docker exec --user 10000 "$ory" touch /tmp/inventory-console-request-confirm-revoke
        until docker exec --user 10000 "$ory" test -f /tmp/inventory-console-confirm-revoked; do
          kill -0 "$control_test" 2>/dev/null || exit 1
          sleep .1
        done
        touch "$work/bridge/inventory-confirm-revoked"
        exit 0
      fi
      kill -0 "$control_test" 2>/dev/null || exit 1
      sleep .1
    done
    exit 1
  ) &
  browser_sync=$!
  for attempt in $(seq 1 100); do
    if docker exec --user 10000 "$ory" test -f /tmp/console-ready; then break; fi
    kill -0 "$control_test" 2>/dev/null || exit 1
    sleep .1
  done
  docker cp "$ory:/tmp/inventory-console-data.json" "$work/bridge/inventory-console-data.json"
  run_control_browser
  wait "$browser_sync"
  browser_sync=''
  docker exec --user 10000 "$ory" sh -c 'printf "verified\n" > /tmp/console-done'
  wait "$control_test"
  control_test=''
elif [ "$catalog_console" = 1 ]; then
  start_control_bridge
  docker exec --user 10000 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_CATALOG_CONSOLE=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 120s &
  control_test=$!
  run_control_browser
  docker exec --user 10000 "$ory" sh -c 'printf "verified\n" > /tmp/console-done'
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-console ]; then
  start_control_bridge
  docker exec --user 10000 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_POLICY_HISTORY_BROWSER="${SWITCHYARD_POLICY_HISTORY_BROWSER:-0}" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  if [ "${SWITCHYARD_POLICY_HISTORY_BROWSER:-0}" != 1 ]; then
    sync_console_history_revocation &
    browser_sync=$!
  fi
  run_control_browser
  if [ -n "$browser_sync" ]; then
    wait "$browser_sync"
    browser_sync=''
  fi
  docker exec --user 10000 "$ory" sh -c 'printf "verified\n" > /tmp/console-done'
  wait "$control_test"
  control_test=''
elif [ "$routed_console" = 3 ]; then
  . "$root/internal/integration/orykratos/published_node_fixture.sh"
  . "$root/internal/integration/orykratos/routed_work_fixture.sh"
  start_control_bridge
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_ROUTED_WORK_BROWSER="$routed_console" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  sync_routed_console mixed-confirmed mixed-conflicted mixed-recovered mixed-unknown &
  browser_sync=$!
  run_control_browser
  wait "$browser_sync"
  browser_sync=''
  wait "$control_test"
  control_test=''
elif [ "$routed_native" = 1 ]; then
  if [ "$routed_console" != 0 ]; then start_control_bridge; fi
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_ROUTED_WORK_BROWSER="$routed_console" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  case "$mode" in
    serve-routed-apply) exercise_routed_apply ;;
    serve-routed-upgrade) exercise_routed_upgrade ;;
    serve-routed-work)
      if [ "$routed_console" = 1 ]; then
        exercise_routed_work &
        native_work=$!
        sync_routed_console awaiting partial confirmed superseded unknown &
        browser_sync=$!
        run_control_browser
        wait "$browser_sync"
        browser_sync=''
        wait "$native_work"
        native_work=''
      else
        exercise_routed_work
      fi ;;
    serve-routed-transport) exercise_routed_transport ;;
    serve-routed-nat) exercise_routed_existing_nat ;;
    serve-routed-range) exercise_routed_range ;;
    serve-routed-choice) exercise_routed_choice ;;
    serve-routed-source) exercise_routed_source_range ;;
    serve-routed-source-upgrade) exercise_routed_interval_upgrade ;;
    serve-routed-import) exercise_routed_ip_source ;;
    serve-routed-watch) exercise_routed_watch ;;
    serve-routed-deps) exercise_routed_dependencies ;;
    serve-routed-schedule|serve-routed-late-receipt|serve-routed-drift|serve-routed-hold|serve-routed-held-upgrade|serve-routed-held-restore-upgrade) exercise_routed_schedule ;;
    serve-routed-conflict)
      if [ "$routed_console" = 2 ]; then
        exercise_routed_schedule &
        native_work=$!
        sync_routed_console conflicted recovered &
        browser_sync=$!
        run_control_browser
        wait "$browser_sync"
        browser_sync=''
        wait "$native_work"
        native_work=''
      else
        exercise_routed_schedule
      fi ;;
    *) exercise_routed_preflight ;;
  esac
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-node ] || [ "$large_node" = 1 ] || [ "$recovery_mode" = 1 ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  exercise_published_node
  if [ "$recovery_mode" = 1 ]; then
    wait_identity_marker reserve-identity-sealed
    restore_identity_database identity_exact
    docker exec --user 10000 "$ory" touch /tmp/reserve-identity-restored
    if [ "$mode" != serve-recovery-grants-mismatch ]; then exercise_node_takeover; fi
  fi
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-identity-restore ]; then
  docker exec --user 10000 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 100s &
  control_test=$!
  exercise_identity_restore
  wait "$control_test"
  control_test=''
elif [ "$mode" = serve-mixed-takeover ]; then
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 200s &
  control_test=$!
  wait_identity_marker route-identity-sealed
  restore_identity_database identity_exact
  docker exec --user 10000 "$ory" touch /tmp/route-identity-restored
  wait "$control_test"
  control_test=''
elif [ "$serve_mode" = 1 ]; then
  serve_test_timeout=100s
  if [ "$mode" = serve-mixed-stage-schedule ] || [ "$mode" = serve-mixed-route-recovery ] || [ "$mode" = serve-mixed-takeover ]; then serve_test_timeout=200s; fi
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout "$serve_test_timeout"
elif [ "$mode" = bootstrap ]; then
  docker exec --user 10000 -e SWITCHYARD_BOOTSTRAP_ISOLATED=1 "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedAdminBootstrap$' -test.v -test.timeout 75s
else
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
fi
# Verify the expected password credentials without returning any hash.
expected_credentials=1
case "$mode" in serve-local-accounts|serve-recovery-password) expected_credentials=2 ;; esac
hashcheck=$(docker exec --user postgres "$pg" psql -U localtest -d localtest -Atq -c 'SELECT count(*) FROM identity_credentials WHERE config::text LIKE $tag$%$argon2id$%$tag$' 2>/dev/null)
if [ "$hashcheck" != "$expected_credentials" ]; then
  echo 'isolated Argon2 verification failed' >&2
  exit 1
fi
