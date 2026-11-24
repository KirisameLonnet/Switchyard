#!/bin/sh
# Sourced by test_isolated.sh after validating the network-none PG container.

prepare_identity_restore() {
  restore_pg=$(docker run -d --pull=never --network "container:$pg" --memory 256m --pids-limit 64 \
    --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=128m -e POSTGRES_HOST_AUTH_METHOD=trust \
    -e POSTGRES_USER=localtest -e POSTGRES_DB=localtest "$pgimage" -p 15432 -c listen_addresses=127.0.0.1)
  case "$restore_pg" in *[!0-9a-f]*|'') restore_pg=''; echo 'invalid restored identity container id' >&2; return 1 ;; esac
  docker inspect "$restore_pg" | jq -e --arg network "container:$pg" '
    .[0] as $node | $node.HostConfig as $host |
    $host.NetworkMode == $network and ($node.Mounts | length) == 0 and
    ($host.Binds | length) == 0 and ($host.PortBindings | length) == 0 and $host.Privileged == false' >/dev/null
  for attempt in $(seq 1 120); do
    if [ "$(docker exec "$restore_pg" cat /proc/1/comm 2>/dev/null || :)" = postgres ] &&
       docker exec "$restore_pg" pg_isready -h 127.0.0.1 -p 15432 -U localtest -d localtest >/dev/null 2>&1; then
      return 0
    fi
    sleep .1
  done
  echo 'isolated restored PostgreSQL not ready' >&2
  return 1
}

wait_identity_marker() {
  marker=$1
  for attempt in $(seq 1 240); do
    if docker exec --user 10000 "$ory" test -f "/tmp/$marker"; then return 0; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  printf 'isolated identity fixture did not reach %s\n' "$marker" >&2
  return 1
}

restore_identity_database() {
  database=$1
  dump="$work/$database.dump"
  docker exec "$pg" pg_dump -h 127.0.0.1 -p 5432 -U localtest -d localtest --format=custom > "$dump"
  test -s "$dump"
  docker exec "$restore_pg" createdb -h 127.0.0.1 -p 15432 -U localtest --template=template0 "$database"
  docker exec -i "$restore_pg" pg_restore --exit-on-error --no-owner --no-privileges \
    -h 127.0.0.1 -p 15432 -U localtest -d "$database" < "$dump"
}

exercise_identity_restore() {
  wait_identity_marker identity-capture-early
  restore_identity_database identity_old
  docker exec --user 10000 "$ory" touch /tmp/identity-early-restored
  wait_identity_marker identity-sealed
  restore_identity_database identity_exact
  docker exec --user 10000 "$ory" touch /tmp/identity-exact-restored
}
