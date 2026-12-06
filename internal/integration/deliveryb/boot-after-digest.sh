#!/bin/sh
set -eu
swyab_lab=${SWITCHYARD_PERSONAL_LAB:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
for retry in $(seq 1 75); do
  [ ! -s "$swyab_lab/controller-state/container" ] || break
  kill -0 "$(cat "$swyab_lab/controller.pid")" || exit 3
  sleep 2
done
controller=$(cat "$swyab_lab/controller-state/container")
for platform in linux freebsd; do
  file=switchyard-$platform-amd64
  expected=$(jq -er --arg file "$file" '.latestCrossBuildSha256[$file]' "$swyab_lab/build.json")
  actual=$(docker exec --user 10000 "$controller" sha256sum "/tmp/console-node-packages/$file" | cut -d ' ' -f1)
  printf '%s  %s\n' "$actual" "$file"
  [ "$expected" = "$actual" ] || exit 4
done > "$swyab_lab/served-package-sha256.txt"
export SWITCHYARD_PERSONAL_LAB="$swyab_lab"
export SWITCHYARD_PERSONAL_PROJECT_NAME="${SWITCHYARD_PERSONAL_PROJECT_NAME:-Switchyard 1188 Final ${swyab_lab##*.}}"
echo $$ > "$swyab_lab/gns3.pid"
exec node "$swyab_lab/personal_network_lab.cjs" up
