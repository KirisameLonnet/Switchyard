#!/bin/sh
set -eu
swyab_lab=${SWITCHYARD_PERSONAL_LAB:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
gns3_api=${SWITCHYARD_GNS3_API:-http://127.0.0.1:3081}
gns3_projects_dir=${SWITCHYARD_GNS3_PROJECTS_DIR:-${TMPDIR:-/var/tmp}/swy-delivery-b-projects}
project_prefix=${SWITCHYARD_PERSONAL_PROJECT_PREFIX:-Switchyard 1188 Final}
if [ -f "$swyab_lab/topology.json" ]; then
    project=$(jq -er '.project.project_id' "$swyab_lab/topology.json")
    name=$(jq -er '.project.name' "$swyab_lab/topology.json")
    [ "$name" = "$project_prefix ${swyab_lab##*.}" ]
    endpoint="$gns3_api/v2/projects/$project"
    curl -fsS --max-time 60 -X POST "$endpoint/close" >/dev/null
    current=$(curl -fsS --max-time 15 "$endpoint")
    current_path=$(printf '%s' "$current" | jq -er --arg id "$project" --arg name "$name" 'select(.project_id==$id and .name==$name and .status=="closed").path')
    if [ "$current_path" = "/dev/shm/${swyab_lab##*/}" ]; then
        mkdir -p "$gns3_projects_dir"
        default_path="$gns3_projects_dir/$project"
        test ! -e "$default_path"
        test "$current_path" = "$(realpath -e "$current_path")"
        mv -T -- "$current_path" "$default_path"
        jq -n --arg path "$default_path" '{path:$path}' | curl -sS --max-time 20 -H 'Content-Type: application/json' -X PUT --data-binary @- "$endpoint" > "$swyab_lab/cleanup-project-path.json"
        curl -fsS --max-time 15 "$endpoint" | jq -e --arg path "$default_path" '.path==$path and .status=="closed"' >/dev/null
        test ! -e "$current_path"
    fi
    curl -fsS --max-time 60 -X DELETE "$endpoint" >/dev/null
    test "$(curl -sS -o /dev/null -w '%{http_code}' "$endpoint")" = 404
fi
for kind in gns3 assets; do
    if [ -s "$swyab_lab/$kind.pid" ]; then
        pid=$(cat "$swyab_lab/$kind.pid")
        case "$kind" in gns3) pattern="$swyab_lab/personal_network_lab.cjs" ;; assets) pattern=personal_network_assets.cjs ;; esac
        if ps -p "$pid" -o args= | grep -Fq "$pattern"; then kill "$pid" || :; fi
    fi
done
if [ -s "$swyab_lab/controller-state/node-relays.json" ]; then
    jq -r '.[] | [.pid,.port] | @tsv' "$swyab_lab/controller-state/node-relays.json" |
    while read -r pid port; do
        case "$port" in 18655|18657|19079|19080) ;; *) exit 1 ;; esac
        if ps -p "$pid" -o args= | grep -Fq "socat TCP4-LISTEN:$port,"; then kill "$pid" || :; fi
    done
fi
if [ -s "$swyab_lab/controller-state/node-bridge-container" ]; then
    bridge=$(cat "$swyab_lab/controller-state/node-bridge-container")
    docker rm -fv "$bridge" >/dev/null
fi
if [ -s "$swyab_lab/controller.pid" ]; then
    pid=$(cat "$swyab_lab/controller.pid")
    if [ "$(readlink "/proc/$pid/cwd" 2>/dev/null || :)" = "$swyab_lab/source" ]; then kill "$pid" || :; fi
fi
for retry in $(seq 1 30); do
    qemu=$(ps -eo comm= | awk '$1=="qemu-system-x86"{n++} END{print n+0}')
    [ "$qemu" = 0 ] && break
    sleep 1
done
standing_port=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT:-8445}
standing=$(curl -ksS --max-time 15 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$standing_port/login" || printf '000')
jq -n --arg project "${project:-}" --argjson qemu "$qemu" --arg http "$standing" '{projectId:$project,projectRemoved:true,qemuAfter:$qemu,standingConsoleHTTP:$http}' > "$swyab_lab/cleanup.json"
