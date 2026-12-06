#!/bin/sh
set -eu
lab=${SWITCHYARD_PERSONAL_LAB:?}
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=${SWITCHYARD_REPO_ROOT:-$(CDPATH= cd -- "$source_dir/../../.." && pwd -P)}
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
controller=$(cat "$lab/controller-state/container")
case "$controller" in *[!a-f0-9]*|'') exit 1;; esac

bin_dir="$lab/bin"
mkdir -p "$bin_dir"
etcd_sample_bin="$bin_dir/etcd-sample"
host_load_bin="$bin_dir/host-load-sample"
if [ ! -x "$etcd_sample_bin" ]; then
    (cd "$repo_root" && CGO_ENABLED=0 go build -o "$etcd_sample_bin" ./internal/integration/deliveryb/cmd/etcd-sample)
fi
if [ ! -x "$host_load_bin" ]; then
    (cd "$repo_root" && CGO_ENABLED=0 go build -o "$host_load_bin" ./internal/integration/deliveryb/cmd/host-load-sample)
fi

docker cp "$etcd_sample_bin" "$controller":/tmp/personal-1188-etcd-sample
docker exec --user 0 "$controller" chmod 0755 /tmp/personal-1188-etcd-sample
for port in 8443 8444; do
    cfg=$(docker exec "$controller" find /tmp -maxdepth 3 -name "serve-127.0.0.1-$port.json" -print -quit)
    test -n "$cfg"
    setsid -f sh -c 'echo "$$" > "$1/etcd-$2-sample.pid"; exec timeout --signal=INT 75m docker exec "$3" timeout -s INT 4440 /tmp/personal-1188-etcd-sample "$4"' \
        -- "$lab" "$port" "$controller" "$cfg" >>"$lab/etcd-$port-samples.ndjson" 2>>"$lab/etcd-$port-sample.log"
done
if [ -s "$lab/host-load-sample.pid" ] && kill -0 "$(cat "$lab/host-load-sample.pid")" 2>/dev/null; then exit 0; fi
setsid -f sh -c 'echo "$$" > "$1/host-load-sample.pid"; exec timeout --signal=TERM 75m "$2"' \
    -- "$lab" "$host_load_bin" >>"$lab/host-load-samples.ndjson" 2>>"$lab/host-load-sample.log"
