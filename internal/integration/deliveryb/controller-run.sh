#!/bin/sh
set -eu
swyab_lab=${SWITCHYARD_PERSONAL_LAB:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
cd "$swyab_lab/source"
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
export GOFLAGS="${GOFLAGS:--buildvcs=false}"
export SWITCHYARD_ETCD_TEST_BINARY="${SWITCHYARD_ETCD_TEST_BINARY:-${HOME}/.cache/switchyard/isolated-tmp/etcd-3.6.17/etcd}"
export SWITCHYARD_CONSOLE_DEBUG=1
export SWITCHYARD_PERSONAL_NETWORK=1
export SWITCHYARD_PERSONAL_EMPTY_START=1
export SWITCHYARD_PERSONAL_PORT_OFFSET="${SWITCHYARD_PERSONAL_PORT_OFFSET:-100}"
export SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP="${SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP:-127.0.0.1}"
export SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP="${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-192.168.10.14}"
export SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT="${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT:-8445}"
export SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT="${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8517}"
export SWITCHYARD_CONSOLE_DEBUG_STATE="$swyab_lab/controller-state"
export SWITCHYARD_PERSONAL_LAB="$swyab_lab"
echo $$ > "$swyab_lab/controller.pid"
exec sh internal/integration/orykratos/test_isolated.sh serve-inventory-console
