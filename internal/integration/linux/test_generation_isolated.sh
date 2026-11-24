#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cd "$root"
GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/kernel-test" ./internal/platform/linuxnft
SWITCHYARD_ISOLATED_UID=$(id -u) SWITCHYARD_ISOLATED_PARENT_NET=$(readlink /proc/self/ns/net) \
  unshare --user --map-root-user --net --mount --propagation private \
  "$work/kernel-test" -test.v -test.run '^TestIsolatedKernelGeneration$'
