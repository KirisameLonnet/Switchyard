#!/bin/sh
# Runs the egress probe native test inside a disposable network namespace.
# The test creates its own target namespace, veth pairs, nft rules and RPDB
# rules, and reads carrier from a namespace-local sysfs; nothing leaves the
# namespace and the host network is never touched.
set -eu
if [ "${1:-}" != '--inside' ]; then
  [ "$#" -eq 0 ] || exit 2
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  parent_net=$(readlink /proc/self/ns/net)
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/egressprobe-test" ./internal/platform/egressprobe
  exec unshare --user --map-root-user --net --mount --propagation private \
    "$root/internal/integration/linux/test_egress_probe_isolated.sh" --inside "$work/egressprobe-test" "$parent_net"
fi
shift
[ "$#" -eq 2 ] || exit 2
SWITCHYARD_ISOLATED_PARENT_NET=$2 exec "$1" -test.v -test.run '^TestIsolatedEgressProbeThroughBoundDevice$'
