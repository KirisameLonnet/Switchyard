#!/bin/sh
# Runs the DNS-class upstream binding tests, each in its own disposable network
# namespace. A test creates veth pairs, a dummy sink, an upstream child namespace,
# nft and RPDB rules; nothing leaves the namespace and the host network is not
# touched.
set -eu
if [ "${1:-}" != '--inside' ]; then
  [ "$#" -eq 0 ] || exit 2
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  parent_net=$(readlink /proc/self/ns/net)
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/dnsgate-test" ./internal/dnsgate
  for name in TestIsolatedDNSClassFollowsTrafficEgress TestIsolatedDNSClassFailsClosedWithoutNftRule TestIsolatedDNSClassRefusesWithoutSinkAndRecoversAfterRebuild; do
    unshare --user --map-root-user --net --mount --propagation private \
      "$root/internal/integration/linux/test_dns_class_isolated.sh" --inside "$work/dnsgate-test" "$parent_net" "$name"
  done
  exit 0
fi
shift
[ "$#" -eq 3 ] || exit 2
SWITCHYARD_ISOLATED_PARENT_NET=$2 exec "$1" -test.v -test.run "^$3\$"
