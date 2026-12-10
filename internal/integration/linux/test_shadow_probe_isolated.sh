#!/bin/sh
# Prove the shadow observation is native: prepare a disposable namespace with a
# mark rule, an ingress device and a policy table that selects a specific egress,
# then check the probe reports what the kernel selected.
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/probe-test" ./internal/egressshadow
  SWITCHYARD_ISOLATED_UID=$(id -u) SWITCHYARD_ISOLATED_PARENT_NET=$(readlink /proc/self/ns/net) \
    unshare --user --map-root-user --net --mount --propagation private \
    "$root/internal/integration/linux/test_shadow_probe_isolated.sh" --inside "$work"
  exit
fi
work=$2
if [ "$(id -u)" != 0 ]; then
  echo 'isolated shadow probe needs the root user inside its namespace' >&2
  exit 1
fi
ip link add lan type dummy
ip link set lan up
ip link add tunB type dummy
ip link set tunB up
ip addr add 10.20.0.10/24 dev lan
nft add table inet lan_class
nft add chain inet lan_class pre '{ type filter hook prerouting priority -200 ; }'
# The live node marks lan traffic 0xa2; the candidate would have chosen another
# egress, so only a native read can tell what actually happens.
nft add rule inet lan_class pre iifname "lan" meta mark set 0xa2
ip rule add fwmark 0xa2/0xffffffff lookup 203
ip route add default dev tunB table 203
ip route add 10.20.0.0/24 dev lan table 203
# The probe opens a namespace by path; /run/netns is not writable from a user
# namespace, so the current one is bound to a path in the scratch directory.
touch "$work/namespace"
mount --bind /proc/self/ns/net "$work/namespace"
SWITCHYARD_ISOLATED_PARENT_NET=${SWITCHYARD_ISOLATED_PARENT_NET} \
SWITCHYARD_SHADOW_NAMESPACE="$work/namespace" \
  exec "$work/probe-test" -test.v -test.run '^TestObserveProbeInNamespace'
