#!/bin/sh
# Prove shadow mode refuses nftables writes in a disposable network namespace.
# The namespace starts empty, so a byte-identical ruleset before and after a
# refused write cannot be confused with host state.
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/shadow-test" ./internal/platform/linuxnft
  SWITCHYARD_ISOLATED_UID=$(id -u) SWITCHYARD_ISOLATED_PARENT_NET=$(readlink /proc/self/ns/net) \
    unshare --user --map-root-user --net --mount --propagation private \
    "$root/internal/integration/linux/test_shadow_isolated.sh" --inside "$work"
  exit
fi
work=$2
# The kernel creates gre0, gretap0 and erspan0 in every new network namespace;
# any other non-loopback link would mean the run could touch real state.
if [ "$(id -u)" != 0 ] ||
   ! ip -j addr show | jq -e '[.[] | select(.ifname != "lo" and (.ifname | IN("gre0","gretap0","erspan0","sit0","ip6tnl0") | not))] | length == 0' >/dev/null; then
  echo 'isolated shadow preconditions failed' >&2
  exit 1
fi
exec "$work/shadow-test" -test.run '^TestIsolatedShadowModeRefusesNativeWrites$' -test.v
