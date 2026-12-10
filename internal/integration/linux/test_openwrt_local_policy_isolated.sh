#!/bin/sh
# Exercise the OpenWrt fw4 local (OUTPUT) fragment in a disposable network
# namespace: the shared selector definitions install, the OUTPUT chain hooks,
# and one atomic element switch moves a local connection to the next candidate
# while probe-marked and underlay traffic stay unclassified.
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/openwrt-local-test" ./internal/platform/openwrt
  unshare --user --map-root-user --net --mount --propagation private \
    "$root/internal/integration/linux/test_openwrt_local_policy_isolated.sh" --inside "$work"
  exit
fi
work=$2
if [ "$(id -u)" != 0 ] ||
   ! ip -j addr show | jq -e '[.[] | select(.ifname != "lo") | .addr_info[]? | select(.family == "inet" or .family == "inet6")] | length == 0' >/dev/null ||
   ! nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null; then
  echo 'isolated OpenWrt local policy preconditions failed' >&2
  exit 1
fi
export SWITCHYARD_OPENWRT_LOCAL_WORK="$work"
exec "$work/openwrt-local-test" -test.run '^TestIsolatedOpenWrtLocalPolicy' -test.v
