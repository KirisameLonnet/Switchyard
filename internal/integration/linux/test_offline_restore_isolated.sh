#!/bin/sh
# Exercise the boot-time offline restore only in a disposable network
# namespace. No host interface, named namespace or production node is used.
# Each scenario gets its own fresh namespace so link and table names never
# collide between cases.
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/offline-test" ./internal/agent
  for scenario in TestIsolatedOfflineRestore TestIsolatedOfflineRestoreReplaysConfirmedProtectChange; do
    unshare --user --map-root-user --net --mount --propagation private \
      "$root/internal/integration/linux/test_offline_restore_isolated.sh" --inside "$work" "$scenario"
  done
  exit
fi
work=$2
scenario=$3
if [ "$(id -u)" != 0 ] ||
   ! ip -j addr show | jq -e '[.[] | select(.ifname != "lo") | .addr_info[]? | select(.family == "inet" or .family == "inet6")] | length == 0' >/dev/null ||
   ! nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null; then
  echo 'isolated offline restore preconditions failed' >&2
  exit 1
fi
export SWITCHYARD_OFFLINE_RESTORE_WORK="$work"
exec "$work/offline-test" -test.run "^$scenario\$" -test.v
