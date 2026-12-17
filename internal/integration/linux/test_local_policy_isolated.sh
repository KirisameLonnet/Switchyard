#!/bin/sh
# Exercise the Linux local (OUTPUT) policy in a disposable network namespace.
# No host interface or production device is touched. Each scenario gets its own
# fresh namespace so link and table names never collide.
set -eu
case "${1:-}" in --inside|--inside-agent) ;; *)
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/local-policy-test" ./internal/platform/linuxnft
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/agent-local-test" ./internal/agent
  for scenario in TestIsolatedLocalPolicyKeepsForwardingAndExcludesProbe TestIsolatedLocalPolicySwitchMovesLocalTraffic TestIsolatedLocalFixedClassMatchesSourcePort TestIsolatedLocalPolicyUpgradesFilterHookAndRejectsForeignHook; do
    unshare --user --map-root-user --net --mount --propagation private \
      "$root/internal/integration/linux/test_local_policy_isolated.sh" --inside "$work" "$scenario"
  done
  for scenario in TestIsolatedLocalPolicyRecordRoundTrip TestIsolatedLocalPolicyRestoreRejectsForeignSelector; do
    unshare --user --map-root-user --net --mount --propagation private \
      "$root/internal/integration/linux/test_local_policy_isolated.sh" --inside-agent "$work" "$scenario"
  done
  exit
  ;;
esac
work=$2
scenario=$3
binary="$work/local-policy-test"
if [ "${1:-}" = --inside-agent ]; then binary="$work/agent-local-test"; fi
if [ "$(id -u)" != 0 ] ||
   ! ip -j addr show | jq -e '[.[] | select(.ifname != "lo") | .addr_info[]? | select(.family == "inet" or .family == "inet6")] | length == 0' >/dev/null ||
   ! nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null; then
  echo 'isolated local policy preconditions failed' >&2
  exit 1
fi
export SWITCHYARD_LOCAL_POLICY_WORK="$work"
exec "$binary" -test.run "^$scenario\$" -test.v
