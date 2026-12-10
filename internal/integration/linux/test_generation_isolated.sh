#!/bin/sh
set -eu
case "${1:-block}" in
  block) selected=TestIsolatedKernelGeneration ;;
  scope) selected=TestIsolatedScopedBlockGeneration ;;
  route) selected=TestIsolatedRoutedGeneration ;;
  stage-replace) selected=TestIsolatedRoutedStageReplacement ;;
  selector) selected=TestIsolatedSelectorSwitchMovesNewConnections ;;
  selector-fw4) selected=TestIsolatedFW4SelectorFragment ;;
  dns-capacity) selected=TestIsolatedOpenWrtDNSCapacity ;;
  dns-gate) selected=TestIsolatedOpenWrtDNSCandidateGate ;;
  *) exit 2 ;;
esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cd "$root"
package=./internal/platform/linuxnft
case "${1:-block}" in
  selector-fw4|dns-capacity|dns-gate) package=./internal/platform/openwrt ;;
esac
GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/kernel-test" "$package"
SWITCHYARD_ISOLATED_UID=$(id -u) SWITCHYARD_ISOLATED_PARENT_NET=$(readlink /proc/self/ns/net) \
  unshare --user --map-root-user --net --mount --propagation private \
  "$work/kernel-test" -test.v -test.run "^$selected\$"
