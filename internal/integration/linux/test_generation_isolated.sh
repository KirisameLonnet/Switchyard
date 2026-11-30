#!/bin/sh
set -eu
case "${1:-block}" in
  block) selected=TestIsolatedKernelGeneration ;;
  scope) selected=TestIsolatedScopedBlockGeneration ;;
  route) selected=TestIsolatedRoutedGeneration ;;
  stage-replace) selected=TestIsolatedRoutedStageReplacement ;;
  *) exit 2 ;;
esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cd "$root"
GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/kernel-test" ./internal/platform/linuxnft
SWITCHYARD_ISOLATED_UID=$(id -u) SWITCHYARD_ISOLATED_PARENT_NET=$(readlink /proc/self/ns/net) \
  unshare --user --map-root-user --net --mount --propagation private \
  "$work/kernel-test" -test.v -test.run "^$selected\$"
