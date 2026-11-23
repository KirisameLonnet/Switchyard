#!/bin/sh
set -eu

# Configure synthetic rules only after entering a new user/network namespace
# and verifying it differs from an open reference to the parent namespace.
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
exec 9< /proc/self/ns/net
tmp=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-rules.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
go test -race -c -o "$tmp/inventory.test" ./internal/inventory
unshare -Urn sh -eu -c '
  parent=$(readlink /proc/self/fd/9)
  current=$(readlink /proc/self/ns/net)
  case "$parent:$current" in net:\[*\]:net:\[*\]) ;; *) exit 1 ;; esac
  [ "$parent" != "$current" ] || exit 1
  ip link set lo up
  ip -4 rule add priority 11001 fwmark 0x10/0xf0 lookup 100
  ip -6 rule add priority 11002 fwmark 0x10/0xf0 prohibit
  exec env SWITCHYARD_TEST_PARENT_NETNS_FD=9 "$1" -test.run "^TestIsolatedRealLocalRules$" -test.v
' sh "$tmp/inventory.test"
