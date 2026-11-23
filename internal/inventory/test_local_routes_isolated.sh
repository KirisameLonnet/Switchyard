#!/bin/sh
set -eu

# All configuration below runs only after unshare and after comparing the new
# namespace to an open fd referencing the caller's namespace.
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
exec 9< /proc/self/ns/net
tmp=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-routes.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
go test -c -o "$tmp/inventory.test" ./internal/inventory
unshare -Urn sh -eu -c '
  parent=$(readlink /proc/self/fd/9)
  current=$(readlink /proc/self/ns/net)
  case "$parent:$current" in net:\[*\]:net:\[*\]) ;; *) exit 1 ;; esac
  [ "$parent" != "$current" ] || exit 1
  ip link set lo up
  ip route add blackhole 198.51.100.0/24 table 100
  ip -6 route add blackhole 2001:db8:1234::/48 table 100
  exec env SWITCHYARD_TEST_PARENT_NETNS_FD=9 "$1" -test.run "^TestIsolatedRealLocalRoutes$" -test.v
' sh "$tmp/inventory.test"
