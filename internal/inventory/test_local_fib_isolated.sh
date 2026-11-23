#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
exec 9< /proc/self/ns/net
tmp=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-fib.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
go test -c -o "$tmp/inventory.test" ./internal/inventory
unshare -Urn sh -eu -c '
  parent=$(readlink /proc/self/fd/9)
  current=$(readlink /proc/self/ns/net)
  case "$parent:$current" in net:\[*\]:net:\[*\]) ;; *) exit 1 ;; esac
  [ "$parent" != "$current" ] || exit 1
  ip link set lo up
  for dev in sy-in sy-out sy-fallback; do ip link add "$dev" type veth peer name "$dev-p"; ip link set "$dev" up; ip link set "$dev-p" up; done
  ip route add 192.0.2.0/24 dev sy-in
  ip -6 route add 2001:db8:1::/64 dev sy-in
  ip rule add priority 100 fwmark 0x12/0xff table 100
  ip route add 198.51.100.0/24 dev sy-out table 100
  ip route add 198.51.100.0/24 dev sy-fallback table main
  ip -6 rule add priority 100 fwmark 0x12/0xff table 100
  ip -6 route add 2001:db8:2::/64 dev sy-out table 100
  ip -6 route add 2001:db8:2::/64 dev sy-fallback table main
  exec env SWITCHYARD_TEST_PARENT_NETNS_FD=9 "$1" -test.run "^TestIsolatedRealLocalFIB$" -test.v
' sh "$tmp/inventory.test"
