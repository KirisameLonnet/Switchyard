#!/bin/sh
set -eu

# Creates only a private temporary test binary and a new user/network namespace.
# The Go helper refuses to inspect interfaces unless its netns differs from the
# caller namespace captured before unshare. No host interface dump is made.
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
# Keep an open reference to the caller's namespace across unshare/exec. The
# helper compares it with its own namespace before reading any interfaces.
exec 9< /proc/self/ns/net
tmp=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-interfaces.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
go test -c -o "$tmp/inventory.test" ./internal/inventory
unshare -Urn env SWITCHYARD_TEST_PARENT_NETNS_FD=9 "$tmp/inventory.test" -test.run '^TestIsolatedRealLocalInterfaces$' -test.v
