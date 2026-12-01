#!/bin/sh
# This fixture runs only inside the isolated Alpine virtual router.
set -eu
umask 077
grep -qw 'switchyard-topology=isolated' /proc/cmdline
test "$(cat /etc/alpine-release)" = 3.24.4
media=/mnt/switchyard
ln -s "$media/native-toolkit" /tmp/native-toolkit
ln -s "$media/switchyard" /tmp/switchyard
/bin/sh "$media/routed_native_baseline.sh" virtual
mkdir -m 0700 /tmp/linux-stage-journal
ip=/tmp/native-toolkit/ip
nft=/tmp/native-toolkit/nft
ethtool=/tmp/native-toolkit/ethtool
for link in lan chosen; do "$ethtool" -K "$link" tx off tso off gso off gro off; done
for family in -4 -6; do
  "$ip" "$family" rule add priority 120 fwmark 0x13/0xff table 102
  "$ip" "$family" rule add priority 130 fwmark 0x13/0xff type unreachable
done
"$ip" -4 route add table 102 default via 198.51.100.2 dev chosen
"$ip" -6 route add table 102 default via 2001:db8:2::2 dev chosen
"$nft" add rule inet route_fixture pre ip saddr 192.0.2.3 meta mark set 0x13
"$nft" add rule inet route_fixture pre ip6 saddr 2001:db8:1::3 meta mark set 0x13
"$ip" route add blackhole 203.0.113.80/32
"$ip" -6 route add blackhole 2001:db8:80::1/128
test -z "$("$ip" route show default)"
test -z "$("$ip" -6 route show default)"

bird() {
  /tmp/native-toolkit/ld-linux-x86-64.so.2 --library-path /tmp/native-toolkit /tmp/native-toolkit/bird "$@"
}
bird -p -c /tmp/bird.conf
bird -f -s /tmp/bird.ctl -P /tmp/bird.pid -c /tmp/bird.conf > /tmp/bird.log 2>&1 &
for family in -4 -6; do
  for attempt in $(seq 1 60); do
    if "$ip" "$family" route show table 101 | grep -q 'default .*proto bird'; then break; fi
    sleep .2
  done
  "$ip" "$family" route show table 101 | grep -q 'default .*proto bird'
done
printf 'SWY_LINUX_SCOPE=%s\n' "$(stat -Lc '{"device":%d,"inode":%i}' /proc/self/ns/net)"
printf 'SWY_LINUX_CLASS=%s\n' "$("$nft" -j list chain inet route_fixture managed_classification | sha256sum | cut -d ' ' -f 1)"
printf 'SWY_LINUX_GUARD=%s\n' "$("$nft" -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)"
printf 'SWY_LINUX_NFT=%s\n' "$("$nft" --version | awk '{print $2}')"
printf 'SWY_LINUX_RETURN4=%s\n' "$("$ip" -j -4 route get fibmatch 192.0.2.2 from 203.0.113.80 iif chosen)"
printf 'SWY_LINUX_RETURN6=%s\n' "$("$ip" -j -6 route get fibmatch 2001:db8:1::2 from 2001:db8:80::1 iif chosen)"
