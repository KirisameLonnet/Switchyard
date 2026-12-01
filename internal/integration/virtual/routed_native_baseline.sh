#!/bin/sh
# Native baseline declarations shared by isolated routed fixtures.
set -eu
nft=/tmp/native-toolkit/nft
ip=/tmp/native-toolkit/ip
test -z "$("$nft" list ruleset)"
case "$1" in
  virtual)
    test "$(ls /sys/class/net | paste -sd ' ')" = 'eth0 eth1 eth2 lo'
    "$ip" link set eth0 name lan
    "$ip" link set eth1 name chosen
    "$ip" link set eth2 name fixture-control
    "$ip" address add 10.0.2.15/24 dev fixture-control
    for link in lan chosen fixture-control; do "$ip" link set "$link" up; done
    echo 1 > /proc/sys/net/ipv4/ip_forward
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
    for scope in all lan chosen; do echo 0 > "/proc/sys/net/ipv4/conf/$scope/rp_filter"; done
    ;;
  *)
    test "$(ls -1 /sys/class/net | tr '\n' ' ')" = "$1 "
    "$ip" link add lan type veth peer name lan-peer
    "$ip" link add chosen type veth peer name peer_chosen
    for link in lan lan-peer chosen peer_chosen; do "$ip" link set "$link" up; done
    ;;
esac

"$ip" addr add 192.0.2.1/24 dev lan
"$ip" -6 addr add 2001:db8:1::1/64 dev lan nodad
"$ip" addr add 198.51.100.1/30 dev chosen
"$ip" -6 addr add 2001:db8:2::1/64 dev chosen nodad
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1
for scope in all lan chosen; do test "$(cat "/proc/sys/net/ipv4/conf/$scope/rp_filter")" = 0; done
for family in -4 -6; do
  "$ip" "$family" rule add priority 100 fwmark 0x12/0xff table 101
  "$ip" "$family" rule add priority 110 fwmark 0x12/0xff type unreachable
done
"$nft" -f - <<'NFT'
add table inet route_fixture
add chain inet route_fixture pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet route_fixture forward_guard { type filter hook forward priority 0; policy accept; }
add chain inet route_fixture managed_classification { comment "switchyard:classified"; }
add chain inet route_fixture managed_forwarding { comment "switchyard:guarded"; }
add chain inet route_fixture untouched
add rule inet route_fixture pre jump managed_classification
add rule inet route_fixture forward_guard jump managed_forwarding
add rule inet route_fixture untouched ip saddr 203.0.113.0/24 drop
NFT
cat > /tmp/bird.conf <<'BIRD'
log stderr all;
router id 192.0.2.1;
ipv4 table leased4;
ipv6 table leased6;
protocol device { scan time 1; }
protocol static target4 { ipv4 { table leased4; }; route 0.0.0.0/0 via 198.51.100.2; }
protocol static target6 { ipv6 { table leased6; }; route ::/0 via 2001:db8:2::2; }
protocol kernel leased_kernel4 { kernel table 101; ipv4 { table leased4; import none; export all; }; scan time 1; }
protocol kernel leased_kernel6 { kernel table 101; ipv6 { table leased6; import none; export all; }; scan time 1; }
BIRD
