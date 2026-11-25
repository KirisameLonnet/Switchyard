# Sourced after the real destination prefixes have been configured in QEMU.
wg_source4=192.0.2.42/31
wg_source6=2001:db8:1::42/127
source6_second=2001:db8:1::43
remote6_first=2001:db8:80::
ip -n sender addr del "$foreign4/32" dev lo
ip -n ingress addr add "$foreign4/24" dev edge-out
ip -n ingress -6 addr add "$source6_second/64" dev edge-out nodad
# The second source is an already known neighbor in this fixture. Pin the
# actual veth MAC so asynchronous multicast discovery cannot gate the probe.
edge_mac=$(ip -n ingress -o link show dev edge-out | sed -n 's/.*link\/ether \([^ ]*\) .*/\1/p')
test -n "$edge_mac"
ip -n sender -6 neigh replace "$source6_second" lladdr "$edge_mac" dev edge-in nud permanent
ip netns exec receiver wg set swy-private peer "$sender_key" allowed-ips "$wg_source4,$wg_source6"
ip -n receiver route del "$local4/32" dev swy-private
ip -n receiver route del "$foreign4/32" dev swy-private
ip -n receiver -6 route del "$local6/128" dev swy-private
ip -n receiver route add "$wg_source4" dev swy-private
ip -n receiver -6 route add "$wg_source6" dev swy-private
ip -n receiver -6 addr add "$remote6_first/128" dev lo nodad
ip -n sender route add 203.0.113.80/30 dev swy-private
ip -n sender -6 route add 2001:db8:80::/126 dev swy-private
ip netns exec receiver /mnt/switchyard/routedprobe echo udp6 "[$remote6_first]:4443" > /run/wg-interval-v6-first.log 2>&1 &
for attempt in $(seq 1 20); do
  if grep -qx ready /run/wg-interval-v6-first.log; then break; fi
  sleep .1
done
grep -qx ready /run/wg-interval-v6-first.log
alternate_sources4() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp4 "$remote4_second:4443" 96 "$foreign4"; }
alternate_sources6() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6_second]:4443" 96 "$source6_second"; }
first6() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6_first]:4443" 96 "$local6"; }
wg_destination4=203.0.113.80/30
remote_allowed="$wg_destination4,2001:db8:80::/126"
export SWY_WG_COMPILE_INTERVAL=1
. /mnt/switchyard/program.sh
if [ -r /mnt/switchyard/formal.sh ]; then return 0; fi

echo 'Testing the installed program with both sources and destinations.'
forward4
first6
alternate_sources4
alternate_sources6

echo 'Testing the installed program against a different in-prefix gateway.'
ip -n sender route replace 203.0.113.80/30 via "$remote4_second" dev swy-private onlink table 99 proto static
run_wireguard_native gateway
reject 'i/o timeout' forward4
alternate_sources4
first6
ip -n sender route replace 203.0.113.80/30 dev swy-private table 99 proto static

# Keep the range endpoints normal while inserting an incompatible route
# inside the class. Endpoint-only FIB verification would miss this.
ip -n sender route add "$remote4_second/32" via "$remote4" dev swy-private onlink table 99 proto static
run_wireguard_native interior
reject 'i/o timeout' alternate_sources4
forward4
ip -n sender route del "$remote4_second/32" via "$remote4" dev swy-private table 99

ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips 203.0.113.80/30,"$remote6_first/128"
run_wireguard_native peer
reject 'i/o timeout' alternate_sources6
alternate_sources4
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips 203.0.113.80/30,2001:db8:80::/126
run_wireguard_native verify
forward4
first6
alternate_sources4
alternate_sources6
echo 'Compiled WireGuard v8 used the scoped kernel preflight and native install, rejected an interior FIB route and peer hole, and recovered all live traffic.'
