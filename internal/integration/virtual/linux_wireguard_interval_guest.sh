# Sourced in the no-NIC signed Alpine guest after the three data namespaces exist.
remote4_second=203.0.113.81
remote6_second=2001:db8:80::2
ip -n receiver addr add "$remote4_second/32" dev lo
ip -n receiver -6 addr add "$remote6_second/128" dev lo nodad
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips 203.0.113.80/30,2001:db8:80::/126
ip -n sender route add "$remote4_second/32" dev swy-private
ip -n sender -6 route add "$remote6_second/128" dev swy-private
ip -n sender route del "$remote4/32" dev swy-private table 99
ip -n sender -6 route del "$remote6/128" dev swy-private table 99
ip -n sender route add 203.0.113.80/30 dev swy-private table 99 proto static
ip -n sender -6 route add 2001:db8:80::/126 dev swy-private table 99 proto static
ip netns exec receiver /mnt/switchyard/routedprobe echo udp4 "$remote4_second:4443" udp6 "[$remote6_second]:4443" > /run/wg-interval-echo.log 2>&1 &
for attempt in $(seq 1 20); do
  if grep -qx ready /run/wg-interval-echo.log; then break; fi
  sleep .1
done
grep -qx ready /run/wg-interval-echo.log
if [ -r /mnt/switchyard/interval-program.sh ]; then
  . /mnt/switchyard/interval-program.sh
  return 0
fi
ip netns exec sender nft 'add table inet wg_interval_classify; add chain inet wg_interval_classify pre { type filter hook prerouting priority mangle; policy accept; }; add rule inet wg_interval_classify pre iifname "edge-in" meta mark set 0x52'
ip netns exec sender env SWY_WG_INTERVAL_NATIVE=1 /mnt/switchyard/wireguard-program.test \
  -test.run '^TestIsolatedWireGuardIntervalGuard$' -test.v -test.timeout 10s
interval4_second() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp4 "$remote4_second:4443" 96 "$local4"; }
interval6_second() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6_second]:4443" 96 "$local6"; }
echo 'Testing both destinations on direct IPv4 and IPv6 FIB routes.'
forward4
forward6
interval4_second
interval6_second

# The incorrect gateway is inside the same prefix. Merely checking that
# next hop is in the intended destination prefix would accept this case.
ip -n sender route replace 203.0.113.80/30 via "$remote4_second" dev swy-private onlink table 99 proto static
echo 'Testing the different in-prefix IPv4 next hop.'
reject 'i/o timeout' forward4
interval4_second
forward6
ip -n sender route replace 203.0.113.80/30 dev swy-private table 99 proto static
ip -n sender -6 route replace 2001:db8:80::/126 via "$remote6_second" dev swy-private onlink table 99 proto static
echo 'Testing the different in-prefix IPv6 next hop.'
reject 'i/o timeout' forward6
interval6_second
forward4
ip -n sender -6 route replace 2001:db8:80::/126 dev swy-private table 99 proto static
forward4
forward6
echo 'Native WireGuard interval guard verified real packets and rejected a different in-prefix next hop in both families.'
