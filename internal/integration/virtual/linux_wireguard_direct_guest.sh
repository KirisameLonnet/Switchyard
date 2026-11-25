# Sourced only in the isolated WireGuard QEMU guest.
ip netns add ingress
ip link add edge-out type veth peer name edge-in
ip link set edge-out netns ingress
ip link set edge-in netns sender
ip -n sender addr del "$local4/32" dev lo
ip -n sender -6 addr del "$local6/128" dev lo
ip -n ingress link set lo up
ip -n ingress link set edge-out up
ip -n sender link set edge-in up
ip -n ingress addr add "$local4/24" dev edge-out
ip -n ingress -6 addr add "$local6/64" dev edge-out nodad
ip -n sender addr add 192.0.2.1/24 dev edge-in
ip -n sender -6 addr add 2001:db8:1::1/64 dev edge-in nodad
ip -n ingress route add default via 192.0.2.1
ip -n ingress -6 route add default via 2001:db8:1::1
ip netns exec sender sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

for family in 4 6; do
  ip -n sender "-$family" rule add pref 1100 fwmark 0x52/0xff lookup 99
  ip -n sender "-$family" rule add pref 1101 fwmark 0x52/0xff unreachable
done
ip -n sender route add "$remote4/32" dev swy-private table 99 proto static
ip -n sender -6 route add "$remote6/128" dev swy-private table 99 proto static
forward4() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp4 "$remote4:4443" 96 "$local4"; }
forward6() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6]:4443" 96 "$local6"; }
if [ -r /mnt/switchyard/interval.sh ]; then
  . /mnt/switchyard/interval.sh
  return 0
fi
if [ -r /mnt/switchyard/program.sh ]; then
  . /mnt/switchyard/program.sh
  return 0
fi
ip netns exec sender nft -f - <<EOF
table inet swy_direct_fixture {
  chain classify {
    type filter hook prerouting priority mangle; policy accept;
    iifname "edge-in" meta mark set 0x52
  }
  chain verify {
    type filter hook forward priority filter; policy accept;
    iifname "edge-in" oifname "swy-private" ip daddr $remote4 rt ip nexthop $remote4 counter accept
    iifname "edge-in" oifname "swy-private" ip6 daddr $remote6 rt ip6 nexthop $remote6 counter accept
    iifname "edge-in" counter drop
  }
}
EOF

scope=$(ip netns exec sender stat -L -c '%d %i' /proc/thread-self/ns/net)
receiver_digest=$(printf '%s' "$receiver_key" | base64 -d | sha256sum | cut -d ' ' -f1)
printf '{"namespaceDevice":%s,"namespaceInode":%s,"ingress":"edge-in","egress":"swy-private","mark":82,"mask":255,"table":99,"lookupPriority":1100,"terminalPriority":1101,"wireGuard":{"peerPublicKeySha256":"%s","endpoint":"198.18.1.2:51822","mtu":1420,"routeProtocol":"static"},"packets":[{"source":"%s","destination":"%s"},{"source":"%s","destination":"%s"}]}\n' \
  "${scope% *}" "${scope#* }" "$receiver_digest" "$local4" "$remote4" "$local6" "$remote6" > /run/lease-wg-direct.json
inspect_direct() {
  ip netns exec sender /mnt/switchyard/switchyard node-route-inspect --config /run/lease-wg-direct.json
}
inspect_direct > /run/direct-wg-proven.json
grep -Fq '"table":99,"families":["ipv4","ipv6"],"wireGuard":' /run/direct-wg-proven.json
grep -Fq "\"peerPublicKeySha256\":\"$receiver_digest\",\"endpoint\":\"198.18.1.2:51822\"" /run/direct-wg-proven.json
forward4
forward6
ip -n sender route replace "$remote4/32" via 198.19.0.9 dev swy-private onlink table 99 proto static
reject 'leased direct WireGuard path could not be verified' inspect_direct
reject 'i/o timeout' forward4
forward6
ip -n sender route replace "$remote4/32" dev swy-private table 99 proto static
ip -n sender -6 route del "$remote6/128" dev swy-private table 99
reject 'leased direct WireGuard path could not be verified' inspect_direct
reject 'i/o timeout' forward6
forward4
ip -n sender -6 route add "$remote6/128" dev swy-private table 99 proto static
inspect_direct | cmp - /run/direct-wg-proven.json
forward4
forward6
echo 'Switchyard verified the direct WireGuard FIB for IPv4 and IPv6, rejected a gateway on the same tunnel and an empty selected table, and recovered real forwarding.'
