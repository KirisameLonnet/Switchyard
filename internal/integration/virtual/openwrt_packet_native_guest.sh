# Sourced in the disposable OpenWrt live traffic profile.
configure_packet_network() {
  test -e /sys/class/net/eth1 && test -e /sys/class/net/eth2
  uci -q delete network.wan || :
  uci -q delete network.wan6 || :
  uci add_list network.swy_probe_device.ports=eth1
  uci delete network.swy_probe.ipaddr
  uci delete network.swy_probe.netmask
  uci add_list network.swy_probe.ipaddr=10.0.0.17/24
  uci add_list network.swy_probe.ipaddr=10.0.1.17/24
  uci add_list network.swy_probe.ip6addr=2001:db8:1::17/64
  uci add_list network.swy_probe.ip6addr=2001:db8:9::17/64
  uci set network.swy_out=interface
  uci set network.swy_out.device=eth2
  uci set network.swy_out.proto=static
  uci add_list network.swy_out.ipaddr=198.51.100.1/24
  uci add_list network.swy_out.ip6addr=2001:db8:2::1/64
}

configure_packet_firewall() {
  uci set firewall.swy_traffic_in=zone
  uci set firewall.swy_traffic_in.name=swy_tin
  uci add_list firewall.swy_traffic_in.network=swy_probe
  uci set firewall.swy_traffic_in.input=ACCEPT
  uci set firewall.swy_traffic_in.output=ACCEPT
  uci set firewall.swy_traffic_in.forward=REJECT
  uci set firewall.swy_traffic_out=zone
  uci set firewall.swy_traffic_out.name=swy_tout
  uci add_list firewall.swy_traffic_out.network=swy_out
  uci set firewall.swy_traffic_out.input=ACCEPT
  uci set firewall.swy_traffic_out.output=ACCEPT
  uci set firewall.swy_traffic_out.forward=REJECT
  uci set firewall.swy_traffic_forward=forwarding
  uci set firewall.swy_traffic_forward.src=swy_tin
  uci set firewall.swy_traffic_forward.dest=swy_tout
  uci set firewall.swy_traffic_reject=rule
  uci set firewall.swy_traffic_reject.name='Independent native rejected service'
  uci set firewall.swy_traffic_reject.src=swy_tin
  uci set firewall.swy_traffic_reject.dest=swy_tout
  uci set firewall.swy_traffic_reject.proto=tcp
  uci set firewall.swy_traffic_reject.dest_port=18082
  uci set firewall.swy_traffic_reject.target=REJECT
  test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
  test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1
}

wait_packet_witness() {
  printf 'SWY_OPENWRT_PACKETS=%s\n' "$1"
  read -r observed
  test "$observed" = "SWY_PACKET_CHECKED_$1"
}

require_packet_counters() {
  nft -j list chain inet fw4 swy_probe > /tmp/swy-counter.json
  for index in 2 3; do
    packets=$(jsonfilter -i /tmp/swy-counter.json -e "@.nftables[$index].rule.expr[2].counter.packets")
    test "$packets" -gt 0
  done
}
