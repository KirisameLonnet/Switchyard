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

configure_luci_management() {
  uci set firewall.swy_luci_management=zone
  uci set firewall.swy_luci_management.name=swy_luci
  uci add_list firewall.swy_luci_management.network=swy_mgmt
  uci set firewall.swy_luci_management.input=REJECT
  uci set firewall.swy_luci_management.output=ACCEPT
  uci set firewall.swy_luci_management.forward=REJECT
  uci set firewall.swy_luci_tls=rule
  uci set firewall.swy_luci_tls.name='Isolated LuCI TLS access'
  uci set firewall.swy_luci_tls.src=swy_luci
  uci set firewall.swy_luci_tls.src_ip=10.0.2.2
  uci set firewall.swy_luci_tls.proto=tcp
  uci set firewall.swy_luci_tls.dest_port=443
  uci set firewall.swy_luci_tls.target=ACCEPT
}

start_luci_fixture() {
  password=$(cat /tmp/swy/browser-password)
  { printf '%s\n' "$password"; printf '%s\n' "$password"; } | passwd root
  unset password
  cp /tmp/swy/luci.crt /etc/switchyard/luci.crt
  cp /tmp/swy/luci.key /etc/switchyard/luci.key
  chmod 0600 /etc/switchyard/luci.key
  uci set uhttpd.main.cert=/etc/switchyard/luci.crt
  uci set uhttpd.main.key=/etc/switchyard/luci.key
  uci commit uhttpd
  /etc/init.d/uhttpd restart
}

wait_luci_edit() {
  printf 'SWY_OPENWRT_LUCI=ready\n'
  read -r applied
  test "$applied" = SWY_LUCI_APPLIED
  verify_local_rule_name 'Independent LuCI edited service'
}

apply_uci_edit() {
  uci set firewall.swy_traffic_reject.name='Independent UCI edited service'
  uci commit firewall
  /etc/init.d/firewall reload
  verify_local_rule_name 'Independent UCI edited service'
}

verify_local_rule_name() {
  test "$(ubus call uci get '{"config":"firewall","section":"swy_traffic_reject"}' | jsonfilter -e '@.values.name')" = "$1"
  for attempt in $(seq 1 12); do
    if nft --stateless list table inet fw4 | grep -Fq "$1"; then break; fi
    sleep 1
  done
  nft --stateless list table inet fw4 | grep -Fq "$1"
}
