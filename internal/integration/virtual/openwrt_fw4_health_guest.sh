# Sourced after the formal Work has been installed in the disposable guest.

test_native_health() {
  work_id=$(jsonfilter -i /tmp/swy-result.json -e '@.workId')
  prefix="OpenWrt installation $work_id:"
  verified='native binding and rules verified'
  sealed=$(sha256sum "$journal" "$block_fragment" /etc/config/firewall)
  initial_device=$(cat /sys/class/net/swy-lan/ifindex)
  uci export network > /tmp/swy-network-baseline
  wait_native_health "$verified"

  uci delete network.swy_probe
  uci delete network.swy_probe_device
  uci commit network
  ubus call network reload
  wait_native_health 'native state unknown'
  test ! -e /sys/class/net/swy-lan
  test "$sealed" = "$(sha256sum "$journal" "$block_fragment" /etc/config/firewall)"
  restore_native_ingress
  wait_native_health "$verified"
  recreated_device=$(cat /sys/class/net/swy-lan/ifindex)
  test "$initial_device" != "$recreated_device"
  printf 'netifd removed and rebuilt the managed L3 device (%s to %s); procd observed restored native policy.\n' "$initial_device" "$recreated_device"

  uci set network.swy_probe_device.name=swy-other
  uci set network.swy_probe.device=swy-other
  uci commit network
  ubus call network reload
  wait_native_health 'OpenWrt netifd L3 device changed for the managed interface'
  test "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.l3_device')" = swy-other
  test "$sealed" = "$(sha256sum "$journal" "$block_fragment" /etc/config/firewall)"
  test "$(uci get network.swy_probe.device)" = swy-other
  restore_native_ingress
  wait_native_health "$verified"
  echo 'The watcher reported the unauthorized netifd rebind and left the operator’s UCI change intact.'

  cp "$block_fragment" /tmp/swy-health-approved
  printf '# Independent edit to the managed fragment\n' >> "$block_fragment"
  /etc/init.d/firewall reload
  wait_native_health 'OpenWrt managed fw4 declaration changed'
  grep -Fq '# Independent edit to the managed fragment' "$block_fragment"
  cp /tmp/swy-health-approved "$block_fragment"
  /etc/init.d/firewall reload
  wait_native_health "$verified"
  test "$sealed" = "$(sha256sum "$journal" "$block_fragment" /etc/config/firewall)"
  nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'
  active_chain | grep -Fq 'iifname "swy-lan" ip saddr 10.0.0.0/24 counter drop'
  active_chain | grep -Fq 'iifname "swy-lan" ip6 saddr 2001:db8:1::/64 counter drop'
  apply > /tmp/swy-result-after-health.json
  cmp /tmp/swy-result.json /tmp/swy-result-after-health.json
  echo 'The watcher reported a changed owned declaration and recovered after exact operator restoration; the durable result stayed the same.'
  printf 'SWY_OPENWRT_RESULT={"phase":"verified","independentLocalChange":true,"nativeHealth":true,"originalIfindex":%s,"recreatedIfindex":%s,"receipt":%s}\n' \
    "$initial_device" "$recreated_device" "$(cat /tmp/swy-result.json)"
}

restore_native_ingress() {
  uci import network < /tmp/swy-network-baseline
  uci commit network
  ubus call network reload
}

wait_native_health() {
  for attempt in $(seq 1 13); do
    observed=$(logread | grep -F "$prefix" | tail -n 1)
    case "$observed" in *"$prefix $1") return 0 ;; esac
    sleep 1
  done
  printf 'Expected native health %s, last observation: %s\n' "$1" "$observed" >&2
  return 1
}
