#!/bin/sh
# Runs only in the disposable signed OpenWrt router with isolated NICs.
set -eu
umask 077
profile=$(cat /tmp/swy/profile)
packets=0
case "$profile" in traffic|traffic-uci|traffic-luci|successor|routed-lease) packets=1 ;; esac
ubus -t 15 wait_for system service network uci
test "$(ubus call system board | jsonfilter -e '@.release.version')" = 25.12.6
test -e /sys/class/net/eth0
if [ "$packets" = 1 ]; then
  . /tmp/swy/packets.sh
  ls /sys/class/net | awk '$0 != "lo" && $0 != "eth0" && $0 != "eth1" && $0 != "eth2" && $0 != "br-lan" {exit 1}'
else
  ls /sys/class/net | awk '$0 != "lo" && $0 != "eth0" && $0 != "br-lan" {exit 1}'
fi

uci -q delete 'network.@device[0].ports' || :
uci set 'network.@device[0].bridge_empty=1'
uci set network.swy_probe_device=device
uci set network.swy_probe_device.name=swy-lan
uci set network.swy_probe_device.type=bridge
uci set network.swy_probe_device.bridge_empty=1
uci set network.swy_probe=interface
uci set network.swy_probe.proto=static
uci set network.swy_probe.device=swy-lan
uci set network.swy_probe.ipaddr=192.0.2.17
uci set network.swy_probe.netmask=255.255.255.0
uci set network.swy_mgmt=interface
uci set network.swy_mgmt.proto=static
uci set network.swy_mgmt.device=eth0
uci set network.swy_mgmt.ipaddr=10.0.2.15
uci set network.swy_mgmt.netmask=255.255.255.0
if [ "$packets" = 1 ]; then configure_packet_network; fi
uci commit network
ubus call network reload

for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = true ] &&
    [ "$(ubus call network.interface.swy_mgmt status | jsonfilter -e '@.up')" = true ]; then break; fi
  sleep 1
done
test "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.l3_device')" = swy-lan
test "$(ubus call network.interface.swy_mgmt status | jsonfilter -e '@.l3_device')" = eth0

mkdir -p /etc/switchyard/fw4.d
include_dir=/etc/switchyard/fw4.d
block_fragment="$include_dir/swy_probe_defs.nft"
register_include() {
  uci set "firewall.$1=include"
  uci set "firewall.$1.type=nftables"
  uci set "firewall.$1.path=$include_dir/$1.nft"
  uci set "firewall.$1.position=$2"
  if [ "$2" = chain-pre ]; then uci set "firewall.$1.chain=forward"; fi
}

printf 'chain swy_probe { counter comment "original managed fragment"; }\n' > "$block_fragment"
printf 'jump swy_probe comment "switchyard:probe:forward"\n' > "$include_dir/swy_probe_forward.nft"
printf 'chain swy_local { counter comment "independent existing chain"; }\n' > "$include_dir/swy_local_defs.nft"
register_include swy_probe_defs table-pre
register_include swy_probe_forward chain-pre
register_include swy_local_defs table-pre
if [ "$packets" = 1 ]; then configure_packet_firewall; fi
if [ "$profile" = traffic-luci ]; then configure_luci_management; fi
uci commit firewall
fw4 check
active_chain() { nft --stateless list chain inet fw4 swy_probe; }
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ ! -s /var/run/fw4.state ]; then fw4 start || :; fi
  if [ -s /var/run/fw4.state ] && /etc/init.d/firewall reload &&
    active_chain 2>/dev/null | grep -Fq 'original managed fragment'; then break; fi
  sleep 1
done
if ! active_chain | grep -Fq 'original managed fragment'; then
  printf 'Initial UCI declaration did not reach the active managed chain\n' >&2
  exit 1
fi
if [ "$profile" = traffic-luci ]; then start_luci_fixture; fi
before_config=$(sha256sum /etc/config/network /etc/config/firewall)
original=$(sha256sum "$block_fragment")

cp /tmp/swy/switchyard /usr/sbin/switchyard
cp /tmp/swy/switchyard_fw4 /etc/init.d/switchyard_fw4
chmod 0755 /usr/sbin/switchyard /etc/init.d/switchyard_fw4
cp -R /tmp/swy/swy-openwrt-node /tmp/swy-openwrt-node
chmod 0700 /tmp/swy-openwrt-node
chmod 0600 /tmp/swy-openwrt-node/*
printf '{"leaseId":"probe","networkInterface":"swy_probe"}\n' > /tmp/swy-openwrt-lease.json
for attempt in 1 2 3 4 5; do
  if switchyard node-openwrt-inspect --fw4-lease /tmp/swy-openwrt-lease.json > /tmp/swy-observation.json 2> /tmp/swy-observation.err; then break; fi
  if ! grep -Fq 'OpenWrt native declaration or active state changed while observed' /tmp/swy-observation.err; then
    cat /tmp/swy-observation.err >&2
    exit 1
  fi
  sleep 1
done
test -s /tmp/swy-observation.json
printf 'SWY_OPENWRT_OBSERVATION='
cat /tmp/swy-observation.json
read -r continue
test "$continue" = SWY_OPENWRT_RUN

work=/tmp/swy-openwrt-node/node.json
management=/tmp/swy-openwrt-node/management.json
apply() { switchyard node-openwrt-apply --config "$work" --management "$management" "$@"; }
switchyard node-openwrt-prepare --config "$work" > /tmp/swy-preparing.json
if apply > /tmp/swy-unwatched.json 2> /tmp/swy-unwatched.err || [ -s /tmp/swy-unwatched.json ] ||
  ! grep -Fq 'OpenWrt local fw4 recovery service is unavailable' /tmp/swy-unwatched.err; then
  cat /tmp/swy-unwatched.err >&2
  exit 1
fi
test "$original" = "$(sha256sum "$block_fragment")"
/etc/init.d/switchyard_fw4 enable
/etc/init.d/switchyard_fw4 start
test -e /etc/rc.d/S23switchyard_fw4
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ -f /etc/switchyard/fw4-journal/.watch ]; then break; fi
  sleep 1
done
test -f /etc/switchyard/fw4-journal/.watch

journal=/etc/switchyard/fw4-journal/block.json
reboot_fixture=/etc/switchyard/reboot-fixture
request_reboot() {
  cat /proc/sys/kernel/random/boot_id > "$reboot_fixture/boot-id"
  sha256sum /etc/config/firewall > "$reboot_fixture/firewall-sha"
  sync
  printf 'SWY_OPENWRT_REBOOT=%s\n' "$profile"
  reboot -f
}
if [ "$profile" = normal ] || [ "$profile" = signed-receipt ] || [ "$profile" = successor ] || [ "$profile" = confirmed-reboot ] ||
   [ "$profile" = health ] || [ "$packets" = 1 ]; then
  packet_witness=false
  uci_witness=false
  luci_witness=false
  if [ "$packets" = 1 ]; then wait_packet_witness before; fi
  apply > /tmp/swy-result.json
  test "$(jsonfilter -i "$journal" -e '@.phase')" = verified
  active_chain | grep -Fq 'iifname "swy-lan" ip saddr 10.0.0.0/24 counter drop'
  active_chain | grep -Fq 'iifname "swy-lan" ip6 saddr 2001:db8:1::/64 counter drop'
  test "$(jsonfilter -i /tmp/swy-result.json -e '@.definitionsSha256')" = "$(sha256sum "$block_fragment" | cut -d ' ' -f1)"
  fw4 reload
  apply > /tmp/swy-result-repeat.json
  cmp /tmp/swy-result.json /tmp/swy-result-repeat.json
  test "$before_config" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'
  if [ "$profile" = signed-receipt ]; then
    . /tmp/swy/report.sh
    report_openwrt_installation
  elif [ "$profile" = health ]; then
    . /tmp/swy/health.sh
    test_native_health
    exit 0
  elif [ "$profile" = traffic-uci ]; then
    apply_uci_edit
    apply > /tmp/swy-result-after-uci.json
    cmp /tmp/swy-result.json /tmp/swy-result-after-uci.json
    uci_witness=true
  elif [ "$profile" = traffic-luci ]; then
    wait_luci_edit
    apply > /tmp/swy-result-after-luci.json
    cmp /tmp/swy-result.json /tmp/swy-result-after-luci.json
    luci_witness=true
  fi
  if [ "$packets" = 1 ]; then
    wait_packet_witness after
    require_packet_counters
    packet_witness=true
  fi
  if [ "$profile" = successor ] || [ "$profile" = routed-lease ]; then
    . /tmp/swy/report.sh
    report_openwrt_installation
  fi
  if [ "$profile" = routed-lease ]; then
    . /tmp/swy/routed-lease.sh
    verify_routed_lease
    uci_witness=true
  fi
  if [ "$profile" = confirmed-reboot ]; then
    mkdir "$reboot_fixture"
    cp /tmp/swy-result.json "$reboot_fixture/receipt"
    request_reboot
    exit 0
  fi
  printf 'SWY_OPENWRT_RESULT={"phase":"verified","independentLocalChange":true,"packetWitness":%s,"uciWitness":%s,"luciWitness":%s,"receipt":%s}\n' \
    "$packet_witness" "$uci_witness" "$luci_witness" "$(cat /tmp/swy-result.json)"
  exit 0
fi

test "$profile" = timeout || test "$profile" = conflict || test "$profile" = pending-reboot
mv /sbin/fw4 /sbin/fw4.swy-native
mkfifo /tmp/swy-native-paused
cat > /sbin/fw4 <<'SCRIPT'
#!/bin/sh
set -eu
if [ "$1" = reload ] && [ ! -f /tmp/swy-native-applied ]; then
  /sbin/fw4.swy-native "$@"
  printf '%s\n' "$$" > /tmp/swy-native-applied
  read -r resume < /tmp/swy-native-paused
  exit 0
fi
exec /sbin/fw4.swy-native "$@"
SCRIPT
chmod 0755 /sbin/fw4
if [ "$profile" = pending-reboot ]; then
  mkdir "$reboot_fixture"
  date +%s > "$reboot_fixture/started"
  printf '%s\n' "$original" > "$reboot_fixture/original-fragment-sha"
fi
switchyard node-openwrt-apply --config "$work" --management "$management" > /tmp/swy-interrupted.json 2> /tmp/swy-interrupted.err &
installer=$!
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if [ -s /tmp/swy-native-applied ]; then break; fi
  if ! kill -0 "$installer" 2>/dev/null; then cat /tmp/swy-interrupted.err >&2; exit 1; fi
  sleep 1
done
test -s /tmp/swy-native-applied
test "$(jsonfilter -i "$journal" -e '@.phase')" = activating
active_chain | grep -Fq 'switchyard:probe:block:1'
kill -KILL "$installer"
if wait "$installer"; then exit 1; fi
kill -KILL "$(cat /tmp/swy-native-applied)"
mv -f /sbin/fw4.swy-native /sbin/fw4
ubus call network.interface.swy_mgmt down
test "$(ubus call network.interface.swy_mgmt status | jsonfilter -e '@.up')" = false

printf 'chain swy_after { counter comment "independent concurrent change"; }\n' > "$include_dir/swy_after_defs.nft"
register_include swy_after_defs table-pre
uci commit firewall
if [ "$profile" = conflict ]; then
  printf 'chain swy_probe { counter comment "operator changed the same scoped declaration"; }\n' > "$block_fragment"
fi
fw4 reload
changed_config=$(sha256sum /etc/config/firewall)
if [ "$profile" = pending-reboot ]; then
  test "$(jsonfilter -i "$journal" -e '@.phase')" = activating
  request_reboot
  exit 0
fi
if [ "$profile" = timeout ]; then
  # The native reload removes this volatile record before replacing the table.
  # Lose it after interruption to exercise the vendor start recovery path.
  mv /var/run/fw4.state /tmp/swy-interrupted-fw4.state
  expected=restored
else
  expected=conflict
fi
for attempt in $(seq 1 50); do
  if [ "$(jsonfilter -i "$journal" -e '@.phase')" = "$expected" ]; then break; fi
  sleep 1
done
test "$(jsonfilter -i "$journal" -e '@.phase')" = "$expected"
test ! -s /tmp/swy-interrupted.json
test "$changed_config" = "$(sha256sum /etc/config/firewall)"
nft --stateless list chain inet fw4 swy_after | grep -Fq 'independent concurrent change'
if [ "$profile" = timeout ]; then
  test -s /var/run/fw4.state
  test "$original" = "$(sha256sum "$block_fragment")"
  active_chain | grep -Fq 'original managed fragment'
else
  grep -Fq 'operator changed the same scoped declaration' "$block_fragment"
  active_chain | grep -Fq 'operator changed the same scoped declaration'
fi
printf 'SWY_OPENWRT_RESULT={"phase":"%s","independentLocalChange":true}\n' "$expected"
