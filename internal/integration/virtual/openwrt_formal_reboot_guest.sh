#!/bin/sh
# Resumes assertions after the disposable router actually rebooted.
set -eu
umask 077
ubus -t 15 wait_for service network uci

profile=$(cat /tmp/swy/profile)
fixture=/etc/switchyard/reboot-fixture
journal=/etc/switchyard/fw4-journal/block.json
fragment=/etc/switchyard/fw4.d/swy_probe_defs.nft
old_boot=$(cat "$fixture/boot-id")
new_boot=$(cat /proc/sys/kernel/random/boot_id)
test "$old_boot" != "$new_boot"
test "$(jsonfilter -i "$journal" -e '@.bootId')" = "$old_boot"

wait_phase() {
  for attempt in $(seq 1 25); do
    if [ "$(jsonfilter -i "$journal" -e '@.phase')" = "$1" ]; then break; fi
    sleep 1
  done
  test "$(jsonfilter -i "$journal" -e '@.phase')" = "$1"
}

test -e /etc/rc.d/S23switchyard_fw4
for attempt in $(seq 1 25); do
  if /etc/init.d/switchyard_fw4 running && nft --stateless list chain inet fw4 swy_probe >/tmp/swy-post-reboot-active; then break; fi
  sleep 1
done
/etc/init.d/switchyard_fw4 running
test -s /var/run/fw4.state
test "$(nft --stateless -j list chain inet fw4 forward | jsonfilter -e '@.nftables[2].rule.expr[0].jump.target')" = swy_probe
nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'

case "$profile" in
  confirmed-reboot)
    wait_phase verified
    nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:0'
    nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:1'
    original=$(jsonfilter -i "$journal" -e '@.result.definitionsSha256')
    test "$original" = "$(sha256sum "$fragment" | cut -d ' ' -f1)"
    test "$(cat "$fixture/firewall-sha")" = "$(sha256sum /etc/config/firewall)"

    # Exercise an actual netifd transition while the same durable declaration
    # remains in place. The firmware owns device reconstruction and rule load.
    ubus -t 20 wait_for network.interface.swy_probe
    for attempt in $(seq 1 15); do
      if [ "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = true ]; then break; fi
      sleep 1
    done
    test "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = true
    ubus call network.interface.swy_probe down
    for attempt in $(seq 1 15); do
      if [ "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = false ]; then break; fi
      sleep 1
    done
    test "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = false
    ubus call network.interface.swy_probe up
    for attempt in $(seq 1 15); do
      if [ "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.l3_device')" = swy-lan ]; then break; fi
      sleep 1
    done
    test "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.l3_device')" = swy-lan
    fw4 reload
    switchyard node-openwrt-inspect --fw4-lease /tmp/swy/openwrt-lease.json > /tmp/swy-post-reboot-owner.json
    test "$(jsonfilter -i /tmp/swy-post-reboot-owner.json -e '@.definitionsSha256')" = "$original"
    nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:1'
    echo 'The native netifd interface cycled down and up after reboot; fw4 still loaded the durable block declaration.'
    printf 'SWY_OPENWRT_RESULT={"phase":"verified","independentLocalChange":true,"oldBoot":"%s","newBoot":"%s","receipt":%s}\n' \
      "$old_boot" "$new_boot" "$(cat "$fixture/receipt")"
    ;;
  pending-reboot)
    wait_phase restored
    test "$(cat "$fixture/original-fragment-sha")" = "$(sha256sum "$fragment")"
    test "$(cat "$fixture/firewall-sha")" = "$(sha256sum /etc/config/firewall)"
    nft --stateless list chain inet fw4 swy_probe | grep -Fq 'original managed fragment'
    nft --stateless list chain inet fw4 swy_after | grep -Fq 'independent concurrent change'
    elapsed=$(($(jsonfilter -i "$journal" -e '@.recoveryUnixTime') - $(cat "$fixture/started")))
    if ! test "$elapsed" -ge 0 || ! test "$elapsed" -lt 30; then
      printf 'The durable recovery was recorded after %s seconds.\n' "$elapsed" >&2
      exit 1
    fi
    printf 'SWY_OPENWRT_RESULT={"phase":"restored","independentLocalChange":true,"oldBoot":"%s","newBoot":"%s","elapsedSeconds":%s}\n' \
      "$old_boot" "$new_boot" "$elapsed"
    ;;
  *) exit 2 ;;
esac
