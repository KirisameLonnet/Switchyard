#!/bin/sh
# Test-lab only: guests need a host route to the controller origin via the QEMU user-net gateway.
set -eu
lab=${1:-${SWITCHYARD_PERSONAL_LAB:?}}
origin_ip=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-192.168.10.14}
node "$lab/personal_network_lab.cjs" command opnsense "pkill -f '[/]tmp/enrollment-transport'; route -n add -host $origin_ip 10.0.2.2 >/dev/null 2>&1; route -n get $origin_ip | grep -q 'gateway: 10.0.2.2'" 30000 | jq -e '.code==0' >/dev/null
for n in openwrt relay-a residential relay-b; do
  node "$lab/personal_network_lab.cjs" command "$n" "ip route replace $origin_ip/32 via 10.0.2.2 dev eth0" 30000 | jq -e '.code==0' >/dev/null
done
