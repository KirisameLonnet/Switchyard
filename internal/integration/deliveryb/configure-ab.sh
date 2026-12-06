#!/bin/sh
set -eu
swyab_lab=${SWITCHYARD_PERSONAL_LAB:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
export SWITCHYARD_PERSONAL_LAB="$swyab_lab"
export SWITCHYARD_PERSONAL_ASSETS_PORT="${SWITCHYARD_PERSONAL_ASSETS_PORT:-18117}"
for retry in $(seq 1 400); do
    grep -q 'All appliance consoles are ready' "$swyab_lab/gns3.log" && break
    test -s "$swyab_lab/gns3.pid" && kill -0 "$(cat "$swyab_lab/gns3.pid")" || [ "$retry" -lt 30 ] || exit 1
    sleep 3
done
grep -q 'All appliance consoles are ready' "$swyab_lab/gns3.log"
node "$swyab_lab/personal_network_configure.cjs" internet relay-a relay-b residential restricted-site
node "$swyab_lab/personal_network_configure.cjs" openwrt &
wrt=$!
node "$swyab_lab/personal_network_configure.cjs" opnsense &
pf=$!
wait "$wrt"
wait "$pf"
if [ -n "${SWITCHYARD_PERSONAL_ACTIVE_CLIENTS:-}" ]; then
    set -f
    # shellcheck disable=SC2086
    node "$swyab_lab/personal_network_configure.cjs" $SWITCHYARD_PERSONAL_ACTIVE_CLIENTS
    set +f
else
    node "$swyab_lab/personal_network_configure.cjs" lan-pf-1 lan-pf-2 lan-pf-3 lan-pf-4 lan-pf-5 lan-wrt-1 lan-wrt-2 lan-wrt-3 lan-wrt-4 lan-wrt-5 wg-pf-1 wg-pf-2 wg-wrt-1 wg-wrt-2 wg-wrt-3
fi
node "$swyab_lab/personal_network_configure.cjs" dhcp
node "$swyab_lab/personal_network_lab.cjs" command opnsense "set -e; fetch -q -o /tmp/pf-neutral.php http://10.0.2.2:$SWITCHYARD_PERSONAL_ASSETS_PORT/pf-neutral.php; php /tmp/pf-neutral.php; service configd restart; configctl filter reload" > "$swyab_lab/pf-neutral.log"
