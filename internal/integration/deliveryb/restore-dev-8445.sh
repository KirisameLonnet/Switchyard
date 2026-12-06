#!/bin/sh
set -eu
origin_ip=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-192.168.10.14}
origin_port=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT:-8445}
dev_unit=${SWITCHYARD_DEV_CONTROL_UNIT:-switchyard-dev-control.service}
relay_unit=${SWITCHYARD_ACCEPTANCE_RELAY_UNIT:-switchyard-delivery-b-8445.service}

if systemctl --user is-active --quiet "$relay_unit"; then
    systemctl --user stop "$relay_unit"
fi
systemctl --user start "$dev_unit"
curl -kfsS --retry 3 --retry-connrefused --max-time 5 "https://$origin_ip:$origin_port/login" -o /dev/null
