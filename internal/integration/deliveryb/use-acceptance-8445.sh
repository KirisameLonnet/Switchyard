#!/bin/sh
set -eu
listen_ip=${SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP:-127.0.0.1}
listen_port=${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8517}
origin_ip=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-192.168.10.14}
origin_port=${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT:-8445}
dev_unit=${SWITCHYARD_DEV_CONTROL_UNIT:-switchyard-dev-control.service}
relay_unit=${SWITCHYARD_ACCEPTANCE_RELAY_UNIT:-switchyard-delivery-b-8445.service}

if [ -n "${SWITCHYARD_BACKUP_POINTER:-}" ] && [ -s "$SWITCHYARD_BACKUP_POINTER" ]; then
    backup=$(cat "$SWITCHYARD_BACKUP_POINTER")
    (cd "$backup" && sha256sum -c checksums.sha256 >/dev/null)
fi

curl -kfsS --max-time 5 "https://$listen_ip:$listen_port/login" -o /dev/null
if ! systemctl --user is-active --quiet "$relay_unit"; then
    if systemctl --user is-active --quiet "$dev_unit"; then
        systemctl --user stop "$dev_unit"
    fi
    systemctl --user reset-failed "$relay_unit" 2>/dev/null || :
    if ! systemd-run --user --unit="${relay_unit%.service}" --property=Restart=on-failure \
         /usr/bin/socat "TCP4-LISTEN:$origin_port,bind=0.0.0.0,reuseaddr,fork" "TCP4:$listen_ip:$listen_port"; then
        systemctl --user start "$dev_unit" 2>/dev/null || :
        exit 1
    fi
fi
curl -kfsS --retry 3 --retry-connrefused --max-time 5 "https://$origin_ip:$origin_port/login" -o /dev/null
