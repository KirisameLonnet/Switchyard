#!/bin/sh
set -e

# Create the runtime identity used by the control-plane systemd units.
if ! getent group switchyard >/dev/null 2>&1; then
	groupadd --system switchyard
fi
if ! id -u switchyard >/dev/null 2>&1; then
	useradd --system --gid switchyard --home-dir /var/lib/switchyard --shell /usr/sbin/nologin switchyard
fi

install -d -m 0700 -o switchyard -g switchyard /var/lib/switchyard
install -d -m 0750 -o root -g switchyard /etc/switchyard
install -d -m 0750 -o root -g switchyard /etc/switchyard/pki

exit 0
