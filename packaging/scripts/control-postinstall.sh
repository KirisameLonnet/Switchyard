#!/bin/sh
set -e

# The common package normally creates this identity. Keep the control package
# installable on its own and make the credential-bearing files private to the
# user that the systemd units run as.
if ! getent group switchyard >/dev/null 2>&1; then
	groupadd --system switchyard
fi
if ! id -u switchyard >/dev/null 2>&1; then
	useradd --system --gid switchyard --home-dir /var/lib/switchyard --shell /usr/sbin/nologin switchyard
fi

install -d -m 0750 -o root -g switchyard /etc/switchyard
install -d -m 0750 -o root -g switchyard /etc/switchyard/pki
# Textfile collector directory for backup metrics; group-writable so the
# backup job can replace its file without running as root.
install -d -m 0775 -o root -g switchyard /var/lib/node_exporter/textfile_collector
# Where the peer site copies its backups to (see pg-backup.env).
install -d -m 0750 -o switchyard -g switchyard /srv/switchyard/peer-backup

for file in \
	/etc/switchyard/etcd-intent.yaml \
	/etc/switchyard/etcd-recovery.yaml \
	/etc/switchyard/backup.json \
	/etc/switchyard/pg-backup.env \
	/etc/switchyard/serve.json \
	/etc/switchyard/serve-api.json \
	/etc/switchyard/serve-compiler.json \
	/etc/switchyard/serve-coordinator.json; do
	[ -f "$file" ] || continue
	chown switchyard:switchyard "$file"
	chmod 0600 "$file"
done

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
