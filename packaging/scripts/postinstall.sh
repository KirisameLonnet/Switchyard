#!/bin/sh
set -e

# Refresh systemd's unit cache after installing or upgrading unit files.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
