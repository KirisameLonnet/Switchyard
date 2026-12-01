#!/bin/sh
# Persistent local development environment, using real isolated services.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export SWITCHYARD_CONSOLE_DEBUG=1
export SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP=${SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP:-127.0.0.1}
export SWITCHYARD_CONSOLE_DEBUG_STATE=${SWITCHYARD_CONSOLE_DEBUG_STATE:-"${XDG_CACHE_HOME:-$HOME/.cache}/switchyard/console-debug"}
exec "$root/internal/integration/orykratos/test_isolated.sh" serve-inventory-console
