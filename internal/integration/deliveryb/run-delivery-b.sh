#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
REPO_ROOT=${SWITCHYARD_REPO_ROOT:-$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)}

usage() {
  cat <<'EOF'
Usage: run-delivery-b.sh [mode]

Modes:
  full            Launch the full Delivery B GNS3 acceptance flow (default)
  local-underlay  Run tunnel-preflight.cjs local against an existing SWITCHYARD_PERSONAL_LAB
  stages          Run rehearsal-stages.sh against an existing SWITCHYARD_PERSONAL_LAB
  use-8445        Point origin port (default 8445) to the Delivery B acceptance controller
  restore-8445    Restore origin port (default 8445) back to the standing dev controller
  cleanup         Stop and remove the GNS3 lab in SWITCHYARD_PERSONAL_LAB
  --help, -h      Show this help message

Key environment variables:
  SWITCHYARD_PERSONAL_LAB        Existing or target lab working directory
  SWITCHYARD_PRIOR_LAB           Directory providing prebuilt lab media (payload.iso, enrollment-transport-*, personallab)
  SWITCHYARD_BROWSER_DIR         Directory containing node_modules/playwright
  SWITCHYARD_NIGHT_CANDIDATE     Git commit/ref to archive and test (default: HEAD)
  SWITCHYARD_NIGHT_RUNNER        Stage script: rehearsal-stages.sh | cross-site-dns-stages.sh | import-mesh-account-stages.sh
  DOCKER_HOST                    Rootless Docker socket (default: unix://$HOME/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock)
  SWITCHYARD_ETCD_TEST_BINARY    Path to etcd binary (default: $HOME/.cache/switchyard/isolated-tmp/etcd-3.6.17/etcd)
EOF
}

mode=${1:-full}
case "$mode" in
  -h|--help|help)
    usage
    exit 0
    ;;
  full)
    export SWITCHYARD_REPO_ROOT="$REPO_ROOT"
    export SWITCHYARD_DELIVERY_B_DIR="$SCRIPT_DIR"
    exec sh "$SCRIPT_DIR/launch.sh"
    ;;
  local-underlay)
    : "${SWITCHYARD_PERSONAL_LAB:?SWITCHYARD_PERSONAL_LAB must point to a running Delivery B lab directory}"
    exec node "$SCRIPT_DIR/tunnel-preflight.cjs" local
    ;;
  stages)
    : "${SWITCHYARD_PERSONAL_LAB:?SWITCHYARD_PERSONAL_LAB must point to a running Delivery B lab directory}"
    export SWITCHYARD_DELIVERY_B_DIR="$SCRIPT_DIR"
    exec sh "$SCRIPT_DIR/${SWITCHYARD_NIGHT_RUNNER:-rehearsal-stages.sh}"
    ;;
  use-8445)
    exec sh "$SCRIPT_DIR/use-acceptance-8445.sh"
    ;;
  restore-8445)
    exec sh "$SCRIPT_DIR/restore-dev-8445.sh"
    ;;
  cleanup)
    : "${SWITCHYARD_PERSONAL_LAB:?SWITCHYARD_PERSONAL_LAB must point to a Delivery B lab directory}"
    exec sh "$SCRIPT_DIR/cleanup-ab.sh"
    ;;
  *)
    echo "Unknown mode: $mode" >&2
    usage >&2
    exit 2
    ;;
esac
