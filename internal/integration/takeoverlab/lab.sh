#!/bin/sh
# One-command entry point for the takeover replica.
#
#   sh internal/integration/takeoverlab/lab.sh up
#   sh internal/integration/takeoverlab/lab.sh verify
#   sh internal/integration/takeoverlab/lab.sh reset
#   sh internal/integration/takeoverlab/lab.sh toggle tun2 down
#   sh internal/integration/takeoverlab/lab.sh shell dorm
#
# The replica lives in network namespaces on the development host and needs
# root. It never contacts any production device.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../../.." && pwd -P)
topology=${SWITCHYARD_TAKEOVER_TOPOLOGY:-$here/topology.json}
# The image cache belongs to the invoking user; root must reuse the same path.
if [ -z "${SWITCHYARD_TAKEOVER_IMAGES:-}" ] && [ -n "${SUDO_USER:-}" ]; then
  SWITCHYARD_TAKEOVER_IMAGES=$(sudo -u "$SUDO_USER" sh -c 'printf %s "$HOME"')/.cache/switchyard/images
  export SWITCHYARD_TAKEOVER_IMAGES
fi
# Package payloads live beside the images; under sudo the driver would otherwise
# look in root's home and fail to seed the guests.
if [ -z "${SWITCHYARD_TAKEOVER_PAYLOADS:-}" ] && [ -n "${SWITCHYARD_TAKEOVER_IMAGES:-}" ]; then
  SWITCHYARD_TAKEOVER_PAYLOADS=$SWITCHYARD_TAKEOVER_IMAGES/payloads
  export SWITCHYARD_TAKEOVER_PAYLOADS
fi
runtime=$(sed -n 's/.*"runtimeDir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$topology")
if [ -z "$runtime" ]; then
  echo "cannot read runtimeDir from $topology" >&2
  exit 2
fi

sudo_run() {
  # -E keeps SWITCHYARD_TAKEOVER_IMAGES (and other lab paths) pointing at the
  # invoking user's cache instead of root's home.
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo -n -E "$@"
  fi
}

build() {
  work=${TMPDIR:-/tmp}/swy-takeover-labctl
  mkdir -p "$work"
  # Build as the invoking user: running go build as root would let git update
  # the worktree index and leave root-owned files behind. -buildvcs=false also
  # keeps Go from invoking git at all.
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    sudo -u "$SUDO_USER" env CGO_ENABLED=0 GOFLAGS=-buildvcs=false \
      go -C "$repo" build -o "$work/labctl" ./internal/integration/takeoverlab/labctl
  else
    ( cd "$repo" && CGO_ENABLED=0 GOFLAGS=-buildvcs=false \
        go build -o "$work/labctl" ./internal/integration/takeoverlab/labctl )
  fi
  printf '%s\n' "$work/labctl"
}

usage() {
  cat <<'EOF'
usage: lab.sh up|reset|verify|status|toggle EXIT up|down|shell NODE

  up          build and start the whole replica (root)
  reset       remove every namespace and service (root)
  verify      run the reachability, TUN toggle, DNS and netem checks (root)
  status      print the recorded runtime state
  toggle      cut or restore one exit backend while its link stays UP (root)
  shell       open a shell inside one namespace (root)
EOF
}

command=${1:-}
case "$command" in
  up|reset|verify|toggle)
    labctl=$(build)
    sudo_run "$labctl" "$command" "$topology" "${@:2}" || exit $?
    ;;
  status)
    labctl=$(build)
    sudo_run "$labctl" status "$topology"
    ;;
  shell)
    : "${2:?node name required}"
    sudo_run ip netns exec "swy1422-$2" "${SHELL:-/bin/sh}"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage
    exit 2
    ;;
esac
