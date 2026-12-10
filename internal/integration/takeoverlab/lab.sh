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
runtime=$(sed -n 's/.*"runtimeDir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$topology")
if [ -z "$runtime" ]; then
  echo "cannot read runtimeDir from $topology" >&2
  exit 2
fi

sudo_run() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

build() {
  work=${TMPDIR:-/tmp}/swy-takeover-labctl
  mkdir -p "$work"
  (cd "$repo" && CGO_ENABLED=0 go build -o "$work/labctl" ./internal/integration/takeoverlab/labctl)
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
