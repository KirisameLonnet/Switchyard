#!/bin/sh
# Runs inside an empty, disposable namespace. A veth is the only data link.
set -eu
umask 077
test "$(readlink /proc/self/ns/net)" != "$TEST_PARENT_NET_NS"
test "$(ip -j link show | jq -r 'map(.ifname) | join(",")')" = lo
direction=$1
profile=$2
routed_reboot=$3
peer_name=${4:-/exchange/$direction-router.sock}
link_pid=''
server_pid=''
session_pids=''
cleanup() {
  result=$?
  if [ "$result" -ne 0 ]; then printf '%s\n' "$result" > "/exchange/packet-$direction-failed"; fi
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || :; fi
  if [ -n "$link_pid" ]; then kill "$link_pid" 2>/dev/null || :; fi
  for session_pid in $session_pids; do kill "$session_pid" 2>/dev/null || :; done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

ip link set lo up
ip link add probe type veth peer name wire
ip link set wire up
ip link set probe up
ethtool -K probe tx off tso off gso off gro off
ethtool -K wire tx off tso off gso off gro off
case "$direction" in
  out)
    ip address add 198.51.100.2/24 dev probe
    ip -6 address add 2001:db8:2::2/64 dev probe nodad
    ip route add 10.0.0.0/24 via 198.51.100.1
    ip route add 10.0.1.0/24 via 198.51.100.1
    ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
    ip -6 route add 2001:db8:9::/64 via 2001:db8:2::1
    set -- 198.51.100.2:18081 198.51.100.2:18082 '[2001:db8:2::2]:18081' '[2001:db8:2::2]:18082'
    if [ "$profile" = routed-lease ]; then
      ip address add 198.51.100.3/24 dev probe
      ip -6 address add 2001:db8:2::3/64 dev probe nodad
      ip address add 203.0.113.20/32 dev lo
      ip -6 address add 2001:db8:99::20/128 dev lo nodad
      set -- "$@" 203.0.113.20:18081 203.0.113.20:18082 '[2001:db8:99::20]:18081' '[2001:db8:99::20]:18082'
    fi
    /probe serve "$@" &
    server_pid=$!
    ;;
  in)
    ip address add 10.0.0.42/24 dev probe
    ip address add 10.0.1.42/24 dev probe
    ip -6 address add 2001:db8:1::42/64 dev probe nodad
    ip -6 address add 2001:db8:9::42/64 dev probe nodad
    ip route add 198.51.100.2/32 via 10.0.0.17
    ip -6 route add 2001:db8:2::2/128 via 2001:db8:1::17
    if [ "$profile" = routed-lease ]; then
      ip route add 203.0.113.20/32 via 10.0.0.17
      ip -6 route add 2001:db8:99::20/128 via 2001:db8:1::17
    fi
    ;;
  *) exit 2 ;;
esac
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
/probe link wire "/exchange/$direction-peer.sock" "/exchange/$direction-router.sock" "$peer_name" &
link_pid=$!
if [ "$direction" = out ]; then
  wait "$server_pid"
  exit 1
fi

get() { curl --noproxy '*' --silent --show-error --fail --connect-timeout 2 --max-time 3 --interface "$1" "http://$2:$3/"; }
allowed() {
  if response=$(get "$1" "$2" 18081) && [ "$response" = "isolated-egress $1" ]; then return; fi
  printf 'Unexpected allowed response for %s -> %s: %s\n' "$1" "$2" "$response" >&2
  return 1
}
denied() {
  status=0
  get "$1" "$2" "$3" > /tmp/probe-denied-out 2> /tmp/probe-denied-err || status=$?
  if test "$status" "$4" "$5" && test ! -s /tmp/probe-denied-out; then return; fi
  printf 'Expected denial for %s -> %s:%s, got exit %s\n' "$1" "$2" "$3" "$status" >&2
  return 1
}
wait_signal() {
  for attempt in $(seq 1 650); do
    if [ -f "/exchange/$1" ]; then return; fi
    kill -0 "$link_pid"
    sleep .1
  done
  printf 'The isolated peer did not receive %s\n' "$1" >&2
  return 1
}
start_session() {
  /probe session "$1" "$2" "/exchange/packets-$3" "/exchange/$4" "$5" &
  session_pids="$session_pids $!"
}

join_sessions() {
  for session_pid in $session_pids; do wait "$session_pid"; done
  session_pids=''
}

start_routed_sessions() {
  target_phase=$1
  managed_result=$2
  start_session 10.0.0.42 203.0.113.20:18081 "$target_phase" "$target_phase-managed4" "$managed_result"
  start_session 2001:db8:1::42 '[2001:db8:99::20]:18081' "$target_phase" "$target_phase-managed6" "$managed_result"
  start_session 10.0.1.42 203.0.113.20:18081 "$target_phase" "$target_phase-local4" allow
  start_session 2001:db8:9::42 '[2001:db8:99::20]:18081' "$target_phase" "$target_phase-local6" allow
  for witness in managed4 managed6 local4 local6; do wait_signal "$target_phase-$witness"; done
}

wait_signal packets-before
for attempt in $(seq 1 5); do
  if allowed 10.0.0.42 198.51.100.2 && allowed 2001:db8:1::42 '[2001:db8:2::2]'; then break; fi
  sleep .2
done
allowed 10.0.0.42 198.51.100.2
allowed 2001:db8:1::42 '[2001:db8:2::2]'
allowed 10.0.1.42 198.51.100.2
allowed 2001:db8:9::42 '[2001:db8:2::2]'
denied 10.0.1.42 198.51.100.2 18082 -gt 0
denied 2001:db8:9::42 '[2001:db8:2::2]' 18082 -gt 0
if [ "$profile" = traffic-uci ] || [ "$profile" = traffic-luci ]; then
  start_session 10.0.0.42 198.51.100.2:18081 after managed-v4-ready drop
  start_session 2001:db8:1::42 '[2001:db8:2::2]:18081' after managed-v6-ready drop
  start_session 10.0.1.42 198.51.100.2:18081 after local-v4-ready allow
  start_session 2001:db8:9::42 '[2001:db8:2::2]:18081' after local-v6-ready allow
  for socket in managed-v4-ready managed-v6-ready local-v4-ready local-v6-ready; do wait_signal "$socket"; done
fi
touch /exchange/packets-before-checked

wait_signal packets-after
denied 10.0.0.42 198.51.100.2 18081 -eq 28
denied 2001:db8:1::42 '[2001:db8:2::2]' 18081 -eq 28
allowed 10.0.1.42 198.51.100.2
allowed 2001:db8:9::42 '[2001:db8:2::2]'
denied 10.0.1.42 198.51.100.2 18082 -gt 0
denied 2001:db8:9::42 '[2001:db8:2::2]' 18082 -gt 0
join_sessions
echo 'Real IPv4 and IPv6 endpoints traversed OpenWrt before install. Active fw4 blocked both managed sources and preserved independent allowed and native denied traffic.'
touch /exchange/packets-after-checked

if [ "$profile" = routed-lease ] && [ "$routed_reboot" = 1 ]; then
  wait_signal packets-routed-boot-restored
  allowed 10.0.1.42 203.0.113.20
  allowed 2001:db8:9::42 '[2001:db8:99::20]'
  denied 10.0.0.42 203.0.113.20 18081 -eq 28
  denied 2001:db8:1::42 '[2001:db8:99::20]' 18081 -eq 28
  echo 'After the real routed reboot, the signed block rejected both managed paths and the independent main-table paths still reached the peer.'
  touch /exchange/packets-routed-boot-restored-checked
  exit 0
fi

if [ "$profile" = routed-lease ]; then
  for phase in routed-active routed-reload routed-link-down routed-link-restored routed-terminal routed-guard; do
    wait_signal "packets-$phase"
    if [ "$phase" = routed-link-down ]; then
      denied 10.0.0.42 203.0.113.20 18081 -gt 0
      denied 2001:db8:1::42 '[2001:db8:99::20]' 18081 -gt 0
      denied 10.0.1.42 203.0.113.20 18081 -gt 0
      denied 2001:db8:9::42 '[2001:db8:99::20]' 18081 -gt 0
      touch "/exchange/packets-$phase-checked"
      continue
    fi
    allowed 10.0.1.42 203.0.113.20
    allowed 2001:db8:9::42 '[2001:db8:99::20]'
    if [ "$phase" = routed-active ] || [ "$phase" = routed-reload ] || [ "$phase" = routed-link-restored ]; then
      allowed 10.0.0.42 203.0.113.20
      allowed 2001:db8:1::42 '[2001:db8:99::20]'
      denied 10.0.0.42 203.0.113.20 18082 -gt 0
      denied 2001:db8:1::42 '[2001:db8:99::20]' 18082 -gt 0
      denied 10.0.0.42 198.51.100.2 18081 -eq 28
      denied 2001:db8:1::42 '[2001:db8:2::2]' 18081 -eq 28
    else
      denied 10.0.0.42 203.0.113.20 18081 -gt 0
      denied 2001:db8:1::42 '[2001:db8:99::20]' 18081 -gt 0
    fi
    case "$phase" in
      routed-active) start_routed_sessions routed-reload allow ;;
      routed-link-restored) start_routed_sessions routed-guard drop ;;
      routed-reload|routed-guard) join_sessions ;;
    esac
    touch "/exchange/packets-$phase-checked"
  done
  echo 'OpenWrt routed the exact dual-stack pairs through the selected next hops, preserved native rejection and blocked fallback with or without the terminal rules.'
  echo 'OpenWrt preserved established dual-stack sockets across fw4 reload, recovered on netifd link up, and blocked managed established sockets with the wrong next hop while independent sockets continued.'
fi

if [ "$profile" = successor ]; then
  wait_signal packets-preupdate
  /probe session 10.0.1.42 198.51.100.2:18081 /exchange/packets-update /exchange/successor-v4-ready drop &
  session_pids="$session_pids $!"
  /probe session 2001:db8:9::42 '[2001:db8:2::2]:18081' /exchange/packets-update /exchange/successor-v6-ready drop &
  session_pids="$session_pids $!"
  wait_signal successor-v4-ready
  wait_signal successor-v6-ready
  touch /exchange/packets-preupdate-checked

  for phase in update rollback reboot remove; do
    wait_signal "packets-$phase"
    allowed 10.0.0.42 198.51.100.2
    allowed 2001:db8:1::42 '[2001:db8:2::2]'
    denied 10.0.0.42 198.51.100.2 18082 -gt 0
    denied 2001:db8:1::42 '[2001:db8:2::2]' 18082 -gt 0
    if [ "$phase" = remove ]; then
      allowed 10.0.1.42 198.51.100.2
      allowed 2001:db8:9::42 '[2001:db8:2::2]'
    else
      denied 10.0.1.42 198.51.100.2 18081 -eq 28
      denied 2001:db8:9::42 '[2001:db8:2::2]' 18081 -eq 28
    fi
    join_sessions
    touch "/exchange/packets-$phase-checked"
  done
  echo 'OpenWrt successors changed dual-stack forwarding for new and established connections, preserved native service denial and restored native forwarding on removal.'
fi
