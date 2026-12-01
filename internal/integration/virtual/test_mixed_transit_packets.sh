#!/bin/sh
# One real OPNsense guest, one real Linux router, two isolated endpoint namespaces.
set -eu
umask 077
if [ "${1:-}" != --network ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  : "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
  : "${SWITCHYARD_OPNSENSE_LAB_DISK:?set the verified export-lab qcow2 disk}"
  : "${SWITCHYARD_OPNSENSE_LAB_SHA256:?set the derived lab disk SHA256}"
  test "$(id -u)" -ne 0
  test -r /dev/kvm
  test -w /dev/kvm
  test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
  case "$SWITCHYARD_OPNSENSE_LAB_SHA256" in *[!0-9a-f]*|'') exit 2 ;; esac
  test "${#SWITCHYARD_OPNSENSE_LAB_SHA256}" -eq 64
  printf '%s  %s\n' "$SWITCHYARD_OPNSENSE_LAB_SHA256" "$SWITCHYARD_OPNSENSE_LAB_DISK" | sha256sum -c -
  qemu-img info --output=json "$SWITCHYARD_OPNSENSE_LAB_DISK" |
    jq -e '.format == "qcow2" and (has("backing-filename") | not)' >/dev/null

  cd "$root"
  # All Ethernet socket names must fit sockaddr_un and match in both sandboxes.
  work=$(mktemp -d /tmp/swy-mixed.XXXXXX)
  vm_pid=''
  console_pid=''
  lab_pid=''
  finish() {
    result=$?
    for pid in "$lab_pid" "$console_pid" "$vm_pid"; do
      if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
    done
    if [ "$result" -ne 0 ] || [ "${SWITCHYARD_KEEP_TEST_LOGS:-0}" = 1 ]; then
      printf 'Private mixed transit fixture files at %s\n' "$work"
      if [ "$result" -ne 0 ]; then
        for log in "$work/vm.log" "$work"/*.relay.log "$work/opnsense.serial"; do
          if [ -f "$log" ]; then tail -45 "$log" >&2; fi
        done
      fi
    else
      rm -rf -- "$work"
    fi
  }
  trap finish EXIT
  trap 'exit 1' HUP INT TERM
  mkdir "$work/payload"
  fixture="$root/internal/integration/virtual"
  GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/payload/switchyard" ./cmd/switchyard
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/ethernetlab" ./internal/integration/virtual/ethernetlab
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/kernel.test" ./internal/integration/virtual
  cp "$fixture/mixed_transit_opnsense_guest.sh" "$work/payload/mixed-transit.sh"
  cp "$fixture/mixed_transit_pf_evidence.sh" "$work/payload/pf-evidence.sh"
  mkisofs -quiet -R -o "$work/probe.iso" "$work/payload"
  host_ns=$(readlink /proc/self/ns/net)
  unshare --user --map-root-user --net --pid --mount-proc --kill-child \
    "$fixture/test_mixed_transit_packets.sh" --network "$work" "$host_ns" &
  lab_pid=$!
  for attempt in $(seq 1 80); do
    if [ -S "$work/lan.peer" ] && [ -S "$work/exit.peer" ]; then break; fi
    kill -0 "$lab_pid"
    sleep .05
  done
  test -S "$work/lan.peer"
  test -S "$work/exit.peer"
  bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin --setenv HOST_NS "$host_ns" --setenv TMPDIR /tmp \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /var/tmp --tmpfs /etc \
    --ro-bind "$SWITCHYARD_QEMU_ROOT" /toolkit --ro-bind "$SWITCHYARD_OPNSENSE_LAB_DISK" /lab.qcow2 \
    --bind "$work" "$work" --chdir "$work" /bin/sh -ec '
      test "$(readlink /proc/self/ns/net)" != "$HOST_NS"
      test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
      test ! -S /run/docker.sock
      exec /usr/lib/ld-linux-x86-64.so.2 --library-path /toolkit/usr/lib:/usr/lib \
        /toolkit/usr/bin/qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 2048 -smp 2 \
        -nodefaults -display none -no-reboot -L /toolkit/usr/share/qemu \
        -chardev "socket,id=console,path=$1/console.sock,server=on,wait=on" -serial chardev:console \
        -snapshot -drive if=virtio,format=qcow2,file=/lab.qcow2 \
        -drive "if=virtio,format=raw,readonly=on,file=$1/probe.iso" \
        -netdev "dgram,id=lan,local.type=unix,local.path=$1/lan.vm,remote.type=unix,remote.path=$1/lan.peer" \
        -device virtio-net-pci,netdev=lan \
        -netdev "dgram,id=exit,local.type=unix,local.path=$1/exit.vm,remote.type=unix,remote.path=$1/exit.peer" \
        -device virtio-net-pci,netdev=exit
    ' sh "$work" > "$work/vm.log" 2>&1 &
  vm_pid=$!
  node "$fixture/mixed_transit_console.cjs" "$work" &
  console_pid=$!
  wait "$lab_pid"
  lab_pid=''
  wait "$console_pid"
  console_pid=''
  grep -E '^\{"schemaVersion":|^PF |^OPNsense |^14\.' "$work/opnsense.serial" | tr -d '\r'
  sha256sum "$work/opnsense.serial"
  echo 'Two real native routers forwarded IPv4 and IPv6 to an independent exit, detected a Linux return-only failure, and recovered.'
  exit
fi

test "$#" = 3
work=$2
host_ns=$3
router_ns=$(readlink /proc/self/ns/net)
test "$(id -u)" = 0
test "$router_ns" != "$host_ns"
test "$(ip -j link show | jq -r 'map(.ifname) | join(",")')" = lo
awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map
nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null

children=''
reap() {
  for pid in $children; do kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; done
}
trap reap EXIT
trap 'exit 1' HUP INT TERM
start_endpoint() {
  name=$1
  mkfifo "$work/$name.hold"
  unshare --net sh -ec 'touch "$1"; exec cat "$2"' sh "$work/$name.ready" "$work/$name.hold" &
  endpoint=$!
  children="$endpoint $children"
  for attempt in $(seq 1 60); do
    if [ -f "$work/$name.ready" ]; then break; fi
    kill -0 "$endpoint"
    sleep .05
  done
  test -f "$work/$name.ready"
  endpoint_ns=$(readlink "/proc/$endpoint/ns/net")
  test "$endpoint_ns" != "$host_ns"
  test "$endpoint_ns" != "$router_ns"
  test "$(nsenter -t "$endpoint" -n ip -o link show | wc -l)" -eq 1
  nsenter -t "$endpoint" -n ip link set lo up
}
start_endpoint client
client=$endpoint
start_endpoint egress
egress=$endpoint
in_client() { nsenter -t "$client" -n "$@"; }
in_exit() { nsenter -t "$egress" -n "$@"; }
ip link set lo up
ip link add lan-out type veth peer name client-lan
ip link set client-lan netns "$client"
ip link add pf-link type veth peer name wire-lan
in_exit ip link add exit-lan type veth peer name wire-exit
for link in lan-out pf-link wire-lan; do ip link set "$link" up; done
in_client ip link set client-lan up
for link in exit-lan wire-exit; do in_exit ip link set "$link" up; done
for link in pf-link wire-lan; do ethtool -K "$link" tx off tso off gso off gro off >/dev/null; done
for link in exit-lan wire-exit; do in_exit ethtool -K "$link" tx off tso off gso off gro off >/dev/null; done
printf '1\n' > /proc/sys/net/ipv4/ip_forward
printf '1\n' > /proc/sys/net/ipv6/conf/all/forwarding
ip addr add 192.0.2.1/24 dev lan-out
ip -6 addr add 2001:db8:100::1/64 dev lan-out nodad
ip addr add 198.51.100.1/30 dev pf-link
ip -6 addr add 2001:db8:200::1/64 dev pf-link nodad
ip route add 203.0.113.64/28 via 198.51.100.2 dev pf-link
ip -6 route add 2001:db8:300::/64 via 2001:db8:200::2 dev pf-link
for host in 42 43 44; do
  in_client ip addr add "192.0.2.$host/24" dev client-lan
  in_client ip -6 addr add "2001:db8:100::$host/64" dev client-lan nodad
done
in_client ip route add 203.0.113.64/28 via 192.0.2.1 dev client-lan
in_client ip -6 route add 2001:db8:300::/64 via 2001:db8:100::1 dev client-lan
in_exit ip addr add 203.0.113.66/28 dev exit-lan
in_exit ip -6 addr add 2001:db8:300::66/64 dev exit-lan nodad
in_exit ip route add 192.0.2.0/24 via 203.0.113.65 dev exit-lan
in_exit ip -6 route add 2001:db8:100::/64 via 2001:db8:300::65 dev exit-lan

nft -f - <<'NFT'
table inet mixed_fixture {
  counter send4 {}
  counter send6 {}
  counter reply4 {}
  counter reply6 {}
  counter drop4 {}
  counter drop6 {}
  chain transit {
    type filter hook forward priority filter; policy drop;
    iifname "lan-out" oifname "pf-link" ip saddr 192.0.2.43 counter name drop4 drop
    iifname "lan-out" oifname "pf-link" ip6 saddr 2001:db8:100::43 counter name drop6 drop
    iifname "lan-out" oifname "pf-link" ip saddr 192.0.2.0/24 ip daddr 203.0.113.66 tcp dport { 18081, 18082 } counter name send4 accept
    iifname "lan-out" oifname "pf-link" ip6 saddr 2001:db8:100::/64 ip6 daddr 2001:db8:300::66 tcp dport { 18081, 18082 } counter name send6 accept
    iifname "pf-link" oifname "lan-out" ip saddr 203.0.113.66 ip daddr 192.0.2.0/24 tcp sport { 18081, 18082 } counter name reply4 accept
    iifname "pf-link" oifname "lan-out" ip6 saddr 2001:db8:300::66 ip6 daddr 2001:db8:100::/64 tcp sport { 18081, 18082 } counter name reply6 accept
  }
}
NFT
"$work/ethernetlab" link wire-lan "$work/lan.peer" "$work/lan.vm" > "$work/lan.relay.log" 2>&1 &
children="$! $children"
nsenter -t "$egress" -n "$work/ethernetlab" link wire-exit "$work/exit.peer" "$work/exit.vm" > "$work/exit.relay.log" 2>&1 &
children="$! $children"
nsenter -t "$egress" -n "$work/ethernetlab" serve \
  203.0.113.66:18081 203.0.113.66:18082 '[2001:db8:300::66]:18081' '[2001:db8:300::66]:18082' &
children="$! $children"
for attempt in $(seq 1 660); do
  if [ -f "$work/opnsense-ready" ] && [ -S "$work/lan.peer" ] && [ -S "$work/exit.peer" ]; then break; fi
  test ! -f "$work/opnsense-failed"
  for pid in $children; do kill -0 "$pid"; done
  sleep .15
done
test -f "$work/opnsense-ready"
test -S "$work/lan.peer"
test -S "$work/exit.peer"

get() {
  in_client curl --noproxy '*' --silent --show-error --fail --connect-timeout 2 --max-time 3 \
    --interface "$1" "http://$2:$3/"
}
allowed() {
  response=$(get "$1" "$2" 18081)
  test "$response" = "isolated-egress $1"
  printf 'TCP %s -> %s:18081: %s\n' "$1" "$2" "$response"
}
denied() {
  status=0
  get "$1" "$2" "$3" > "$work/connect.out" 2> "$work/connect.err" || status=$?
  if [ "$status" != 28 ] || [ -s "$work/connect.out" ]; then
    printf 'Unexpected TCP denial result %s for %s -> %s:%s\n' "$status" "$1" "$2" "$3" >&2
    cat "$work/connect.out" "$work/connect.err" >&2
    return 1
  fi
  printf 'TCP %s -> %s:%s timed out\n' "$1" "$2" "$3"
}
observe_kernel() {
  SWITCHYARD_MIXED_PHASE="$1" SWITCHYARD_MIXED_PARENT_NS="$host_ns" \
    "$work/kernel.test" -test.v -test.run '^TestMixedTransitReturnKernel$' -test.timeout 10s
}
wait_pf_recheck() {
  for attempt in $(seq 1 80); do
    if [ -f "$work/$1-pf-rechecked" ]; then return; fi
    test ! -f "$work/opnsense-failed"
    sleep .15
  done
  printf 'PF did not finish checking its native return FIB during %s\n' "$1" >&2
  return 1
}
observe_kernel ready > "$work/linux-before.log"
cat "$work/linux-before.log"
allowed 192.0.2.42 203.0.113.66
allowed 2001:db8:100::42 '[2001:db8:300::66]'
denied 192.0.2.43 203.0.113.66 18081
denied 2001:db8:100::43 '[2001:db8:300::66]' 18081
denied 192.0.2.42 203.0.113.66 18082
denied 2001:db8:100::42 '[2001:db8:300::66]' 18082

ip route add 192.0.2.42/32 via 192.0.2.254 dev lan-out
touch "$work/fault-v4"
observe_kernel fault-v4
denied 192.0.2.42 203.0.113.66 18081
allowed 2001:db8:100::42 '[2001:db8:300::66]'
allowed 192.0.2.44 203.0.113.66
wait_pf_recheck fault-v4
ip route del 192.0.2.42/32 via 192.0.2.254 dev lan-out

ip -6 route add 2001:db8:100::42/128 via 2001:db8:100::bad dev lan-out
touch "$work/fault-v6"
observe_kernel fault-v6
denied 2001:db8:100::42 '[2001:db8:300::66]' 18081
allowed 192.0.2.42 203.0.113.66
allowed 2001:db8:100::44 '[2001:db8:300::66]'
wait_pf_recheck fault-v6
ip -6 route del 2001:db8:100::42/128 via 2001:db8:100::bad dev lan-out

observe_kernel ready > "$work/linux-restored.log"
cat "$work/linux-restored.log"
before=$(awk '/Linux transit proof/ {print $NF}' "$work/linux-before.log")
restored=$(awk '/Linux transit proof/ {print $NF}' "$work/linux-restored.log")
test "${#before}" = 64
test "$before" = "$restored"
allowed 192.0.2.42 203.0.113.66
allowed 2001:db8:100::42 '[2001:db8:300::66]'
nft -j list counters inet mixed_fixture | jq -er '
  [.nftables[].counter | select(. != null)] |
  if (map(.name) | sort) == ["drop4","drop6","reply4","reply6","send4","send6"] and all(.packets > 0)
  then .[] | "nft " + .name + " packets " + (.packets | tostring)
  else error("missing native forwarding and drop counters") end'
touch "$work/traffic-done"
