# Sourced by the signed Alpine fixture with exactly one isolated control NIC.
ip addr add 10.0.2.15/24 dev eth0
ip link set eth0 up
ip link add control-root type veth peer name control-node
ip link set control-node netns sender
ip addr add 192.0.2.209/30 dev control-root
ip link set control-root up
ip -n sender addr add 192.0.2.210/30 dev control-node
ip -n sender link set control-node up
ip -n sender route add 10.0.2.2/32 via 192.0.2.209
sysctl -w net.ipv4.ip_forward=1
nft -f - <<'NFT'
table ip isolated_control {
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "control-root" oifname "eth0" ip saddr 192.0.2.210 ip daddr 10.0.2.2 accept
    iifname "eth0" oifname "control-root" ct state established accept
  }
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" ip saddr 192.0.2.210 ip daddr 10.0.2.2 snat to 10.0.2.15
  }
}
NFT
mkdir -m 0700 /run/wg-client /run/wg-journal
for credential in /mnt/switchyard/wg-client/*; do
  cp "$credential" /run/wg-client/
  chmod 0600 "/run/wg-client/${credential##*/}"
done

ip netns exec receiver /mnt/switchyard/routedprobe echo udp4 "$remote4:4444" udp6 "[$remote6]:4444" > /run/wg-extra-echo.log 2>&1 &
for attempt in $(seq 1 20); do
  if grep -qx ready /run/wg-extra-echo.log; then break; fi
  sleep .1
done
grep -qx ready /run/wg-extra-echo.log
extra4() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp4 "$remote4:4444" 96 "$local4"; }
extra6() { ip netns exec ingress /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6]:4444" 96 "$local6"; }
extra4
extra6
if [ -r /mnt/switchyard/choice.sh ]; then
  . /mnt/switchyard/choice.sh
  prepare_wireguard_choice
  run_wireguard_native choice-primary
else
  run_wireguard_native stage
fi
scope=$(ip netns exec sender stat -L -c '%d %i' /proc/thread-self/ns/net)
printf 'SWY_WG_LIVE_SCOPE={"device":%s,"inode":%s,"nftPath":"%s"}\n' "${scope% *}" "${scope#* }" "$(command -v nft)"

# The serial exchange carries requests and receipts only. Client keys are on the read-only ISO.
read_config() {
  while IFS= read -r part && [ -n "$part" ]; do
    printf %s "$part"
    echo SWY_WG_CHUNK_READ >&2
  done | base64 -d > "$1"
  test -s "$1"
}
stty -echo -ixon -ixoff
echo SWY_WG_AWAIT_CONFIG
read_config /run/wg-wrong-scope.json
read_config /run/wg-formal.json
native_prepare() {
  ip netns exec sender /mnt/switchyard/switchyard node-routed-prepare --config "$1"
}
native_apply() {
  ip netns exec sender /mnt/switchyard/switchyard node-routed-apply --config "$1" \
    --sign-key /run/wg-client/routed-signing.seed
}
reject 'routed assignment is stale or not authorized for this node scope' native_prepare /run/wg-wrong-scope.json
extra4
extra6
native_prepare /run/wg-formal.json > /run/wg-prepared.json
grep -Fq '"nodeFence":1,"revision":1' /run/wg-prepared.json
native_apply /run/wg-formal.json > /dev/null
native_apply /run/wg-formal.json > /run/wg-confirmed.json
if [ -r /mnt/switchyard/choice.sh ]; then
  exercise_wireguard_choice
  return 0
fi
forward4
forward6
if [ "${SWY_WG_COMPILE_INTERVAL:-0}" = 1 ]; then
  alternate_sources4
  alternate_sources6
fi
reject 'i/o timeout' extra4
reject 'i/o timeout' extra6
echo 'The live signed guest recovered a discarded native apply reply. Both previously reachable out-of-policy ports are now denied.'

reject_apply() {
  if native_apply /run/wg-formal.json > /run/wg-rejected-proof.json 2> /run/wg-rejected.log ||
    [ -s /run/wg-rejected-proof.json ] || ! grep -Fq "$1" /run/wg-rejected.log; then
    cat /run/wg-rejected.log >&2
    return 1
  fi
}
leased_destination4=${wg_destination4:-$remote4/32}
bad_gateway4=${remote4_second:-198.19.0.9}
ip -n sender route replace "$leased_destination4" via "$bad_gateway4" dev swy-private onlink table 99 proto static
reject_apply 'leased direct WireGuard path could not be verified'
reject 'i/o timeout' forward4
forward6
ip -n sender route replace "$leased_destination4" dev swy-private table 99 proto static
if [ "${SWY_WG_COMPILE_INTERVAL:-0}" = 1 ]; then
  ip -n sender route add "$remote4_second/32" via "$remote4" dev swy-private onlink table 99 proto static
  reject_apply 'leased WireGuard path does not cover the destination range'
  reject 'i/o timeout' alternate_sources4
  forward4
  ip -n sender route del "$remote4_second/32" via "$remote4" dev swy-private table 99
  echo 'The shipped v8 node rejected a real route inside the destination interval while both endpoints retained their expected routes.'
fi
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$leased_destination4"
reject_apply 'WireGuard native peer or allowed destinations could not be verified'
reject 'i/o timeout' forward6
forward4
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote_allowed"
native_apply /run/wg-formal.json | cmp - /run/wg-confirmed.json
forward4
forward6
if [ "${SWY_WG_COMPILE_INTERVAL:-0}" = 1 ]; then
  alternate_sources4
  alternate_sources6
fi
echo 'Wrong kernel next hop and missing peer prefix denied affected traffic and produced no signed receipt. Recovery reproduced the exact original receipt.'
printf 'SWY_WG_SIGNED_RECEIPT=%s\n' "$(cat /run/wg-confirmed.json)"
