# Sourced in the signed Alpine guest. Each receiver has a separate underlay,
# WireGuard peer identity and ingress counter. Only the controlled sender has a permit.
prepare_wireguard_choice() {
  ip netns add standby
  ip link add transit-c type veth peer name transit-d
  ip link set transit-c netns sender
  ip link set transit-d netns standby
  ip -n sender addr add 198.18.2.1/30 dev transit-c
  ip -n standby addr add 198.18.2.2/30 dev transit-d
  ip -n sender link set transit-c up
  ip -n standby link set transit-d up
  ip -n standby link set lo up
  for namespace in sender standby; do
    ip -n "$namespace" link add swy-standby type wireguard
    ip -n "$namespace" link set swy-standby mtu 1420 up
    wg genkey > "/run/$namespace-standby.key"
  done
  standby_sender_key=$(wg pubkey < /run/sender-standby.key)
  standby_receiver_key=$(wg pubkey < /run/standby-standby.key)
  ip netns exec sender wg set swy-standby listen-port 51831 private-key /run/sender-standby.key \
    peer "$standby_receiver_key" endpoint 198.18.2.2:51832 allowed-ips "$remote_allowed"
  ip netns exec standby wg set swy-standby listen-port 51832 private-key /run/standby-standby.key \
    peer "$standby_sender_key" endpoint 198.18.2.1:51831 allowed-ips "$wg_source4,$wg_source6"
  for address in "$remote4" "$remote4_second"; do
    ip -n standby addr add "$address/32" dev lo
  done
  for address in "$remote6_first" "$remote6" "$remote6_second"; do
    ip -n standby -6 addr add "$address/128" dev lo nodad
  done
  ip -n standby -4 route add "$wg_source4" dev swy-standby
  ip -n standby -6 route add "$wg_source6" dev swy-standby
  for family in 4 6; do
    ip -n sender "-$family" rule add pref 1200 fwmark 0x53/0xff lookup 100
    ip -n sender "-$family" rule add pref 1201 fwmark 0x53/0xff unreachable
  done
  set_choice_table replace 100 swy-standby
  ip netns exec standby /mnt/switchyard/routedprobe echo udp4 "$remote4:4443" udp4 "$remote4_second:4443" \
    udp6 "[$remote6_first]:4443" udp6 "[$remote6]:4443" udp6 "[$remote6_second]:4443" > /run/wg-standby-echo.log 2>&1 &
  for attempt in $(seq 1 20); do
    if grep -qx ready /run/wg-standby-echo.log; then break; fi
    sleep .1
  done
  grep -qx ready /run/wg-standby-echo.log
  for namespace in receiver standby; do
    ip netns exec "$namespace" nft -f - <<'NFT'
table inet choice_traffic {
  counter v4 {}
  counter v6 {}
  chain input {
    type filter hook input priority filter; policy accept;
    iifname { "swy-private", "swy-standby" } meta nfproto ipv4 udp dport 4443 counter name v4
    iifname { "swy-private", "swy-standby" } meta nfproto ipv6 udp dport 4443 counter name v6
  }
}
NFT
  done
  standby_scope=$(ip netns exec standby stat -L -c '%d %i' /proc/thread-self/ns/net)
  standby_sender_digest=$(printf '%s' "$standby_sender_key" | base64 -d | sha256sum | cut -d ' ' -f1)
  printf '{"namespaceDevice":%s,"namespaceInode":%s,"interface":"swy-standby","peerPublicKeySha256":"%s","destinations":["%s","%s"]}\n' \
    "${standby_scope% *}" "${standby_scope#* }" "$standby_sender_digest" "$wg_source4" "$wg_source6" > /run/wg-standby-probe.json
  ip netns exec standby /mnt/switchyard/switchyard node-wireguard-inspect --config /run/wg-standby-probe.json > /run/wg-standby-remote.json
  export SWY_WG_STANDBY_DIGEST=$(printf '%s' "$standby_receiver_key" | base64 -d | sha256sum | cut -d ' ' -f1)
}

set_choice_table() {
  ip -n sender -4 route "$1" "$wg_destination4" dev "$3" table "$2" proto static
  ip -n sender -6 route "$1" 2001:db8:80::/126 dev "$3" table "$2" proto static
}

set_choice_return_source() {
  # Keep the sender's native reverse source validation aligned with the
  # actual receiver. The unmarked route remains present during the block.
  ip -n sender -4 route replace "$wg_destination4" dev "$1"
  ip -n sender -4 route replace "$remote4/32" dev "$1"
  ip -n sender -4 route replace "$remote4_second/32" dev "$1"
  ip -n sender -6 route replace 2001:db8:80::/126 dev "$1"
  ip -n sender -6 route replace "$remote6/128" dev "$1"
  ip -n sender -6 route replace "$remote6_second/128" dev "$1"
}

choice_counter() {
  ip netns exec "$1" nft list counter inet choice_traffic "$2" | awk '/packets/ {print $2}'
}

probe_choice_path() {
  other=standby
  if [ "$1" = standby ]; then other=receiver; fi
  count4=$(choice_counter "$1" v4)
  count6=$(choice_counter "$1" v6)
  other4=$(choice_counter "$other" v4)
  other6=$(choice_counter "$other" v6)
  forward4
  alternate_sources4
  first6
  alternate_sources6
  test "$(choice_counter "$1" v4)" -ge "$((count4 + 2))"
  test "$(choice_counter "$1" v6)" -ge "$((count6 + 2))"
  test "$(choice_counter "$other" v4)" -eq "$other4"
  test "$(choice_counter "$other" v6)" -eq "$other6"
}

probe_choice_blocked() {
  before=$(choice_counters)
  reject 'i/o timeout' forward4
  reject 'i/o timeout' forward6
  reject 'i/o timeout' alternate_sources4
  reject 'i/o timeout' alternate_sources6
  test "$(choice_counters)" = "$before"
}

choice_counters() {
  for endpoint in receiver standby; do
    choice_counter "$endpoint" v4
    choice_counter "$endpoint" v6
  done
}

reject_choice_apply() {
  if native_apply "$2" > /run/wg-rejected-proof.json 2> /run/wg-rejected.log ||
    [ -s /run/wg-rejected-proof.json ] || ! grep -Fq "$1" /run/wg-rejected.log; then
    cat /run/wg-rejected.log >&2
    return 1
  fi
}

choice_stage() {
  run_wireguard_native "choice-$1"
  echo "SWY_WG_AWAIT_CONFIG=$1"
  read_config "/run/wg-$1.json"
}

confirm_choice_stage() {
  native_prepare "/run/wg-$1.json" > /run/wg-choice-prepare.json
  test "$2" = 0 || grep -Fq "\"verifiedUnavailableEgresses\":$2" /run/wg-choice-prepare.json
  native_apply "/run/wg-$1.json" > /run/wg-choice-proof.json
  native_apply "/run/wg-$1.json" | cmp - /run/wg-choice-proof.json
}

exercise_wireguard_choice() {
  probe_choice_path receiver
  printf 'SWY_WG_SIGNED_RECEIPT=%s\n' "$(cat /run/wg-confirmed.json)"

  set_choice_table del 99 swy-private
  set_choice_return_source swy-standby
  probe_choice_blocked
  choice_stage standby
  set_choice_table replace 99 swy-private
  reject_choice_apply 'leased unavailable egress does not have an empty native route table' /run/wg-standby.json
  set_choice_table del 99 swy-private
  ip netns exec sender wg set swy-private peer "$receiver_key" remove
  reject_choice_apply 'WireGuard native peer or allowed destinations could not be verified' /run/wg-standby.json
  ip netns exec sender wg set swy-private peer "$receiver_key" endpoint 198.18.1.2:51822 allowed-ips "$remote_allowed"
  echo 'A reappearing primary FIB and an empty-table primary with unknown peer identity each refused to sign.'
  confirm_choice_stage standby 2
  probe_choice_path standby
  printf 'SWY_WG_SIGNED_RECEIPT=%s\n' "$(cat /run/wg-choice-proof.json)"

  set_choice_table del 100 swy-standby
  choice_stage blocked
  confirm_choice_stage blocked 4
  probe_choice_blocked
  printf 'SWY_WG_SIGNED_RECEIPT=%s\n' "$(cat /run/wg-choice-proof.json)"

  set_choice_table replace 99 swy-private
  set_choice_table replace 100 swy-standby
  set_choice_return_source swy-private
  choice_stage return
  confirm_choice_stage return 0
  probe_choice_path receiver
  echo 'Dual-stack native counters confirmed primary, independent standby, explicit block, and coordinated recovery to primary.'
  printf 'SWY_WG_SIGNED_RECEIPT=%s\n' "$(cat /run/wg-choice-proof.json)"
}
