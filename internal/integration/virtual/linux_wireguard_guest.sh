#!/bin/sh
# Executed only in the isolated Alpine guest.
set -eu
umask 077
if [ -r /mnt/switchyard/formal.sh ]; then
  test "$(ls /sys/class/net | paste -sd ' ')" = 'eth0 lo'
else
  test "$(ls /sys/class/net)" = lo
fi
test "$(cat /etc/alpine-release)" = 3.24.4
apk verify /mnt/switchyard/*.apk
apk add --no-network --no-progress --force-non-repository --repositories-file /dev/null /mnt/switchyard/*.apk
uname -r
wg --version
nft --version

ip netns add sender
ip netns add receiver
ip link add transit-a type veth peer name transit-b
ip link set transit-a netns sender
ip link set transit-b netns receiver
ip -n sender addr add 198.18.1.1/30 dev transit-a
ip -n receiver addr add 198.18.1.2/30 dev transit-b
ip -n sender link set transit-a up
ip -n receiver link set transit-b up
for endpoint in sender receiver; do
  ip -n "$endpoint" link set lo up
  ip -n "$endpoint" link add swy-private type wireguard
  ip -n "$endpoint" link set swy-private mtu 1420
  wg genkey > "/run/$endpoint.key"
done
sender_key=$(wg pubkey < /run/sender.key)
receiver_key=$(wg pubkey < /run/receiver.key)
local4=192.0.2.42
foreign4=192.0.2.43
local6=2001:db8:1::42
remote4=203.0.113.80
remote6=2001:db8:80::1
local_allowed="$local4/32,$local6/128"
remote_allowed="$remote4/32,$remote6/128"
ip netns exec sender wg set swy-private listen-port 51821 private-key /run/sender.key \
  peer "$receiver_key" endpoint 198.18.1.2:51822 allowed-ips "$remote_allowed"
ip netns exec receiver wg set swy-private listen-port 51822 private-key /run/receiver.key \
  peer "$sender_key" endpoint 198.18.1.1:51821 allowed-ips "$local_allowed"
for endpoint in sender receiver; do ip -n "$endpoint" link set swy-private up; done
ip -n sender addr add "$local4/32" dev lo
ip -n sender addr add "$foreign4/32" dev lo
ip -n sender -6 addr add "$local6/128" dev lo nodad
ip -n receiver addr add "$remote4/32" dev lo
ip -n receiver -6 addr add "$remote6/128" dev lo nodad
ip -n sender route add "$remote4/32" dev swy-private
ip -n sender -6 route add "$remote6/128" dev swy-private
ip -n receiver route add "$local4/32" dev swy-private
ip -n receiver route add "$foreign4/32" dev swy-private
ip -n receiver -6 route add "$local6/128" dev swy-private
ip netns exec receiver nft -f - <<'NFT'
add table inet fixture_transport
add counter inet fixture_transport accepted_ipv4
add counter inet fixture_transport excluded_ipv4
add chain inet fixture_transport input { type filter hook input priority filter; policy accept; }
add rule inet fixture_transport input iifname "swy-private" ip saddr 192.0.2.42 udp dport 4443 counter name accepted_ipv4
add rule inet fixture_transport input iifname "swy-private" ip saddr 192.0.2.43 udp dport 4443 counter name excluded_ipv4
NFT
ip netns exec receiver /mnt/switchyard/routedprobe echo udp4 "$remote4:4443" udp6 "[$remote6]:4443" > /run/wg-echo.log 2>&1 &
for attempt in $(seq 1 20); do
  if grep -qx ready /run/wg-echo.log; then break; fi
  sleep .1
done
grep -qx ready /run/wg-echo.log

send4() { ip netns exec sender /mnt/switchyard/routedprobe roundtrip-pmtu udp4 "$remote4:4443" "$1" "$2"; }
send6() { ip netns exec sender /mnt/switchyard/routedprobe roundtrip-pmtu udp6 "[$remote6]:4443" "$1" "$local6"; }
reject() {
  pattern=$1
  shift
  if "$@" > /run/wg-rejected.log 2>&1 || ! grep -qi "$pattern" /run/wg-rejected.log; then
    cat /run/wg-rejected.log >&2
    return 1
  fi
}
count_wireguard_input() {
  ip netns exec receiver nft list counter inet fixture_transport "$1" | awk '/packets/ {print $2}'
}

if [ -r /mnt/switchyard/direct.sh ]; then
  . /mnt/switchyard/direct.sh
  exit 0
fi

send4 96 "$local4"
send6 96
if [ -x /mnt/switchyard/switchyard ]; then
  digest_peer() { printf '%s' "$1" | base64 -d | sha256sum | cut -d ' ' -f1; }
  sender_digest=$(digest_peer "$sender_key")
  receiver_digest=$(digest_peer "$receiver_key")
  wireguard_probe_file() {
    scope=$(ip netns exec "$1" stat -L -c '%d %i' /proc/thread-self/ns/net)
    printf '{"namespaceDevice":%s,"namespaceInode":%s,"interface":"swy-private","peerPublicKeySha256":"%s","destinations":["%s","%s"]}\n' \
      "${scope% *}" "${scope#* }" "$2" "$3" "$4" > "/run/$1-wg-observe.json"
  }
  wireguard_observe() {
    ip netns exec "$1" /mnt/switchyard/switchyard node-wireguard-inspect --config "/run/$2-wg-observe.json"
  }
  wireguard_probe_file sender "$receiver_digest" "$remote4/32" "$remote6/128"
  wireguard_probe_file receiver "$sender_digest" "$local4/32" "$local6/128"
  wireguard_observe sender sender > /run/sender-wg-live.json
  wireguard_observe receiver receiver > /run/receiver-wg-live.json
  grep -Fq "\"localPublicKeySha256\":\"$sender_digest\",\"peerPublicKeySha256\":\"$receiver_digest\"" /run/sender-wg-live.json
  grep -Fq "\"localPublicKeySha256\":\"$receiver_digest\",\"peerPublicKeySha256\":\"$sender_digest\"" /run/receiver-wg-live.json
  grep -Fq "\"mtu\":1420,\"" /run/sender-wg-live.json
  grep -Fq "\"endpoint\":\"198.18.1.2:51822\",\"allowedIps\":[\"$remote4/32\",\"$remote6/128\"]" /run/sender-wg-live.json
  grep -Fq "\"endpoint\":\"198.18.1.1:51821\",\"allowedIps\":[\"$local4/32\",\"$local6/128\"]" /run/receiver-wg-live.json
  reject 'namespace or interface does not match' wireguard_observe receiver sender
  ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote4/32"
  reject 'native peer or allowed destinations could not be verified' wireguard_observe sender sender
  reject 'required key not available' send6 96
  ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote_allowed"
  wireguard_observe sender sender | cmp - /run/sender-wg-live.json
  send6 96
  ip netns exec receiver wg set swy-private peer "$sender_key" allowed-ips "$local6/128"
  reject 'native peer or allowed destinations could not be verified' wireguard_observe receiver receiver
  reject 'i/o timeout' send4 96 "$local4"
  ip netns exec receiver wg set swy-private peer "$sender_key" allowed-ips "$local_allowed"
  wireguard_observe receiver receiver | cmp - /run/receiver-wg-live.json
  send4 96 "$local4"
  other_key=$(wg genkey | wg pubkey)
  ip netns exec sender wg set swy-private peer "$other_key" allowed-ips 203.0.113.0/24
  reject 'overlaps another native peer' wireguard_observe sender sender
  ip netns exec sender wg set swy-private peer "$other_key" remove
  wireguard_observe sender sender | cmp - /run/sender-wg-live.json
  printf '%s\n' 'Switchyard observed both real WireGuard peers, rejected a foreign namespace, revoked prefixes and an overlapping peer, then reproduced the same observations after recovery.'
  exit 0
fi
ip netns exec receiver wg show swy-private latest-handshakes | awk 'NF != 2 || $2 == 0 {exit 1} END {if (NR != 1) exit 1}'
reject 'i/o timeout' send4 96 "$foreign4"
test "$(count_wireguard_input excluded_ipv4)" -eq 0
accepted=$(count_wireguard_input accepted_ipv4)
test "$accepted" -gt 0
ip netns exec receiver wg set swy-private peer "$sender_key" allowed-ips "$local6/128"
reject 'i/o timeout' send4 96 "$local4"
test "$(count_wireguard_input accepted_ipv4)" -eq "$accepted"
send6 96
ip netns exec receiver wg set swy-private peer "$sender_key" allowed-ips "$local_allowed"
send4 96 "$local4"
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote4/32"
reject 'required key not available' send6 96
send4 96 "$local4"
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote_allowed"
send6 96

send4 1392 "$local4"
send6 1372
reject 'message too long' send4 1393 "$local4"
reject 'message too long' send6 1373
ip -n sender link set swy-private mtu 1280
ip -n receiver link set swy-private mtu 1280
send4 1252 "$local4"
send6 1232
reject 'message too long' send4 1253 "$local4"
reject 'message too long' send6 1233
send4 96 "$local4"
send6 96
ip -n sender link set swy-private mtu 1420
ip -n receiver link set swy-private mtu 1420
send4 1392 "$local4"
send6 1372

read_link_mtu() {
  ip -n "$1" -o link show dev "$2" | awk '{for (i=1; i<NF; i++) if ($i == "mtu") { print $(i+1); exit }}'
}
check_native_path() {
  ip -n "$1" "-$2" -o route get "$3" from "$4" | grep -q ' dev swy-private '
}
check_peer_prefixes() {
  test "$(ip netns exec "$1" wg show swy-private allowed-ips | awk '{for (i=2; i<=NF; i++) print $i}' | sort)" = \
    "$(printf '%s\n' "$2" "$3" | sort)"
}
check_peer_prefixes sender "$remote4/32" "$remote6/128"
check_peer_prefixes receiver "$local4/32" "$local6/128"
check_native_path sender 4 "$remote4" "$local4"
check_native_path sender 6 "$remote6" "$local6"
check_native_path receiver 4 "$local4" "$remote4"
check_native_path receiver 6 "$local6" "$remote6"
test "$(read_link_mtu sender swy-private)" = 1420
test "$(read_link_mtu receiver swy-private)" = 1420
test "$(read_link_mtu sender transit-a)" = 1500
test "$(read_link_mtu receiver transit-b)" = 1500
printf 'WireGuard native receiver counts for allowed=%s excluded=%s\n' \
  "$(count_wireguard_input accepted_ipv4)" "$(count_wireguard_input excluded_ipv4)"
printf '%s\n' 'Native WireGuard rejected an excluded source, lost receiver AllowedIPs and a removed sender destination. Restoring both peer selectors recovered dual-stack UDP.'
printf '%s\n' 'Native dual-stack PMTU probes passed at 1420 and 1280 bytes, rejected one excess byte, and preserved small UDP in both families.'
printf '{"switchyardFixture":"wireguard-native","tunnelMtu":1420,"underlayMtu":1500,"device":"swy-private","senderAllowed":["%s/32","%s/128"],"receiverAllowed":["%s/32","%s/128"]}\n' \
  "$remote4" "$remote6" "$local4" "$local6"
