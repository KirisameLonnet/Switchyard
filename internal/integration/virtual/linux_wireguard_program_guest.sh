# Sourced after the two isolated peers and the third forwarding source exist.
sender_digest=$(printf '%s' "$sender_key" | base64 -d | sha256sum | cut -d ' ' -f1)
receiver_digest=$(printf '%s' "$receiver_key" | base64 -d | sha256sum | cut -d ' ' -f1)
scope=$(ip netns exec receiver stat -L -c '%d %i' /proc/thread-self/ns/net)
printf '{"namespaceDevice":%s,"namespaceInode":%s,"interface":"swy-private","peerPublicKeySha256":"%s","destinations":["%s","%s"]}\n' \
  "${scope% *}" "${scope#* }" "$sender_digest" "${wg_source4:-$local4/32}" "${wg_source6:-$local6/128}" > /run/wg-remote-probe.json
ip netns exec receiver /mnt/switchyard/switchyard node-wireguard-inspect --config /run/wg-remote-probe.json > /run/wg-remote-live.json
check_return_route() {
  selected=$(ip -n receiver "-$1" -o route get "$2" from "$3")
  printf '%s\n' "$selected" | grep -q ' dev swy-private '
  if printf '%s\n' "$selected" | grep -q ' via '; then return 1; fi
}
check_return_route 4 "$local4" "$remote4"
check_return_route 6 "$local6" "${remote6_first:-$remote6}"
if [ "${SWY_WG_COMPILE_INTERVAL:-0}" = 1 ]; then
  check_return_route 4 "$foreign4" "$remote4_second"
  check_return_route 6 "$source6_second" "$remote6_second"
fi
export SWY_WG_PEER_DIGEST="$receiver_digest"
run_wireguard_native() {
  rm -f /run/wg-frozen-inputs.json
  ip netns exec sender env SWY_WG_NATIVE="$1" /mnt/switchyard/wireguard-program.test \
    -test.run '^TestIsolatedDirectWireGuardProgram$' -test.v -test.timeout 10s
  if [ -s /run/wg-frozen-inputs.json ]; then
    printf 'SWY_WG_FROZEN_INPUTS='
    cat /run/wg-frozen-inputs.json
    printf '\n'
  fi
}
if [ -r /mnt/switchyard/formal.sh ]; then
  . /mnt/switchyard/formal.sh
  return 0
fi
run_wireguard_native install
if [ "${SWY_WG_COMPILE_INTERVAL:-0}" = 1 ]; then return 0; fi
forward4
forward6
ip -n sender route replace "$remote4/32" via 198.19.0.9 dev swy-private onlink table 99 proto static
run_wireguard_native gateway
reject 'i/o timeout' forward4
forward6
ip -n sender route replace "$remote4/32" dev swy-private table 99 proto static
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote4/32"
run_wireguard_native peer
reject 'i/o timeout' forward6
forward4
ip netns exec sender wg set swy-private peer "$receiver_key" allowed-ips "$remote_allowed"
run_wireguard_native verify
forward4
forward6
echo 'Switchyard native WireGuard program read back the real forward guard and classifier, rejected wrong next-hop and missing peer selection, and recovered live forwarding.'
