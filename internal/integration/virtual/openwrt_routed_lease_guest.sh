# Sourced only inside the disposable OpenWrt router with isolated data links.
verify_routed_lease() {
  uci set network.swy_lookup4=rule
  uci set network.swy_lookup6=rule6
  uci set network.swy_terminal4=rule
  uci set network.swy_terminal6=rule6
  uci set network.swy_default4=route
  uci set network.swy_default6=route6
  for family in 4 6; do
    uci set "network.swy_lookup$family.priority=1000"
    uci set "network.swy_lookup$family.mark=0x100/0xff00"
    uci set "network.swy_lookup$family.lookup=4001"
    uci set "network.swy_terminal$family.priority=1001"
    uci set "network.swy_terminal$family.mark=0x100/0xff00"
    uci set "network.swy_terminal$family.action=unreachable"
    uci set "network.swy_default$family.interface=swy_out"
    uci set "network.swy_default$family.table=4001"
  done
  uci set network.swy_default4.target=0.0.0.0/0
  uci set network.swy_default6.target=::/0
  uci set network.swy_default4.gateway=198.51.100.2
  uci set network.swy_default6.gateway=2001:db8:2::2
  # Both main-table routes reach the same endpoint through a distinct next hop.
  # Independent probes prove that fallback would work in the absence of the guard.
  uci set network.swy_fallback4=route
  uci set network.swy_fallback6=route6
  uci set network.swy_fallback4.interface=swy_out
  uci set network.swy_fallback6.interface=swy_out
  uci set network.swy_fallback4.target=203.0.113.20/32
  uci set network.swy_fallback6.target=2001:db8:99::20/128
  uci set network.swy_fallback4.gateway=198.51.100.3
  uci set network.swy_fallback6.gateway=2001:db8:2::3
  uci commit network
  ubus call network reload
  # The signed blocking release already owns the empty classifier definition.
  # The fixture registers its neutral prerouting anchor without editing it.
  printf 'jump swy_probe_cls comment "switchyard:probe:prerouting"\n' > /etc/switchyard/fw4.d/swy_probe_pre.nft
  uci set firewall.swy_probe_pre=include
  uci set firewall.swy_probe_pre.type=nftables
  uci set firewall.swy_probe_pre.path=/etc/switchyard/fw4.d/swy_probe_pre.nft
  uci set firewall.swy_probe_pre.position=chain-pre
  uci set firewall.swy_probe_pre.chain=mangle_prerouting
  uci commit firewall
  fw4 reload
  apply > /tmp/swy-block-after-anchor.json
  cmp /tmp/swy-result.json /tmp/swy-block-after-anchor.json
  switchyard node-openwrt-inspect --inventory > /tmp/swy-route-scope.json
  device=$(jsonfilter -i /tmp/swy-route-scope.json -e '@.collector.namespaceDevice')
  inode=$(jsonfilter -i /tmp/swy-route-scope.json -e '@.collector.namespaceInode')
  out=$(ubus call network.interface.swy_out status | jsonfilter -e '@.l3_device')
  test -n "$out"
  cat > /tmp/swy-routed-lease.json <<JSON
{
  "forward":{"leaseId":"probe","networkInterface":"swy_probe"},
  "egressNetwork":"swy_out",
  "ipv4":{"lookup":"swy_lookup4","terminal":"swy_terminal4","route":"swy_default4"},
  "ipv6":{"lookup":"swy_lookup6","terminal":"swy_terminal6","route":"swy_default6"},
  "reply":{"ipv4":"10.0.0.0/24","ipv6":"2001:db8:1::/64"},
  "native":{"namespaceDevice":$device,"namespaceInode":$inode,"ingress":"swy-lan","egress":"$out",
    "mark":256,"mask":65280,"table":4001,"lookupPriority":1000,"terminalPriority":1001,
    "packets":[{"source":"10.0.0.42","destination":"203.0.113.20","gateway":"198.51.100.2"},
               {"source":"2001:db8:1::42","destination":"2001:db8:99::20","gateway":"2001:db8:2::2"}]
  }
}
JSON
  inspect_routed() { switchyard node-openwrt-inspect --routed-lease /tmp/swy-routed-lease.json; }
  # A covering prefix that differs from the live reply route is insufficient.
  sed 's#"10\.0\.0\.0/24"#"10.0.0.0/25"#' /tmp/swy-routed-lease.json > /tmp/swy-wrong-reply.json
  if switchyard node-openwrt-inspect --routed-lease /tmp/swy-wrong-reply.json > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  test ! -s /tmp/swy-route-rejected.json
  grep -Fq 'no exact direct unmarked reply path' /tmp/swy-route-rejected.err
  # A staged third party declaration blocks the authorized observation.
  uci set network.swy_terminal6.action=blackhole
  if inspect_routed > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  grep -Fq 'staged native network or firewall edits' /tmp/swy-route-rejected.err
  uci revert network.swy_terminal6
  # Disconnect the isolated TCP management lane after the real fw4 commit.
  mv /sbin/fw4 /sbin/fw4.swy-native
  cat > /sbin/fw4 <<'WRAPPER'
#!/bin/sh
set -eu
if [ "$1" = reload ] && [ -f /tmp/swy-routed-arm-reload ] && [ ! -f /tmp/swy-routed-management-cut ]; then
  /sbin/fw4.swy-native "$@"
  nft --stateless list chain inet fw4 swy_probe_cls | grep -Fq 'switchyard:probe:class:0'
  if [ -f /tmp/swy/routed-reboot.sh ]; then
    touch /tmp/swy-routed-before-reboot
    read -r unhold < /tmp/swy-routed-hold
    exit 1
  fi
  nft -f - <<'NFT'
table inet swy_test_management {
  chain output {
    type filter hook output priority -5; policy accept;
    oifname "eth0" meta l4proto tcp counter reject with tcp reset
  }
}
NFT
  touch /tmp/swy-routed-management-cut
  exit 0
fi
exec /sbin/fw4.swy-native "$@"
WRAPPER
  chmod 0755 /sbin/fw4
  for attempt in $(seq 1 8); do
    if inspect_routed > /tmp/swy-route-positive.json 2>/tmp/swy-route-positive.err; then break; fi
    sleep 1
  done
  if [ ! -s /tmp/swy-route-positive.json ]; then
    cat /tmp/swy-route-positive.err >&2
    ip rule show
    ip -6 rule show
    ip route show table 4001
    ip -6 route show table 4001
    exit 1
  fi
  test "$(jsonfilter -i /tmp/swy-route-positive.json -e '@.path.table')" = 4001
  test "$(jsonfilter -i /tmp/swy-route-positive.json -e '@.path.families[0]')" = ipv4
  test "$(jsonfilter -i /tmp/swy-route-positive.json -e '@.path.families[1]')" = ipv6
  reply=$(jsonfilter -i /tmp/swy-route-positive.json -e '@.replySha256')
  test "${#reply}" = 64
  native_before=$(sha256sum /etc/config/network /etc/config/firewall)
  inspect_routed > /tmp/swy-route-repeat.json
  cmp /tmp/swy-route-positive.json /tmp/swy-route-repeat.json
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  path=$(jsonfilter -i /tmp/swy-route-positive.json -e '@.pathSha256')
  routing=$(jsonfilter -i /tmp/swy-route-positive.json -e '@.routingSha256')
  {
    printf '{"lease":'
    cat /tmp/swy-routed-lease.json
    printf ',"pathSha256":"%s","sources":["10.0.0.0/24","2001:db8:1::/64"]}\n' "$path"
  } > /tmp/swy-routed-candidate.json
  rules_before=$(nft --stateless list table inet fw4 | sha256sum)
  if ! switchyard node-openwrt-prepare --routed-plan /tmp/swy-routed-candidate.json > /tmp/swy-routed-prepared.json; then
    ubus call uci get '{"config":"firewall","section":"swy_probe_pre"}'
    fw4 print | sed -n '/chain mangle_prerouting {/,/^\s*}/p'
    nft --stateless -j list chain inet fw4 mangle_prerouting
    exit 1
  fi
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.pathSha256')" = "$path"
  test "${#routing}" = 64
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.routingSha256')" = "$routing"
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.replySha256')" = "$reply"
  active_classifier=$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.activeClassifierSha256')
  test "${#active_classifier}" = 64
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.program.schemaVersion')" = switchyard.openwrt-fw4-routed.v1
  test "$rules_before" = "$(nft --stateless list table inet fw4 | sha256sum)"
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  printf 'OpenWrt UCI/netifd dual-stack route lease, direct replies and both fw4 candidate chains checked without applying.\n'
  printf 'SWY_OPENWRT_ROUTE_PREP='
  cat /tmp/swy-routed-prepared.json
  read -r publication
  test "$publication" = SWY_OPENWRT_ROUTE_PUBLISHED

  definitions=/etc/switchyard/fw4.d/swy_probe_defs.nft
  cp "$definitions" /tmp/swy-block-original.nft
  cp "$journal" /tmp/swy-block-original.json
  sed 's/"operationId":"openwrt-issue"/"operationId":"openwrt-routed-install","targetRevision":2/' "$work" > /tmp/swy-routed-node.json
  install_routed() {
    switchyard node-openwrt-apply --config /tmp/swy-routed-node.json --management "$management" --routed-lease /tmp/swy-routed-lease.json "$@"
  }
  routed_journal=/etc/switchyard/fw4-journal/routed.json
  touch /tmp/swy-routed-arm-reload
  if [ -f /tmp/swy/routed-reboot.sh ]; then
    mkfifo /tmp/swy-routed-hold
    install_routed > /tmp/swy-routed-interrupted.json 2>/tmp/swy-routed-interrupted.err &
    installer=$!
    for attempt in $(seq 1 15); do
      if [ -f /tmp/swy-routed-before-reboot ]; then break; fi
      if ! kill -0 "$installer" 2>/dev/null; then break; fi
      sleep 1
    done
    test -f /tmp/swy-routed-before-reboot || cat /tmp/swy-routed-interrupted.err >&2
    test -f /tmp/swy-routed-before-reboot
    kill -0 "$installer"
    test ! -s /tmp/swy-routed-interrupted.json
    test "$(jsonfilter -i "$routed_journal" -e '@.phase')" = activating
    test "$(sha256sum "$definitions" | cut -d ' ' -f1)" = "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.candidateDefinitionsSha256')"
    checkpoint=/etc/switchyard/routed-reboot-fixture
    mkdir "$checkpoint"
    cat /proc/sys/kernel/random/boot_id > "$checkpoint/boot-id"
    sha256sum /etc/config/network /etc/config/firewall > "$checkpoint/uci-hashes"
    cp /tmp/swy-block-original.json "$checkpoint/block.json"
    cp /tmp/swy-block-original.nft "$checkpoint/definitions.nft"
    cp /tmp/swy-result.json "$checkpoint/block-result.json"
    mv /sbin/fw4.swy-native /sbin/fw4
    sync
    printf 'SWY_OPENWRT_ROUTED_REBOOT=pending\n'
    reboot -f
    exit 1
  fi
  if install_routed > /tmp/swy-routed-failed.json 2>/tmp/swy-routed-failed.err; then exit 1; fi
  test -f /tmp/swy-routed-management-cut || cat /tmp/swy-routed-failed.err >&2
  test -f /tmp/swy-routed-management-cut
  test ! -s /tmp/swy-routed-failed.json
  grep -Fq 'OpenWrt independent management path could not be verified' /tmp/swy-routed-failed.err
  test "$(jsonfilter -i "$routed_journal" -e '@.phase')" = restored
  cmp /tmp/swy-block-original.json "$journal"
  cmp /tmp/swy-block-original.nft "$definitions"
  nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:0'
  rejected=$(nft -j list chain inet swy_test_management output | jsonfilter -e '@.nftables[2].rule.expr[2].counter.packets')
  test "$rejected" -gt 0
  nft delete table inet swy_test_management
  install_routed > /tmp/swy-routed-result.json
  install_routed > /tmp/swy-routed-repeat.json
  cmp /tmp/swy-routed-result.json /tmp/swy-routed-repeat.json
  mv /sbin/fw4.swy-native /sbin/fw4
  test "$(jsonfilter -i "$routed_journal" -e '@.phase')" = verified
  test "$(jsonfilter -i /tmp/swy-routed-result.json -e '@.targetRevision')" = 2
  test "$(jsonfilter -i /tmp/swy-routed-result.json -e '@.rules.definitionsSha256')" = "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.candidateDefinitionsSha256')"
  printf 'OpenWrt restored the signed blocking base while the native management connection was cut, then installed the same Work.\n'
  routed_proof=/tmp/swy-routed-proof.json
  install_routed --sign-key /tmp/swy-openwrt-node/routed-signing.seed > "$routed_proof"
  install_routed --sign-key /tmp/swy-openwrt-node/routed-signing.seed > /tmp/swy-routed-proof-repeat.json
  cmp "$routed_proof" /tmp/swy-routed-proof-repeat.json
  printf 'SWY_OPENWRT_ROUTED_SIGNED='
  cat "$routed_proof"
  read -r report
  test "$report" = SWY_OPENWRT_ROUTED_REPORT
  for endpoint in assigned replica; do
    switchyard node-openwrt-report --routed --config "/tmp/swy-openwrt-node/work-$endpoint.json" --receipt "$routed_proof"
  done
  printf 'SWY_OPENWRT_ROUTED_REPORTED=ok\n'
  inspect_routed > /tmp/swy-route-installed.json
  test "$(jsonfilter -i /tmp/swy-route-installed.json -e '@.routingSha256')" = "$routing"
  test "$(jsonfilter -i /tmp/swy-route-installed.json -e '@.pathSha256')" != "$path"
  read_installed() { switchyard node-openwrt-inspect --routed-program /tmp/swy-openwrt-node/routed-program.json; }
  if ! read_installed > /tmp/swy-routed-installed.json; then
    nft --stateless -j list chain inet fw4 swy_probe_cls
    nft --stateless -j list chain inet fw4 swy_probe
    exit 1
  fi
  wait_packet_witness routed-active
  require_routed_packet_counters
  nft add rule inet fw4 swy_probe_cls counter
  if read_installed > /tmp/swy-routed-drift.json 2>/tmp/swy-routed-drift.err; then exit 1; fi
  test ! -s /tmp/swy-routed-drift.json
  grep -Fq 'active fw4 chains do not match the routed program' /tmp/swy-routed-drift.err
  fw4 reload
  read_installed > /tmp/swy-routed-reloaded.json
  cmp /tmp/swy-routed-installed.json /tmp/swy-routed-reloaded.json
  wait_packet_witness routed-reload
  require_routed_packet_counters

  ubus call network.interface.swy_out down
  for attempt in $(seq 1 12); do
    if [ "$(ubus call network.interface.swy_out status | jsonfilter -e '@.up')" = false ]; then break; fi
    sleep 1
  done
  test "$(ubus call network.interface.swy_out status | jsonfilter -e '@.up')" = false
  ip link set "$out" down
  test "$(($(cat "/sys/class/net/$out/flags") & 1))" = 0
  if inspect_routed > /tmp/swy-routed-link-down.json 2>/tmp/swy-routed-link-down.err; then exit 1; fi
  test ! -s /tmp/swy-routed-link-down.json
  wait_packet_witness routed-link-down
  ubus call network.interface.swy_out up
  for attempt in $(seq 1 12); do
    if inspect_routed > /tmp/swy-routed-link-up.json 2>/tmp/swy-routed-link-up.err; then break; fi
    sleep 1
  done
  test -s /tmp/swy-routed-link-up.json || cat /tmp/swy-routed-link-up.err >&2
  test "$(jsonfilter -i /tmp/swy-routed-link-up.json -e '@.routingSha256')" = "$routing"
  install_routed > /tmp/swy-routed-after-link.json
  cmp /tmp/swy-routed-result.json /tmp/swy-routed-after-link.json
  wait_packet_witness routed-link-restored
  require_routed_packet_counters
  printf 'OpenWrt netifd restored both paths after the egress port went down; the installation record remained identical.\n'

  # Netifd removes its own high-numbered routes through native UCI reload.
  cp /etc/config/network /tmp/swy-routed-original-network
  uci delete network.swy_default4
  uci delete network.swy_default6
  uci commit network
  ubus call network reload
  wait_packet_witness routed-terminal
  read_unmatched_counters
  initial_v4=$unmatched_v4
  initial_v6=$unmatched_v6
  # A missing terminal in the kernel must refuse the still-committed UCI intent.
  ip -4 rule del priority 1001
  ip -6 rule del priority 1001
  wait_packet_witness routed-guard
  read_unmatched_counters
  test "$unmatched_v4" -gt "$initial_v4"
  test "$unmatched_v6" -gt "$initial_v6"
  cp /tmp/swy-routed-original-network /etc/config/network
  if inspect_routed > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  test ! -s /tmp/swy-route-rejected.json
  grep -Fq 'leased RPDB lookup and terminal rule' /tmp/swy-route-rejected.err
  if switchyard node-openwrt-prepare --routed-plan /tmp/swy-routed-candidate.json > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  grep -Fq 'leased RPDB lookup and terminal rule' /tmp/swy-route-rejected.err
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  printf 'OpenWrt native routed candidates preserved ACL and blocked both fallback paths.\n'
}

read_unmatched_counters() {
  nft -j list chain inet fw4 swy_probe > /tmp/swy-routed-counters.json
  unmatched_v4=$(jsonfilter -i /tmp/swy-routed-counters.json -e '@.nftables[4].rule.expr[2].counter.packets')
  unmatched_v6=$(jsonfilter -i /tmp/swy-routed-counters.json -e '@.nftables[5].rule.expr[2].counter.packets')
}

require_routed_packet_counters() {
  for chain in swy_probe_cls swy_probe; do
    nft -j list chain inet fw4 "$chain" > /tmp/swy-routed-counters.json
    case "$chain" in
      swy_probe_cls) expression=4 ;;
      *) expression=6 ;;
    esac
    for index in 2 3; do
      matched=$(jsonfilter -i /tmp/swy-routed-counters.json -e "@.nftables[$index].rule.expr[$expression].counter.packets")
      test "$matched" -gt 0
    done
  done
}
