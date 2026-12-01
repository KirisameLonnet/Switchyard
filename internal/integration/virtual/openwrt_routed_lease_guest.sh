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
  uci commit network
  ubus call network reload
  # The fixture registers the neutral prerouting anchor with native UCI.
  # The product's preflight must only read the configuration below.
  printf 'chain swy_probe_cls { }\n' >> /etc/switchyard/fw4.d/swy_probe_defs.nft
  printf 'jump swy_probe_cls comment "switchyard:probe:prerouting"\n' > /etc/switchyard/fw4.d/swy_probe_pre.nft
  uci set firewall.swy_probe_pre=include
  uci set firewall.swy_probe_pre.type=nftables
  uci set firewall.swy_probe_pre.path=/etc/switchyard/fw4.d/swy_probe_pre.nft
  uci set firewall.swy_probe_pre.position=chain-pre
  uci set firewall.swy_probe_pre.chain=mangle_prerouting
  uci commit firewall
  fw4 reload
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
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.replySha256')" = "$reply"
  active_classifier=$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.activeClassifierSha256')
  test "${#active_classifier}" = 64
  test "$(jsonfilter -i /tmp/swy-routed-prepared.json -e '@.program.schemaVersion')" = switchyard.openwrt-fw4-routed.v1
  test "$rules_before" = "$(nft --stateless list table inet fw4 | sha256sum)"
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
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
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  # A missing terminal in the kernel must refuse the still-committed UCI intent.
  ip -4 rule del priority 1001
  if inspect_routed > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  test ! -s /tmp/swy-route-rejected.json
  grep -Fq 'leased RPDB lookup and terminal rule' /tmp/swy-route-rejected.err
  if switchyard node-openwrt-prepare --routed-plan /tmp/swy-routed-candidate.json > /tmp/swy-route-rejected.json 2>/tmp/swy-route-rejected.err; then exit 1; fi
  grep -Fq 'leased RPDB lookup and terminal rule' /tmp/swy-route-rejected.err
  test "$native_before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  printf 'OpenWrt UCI/netifd dual-stack route lease, direct replies and both fw4 candidate chains checked without applying.\n'
}
