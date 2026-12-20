#!/bin/sh
# Verification of icsm-1574 on the running takeover replica:
#   1. ImmortalWrt 24.10.4 (dorm-guest):
#      - Real openwrt.PreparePolicy + ActivatePolicy + agent.ServeOpenWrtDNSGate
#        for the Claude domain class (ordered candidates [tun4, tun5], atomic
#        switch, DNS upstream & traffic leave by the same egress and switch
#        together, all candidates unavailable -> SERVFAIL & zero direct leak).
#      - Reboot dorm-guest (same qcow2 overlay), confirm swysink disappears and
#        boot_id changes, verify ServeOpenWrtDNSGate calls rebuildDNSClassSink
#        to recreate swysink (and fails closed on stale bootId), then refresh
#        boot record and confirm zero-leak forwarding resumes.
#      - UU domain class direct via wan (eth1).
#      - Dedicated LAN all-tunnel client (dorm-client 10.20.0.11/32) via
#        [tun4, tun5], all candidates unavailable -> blocked & zero direct leak.
#   2. OPNsense 26.1.11 (opnsense-guest):
#      - Compile the same Claude domain class to native PF alias/table, test
#        PreparePolicyDNS readiness and install/read back native PF table
#        through the production adapter, then fully restore baseline.
#
#   sh internal/integration/takeoverlab/domain-policy-verify.sh [phase] [OUT_DIR]
#   phases: openwrt | tunnel | opnsense | all
#
# Needs root via sudo -n. Never touches any production device.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../../.." && pwd -P)
topology=${SWITCHYARD_TAKEOVER_TOPOLOGY:-$here/topology.json}
phase=${1:-all}
work=$(mktemp -d "${TMPDIR:-/var/tmp}/swy-domain-verify.XXXXXX")
out=${2:-$work/out}
mkdir -p "$out"
prefix=swy1422
pids=$work/pids
: > "$pids"
labctl=${SWY_LABCTL:-/var/tmp/swy-takeover-labctl/labctl}
runtime=/var/tmp/swy-takeover-lab
images=${SWITCHYARD_TAKEOVER_IMAGES:-$HOME/.cache/switchyard/images}

say() { printf '[domain-verify] %s\n' "$*" >&2; }

ns() { _n=$1; shift; sudo -n ip netns exec "$prefix-$_n" "$@"; }

guest() { timeout 120 sudo -n "$labctl" guest-exec "$topology" "$1"; }

guest_pull() { # NODE CLIENT_NS CLIENT_IP FILE DEST PORT
  sudo -n ip netns exec "$prefix-$2" "$work/policylab" send --listen "$3:$6" --file "$4" >/dev/null 2>&1 &
  send_pid=$!
  sleep 1
  rc=0
  if [ "$1" = "opnsense" ]; then
    echo "nc -w 15 $3 $6 < /dev/null > $5; ls -l $5" | guest "$1" >/dev/null || rc=$?
  else
    # BusyBox v1.36.1 nc on ImmortalWrt 24.10.4 does not support -w.
    echo "nc $3 $6 < /dev/null > $5; ls -l $5" | timeout 30 sudo -n "$labctl" guest-exec "$topology" "$1" >/dev/null || rc=$?
  fi
  sudo -n kill "$send_pid" 2>/dev/null || true
  wait "$send_pid" 2>/dev/null || true
  return "$rc"
}

guest_push_bin() { # NODE CLIENT_NS CLIENT_IP BINARY
  say "pushing $4 into $1 guest"
  gzip -9 -k -f "$4"
  ( sudo -n ip netns exec "$prefix-$2" "$work/policylab" send --listen "$3:9998" --file "$4.gz" >/dev/null 2>&1 ) &
  sleep 1
  nc_cmd="nc $3 9998"
  if [ "$1" = "opnsense" ]; then
    nc_cmd="nc -w 30 $3 9998"
  fi
  printf '%s\n' \
    "$nc_cmd < /dev/null > /tmp/policylab.gz" \
    "ls -l /tmp/policylab.gz" \
    "gunzip -f /tmp/policylab.gz" \
    "chmod +x /tmp/policylab" \
    "sha256 /tmp/policylab 2>/dev/null || sha256sum /tmp/policylab" |
    guest "$1" > "$out/$1-push.txt"
  expected=$(sha256sum "$4" | cut -d' ' -f1)
  grep -q "$expected" "$out/$1-push.txt" || {
    say "digest mismatch pushing to $1 (expected $expected)"
    cat "$out/$1-push.txt" >&2
    exit 1
  }
}

guest_run_file() { # NODE CLIENT_NS CLIENT_IP SCRIPT_FILE
  guest_pull "$1" "$2" "$3" "$4" /tmp/swy-run.sh 9991
  echo 'sh /tmp/swy-run.sh' | guest "$1"
}

build() {
  say "building policylab (linux + freebsd)"
  ( cd "$repo" &&
    CGO_ENABLED=0 go build -buildvcs=false -o "$work/policylab" ./internal/integration/takeoverlab/policylab &&
    CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -o "$work/policylab.freebsd" ./internal/integration/takeoverlab/policylab )
  if [ ! -x "$labctl" ]; then
    mkdir -p "$(dirname "$labctl")"
    ( cd "$repo" && CGO_ENABLED=0 go build -buildvcs=false -o "$labctl" ./internal/integration/takeoverlab/labctl )
  fi
}

setup_host_fixtures() {
  say "starting DNS upstreams and echo services on exit4, exit5, ailelix"
  # exit4: Claude DNS upstream (203.0.113.53:53) + Claude/tunnel echo targets
  ns exit4 ip addr add 203.0.113.53/32 dev lo 2>/dev/null || true
  ns exit4 ip addr add 203.0.113.7/32 dev lo 2>/dev/null || true
  ns exit4 ip addr add 198.51.100.7/32 dev lo 2>/dev/null || true
  ns exit4 ip route replace 10.20.0.0/24 via 172.30.4.2 dev tun4
  sudo -n sh -c "ip netns exec $prefix-exit4 '$work/policylab' dns-upstream --listen 203.0.113.53:53 --answer 203.0.113.7 --tcp-trunc-prefix tcp. --id exit4 --log '$out/dns-exit4.log' >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-exit4 '$labctl' serve echo --listen 203.0.113.7:8443 --identity tun4-claude >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-exit4 '$labctl' serve echo --listen 198.51.100.7:8443 --identity tun4-claude >/dev/null 2>&1 & echo \$! >> '$pids'"

  # exit5: Claude DNS upstream (203.0.113.53:53) + Claude/tunnel echo targets
  ns exit5 ip addr add 203.0.113.53/32 dev lo 2>/dev/null || true
  ns exit5 ip addr add 203.0.113.7/32 dev lo 2>/dev/null || true
  ns exit5 ip addr add 198.51.100.7/32 dev lo 2>/dev/null || true
  ns exit5 ip route replace 10.20.0.0/24 via 172.30.5.2 dev tun5
  sudo -n sh -c "ip netns exec $prefix-exit5 '$work/policylab' dns-upstream --listen 203.0.113.53:53 --answer 203.0.113.7 --tcp-trunc-prefix tcp. --id exit5 --log '$out/dns-exit5.log' >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-exit5 '$labctl' serve echo --listen 203.0.113.7:8443 --identity tun5-de >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-exit5 '$labctl' serve echo --listen 198.51.100.7:8443 --identity tun5-de >/dev/null 2>&1 & echo \$! >> '$pids'"

  # ailelix: direct WAN targets (UU 198.19.61.7 + leak canary 203.0.113.7 + 198.51.100.7)
  ns ailelix ip addr add 198.19.61.7/32 dev lo 2>/dev/null || true
  ns ailelix ip addr add 203.0.113.7/32 dev lo 2>/dev/null || true
  ns ailelix ip addr add 198.51.100.7/32 dev lo 2>/dev/null || true
  ns ailelix ip addr add 203.0.113.53/32 dev lo 2>/dev/null || true
  ns ailelix ip route replace 10.20.0.0/24 via 198.18.10.2 dev peer
  sudo -n sh -c "ip netns exec $prefix-ailelix '$labctl' serve echo --listen 198.19.61.7:8443 --identity wan-direct >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-ailelix '$labctl' serve echo --listen 203.0.113.7:8443 --identity wan-direct-LEAK >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-ailelix '$labctl' serve echo --listen 198.51.100.7:8443 --identity wan-direct-LEAK >/dev/null 2>&1 & echo \$! >> '$pids'"
  sudo -n sh -c "ip netns exec $prefix-ailelix '$work/policylab' dns-upstream --listen 203.0.113.53:53 --answer 203.0.113.7 --answer-map uu.test.=198.19.61.7 --tcp-trunc-prefix tcp. --id wan-LEAK --log '$out/dns-wan.log' >/dev/null 2>&1 & echo \$! >> '$pids'"

  # dorm-client default route via dorm LAN
  ns dorm-client ip route replace default via 10.20.0.1 dev lan
  sleep 1
}

teardown_host_fixtures() {
  say "tearing down host fixtures"
  while read -r pid; do
    [ -n "$pid" ] && sudo -n kill "$pid" 2>/dev/null || true
  done < "$pids"
  for spec in "exit4:203.0.113.53/32" "exit4:203.0.113.7/32" "exit4:198.51.100.7/32" \
              "exit5:203.0.113.53/32" "exit5:203.0.113.7/32" "exit5:198.51.100.7/32" \
              "ailelix:198.19.61.7/32" "ailelix:203.0.113.7/32" "ailelix:198.51.100.7/32" "ailelix:203.0.113.53/32"; do
    node=${spec%%:*}; addr=${spec##*:}
    ns "$node" ip addr del "$addr" dev lo 2>/dev/null || true
  done
  ns exit4 ip route del 10.20.0.0/24 2>/dev/null || true
  ns exit5 ip route del 10.20.0.0/24 2>/dev/null || true
  ns ailelix ip route del 10.20.0.0/24 2>/dev/null || true
}

write_dorm_prepare_script() {
  cat > "$work/dorm-prepare.sh" <<'SH'
set -eu
mkdir -p /etc/swy-backup /etc/switchyard/fw4.d /etc/mosdns
[ -f /etc/swy-backup/network ] || cp -a /etc/config/network /etc/swy-backup/network
[ -f /etc/swy-backup/firewall ] || cp -a /etc/config/firewall /etc/swy-backup/firewall
[ -f /etc/swy-backup/dhcp ] || cp -a /etc/config/dhcp /etc/swy-backup/dhcp

# Install mosdns procd contract stub (ImmortalWrt replica image ships no mosdns ipk).
cp /tmp/policylab /usr/bin/mosdns
chown root:root /usr/bin/mosdns
chmod 0755 /usr/bin/mosdns
cat > /etc/mosdns/config.yaml <<'YAML'
plugins: []
YAML
touch -d @1700000000 /etc/mosdns/config.yaml 2>/dev/null || true
cat > /etc/init.d/mosdns <<'INIT'
#!/bin/sh /etc/rc.common
START=90
USE_PROCD=1
start_service() {
  procd_open_instance
  procd_set_param command /usr/bin/mosdns start -c /etc/mosdns/config.yaml
  procd_set_param respawn
  procd_close_instance
}
INIT
chmod 0755 /etc/init.d/mosdns
# Ensure config file strictly predates process start ticks (USER_HZ=100).
sleep 2
/etc/init.d/mosdns restart
sleep 1

# Provision owned fw4 lease fragments (neutral base).
cat > /etc/switchyard/fw4.d/swy_roles_defs.nft <<'NFT'
chain swy_roles {
	comment "switchyard:roles:registration";
}
chain swy_roles_cls {
	comment "switchyard:roles_cls:registration";
}
NFT
printf 'jump swy_roles comment "switchyard:roles:forward"\n' > /etc/switchyard/fw4.d/swy_roles_forward.nft
printf 'jump swy_roles_cls comment "switchyard:roles:prerouting"\n' > /etc/switchyard/fw4.d/swy_roles_pre.nft
chmod 0700 /etc/switchyard/fw4.d
chmod 0600 /etc/switchyard/fw4.d/*.nft

# Register UCI firewall includes and network egress declarations.
uci -q delete firewall.swy_roles_defs || true
uci -q delete firewall.swy_roles_forward || true
uci -q delete firewall.swy_roles_pre || true
uci batch <<'UCI'
set firewall.swy_roles_defs=include
set firewall.swy_roles_defs.type='nftables'
set firewall.swy_roles_defs.path='/etc/switchyard/fw4.d/swy_roles_defs.nft'
set firewall.swy_roles_defs.position='table-pre'
set firewall.swy_roles_defs.enabled='1'
set firewall.swy_roles_forward=include
set firewall.swy_roles_forward.type='nftables'
set firewall.swy_roles_forward.path='/etc/switchyard/fw4.d/swy_roles_forward.nft'
set firewall.swy_roles_forward.position='chain-pre'
set firewall.swy_roles_forward.chain='forward'
set firewall.swy_roles_forward.enabled='1'
set firewall.swy_roles_pre=include
set firewall.swy_roles_pre.type='nftables'
set firewall.swy_roles_pre.path='/etc/switchyard/fw4.d/swy_roles_pre.nft'
set firewall.swy_roles_pre.position='chain-pre'
set firewall.swy_roles_pre.chain='mangle_prerouting'
set firewall.swy_roles_pre.enabled='1'
UCI
uci commit firewall

uci batch <<'UCI'
set network.tun4=interface
set network.tun4.device='tun4'
set network.tun4.proto='none'
set network.tun5=interface
set network.tun5.device='tun5'
set network.tun5.proto='none'
set network.swy_tun4_lk=rule
set network.swy_tun4_lk.priority='84'
set network.swy_tun4_lk.mark='0x10000/0xff0000'
set network.swy_tun4_lk.lookup='10004'
set network.swy_tun4_tm=rule
set network.swy_tun4_tm.priority='85'
set network.swy_tun4_tm.mark='0x10000/0xff0000'
set network.swy_tun4_tm.action='unreachable'
set network.swy_tun4_rt=route
set network.swy_tun4_rt.interface='tun4'
set network.swy_tun4_rt.target='0.0.0.0/0'
set network.swy_tun4_rt.gateway='172.30.4.1'
set network.swy_tun4_rt.table='10004'
set network.swy_tun5_lk=rule
set network.swy_tun5_lk.priority='86'
set network.swy_tun5_lk.mark='0x20000/0xff0000'
set network.swy_tun5_lk.lookup='10005'
set network.swy_tun5_tm=rule
set network.swy_tun5_tm.priority='87'
set network.swy_tun5_tm.mark='0x20000/0xff0000'
set network.swy_tun5_tm.action='unreachable'
set network.swy_tun5_rt=route
set network.swy_tun5_rt.interface='tun5'
set network.swy_tun5_rt.target='0.0.0.0/0'
set network.swy_tun5_rt.gateway='172.30.5.1'
set network.swy_tun5_rt.table='10005'
set network.swy_wan_lk=rule
set network.swy_wan_lk.priority='82'
set network.swy_wan_lk.mark='0x30000/0xff0000'
set network.swy_wan_lk.lookup='10003'
set network.swy_wan_tm=rule
set network.swy_wan_tm.priority='83'
set network.swy_wan_tm.mark='0x30000/0xff0000'
set network.swy_wan_tm.action='unreachable'
set network.swy_wan_rt=route
set network.swy_wan_rt.interface='wan'
set network.swy_wan_rt.target='0.0.0.0/0'
set network.swy_wan_rt.gateway='198.18.10.1'
set network.swy_wan_rt.table='10003'
UCI
uci commit network
ubus call network reload
sleep 2
# Keep existing GRE addresses if netifd touched link state.
ip addr show dev tun4 | grep -q 172.30.4.2 || ip addr add 172.30.4.2/30 dev tun4
ip addr show dev tun5 | grep -q 172.30.5.2 || ip addr add 172.30.5.2/30 dev tun5
ip link set tun4 up
ip link set tun5 up
ip route replace 172.30.4.0/30 dev tun4
ip route replace 172.30.5.0/30 dev tun5
ip route replace default via 172.30.4.1 dev tun4 proto static table 10004
ip route replace default via 172.30.5.1 dev tun5 proto static table 10005
ip route replace default via 198.18.10.1 dev eth1 proto static table 10003
fw4 reload
sleep 1

# Install plain upstream DNS stub on 127.0.0.1:5355 for ordinary queries.
for p in $(pgrep -f 'policylab dns-upstream' 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
/tmp/policylab dns-upstream --listen 127.0.0.1:5355 --answer 198.19.61.7 --id plain-local >/var/log/swy-plain-dns.log 2>&1 &
sleep 1

# Probe counter table (read-only measurement, removed during cleanup).
nft delete table inet swy_probe 2>/dev/null || true
nft -f - <<'NFT'
table inet swy_probe {
  counter c_tun4_dns_udp {}
  counter c_tun4_dns_tcp {}
  counter c_tun4_traffic {}
  counter c_tun5_dns_udp {}
  counter c_tun5_dns_tcp {}
  counter c_tun5_traffic {}
  counter c_eth1_dns_udp {}
  counter c_eth1_dns_tcp {}
  counter c_eth1_traffic {}
  counter c_eth1_uu {}
  counter c_sink_dns_udp {}
  counter c_sink_dns_tcp {}
  chain post {
    type filter hook postrouting priority 200; policy accept;
    oifname "tun4" udp dport 53 ip daddr 203.0.113.53 counter name c_tun4_dns_udp
    oifname "tun4" tcp dport 53 ip daddr 203.0.113.53 counter name c_tun4_dns_tcp
    oifname "tun4" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_tun4_traffic
    oifname "tun5" udp dport 53 ip daddr 203.0.113.53 counter name c_tun5_dns_udp
    oifname "tun5" tcp dport 53 ip daddr 203.0.113.53 counter name c_tun5_dns_tcp
    oifname "tun5" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_tun5_traffic
    oifname "eth1" udp dport 53 ip daddr 203.0.113.53 counter name c_eth1_dns_udp
    oifname "eth1" tcp dport 53 ip daddr 203.0.113.53 counter name c_eth1_dns_tcp
    oifname "eth1" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_eth1_traffic
    oifname "eth1" ip daddr 198.19.61.7 counter name c_eth1_uu
    oifname "swysink" udp dport 53 ip daddr 203.0.113.53 counter name c_sink_dns_udp
    oifname "swysink" tcp dport 53 ip daddr 203.0.113.53 counter name c_sink_dns_tcp
  }
}
NFT
# Temporarily pause BIRD during policy verification so its duplicate
# "10.20.0.0/24 dev br-lan proto bird" route does not violate
# stableReturnRoute's strict single-route invariant in table main.
killall bird 2>/dev/null || true
sleep 1
ip route del 10.20.0.0/24 dev br-lan proto bird 2>/dev/null || true
# Add tunnel forward accept immediately AFTER jump swy_roles (so swy_roles
# remains first in forward AND accept sits before forward_lan/handle_reject).
for h in $(nft -a list chain inet fw4 forward | awk '/oifname .*tun4.*accept/{print $NF}'); do
  nft delete rule inet fw4 forward handle "$h" 2>/dev/null || true
done
swy_h=$(nft -a list chain inet fw4 forward | awk '/jump swy_roles/{print $NF; exit}')
if [ -n "$swy_h" ]; then
  nft add rule inet fw4 forward position "$swy_h" oifname { "wg0", "tun0", "tun1", "tun2", "tun3", "tun4", "tun5" } counter accept
fi
echo PREPARE_DORM_OK
SH
}

write_dorm_restore_script() {
  cat > "$work/dorm-restore.sh" <<'SH'
set -eu
for p in $(pgrep -f 'policylab openwrt-domain-serve' 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
for p in $(pgrep -f 'policylab dns-upstream' 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
/etc/init.d/mosdns stop 2>/dev/null || true
rm -f /etc/init.d/mosdns /usr/bin/mosdns
rm -rf /etc/mosdns /etc/switchyard/fw4.d /etc/switchyard/fw4-journal
nft delete table inet swy_probe 2>/dev/null || true
ip -4 rule del priority 90 2>/dev/null || true
ip -4 route flush table 200 2>/dev/null || true
ip link del swysink 2>/dev/null || true
for p in 82 83 84 85 86 87; do ip -4 rule del priority "$p" 2>/dev/null || true; done
for t in 10003 10004 10005; do ip -4 route flush table "$t" 2>/dev/null || true; done
if [ -f /etc/swy-backup/network ]; then
  cp -a /etc/swy-backup/network /etc/config/network
  cp -a /etc/swy-backup/firewall /etc/config/firewall
  cp -a /etc/swy-backup/dhcp /etc/config/dhcp
  rm -rf /etc/swy-backup
fi
ubus call network reload
sleep 2
ip addr show dev tun4 | grep -q 172.30.4.2 || ip addr add 172.30.4.2/30 dev tun4
ip addr show dev tun5 | grep -q 172.30.5.2 || ip addr add 172.30.5.2/30 dev tun5
ip link set tun4 up
ip link set tun5 up
ip route replace 172.30.4.0/30 dev tun4
ip route replace 172.30.5.0/30 dev tun5
fw4 reload
mkdir -p /mnt/swyseed
for d in /dev/vdb /dev/sdb; do
  [ -b "$d" ] && (mount -t vfat -o ro "$d" /mnt/swyseed 2>/dev/null || mount -t msdos -o ro "$d" /mnt/swyseed 2>/dev/null) && break
done
if [ -f /mnt/swyseed/04-policy.sh ]; then
  sh /mnt/swyseed/04-policy.sh >/dev/null 2>&1 || true
else
  nft insert rule inet fw4 forward oifname { "wg0", "tun0", "tun1", "tun2", "tun3", "tun4", "tun5" } counter accept 2>/dev/null || true
fi
umount /mnt/swyseed 2>/dev/null || true
if [ -f /etc/swy/bird.conf ] && ! pgrep -x bird >/dev/null 2>&1; then
  bird -c /etc/swy/bird.conf -s /var/run/bird.ctl >/var/log/bird.log 2>&1 || true
fi
rm -f /tmp/policylab /tmp/policylab.gz /tmp/swy-run.sh /tmp/swy-domain-state.json /var/log/swy-plain-dns.log /var/log/swy-gate.log
echo RESTORE_DORM_OK
SH
}

dorm_counters() { # OUTFILE
  printf '%s\n' 'nft -j list table inet swy_probe' | guest dorm | sed -n '/^{/,$p' > "$1"
}

dorm_reset_counters() {
  echo 'nft reset counters table inet swy_probe >/dev/null && echo RESET_OK' | guest dorm | grep -q RESET_OK
}

dorm_exercise_claude_uu() { # LABEL
  label=$1
  say "exercising Claude + UU phase: $label"
  dorm_reset_counters
  cat > "$work/ex.sh" <<'SH'
echo "=== CLAUDE_UDP ==="
/tmp/policylab openwrt-domain-query --server 127.0.0.1:5336 --name claude.test. --timeout 15000ms
sleep 1
echo "=== CLAUDE_TCP_RETRY ==="
/tmp/policylab openwrt-domain-query --server 127.0.0.1:5336 --name tcp.claude.test. --timeout 15000ms
sleep 1
echo "=== UU_UDP ==="
/tmp/policylab openwrt-domain-query --server 127.0.0.1:5336 --name uu.test. --timeout 15000ms
sleep 1
echo "=== PLAIN_UDP ==="
/tmp/policylab openwrt-domain-query --server 127.0.0.1:5336 --name ordinary.test. --timeout 15000ms
sleep 1
echo "=== SETS ==="
/tmp/policylab openwrt-domain-set-show
echo "=== COUNTERS_JSON ==="
nft -j list table inet swy_probe
SH
  guest_run_file dorm dorm-client 10.20.0.11 "$work/ex.sh" > "$out/dorm-$label.txt"
  # Also send real forwarded traffic from dorm-client through dorm-guest!
  ns dorm-client "$work/policylab" udp-send --to 203.0.113.7:9999 --src 10.20.0.11 || true
  ns dorm-client "$work/policylab" udp-send --to 198.19.61.7:9999 --src 10.20.0.11 || true
  sleep 1
  dorm_counters "$out/dorm-$label-after-traffic.json"
}

reboot_dorm_guest() {
  say "rebooting dorm-guest while preserving qcow2 overlay"
  echo 'cat /proc/sys/kernel/random/boot_id' | guest dorm | tr -d '\r' | head -n1 > "$out/dorm-boot-before.txt"
  # Gracefully flush and stop QEMU (dorm-guest runs with -no-reboot).
  echo 'sync; poweroff' | guest dorm >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do
    if ! sudo -n docker ps --format '{{.Names}}' | grep -qx swy1422-dorm-guest; then
      break
    fi
    sleep 1
  done
  sudo -n docker rm -f swy1422-dorm-guest >/dev/null 2>&1 || true
  rm -f "$runtime/guests/dorm-guest.serial.sock" 2>/dev/null || true
  # Recreate container with the exact same overlay qcow2 and TAPs.
  sudo -n docker run -d --rm --name swy1422-dorm-guest \
    --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN \
    --network host \
    -v "$images:$images:ro" \
    -v "$runtime/guests:$runtime/guests" \
    switchyard-qemu:local \
    -name dorm-guest -machine q35,accel=kvm -cpu host -m 384 -smp 2 \
    -nodefaults -display none -monitor none \
    -serial "unix:$runtime/guests/dorm-guest.serial.sock,server=on,wait=off" \
    -drive "file=$runtime/guests/dorm-guest.qcow2,if=virtio,format=qcow2,media=disk,cache=writethrough" \
    -netdev tap,id=net0,ifname=swy0dorm-,script=no,downscript=no \
    -device virtio-net-pci,netdev=net0,mac=02:ed:75:ac:00:00 \
    -netdev tap,id=net1,ifname=swy1dorm-,script=no,downscript=no \
    -device virtio-net-pci,netdev=net1,mac=02:ed:75:ac:01:00 \
    -netdev tap,id=net2,ifname=swy2dorm-,script=no,downscript=no \
    -device virtio-net-pci,netdev=net2,mac=02:ed:75:ac:02:00 \
    -no-reboot \
    -drive "file=$runtime/guests/dorm-guest-seed.img,if=virtio,format=raw,media=disk,readonly=on" \
    >/dev/null
  # Wait for serial socket and TAPs, then reattach TAPs to switch namespaces.
  for _ in $(seq 1 120); do
    if sudo -n test -S "$runtime/guests/dorm-guest.serial.sock" && sudo -n ip link show swy0dorm- >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  sudo -n chmod 0660 "$runtime/guests/dorm-guest.serial.sock"
  for pair in "swy0dorm-:dorm-lan" "swy1dorm-:dorm-wan" "swy2dorm-:tunnel-transit"; do
    tap=${pair%%:*}; sw=${pair##*:}
    sudo -n ip link set "$tap" netns "$prefix-$sw"
    ns "$sw" ip link set "$tap" master br0
    ns "$sw" ip link set "$tap" up
  done
  say "waiting for dorm-guest shell after reboot"
  for _ in $(seq 1 120); do
    if echo 'echo BOOT_READY' | guest dorm 2>/dev/null | grep -q BOOT_READY; then
      break
    fi
    sleep 2
  done
  echo 'cat /proc/sys/kernel/random/boot_id' | guest dorm | tr -d '\r' | head -n1 > "$out/dorm-boot-after.txt"
  say "dorm-guest rebooted: $(cat "$out/dorm-boot-before.txt") -> $(cat "$out/dorm-boot-after.txt")"
}

phase_openwrt() {
  say "== Phase: ImmortalWrt 24.10.4 (Claude + UU + reboot recovery)"
  guest_push_bin dorm dorm-client 10.20.0.11 "$work/policylab"
  write_dorm_prepare_script
  guest_run_file dorm dorm-client 10.20.0.11 "$work/dorm-prepare.sh" | tee "$out/dorm-prepare.txt"
  grep -q PREPARE_DORM_OK "$out/dorm-prepare.txt"

  say "-- ActivatePolicy (claude-uu)"
  cat > "$work/setup-claude.sh" <<'SH'
set -eu
/tmp/policylab openwrt-domain-setup --mode claude-uu
# Re-place tunnel forward accept immediately AFTER jump swy_roles because
# ActivatePolicy invokes fw4 reload, wiping non-UCI rules added earlier.
swy_h=$(nft -a list chain inet fw4 forward | awk '/jump swy_roles/{print $NF; exit}')
if [ -n "$swy_h" ]; then
  nft add rule inet fw4 forward position "$swy_h" oifname { "wg0", "tun0", "tun1", "tun2", "tun3", "tun4", "tun5" } counter accept
fi
echo SETUP_CLAUDE_OK
SH
  guest_run_file dorm dorm-client 10.20.0.11 "$work/setup-claude.sh" | tee "$out/dorm-setup-claude.txt"
  grep -q SETUP_CLAUDE_OK "$out/dorm-setup-claude.txt"

  say "-- starting agent.ServeOpenWrtDNSGate"
  printf '%s\n' \
    'for p in $(pgrep -f "policylab openwrt-domain-serve" 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done' \
    '/tmp/policylab openwrt-domain-serve >/var/log/swy-gate.log 2>&1 &' \
    'sleep 2' \
    'pgrep -f "policylab openwrt-domain-serve" && echo GATE_UP' > "$work/start-gate.sh"
  guest_run_file dorm dorm-client 10.20.0.11 "$work/start-gate.sh" | tee "$out/dorm-gate-start.txt"
  grep -q GATE_UP "$out/dorm-gate-start.txt"

  dorm_exercise_claude_uu "01-normal-tun4"

  say "-- atomic selector switch to tun5 (wait for 30s DNS set TTL from 01-normal-tun4 to expire)"
  echo 'sleep 25' | guest dorm >/dev/null
  echo '/tmp/policylab openwrt-domain-switch --index 1' | guest dorm | tee "$out/dorm-switch-tun5.txt"
  dorm_exercise_claude_uu "02-switched-tun5"

  say "-- drop all candidates (expect SERVFAIL & zero leak)"
  echo '/tmp/policylab openwrt-domain-drop' | guest dorm | tee "$out/dorm-drop.txt"
  dorm_exercise_claude_uu "03-all-unavailable"

  say "-- restore candidate tun4 before reboot"
  echo '/tmp/policylab openwrt-domain-switch --index 0' | guest dorm | tee "$out/dorm-restore-tun4.txt"

  # Save pre-reboot gate log before tmpfs reboot wipes /var/log.
  echo 'cat /var/log/swy-gate.log 2>/dev/null || true' | guest dorm > "$out/dorm-gate-pre-reboot.log" || true

  # Copy persistent copy of policylab to /usr/sbin/policylab-test so it survives tmpfs reboot.
  echo 'cp /tmp/policylab /usr/sbin/policylab-test && chmod 0755 /usr/sbin/policylab-test && cp /tmp/swy-domain-state.json /etc/switchyard/swy-domain-state.json && sync && echo PERSIST_OK' | guest dorm | grep -q PERSIST_OK

  reboot_dorm_guest

  say "-- checking post-reboot state before agent starts (sink should be gone)"
  cat > "$work/post-reboot-check.sh" <<'SH'
set -eu
echo "=== SINK_BEFORE_GATE ==="
ip link show swysink 2>&1 || echo "NO_SWYSINK"
ip -4 rule show priority 90 2>&1 || true
ip -4 route show table 200 2>&1 || true
# Restore non-Switchyard lab topology (seed scripts for tunnels, wg0, policy, dnsmasq, bird).
mkdir -p /mnt/swyseed
for d in /dev/vdb /dev/sdb; do
  [ -b "$d" ] && mount -t vfat -o ro "$d" /mnt/swyseed 2>/dev/null && break
done
[ -f /mnt/swyseed/03-tunnels-and-wireguard.sh ] && sh /mnt/swyseed/03-tunnels-and-wireguard.sh >/dev/null 2>&1 || true
[ -f /mnt/swyseed/04-policy.sh ] && sh /mnt/swyseed/04-policy.sh >/dev/null 2>&1 || true
[ -f /mnt/swyseed/05-dns-chain.sh ] && sh /mnt/swyseed/05-dns-chain.sh >/dev/null 2>&1 || true
# Keep BIRD paused until restore_dorm (avoid duplicate proto bird 10.20.0.0/24 route).
killall bird 2>/dev/null || true
ip route del 10.20.0.0/24 dev br-lan proto bird 2>/dev/null || true
# Remove 04-policy.sh's leading oifname accept (which displaces jump swy_roles)
# and place it immediately after jump swy_roles, before forward_lan/handle_reject.
for h in $(nft -a list chain inet fw4 forward | awk '/oifname .*tun4.*accept/{print $NF}'); do
  nft delete rule inet fw4 forward handle "$h" 2>/dev/null || true
done
swy_h=$(nft -a list chain inet fw4 forward | awk '/jump swy_roles/{print $NF; exit}')
if [ -n "$swy_h" ]; then
  nft add rule inet fw4 forward position "$swy_h" oifname { "wg0", "tun0", "tun1", "tun2", "tun3", "tun4", "tun5" } counter accept
fi
cp /usr/sbin/policylab-test /tmp/policylab
cp /etc/switchyard/swy-domain-state.json /tmp/swy-domain-state.json
# Verify ServeOpenWrtDNSGate rebuilds swysink immediately even with stale BootID!
/tmp/policylab openwrt-domain-serve >/var/log/swy-gate-stale.log 2>&1 &
sleep 2
echo "=== SINK_AFTER_GATE_START ==="
ip link show swysink 2>&1 || echo "NO_SWYSINK"
ip -4 rule show priority 90 2>&1 || true
ip -4 route show table 200 2>&1 || true
/tmp/policylab openwrt-domain-sink-check 2>&1 || true
echo "=== QUERY_WITH_STALE_BOOTID ==="
/tmp/policylab openwrt-domain-query --server 127.0.0.1:5336 --name claude.test.
# Now restore netifd routes + re-activate policy with new boot_id (agent recovery).
for p in $(pgrep -f "policylab openwrt-domain-serve" 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
ip addr show dev tun4 | grep -q 172.30.4.2 || ip addr add 172.30.4.2/30 dev tun4
ip addr show dev tun5 | grep -q 172.30.5.2 || ip addr add 172.30.5.2/30 dev tun5
ip route replace default via 172.30.4.1 dev tun4 proto static table 10004
ip route replace default via 172.30.5.1 dev tun5 proto static table 10005
ip route replace default via 198.18.10.1 dev eth1 proto static table 10003
/etc/init.d/mosdns restart
sleep 1
/tmp/policylab dns-upstream --listen 127.0.0.1:5355 --answer 198.19.61.7 --id plain-local >/var/log/swy-plain-dns.log 2>&1 &
sleep 1
nft delete table inet swy_probe 2>/dev/null || true
nft -f - <<'NFT'
table inet swy_probe {
  counter c_tun4_dns_udp {}
  counter c_tun4_dns_tcp {}
  counter c_tun4_traffic {}
  counter c_tun5_dns_udp {}
  counter c_tun5_dns_tcp {}
  counter c_tun5_traffic {}
  counter c_eth1_dns_udp {}
  counter c_eth1_dns_tcp {}
  counter c_eth1_traffic {}
  counter c_eth1_uu {}
  counter c_sink_dns_udp {}
  counter c_sink_dns_tcp {}
  chain post {
    type filter hook postrouting priority 200; policy accept;
    oifname "tun4" udp dport 53 ip daddr 203.0.113.53 counter name c_tun4_dns_udp
    oifname "tun4" tcp dport 53 ip daddr 203.0.113.53 counter name c_tun4_dns_tcp
    oifname "tun4" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_tun4_traffic
    oifname "tun5" udp dport 53 ip daddr 203.0.113.53 counter name c_tun5_dns_udp
    oifname "tun5" tcp dport 53 ip daddr 203.0.113.53 counter name c_tun5_dns_tcp
    oifname "tun5" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_tun5_traffic
    oifname "eth1" udp dport 53 ip daddr 203.0.113.53 counter name c_eth1_dns_udp
    oifname "eth1" tcp dport 53 ip daddr 203.0.113.53 counter name c_eth1_dns_tcp
    oifname "eth1" ip daddr { 203.0.113.7, 198.51.100.7 } counter name c_eth1_traffic
    oifname "eth1" ip daddr 198.19.61.7 counter name c_eth1_uu
    oifname "swysink" udp dport 53 ip daddr 203.0.113.53 counter name c_sink_dns_udp
    oifname "swysink" tcp dport 53 ip daddr 203.0.113.53 counter name c_sink_dns_tcp
  }
}
NFT
echo POST_REBOOT_OK
SH
  guest_run_file dorm dorm-client 10.20.0.11 "$work/post-reboot-check.sh" | tee "$out/dorm-post-reboot.txt"
  grep -q POST_REBOOT_OK "$out/dorm-post-reboot.txt"

  say "-- refresh bootId and restart ServeOpenWrtDNSGate after reboot"
  echo '/tmp/policylab openwrt-domain-refresh-boot && /tmp/policylab openwrt-domain-sink-remove && (/tmp/policylab openwrt-domain-serve >/var/log/swy-gate-post.log 2>&1 &) && sleep 2 && /tmp/policylab openwrt-domain-sink-check' |
    guest dorm | tee "$out/dorm-post-reboot-recovered.txt"
  dorm_exercise_claude_uu "04-after-reboot-recovered"

  # Save gate logs for diagnostics before removing temporary files.
  echo 'for f in /var/log/swy-gate.log /var/log/swy-gate-stale.log /var/log/swy-gate-post.log; do echo "=== $f ==="; cat "$f" 2>/dev/null || true; done' |
    guest dorm > "$out/dorm-gate-logs.txt" || true

  # Remove persistent helper copy
  echo 'rm -f /usr/sbin/policylab-test /etc/switchyard/swy-domain-state.json' | guest dorm >/dev/null
}

phase_tunnel() {
  say "== Phase: LAN all-tunnel client (dorm-client 10.20.0.11/32 -> [tun4, tun5])"
  # Restore clean neutral fw4 lease first, then ActivatePolicy in tunnel mode.
  cat > "$work/tunnel-setup.sh" <<'SH'
set -eu
for p in $(pgrep -f 'policylab openwrt-domain-serve' 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
cat > /etc/switchyard/fw4.d/swy_roles_defs.nft <<'NFT'
chain swy_roles {
	comment "switchyard:roles:registration";
}
chain swy_roles_cls {
	comment "switchyard:roles_cls:registration";
}
NFT
ip -4 rule del priority 90 2>/dev/null || true
ip -4 route flush table 200 2>/dev/null || true
ip link del swysink 2>/dev/null || true
rm -rf /etc/switchyard/fw4-journal
nft delete table inet fw4 2>/dev/null || true
fw4 reload
/tmp/policylab openwrt-domain-setup --mode tunnel --state /tmp/swy-tunnel-state.json
# Re-place tunnel forward accept immediately AFTER jump swy_roles because
# ActivatePolicy invokes fw4 reload, wiping non-UCI rules added earlier.
swy_h=$(nft -a list chain inet fw4 forward | awk '/jump swy_roles/{print $NF; exit}')
if [ -n "$swy_h" ]; then
  nft add rule inet fw4 forward position "$swy_h" oifname { "wg0", "tun0", "tun1", "tun2", "tun3", "tun4", "tun5" } counter accept
fi
echo TUNNEL_SETUP_OK
SH
  guest_run_file dorm dorm-client 10.20.0.11 "$work/tunnel-setup.sh" | tee "$out/dorm-tunnel-setup.txt"
  grep -q TUNNEL_SETUP_OK "$out/dorm-tunnel-setup.txt"

  dorm_reset_counters
  res1=$(ns dorm-client "$labctl" serve dial --target 198.51.100.7:8443 2>&1 || true)
  printf '%s\n' "$res1" > "$out/tunnel-01-tun4.txt"
  dorm_counters "$out/tunnel-01-tun4-counters.json"
  say "tunnel normal (tun4): $res1"

  echo '/tmp/policylab openwrt-domain-switch --index 1 --state /tmp/swy-tunnel-state.json' | guest dorm > "$out/tunnel-switch.txt"
  dorm_reset_counters
  res2=$(ns dorm-client "$labctl" serve dial --target 198.51.100.7:8443 2>&1 || true)
  printf '%s\n' "$res2" > "$out/tunnel-02-tun5.txt"
  dorm_counters "$out/tunnel-02-tun5-counters.json"
  say "tunnel switched (tun5): $res2"

  echo '/tmp/policylab openwrt-domain-drop --state /tmp/swy-tunnel-state.json' | guest dorm > "$out/tunnel-drop.txt"
  dorm_reset_counters
  res3=$(ns dorm-client "$labctl" serve dial --target 198.51.100.7:8443 2>&1 || echo "BLOCKED_OK")
  printf '%s\n' "$res3" > "$out/tunnel-03-blocked.txt"
  dorm_counters "$out/tunnel-03-blocked-counters.json"
  say "tunnel all-unavailable: $res3"
}

phase_opnsense() {
  say "== Phase: OPNsense 26.1.11 (same Claude domain class -> native PF table/alias)"
  guest_push_bin opnsense company-client 10.30.0.50 "$work/policylab.freebsd"
  cat > "$work/opn-domain.sh" <<'SH'
set -eu
cp -a /conf/config.xml /tmp/swy-config.xml.bak
configctl filter reload
sleep 3
echo "=== RULES_DEBUG_BASELINE ==="
pfctl -sr | wc -l
pfctl -sn | wc -l
echo "=== OPN_DOMAIN_TEST ==="
/tmp/policylab opn-domain-test --install true
echo "=== PF_TABLES ==="
pfctl -sT | grep -E '^sy_' || echo "NO_SY_TABLES"
echo "OPN_DOMAIN_DONE"
SH
  guest_run_file opnsense company-client 10.30.0.50 "$work/opn-domain.sh" | tee "$out/opnsense-domain.txt"
  grep -q OPN_DOMAIN_DONE "$out/opnsense-domain.txt"

  say "-- restoring OPNsense baseline (/conf/config.xml + configd + /tmp/pf.conf)"
  cat > "$work/opn-restore.sh" <<'SH'
set -eu
if [ -f /tmp/swy-config.xml.bak ]; then
  cp -a /tmp/swy-config.xml.bak /conf/config.xml
  rm -f /tmp/swy-config.xml.bak
fi
rm -f /usr/local/opnsense/service/conf/actions.d/actions_switchyard*
service configd restart
sleep 3
for t in $(pfctl -sT | grep -E '^sy_' || true); do
  pfctl -t "$t" -T kill 2>/dev/null || true
done
pfctl -F nat
pfctl -f /tmp/pf.conf
rm -f /tmp/policylab /tmp/swy-run.sh /var/run/swy-prefix-lab.lock
echo "=== OPN_RESTORED_RULES ==="
pfctl -sr | wc -l
pfctl -sn | wc -l
echo OPN_RESTORE_OK
SH
  guest_run_file opnsense company-client 10.30.0.50 "$work/opn-restore.sh" | tee "$out/opnsense-restore.txt"
  grep -q OPN_RESTORE_OK "$out/opnsense-restore.txt"
}

restore_dorm() {
  say "restoring dorm-guest baseline"
  write_dorm_restore_script
  guest_run_file dorm dorm-client 10.20.0.11 "$work/dorm-restore.sh" | tee "$out/dorm-restore.txt"
  grep -q RESTORE_DORM_OK "$out/dorm-restore.txt"
}

trap teardown_host_fixtures EXIT HUP INT TERM
build
setup_host_fixtures

case "$phase" in
  openwrt)
    phase_openwrt
    restore_dorm
    ;;
  tunnel)
    guest_push_bin dorm dorm-client 10.20.0.11 "$work/policylab"
    write_dorm_prepare_script
    guest_run_file dorm dorm-client 10.20.0.11 "$work/dorm-prepare.sh" | tee "$out/dorm-prepare.txt"
    phase_tunnel
    restore_dorm
    ;;
  opnsense)
    phase_opnsense
    ;;
  all)
    phase_openwrt
    phase_tunnel
    restore_dorm
    phase_opnsense
    ;;
  *)
    say "unknown phase: $phase"
    exit 2
    ;;
esac

say "done; artifacts in $out"
