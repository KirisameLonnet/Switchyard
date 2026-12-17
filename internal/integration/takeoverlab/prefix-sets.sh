#!/bin/sh
# Verification of icsm-1386 / icsm-1414 on the takeover replica: a full-scale set
# of synthetic rule-source prefix lists (chnroutes plus steam, apple, ak and stun,
# about 10k prefixes) is compiled by the production compiler, installed through
# the production platform adapters, replaced repeatedly while a probe keeps
# sending, and counted from the kernel.
#
#   sh internal/integration/takeoverlab/prefix-sets.sh linux|openwrt|opnsense|all [OUT_DIR]
#
# The lab must be up (lab.sh up). Needs root through sudo -n. Nothing here talks
# to any production device: the data is synthetic, the nodes are the replica.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../../.." && pwd -P)
topology=$here/topology.json
phase=${1:-all}
work=$(mktemp -d "${TMPDIR:-/tmp}/swy-prefix-sets.XXXXXX")
out=${2:-$work/out}
mkdir -p "$out"
prefix=swy1422
pids=$work/pids
: > "$pids"

say() { printf '%s\n' "$*" >&2; }

build() {
  say "building tools"
  ( cd "$repo" &&
    CGO_ENABLED=0 go build -buildvcs=false -o "$work/policylab" ./internal/integration/takeoverlab/policylab &&
    CGO_ENABLED=0 go build -buildvcs=false -o "$work/labctl" ./internal/integration/takeoverlab/labctl &&
    CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -o "$work/policylab.freebsd" ./internal/integration/takeoverlab/policylab )
  gzip -9 -k -f "$work/policylab" "$work/policylab.freebsd"
}

ns() { _n=$1; shift; sudo -n ip netns exec "$prefix-$_n" "$@"; }

# start_echo NODE ADDRESS IDENTITY: an echo service inside a replica namespace.
start_echo() {
  sudo -n sh -c "ip netns exec $prefix-$1 '$work/labctl' serve echo --listen $2:8443 --identity $3 >/dev/null 2>&1 & echo \$! >> '$pids'"
}

# Probe destinations live on the exits' loopbacks; the identity says which exit
# a connection really reached.
exit_fixture() {
  say "starting echo services for the probe destinations on the exits"
  "$work/policylab" targets | sed -n 's/.*"address": "\(.*\)",/\1/p' > "$work/targets.txt"
  for pair in exit0:tun0-warp exit1:tun1-us exit4:tun4-claude exit5:tun5-de; do
    node=${pair%%:*}; ident=${pair##*:}
    while read -r addr; do
      ns "$node" ip addr add "$addr/32" dev lo 2>/dev/null || true
      start_echo "$node" "$addr" "$ident"
    done < "$work/targets.txt"
  done
  sleep 1
}

teardown_fixture() {
  say "tearing down fixtures"
  while read -r pid; do [ -n "$pid" ] && sudo -n kill "$pid" 2>/dev/null || true; done < "$pids"
  for node in exit0 exit1 exit4 exit5 lxc110-exit1 upstream; do
    while read -r addr; do ns "$node" ip addr del "$addr/32" dev lo 2>/dev/null || true; done < "$work/targets.txt"
  done
  for k in 0 1 4 5; do
    sudo -n ip netns exec "$prefix-exit$k" ip link del lnode 2>/dev/null || true
    sudo -n ip netns exec "$prefix-exit$k" ip route del 10.77.0.0/24 2>/dev/null || true
  done
  sudo -n ip netns del "$prefix-lnode" 2>/dev/null || true
  sudo -n ip netns del "$prefix-lnode-client" 2>/dev/null || true
}

probe_run() { # NAMESPACE DURATION OUTFILE [extra probe flags]
  sudo -n ip netns exec "$1" "$work/policylab" probe --duration "$2" --workers 6 ${4:-} > "$3"
}

summary() { # FILE
  sed -n 's/^  "\(attempts\|correct\|leaked\|failed\)": \(.*\),$/\1=\2/p' "$1" | tr '\n' ' '
  printf '\n'
}

linux_node() {
  say "== Linux policy router (private namespace, nft $(nft --version | cut -d' ' -f2))"
  sudo -n ip netns add "$prefix-lnode"
  sudo -n ip netns add "$prefix-lnode-client"
  sudo -n ip link add lnc type veth peer name lan
  sudo -n ip link set lnc netns "$prefix-lnode-client"
  sudo -n ip link set lan netns "$prefix-lnode"
  ns lnode-client ip link set lo up; ns lnode-client ip link set lnc up
  ns lnode-client ip addr add 10.77.0.2/24 dev lnc
  ns lnode-client ip route add default via 10.77.0.1
  ns lnode ip link set lo up; ns lnode ip link set lan up
  ns lnode ip addr add 10.77.0.1/24 dev lan
  ns lnode sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  i=0
  for k in 0 1 4 5; do
    base=$((i * 4))
    sudo -n ip link add "x$k" type veth peer name lnode
    sudo -n ip link set "x$k" netns "$prefix-lnode"
    sudo -n ip link set lnode netns "$prefix-exit$k"
    ns lnode ip link set "x$k" up; ns lnode ip addr add "198.18.77.$((base + 1))/30" dev "x$k"
    ns "exit$k" ip link set lnode up; ns "exit$k" ip addr add "198.18.77.$((base + 2))/30" dev lnode
    ns "exit$k" ip route add 10.77.0.0/24 via "198.18.77.$((base + 1))"
    ns lnode sysctl -qw "net.ipv4.conf.x$k.rp_filter=0"
    i=$((i + 1))
  done
  ns lnode sysctl -qw net.ipv4.conf.lan.rp_filter=0
  "$work/policylab" lists > "$out/lists.txt"
  ns lnode "$work/policylab" setup --profile linux
  ns lnode "$work/policylab" routes-up --profile linux
  ns lnode "$work/policylab" install --profile linux --version a
  ns lnode "$work/policylab" report --profile linux > "$out/linux-report-a.json"
  say "-- baseline probe (15s, no replacement)"
  probe_run "$prefix-lnode-client" 15s "$out/linux-probe-baseline.json"
  summary "$out/linux-probe-baseline.json"
  say "-- probe while the lists are replaced back and forth"
  ( sudo -n ip netns exec "$prefix-lnode-client" "$work/policylab" probe --duration 300s --workers 6 > "$out/linux-probe-replace.json" ) &
  probe=$!
  sleep 3
  date +%s > "$out/linux-replace.start"
  ns lnode "$work/policylab" replace-loop --profile linux --count 150 --pause-ms 100 > "$out/linux-replace-loop.txt"
  date +%s > "$out/linux-replace.end"
  sleep 2
  sudo -n pkill -TERM -f "policylab probe --duration 300s" || true
  wait "$probe" || true
  summary "$out/linux-probe-replace.json"
  ns lnode "$work/policylab" report --profile linux > "$out/linux-report-after.json"
  say "-- scaling: rule count against chnroutes size"
  : > "$out/linux-scaling.txt"
  for n in 500 2000 8600 16000; do
    ns lnode "$work/policylab" clear --profile linux
    ns lnode "$work/policylab" setup --profile linux
    ns lnode "$work/policylab" routes-up --profile linux
    ns lnode "$work/policylab" install --profile linux --version a --chn "$n"
    ns lnode "$work/policylab" report --profile linux --chn "$n" > "$out/linux-scale-$n.json"
    printf 'chn=%s ' "$n" >> "$out/linux-scaling.txt"
    sed -n 's/^  "\(ownedRulesTotal\|setElementsTotal\)": \(.*\),$/\1=\2/p' "$out/linux-scale-$n.json" | tr '\n' ' ' >> "$out/linux-scaling.txt"
    printf '\n' >> "$out/linux-scaling.txt"
  done
  cat "$out/linux-scaling.txt"
  ns lnode "$work/policylab" clear --profile linux
}

guest_push() { # NODE CLIENT_NS CLIENT_IP BINARY
  say "-- pushing the policy tool into the $1 guest"
  # The guest nc only dials out, so the host serves the file from a client
  # namespace on the guest's LAN and the guest pulls it.
  ( sudo -n ip netns exec "$prefix-$2" "$work/policylab" send --listen "$3:9999" --file "$4.gz" >/dev/null 2>&1 ) &
  sleep 1
  printf '%s\n' "nc $3 9999 < /dev/null > /tmp/policylab.gz" 'ls -l /tmp/policylab.gz' 'gunzip -f /tmp/policylab.gz' 'chmod +x /tmp/policylab' 'sha256 /tmp/policylab || sha256sum /tmp/policylab' |
    sudo -n "$work/labctl" guest-exec "$topology" "$1" > "$out/$1-push.txt"
  sha256sum "$4" | cut -d' ' -f1 > "$out/$1-push.expected"
  grep -q "$(cat "$out/$1-push.expected")" "$out/$1-push.txt" || { say "digest mismatch pushing to $1"; cat "$out/$1-push.txt" >&2; exit 1; }
}

guest() { sudo -n "$work/labctl" guest-exec "$topology" "$1"; }

openwrt_node() {
  say "== ImmortalWrt guest (fw4, nft 1.1.1, GRE exits)"
  guest_push dorm dorm-client 10.20.0.11 "$work/policylab"
  echo '/tmp/policylab setup --profile openwrt && /tmp/policylab routes-up --profile openwrt && /tmp/policylab install --profile openwrt --version a && echo INSTALL_OK' | guest dorm | tee "$out/openwrt-install.txt"
  grep -q INSTALL_OK "$out/openwrt-install.txt"
  echo '/tmp/policylab report --profile openwrt' | guest dorm > "$out/openwrt-report-a.raw"
  say "-- baseline probe (15s, no replacement)"
  probe_run "$prefix-dorm-client" 15s "$out/openwrt-probe-baseline.json" "--interval-ms 20"
  summary "$out/openwrt-probe-baseline.json"
  # Two runs: a stress run with back-to-back replacements, and a paced run at
  # a rate nearer to real refreshes. The guest has two vCPUs and 384 MiB.
  for run in stress:60:100 paced:12:2500; do
    name=${run%%:*}; rest=${run#*:}; count=${rest%%:*}; pause=${rest##*:}
    # Let earlier connections age out of the guest's conntrack table first: a
    # full table drops new connections, which is not what is being measured.
    sleep 130
    echo 'echo conntrack $(cat /proc/sys/net/netfilter/nf_conntrack_count) of $(cat /proc/sys/net/netfilter/nf_conntrack_max)' | guest dorm | grep '^conntrack' > "$out/openwrt-conntrack-$name.txt" || true
    say "-- probe while the lists are replaced in the guest ($name: $count replacements, $pause ms apart)"
    ( sudo -n ip netns exec "$prefix-dorm-client" "$work/policylab" probe --duration 600s --workers 4 --interval-ms 20 > "$out/openwrt-probe-$name.json" ) &
    probe=$!
    sleep 3
    date +%s > "$out/openwrt-$name.start"
    echo "/tmp/policylab replace-loop --profile openwrt --count $count --pause-ms $pause && echo LOOP_OK" | guest dorm > "$out/openwrt-$name-loop.txt"
    date +%s > "$out/openwrt-$name.end"
    sleep 2
    sudo -n pkill -TERM -f "policylab probe --duration 600s" || true
    wait "$probe" || true
    summary "$out/openwrt-probe-$name.json"
    grep -q LOOP_OK "$out/openwrt-$name-loop.txt"
  done
  echo '/tmp/policylab report --profile openwrt' | guest dorm > "$out/openwrt-report-after.raw"
  echo 'nft list ruleset | wc -l; nft list chain inet fw4 swy_roles | wc -l; nft list chain inet fw4 forward | head -3' | guest dorm > "$out/openwrt-ruleset-lines.txt"
  say "-- scaling in the guest"
  : > "$out/openwrt-scaling.txt"
  for n in 500 2000 8600 16000; do
    printf '%s\n' '/tmp/policylab clear --profile openwrt' '/tmp/policylab setup --profile openwrt' '/tmp/policylab routes-up --profile openwrt' \
      "/tmp/policylab install --profile openwrt --version a --chn $n" "/tmp/policylab report --profile openwrt --chn $n | tr -d ' \\n'; echo" |
      guest dorm | grep '^{' | sed "s/^/chn=$n /" >> "$out/openwrt-scaling.txt"
  done
  cat "$out/openwrt-scaling.txt"
  printf '%s\n' '/tmp/policylab clear --profile openwrt' 'rm -f /tmp/policylab; nft list tables; ip rule' | guest dorm > "$out/openwrt-clear.txt"
}

# guest_pull NODE CLIENT_NS CLIENT_IP FILE DEST PORT: the host serves FILE from a
# namespace on the guest's LAN and the guest dials in and writes DEST.
guest_pull() {
  ( sudo -n ip netns exec "$prefix-$2" "$work/policylab" send --listen "$3:$6" --file "$4" >/dev/null 2>&1 ) &
  sleep 1
  echo "nc $3 $6 < /dev/null > $5; ls -l $5" | sudo -n "$work/labctl" guest-exec "$topology" "$1" >/dev/null
}

# guest_run_file NODE CLIENT_NS CLIENT_IP FILE: long scripts do not survive the
# serial console, so the file is pulled into the guest and run from there.
guest_run_file() {
  guest_pull "$1" "$2" "$3" "$4" /tmp/swy-run.sh 9990
  echo 'sh /tmp/swy-run.sh' | sudo -n "$work/labctl" guest-exec "$topology" "$1"
}

opn_run() { guest_run_file opnsense company-client 10.30.0.50 "$1"; }

# opn_probe NAME DURATION: a probe in the company client namespace that the
# caller stops with opn_probe_stop.
opn_probe_start() {
  ( sudo -n ip netns exec "$prefix-company-client" "$work/policylab" probe --profile opnsense --duration "$2" --workers 4 --interval-ms 20 > "$out/opnsense-probe-$1.json" ) &
  probe=$!
}
opn_probe_stop() {
  sleep 2
  sudo -n pkill -TERM -f "policylab probe --profile opnsense" || true
  wait "$probe" || true
  summary "$out/opnsense-probe-$1.json"
}

# opn_loop NAME GUEST_COMMAND: runs a guest command while a probe keeps sending.
opn_loop() {
  name=$1
  sleep 100   # earlier connections age out of the guest's state table first
  say "-- probe while: $2 ($name)"
  opn_probe_start "$name" 900s
  sleep 3
  date +%s > "$out/opnsense-$name.start"
  printf '%s\n' "date +%s; $2; echo LOOP_OK" > "$work/opn-loop.sh"
  opn_run "$work/opn-loop.sh" > "$out/opnsense-$name-loop.txt"
  date +%s > "$out/opnsense-$name.end"
  grep -q LOOP_OK "$out/opnsense-$name-loop.txt"
  opn_probe_stop "$name"
}

opn_count() { # OUTFILE: counts of the owned tables and rules in the guest
  printf '%s\n' '/tmp/policylab opn-report' 'pfctl -sT | grep -c sy_pt_' > "$work/opn-count.sh"
  opn_run "$work/opn-count.sh" > "$1"
}

opnsense_node() {
  say "== OPNsense guest (native install path: policy_filter.php through configd, native filter reload)"
  while read -r addr; do
    ns lxc110-exit1 ip addr add "$addr/32" dev lo 2>/dev/null || true
    start_echo lxc110-exit1 "$addr" lxc110-tun1
    ns upstream ip addr add "$addr/32" dev lo 2>/dev/null || true
    start_echo upstream "$addr" upstream-wan
  done < "$work/targets.txt"
  sleep 1
  guest_push opnsense company-client 10.30.0.50 "$work/policylab.freebsd"
  # The replica boots with a hand-loaded PF ruleset. A real OPNsense node always
  # runs its native generated ruleset, which is the baseline the product's
  # unmanaged-rule fingerprint expects, so load it once before installing.
  printf '%s\n' 'configctl filter reload; sleep 3; pfctl -sr | wc -l; date +%s' '/tmp/policylab opn-setup || { sleep 8; /tmp/policylab opn-setup; }; echo SETUP_RC=$?' > "$work/opn-setup.sh"
  opn_run "$work/opn-setup.sh" > "$out/opnsense-setup.txt"
  grep -q SETUP_RC=0 "$out/opnsense-setup.txt"
  say "-- install A through the product adapter and count"
  printf '%s\n' 'date +%s; /tmp/policylab opn-install --version a; echo INSTALL_RC=$?; date +%s' > "$work/opn-install.sh"
  opn_run "$work/opn-install.sh" > "$out/opnsense-install.txt"
  grep -q INSTALL_RC=0 "$out/opnsense-install.txt"
  opn_count "$out/opnsense-install-count.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-install-count.txt" >&2
  say "-- baseline probe (15s)"
  probe_run "$prefix-company-client" 15s "$out/opnsense-probe-baseline.json" "--profile opnsense --interval-ms 20"
  summary "$out/opnsense-probe-baseline.json"
  # Control: the same paced probe for as long as the paced loop runs, with no
  # reload and no install at all.
  opn_loop control 'sleep 150'
  # Members-only refresh (A <-> B keep every rule and table name): no protection
  # window and no filter reload. rules.debug is rewritten by every native
  # filter reload, so an unchanged mtime shows that none ran.
  opn_loop members-stress "stat -f 'rules.debug mtime %m' /tmp/rules.debug; /tmp/policylab opn-replace-loop --count 10 --pause-s 0; stat -f 'rules.debug mtime %m' /tmp/rules.debug"
  opn_loop members-paced "stat -f 'rules.debug mtime %m' /tmp/rules.debug; /tmp/policylab opn-replace-loop --count 10 --pause-s 2; stat -f 'rules.debug mtime %m' /tmp/rules.debug"
  opn_count "$out/opnsense-after-members.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-after-members.txt" >&2
  # Structure change (C drops the ak rule): the existing protect and activate
  # flow, which drops new connections for about a second or two but never leaks.
  opn_loop structure "/tmp/policylab opn-install --version c; /tmp/policylab opn-report | grep '^pf-tables-owned'; /tmp/policylab opn-install --version a; /tmp/policylab opn-report | grep '^pf-tables-owned'; /tmp/policylab opn-install --version c; /tmp/policylab opn-install --version a"
  opn_count "$out/opnsense-after-structure.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-after-structure.txt" >&2
  # Rollback: install B (members only) or C (structure), then restore the
  # preparation. The state must be A again: same tables, same members, same exits.
  opn_loop rollback-members "stat -f 'rules.debug mtime %m' /tmp/rules.debug; /tmp/policylab opn-rollback --version b --count 6 --pause-s 2; stat -f 'rules.debug mtime %m' /tmp/rules.debug"
  opn_count "$out/opnsense-after-rollback-members.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-after-rollback-members.txt" >&2
  opn_loop rollback-structure "/tmp/policylab opn-rollback --version c --count 4 --pause-s 2"
  opn_count "$out/opnsense-after-rollback-structure.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-after-rollback-structure.txt" >&2
  say "-- one source of exactly 16384 prefixes (chnroutes), installed and refreshed under probe"
  printf '%s\n' '/tmp/policylab opn-install --version a --chn 16384; echo INSTALL_RC=$?' > "$work/opn-install.sh"
  opn_run "$work/opn-install.sh" > "$out/opnsense-install-16384.txt"
  grep -q INSTALL_RC=0 "$out/opnsense-install-16384.txt"
  opn_count "$out/opnsense-count-16384.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-count-16384.txt" >&2
  opn_loop members16384 "/tmp/policylab opn-replace-loop --count 6 --pause-s 2 --chn 16384"
  opn_count "$out/opnsense-after-16384.txt"
  grep '^pf-\|^[0-9]' "$out/opnsense-after-16384.txt" >&2
}

trap teardown_fixture EXIT HUP INT TERM
build
exit_fixture
case $phase in
  linux) linux_node ;;
  openwrt) openwrt_node ;;
  opnsense) opnsense_node ;;
  all) linux_node; openwrt_node; opnsense_node ;;
  *) say "unknown phase $phase"; exit 2 ;;
esac
say "results in $out"
