#!/bin/sh
# Shadow run on the replica's two router guests (icsm-1423 / icsm-1400 shadow part).
#
#   sh internal/integration/takeoverlab/shadow-run.sh [OUT_DIR]
#
# The real `switchyard node-egress-shadow` binary runs inside the ImmortalWrt
# (dorm) guest against that guest's own kernel; digests of ip rule, ip route, the
# nft ruleset and BIRD state are taken before and after and must be identical.
# The same binary built for FreeBSD is run inside the OPNsense guest, with PF
# digests before and after. The lab must be up. Needs root through sudo -n.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../../.." && pwd -P)
topology=$here/topology.json
work=$(mktemp -d "${TMPDIR:-/tmp}/swy-shadow.XXXXXX")
out=${1:-$work/out}
mkdir -p "$out"
prefix=swy1422
say() { printf '%s\n' "$*" >&2; }

say "building tools"
( cd "$repo" &&
  CGO_ENABLED=0 go build -buildvcs=false -o "$work/labctl" ./internal/integration/takeoverlab/labctl &&
  CGO_ENABLED=0 go build -buildvcs=false -o "$work/policylab" ./internal/integration/takeoverlab/policylab &&
  CGO_ENABLED=0 go build -buildvcs=false -o "$work/switchyard-linux" ./cmd/switchyard &&
  CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -o "$work/switchyard-freebsd" ./cmd/switchyard )
gzip -1 -k -f "$work/switchyard-linux" "$work/switchyard-freebsd"

# pull NODE CLIENT_NS CLIENT_IP FILE DEST PORT: the guest dials the host's file server.
pull() {
  ( sudo -n ip netns exec "$prefix-$2" "$work/policylab" send --listen "$3:$6" --file "$4" >/dev/null 2>&1 ) &
  sleep 1
  echo "nc $3 $6 < /dev/null > $5; ls -l $5" | sudo -n "$work/labctl" guest-exec "$topology" "$1" >/dev/null
}
# run_file NODE CLIENT_NS CLIENT_IP FILE: long scripts are pulled in and run there.
run_file() {
  pull "$1" "$2" "$3" "$4" /tmp/swy-run.sh 9990
  echo 'sh /tmp/swy-run.sh' | sudo -n "$work/labctl" guest-exec "$topology" "$1"
}

# Digest script shared by both guests; prints "name sha256" lines only.
cat > "$work/snap-dorm.sh" <<'SH'
h() { sha256sum | cut -d' ' -f1; }
echo "ip-rule $(ip rule show | h)"
echo "ip-route-all $(ip route show table all | grep -v '^local\|^broadcast' | h)"
echo "nft-ruleset $(nft list ruleset | sed -E 's/(packets|bytes) [0-9]+/\1 N/g' | h)"
# The replica guest ships the bird daemon but not birdc, so BIRD's state is read
# through what it owns: the process and the routes it installed (proto bird).
echo "bird-process $(pidof bird | wc -w)"
echo "bird-installed-routes $(ip route show proto bird | h) $(ip route show proto bird | wc -l)"
SH
cat > "$work/snap-opn.sh" <<'SH'
h() { sha256 -q; }
echo "pf-rules $(pfctl -sr | h)"
echo "pf-nat $(pfctl -sn | h)"
echo "pf-tables $(pfctl -sT | sort | h)"
echo "routes $(netstat -rn | h)"
echo "ifconfig-wg $(ifconfig wg_dorm | grep -v 'tx\|rx' | h)"
SH

say "== dorm (ImmortalWrt) guest"
pull dorm dorm-client 10.20.0.11 "$work/switchyard-linux.gz" /tmp/switchyard.gz 9991
cat > "$work/dorm-prep.sh" <<'SH'
gunzip -f /tmp/switchyard.gz && chmod +x /tmp/switchyard && /tmp/switchyard --help 2>&1 | head -1
# Native fixture: the live node marks traffic from each ingress device; the
# replica guest has the ip rules but no marking rules, so this adds them
# (documented in the record) and the shadow run starts from that state.
nft add table inet swy_native_fixture
nft add chain inet swy_native_fixture pre '{ type filter hook prerouting priority -200 ; }'
nft add rule inet swy_native_fixture pre iifname "br-lan" meta mark set 0xca13
nft add rule inet swy_native_fixture pre iifname "wg0" meta mark set 0x51280
SH
run_file dorm dorm-client 10.20.0.11 "$work/dorm-prep.sh" > "$out/dorm-prep.txt"
cat > "$work/shadow-config.json" <<'JSON'
{
  "scope": {"tenantId": "tenant-lonnet", "nodeId": "dorm", "namespaceId": "root"},
  "authorityId": "authority-lonnet", "epoch": "epoch-replica", "generation": 1,
  "report": "/tmp/shadow-report.json", "table": "/tmp/shadow-table.txt",
  "classes": [
    {"device": "br-lan", "kind": "list-group", "name": "chnroutes", "source": "10.20.0.11", "destination": "11.0.2.9", "candidate": "tun0", "table": 10001},
    {"device": "br-lan", "kind": "list-group", "name": "steam", "source": "10.20.0.11", "destination": "13.0.0.9", "candidate": "tun1", "table": 10002},
    {"device": "br-lan", "kind": "list-group", "name": "apple", "source": "10.20.0.11", "destination": "14.0.0.9", "candidate": "tun4", "table": 10003},
    {"device": "br-lan", "kind": "default", "name": "default", "source": "10.20.0.11", "destination": "203.0.113.9", "candidate": "tun5", "table": 10004},
    {"device": "wg0", "kind": "domain-group", "name": "dorm-internal", "source": "10.0.0.18", "destination": "10.20.0.11", "candidate": "tun2", "table": 154},
    {"device": "wg0", "kind": "default", "name": "default", "source": "10.0.0.18", "destination": "203.0.113.9", "candidate": "tun5", "table": 10004}
  ]
}
JSON
{ cat "$work/snap-dorm.sh"; } > "$work/dorm-before.sh"
run_file dorm dorm-client 10.20.0.11 "$work/dorm-before.sh" | grep -E '^(ip-|nft-|bird-)' > "$out/dorm-native-before.txt"
{ printf '%s\n' "cat > /tmp/shadow-config.json <<'JSON'"; cat "$work/shadow-config.json"; printf '%s\n' 'JSON' 'chmod 600 /tmp/shadow-config.json' \
  '/tmp/switchyard node-egress-shadow --config /tmp/shadow-config.json; echo shadow-exit=$?' 'cat /tmp/shadow-report.json | head -c 4000' ; } > "$work/dorm-shadow.sh"
run_file dorm dorm-client 10.20.0.11 "$work/dorm-shadow.sh" > "$out/dorm-shadow.txt"
run_file dorm dorm-client 10.20.0.11 "$work/dorm-before.sh" | grep -E '^(ip-|nft-|bird-)' > "$out/dorm-native-after.txt"
cat "$out/dorm-shadow.txt" >&2
diff "$out/dorm-native-before.txt" "$out/dorm-native-after.txt" && say "dorm: native state digests identical before and after"
# Remove the fixture and the binary, leaving the guest as found.
printf '%s\n' 'nft delete table inet swy_native_fixture' 'rm -f /tmp/switchyard /tmp/shadow-* /tmp/swy-run.sh' 'echo cleaned' > "$work/dorm-clean.sh"
run_file dorm dorm-client 10.20.0.11 "$work/dorm-clean.sh" > "$out/dorm-clean.txt"

say "== company (OPNsense) guest"
pull opnsense company-client 10.30.0.50 "$work/switchyard-freebsd.gz" /tmp/switchyard.gz 9992
{ cat "$work/snap-opn.sh"; } > "$work/opn-before.sh"
run_file opnsense company-client 10.30.0.50 "$work/opn-before.sh" | grep -E '^(pf-|routes|ifconfig)' > "$out/opnsense-native-before.txt"
cat > "$work/opn-shadow.sh" <<'SH'
gunzip -f /tmp/switchyard.gz && chmod +x /tmp/switchyard
# PF shadow: the binary reads pfctl -sr, the referenced tables, netstat -rn and ifconfig -a,
# never writes. Interface names are read from the guest: LAN is where the client sits, WAN
# is the default route's interface, wg_dorm is the dorm tunnel.
LAN_IF=$(route -n get 10.30.0.50 | awk '/interface:/{print $2}')
WAN_IF=$(route -n get default | awk '/interface:/{print $2}')
cat > /tmp/shadow-config.json <<JSON
{
  "scope": {"tenantId": "tenant-lonnet", "nodeId": "company", "namespaceId": "root"},
  "authorityId": "authority-lonnet", "epoch": "epoch-replica", "generation": 1,
  "report": "/tmp/shadow-report.json", "table": "/tmp/shadow-table.txt",
  "classes": [
    {"device": "$LAN_IF", "kind": "default", "name": "default", "source": "10.30.0.50", "destination": "203.0.113.9", "candidate": "$WAN_IF"},
    {"device": "$LAN_IF", "kind": "domain-group", "name": "dorm-internal", "source": "10.30.0.50", "destination": "10.20.0.11", "candidate": "wg_dorm"}
  ]
}
JSON
chmod 600 /tmp/shadow-config.json
/tmp/switchyard node-egress-shadow --config /tmp/shadow-config.json; echo shadow-exit=$?
cat /tmp/shadow-report.json | head -c 4000
SH
run_file opnsense company-client 10.30.0.50 "$work/opn-shadow.sh" > "$out/opnsense-shadow.txt"
run_file opnsense company-client 10.30.0.50 "$work/opn-before.sh" | grep -E '^(pf-|routes|ifconfig)' > "$out/opnsense-native-after.txt"
cat "$out/opnsense-shadow.txt" >&2
diff "$out/opnsense-native-before.txt" "$out/opnsense-native-after.txt" && say "opnsense: native state digests identical before and after"
printf '%s\n' 'rm -f /tmp/switchyard /tmp/switchyard.gz /tmp/shadow-config.json /tmp/shadow-report.json /tmp/shadow-table.txt /tmp/swy-run.sh' 'echo cleaned' > "$work/opn-clean.sh"
run_file opnsense company-client 10.30.0.50 "$work/opn-clean.sh" > "$out/opnsense-clean.txt"
say "results in $out"
