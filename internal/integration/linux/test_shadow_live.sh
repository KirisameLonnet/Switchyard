#!/bin/sh
# Shadow run against a namespace that reproduces the dorm node's 2026-12-10
# native objects: main default tun1, the Lingti marks, the WG return table and
# the lan classification mark. The run must report the live egress per class and
# leave every native object byte-identical.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
namespace=${SWITCHYARD_SHADOW_NAMESPACE:-swy-shadow-live}
snapshot() {
  sudo -n ip netns exec "$namespace" nft -j list ruleset > "$1.nft"
  sudo -n ip netns exec "$namespace" ip rule show > "$1.rule"
  sudo -n ip netns exec "$namespace" ip route show table all > "$1.route"
}
project="$(cd "$root" && LC_ALL=C date -u +%Y-%m-%d)"
snapshot "$work/before"
cat > "$work/shadow.json" <<EOF
{
  "scope": {"tenantId": "tenant-lonnet", "nodeId": "dorm", "namespaceId": "swy-shadow-live"},
  "authorityId": "authority-lonnet", "epoch": "epoch-2026-12-10", "generation": 1,
  "namespace": "/run/netns/$namespace",
  "report": "$work/report.json",
  "table": "$work/report.txt",
  "classes": [
    {"device": "lan", "kind": "list-group", "name": "lingti-youtube",
     "source": "10.20.0.55", "destination": "198.18.20.20", "candidate": "tun3", "table": 203},
    {"device": "lan", "kind": "default", "name": "default",
     "source": "10.20.0.55", "destination": "203.0.113.9", "candidate": "tun5", "table": 203},
    {"device": "lan", "kind": "domain-group", "name": "dorm-internal",
     "source": "10.20.0.55", "destination": "10.30.0.20", "candidate": "tun2", "table": 154},
    {"device": "lan", "kind": "list-group", "name": "matched",
     "source": "10.20.0.55", "destination": "198.18.20.21", "candidate": "tun1", "table": 203},
    {"device": "lan", "kind": "domain-group", "name": "wg-return",
     "source": "10.20.0.55", "destination": "10.30.0.20", "candidate": "wg0", "table": 154}
  ]
}
EOF
chmod 600 "$work/shadow.json"
# The node runs as root to read native state; the config stays private to it.
sudo -n chmod 600 "$work/shadow.json"
sudo -n "$root/build/shadow-run" node-egress-shadow --config "$work/shadow.json" > "$work/stdout.txt"
snapshot "$work/after"
status=0
cmp -s "$work/before.nft" "$work/after.nft" || { echo 'native ruleset changed' >&2; status=1; }
cmp -s "$work/before.rule" "$work/after.rule" || { echo 'native rules changed' >&2; status=1; }
cmp -s "$work/before.route" "$work/after.route" || { echo 'native routes changed' >&2; status=1; }
cp "$work/report.json" "$root/verification/linux-egress-shadow-report-$project.json"
cp "$work/report.txt" "$root/verification/linux-egress-shadow-table-$project.txt"
sha256sum "$work/before.nft" "$work/before.rule" "$work/before.route" > "$root/verification/linux-egress-shadow-native-$project.sha256"
chmod 644 "$root/verification/linux-egress-shadow-report-$project.json" \
  "$root/verification/linux-egress-shadow-table-$project.txt" \
  "$root/verification/linux-egress-shadow-native-$project.sha256"
cat "$work/stdout.txt"
[ "$status" = 0 ] || exit 1
echo "native state byte-identical before and after the shadow run"
