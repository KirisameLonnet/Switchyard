#!/bin/sh
# Invoked after the original revision was signed and reported in the same guest.
set -eu
umask 077
dir=/tmp/swy-openwrt-node
. /tmp/swy/packets.sh
journal=/etc/switchyard/fw4-journal/block.json
defs=/etc/switchyard/fw4.d/swy_probe_defs.nft
chain() { nft --stateless list chain inet fw4 swy_probe; }
apply() { switchyard node-openwrt-apply --config "$1" --management "$dir/management.json" --sign-key "$dir/routed-signing.seed"; }
report() { switchyard node-openwrt-report --config "$dir/work-$1.json" --receipt "$2"; }

checkpoint=/etc/switchyard/successor-reboot
if [ "${1:-}" = resume ]; then
  cp -R /tmp/swy/swy-openwrt-node "$dir"
  chmod 0700 "$dir"
  chmod 0600 "$dir"/*
  cp /tmp/swy/openwrt-lease.json /tmp/swy-openwrt-lease.json
  cp "$checkpoint/first-proof.json" /tmp/swy-openwrt-proof.json
  set -- remove conflict
  test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat "$checkpoint/boot")"
  for attempt in $(seq 1 30); do
    if cmp -s "$journal" "$checkpoint/journal.json" && cmp -s "$defs" "$checkpoint/definitions.nft"; then break; fi
    sleep 1
  done
  cmp "$journal" "$checkpoint/journal.json"
  cmp "$defs" "$checkpoint/definitions.nft"
  chain | grep -Fq 'ip saddr 10.0.1.0/24 counter drop'
  chain | grep -Fq 'ip6 saddr 2001:db8:9::/64 counter drop'
  uci show firewall | grep -Fq "name='Independent anonymous change'"
  test "$(uci get firewall.swy_other.name)" = "Independent named change"
  wait_packet_witness reboot
  printf 'SWY_OPENWRT_NEXT_RESULT=true\n'
else
  wait_packet_witness preupdate
  set -- update rollback reboot remove conflict
fi
for phase do
  switchyard node-openwrt-inspect --fw4-lease /tmp/swy-openwrt-lease.json > /tmp/swy-next-observation.json
  printf 'SWY_OPENWRT_NEXT_OBSERVATION='
  cat /tmp/swy-next-observation.json
  read -r action
  test "$action" = "SWY_OPENWRT_NEXT_$phase"
  case "$phase" in update) revision=2 ;; rollback) revision=3 ;; reboot) revision=4 ;; remove) revision=5 ;; conflict) revision=6 ;; esac
  sed "s/\"operationId\":\"openwrt-issue\"/\"operationId\":\"openwrt-$phase\",\"targetRevision\":$revision/" "$dir/node.json" > "$dir/next.json"
  switchyard node-openwrt-prepare --config "$dir/next.json" > /tmp/swy-next-prepare.json
  if apply "$dir/node.json" > /tmp/swy-stale.json 2>/tmp/swy-stale.err || [ -s /tmp/swy-stale.json ]; then
    echo "Old Work still authorized native writes" >&2
    exit 1
  fi
  if [ "$phase" = rollback ]; then
    cp "$journal" /tmp/swy-prior-journal.json
    cp "$defs" /tmp/swy-prior-defs.nft
    mv /sbin/fw4 /sbin/fw4.swy-native
    cat > /sbin/fw4 <<'WRAPPER'
#!/bin/sh
set -eu
if [ "$1" = reload ] && [ ! -f /tmp/swy-failed-reload ]; then
  touch /tmp/swy-failed-reload
  tmp=$(uci add firewall rule)
  uci set "firewall.$tmp.name=Independent anonymous change"
  uci set "firewall.$tmp.enabled=0"
  uci set firewall.swy_other=rule
  uci set 'firewall.swy_other.name=Independent named change'
  uci set firewall.swy_other.enabled=0
  uci commit firewall
  exit 1
fi
exec /sbin/fw4.swy-native "$@"
WRAPPER
    chmod 0755 /sbin/fw4
    if apply "$dir/next.json" > /tmp/swy-failed.json 2>/tmp/swy-failed.err; then
      echo "Expected native reload failure" >&2
      exit 1
    fi
    mv -f /sbin/fw4.swy-native /sbin/fw4
    test -f /tmp/swy-failed-reload
    test ! -s /tmp/swy-failed.json
    grep -Fq 'OpenWrt native fw4 reload failed' /tmp/swy-failed.err
    cmp "$defs" /tmp/swy-prior-defs.nft
    cmp "$journal" /tmp/swy-prior-journal.json
    uci show firewall | grep -Fq "name='Independent anonymous change'"
    test "$(uci get firewall.swy_other.name)" = "Independent named change"
    chain | grep -Fq 'ip saddr 10.0.1.0/24 counter drop'
    chain | grep -Fq 'ip6 saddr 2001:db8:9::/64 counter drop'
    nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'
    wait_packet_witness "$phase"
    printf 'SWY_OPENWRT_NEXT_RESULT=true\n'
    continue
  fi
  if [ "$phase" = reboot ]; then
    mkdir "$checkpoint"
    cp "$journal" "$checkpoint/journal.json"
    cp "$defs" "$checkpoint/definitions.nft"
    cp /tmp/swy-openwrt-proof.json "$checkpoint/first-proof.json"
    cat /proc/sys/kernel/random/boot_id > "$checkpoint/boot"
    mv /sbin/fw4 /sbin/fw4.swy-native
    mkfifo /tmp/swy-hold-reload
    cat > /sbin/fw4 <<'WRAPPER'
#!/bin/sh
set -eu
if [ "$1" = reload ]; then
  /sbin/fw4.swy-native "$@"
  printf '%s\n' "$$" > /tmp/swy-reload-paused
  read -r resume < /tmp/swy-hold-reload
  exit 0
fi
exec /sbin/fw4.swy-native "$@"
WRAPPER
    chmod 0755 /sbin/fw4
    apply "$dir/next.json" > /tmp/swy-reboot-proof.json 2>/tmp/swy-reboot-proof.err &
    installer=$!
    for attempt in $(seq 1 15); do
      if [ -s /tmp/swy-reload-paused ]; then break; fi
      kill -0 "$installer"
      sleep 1
    done
    test -s /tmp/swy-reload-paused
    test "$(jsonfilter -i "$journal" -e '@.phase')" = activating
    if chain | grep -Eq 'counter|drop|accept'; then exit 1; fi
    mv -f /sbin/fw4.swy-native /sbin/fw4
    sync
    printf 'SWY_OPENWRT_NEXT_REBOOT=ready\n'
    reboot -f
    exit 0
  fi
  if [ "$phase" = conflict ]; then
    mv /sbin/fw4 /sbin/fw4.swy-native
    cat > /sbin/fw4 <<'WRAPPER'
#!/bin/sh
set -eu
if [ "$1" = reload ] && [ ! -f /tmp/swy-drift-written ]; then
  /sbin/fw4.swy-native "$@"
  nft "insert rule inet fw4 swy_probe counter comment \"independent managed-chain edit\""
  touch /tmp/swy-drift-written
  exit 1
fi
exec /sbin/fw4.swy-native "$@"
WRAPPER
    chmod 0755 /sbin/fw4
    if apply "$dir/next.json" > /tmp/swy-conflict-proof.json 2>/tmp/swy-conflict-proof.err; then exit 1; fi
    mv -f /sbin/fw4.swy-native /sbin/fw4
    test -f /tmp/swy-drift-written
    test "$(jsonfilter -i "$journal" -e '@.phase')" = conflict
    test ! -s /tmp/swy-conflict-proof.json
    chain | grep -Fq 'independent managed-chain edit'
    grep -Fq 'counter drop' "$defs"
    printf 'SWY_OPENWRT_NEXT_RESULT=true\n'
    continue
  fi
  apply "$dir/next.json" > "/tmp/swy-$phase-proof.json"
  apply "$dir/next.json" > /tmp/swy-replay-proof.json
  cmp "/tmp/swy-$phase-proof.json" /tmp/swy-replay-proof.json
  test "$(jsonfilter -i "$journal" -e '@.result.targetRevision')" = "$revision"
  test "$(jsonfilter -i "$journal" -e '@.phase')" = verified
  if [ "$phase" = update ]; then
    chain | grep -Fq 'ip saddr 10.0.1.0/24 counter drop'
    chain | grep -Fq 'ip6 saddr 2001:db8:9::/64 counter drop'
    if chain | grep -Eq '10\.0\.0\.0/24|2001:db8:1::/64'; then exit 1; fi
  else
    test "$(wc -l < "$defs")" -eq 2
    if chain | grep -Eq 'counter|drop|accept'; then exit 1; fi
  fi
  nft --stateless list chain inet fw4 forward | grep -Fq 'switchyard:probe:forward'
  nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'
  report assigned "/tmp/swy-$phase-proof.json"
  report replica "/tmp/swy-$phase-proof.json"
  report replica /tmp/swy-openwrt-proof.json
  wait_packet_witness "$phase"
  printf 'SWY_OPENWRT_NEXT_RESULT='
  cat "/tmp/swy-$phase-proof.json"
done
