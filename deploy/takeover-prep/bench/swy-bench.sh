#!/bin/sh
# Forwarding benchmark for the full address-set and domain-set rule load.
#
#   sh swy-bench.sh --rules RULES.nft --routes ROUTES.batch [--iperf3 PATH] [options]       dry-run: prints the commands
#   sh swy-bench.sh --rules RULES.nft --routes ROUTES.batch [--iperf3 PATH] --run [options]
#   sh swy-bench.sh --cleanup [--run]                                                         remove leftovers of a stopped run
#
# Works inside three private network namespaces joined by veth pairs:
#   swy-cli (10.99.1.2, 10.99.1.3) -- swy-rt (forwarder) -- swy-srv (10.99.2.2)
# Scenario A: empty nft table and the connected routes only.
# Scenario B: ROUTES.batch and RULES.nft loaded into swy-rt.
# It never touches the host namespace's interfaces, ip rules, nft tables, UCI
# or services; every file lives in /tmp/swy-bench. A host-state digest (ip rule,
# ip route, nft ruleset, interface list) is taken before and after and compared.
#
# Options: --iperf3 PATH (iperf3 binary; libraries are searched beside it;
#   "none" or a missing file falls back to dd + nc, TCP only), --out DIR,
#   --round-secs N (60) --rounds N (3) --gap-secs N (15) --idle-secs N (60),
#   --udp-len N (1300; the rules accept packets up to 1380 bytes, so 1400 would be dropped),
#   --scenarios A,B (A,B), --label TEXT, --purge (also remove /tmp/swy-bench).
# Output: DIR/result.json plus the raw iperf3 and /proc/stat samples.
# Stops early (then cleans up) when MemAvailable falls under half of its value
# at start, nf_conntrack_count passes 80% of its maximum, or when interrupted.
set -u
W=/tmp/swy-bench
RUN=0; CLEANUP=0; PURGE=0
UDPLEN=1300; RULES=; ROUTES=; IPERF=none; OUT=$W/out; ROUND=60; ROUNDS=3; GAP=15; IDLE=60; SCEN=A,B; LABEL=
CLI=swy-cli; RT=swy-rt; SRV=swy-srv
while [ $# -gt 0 ]; do
  case $1 in
    --run) RUN=1;; --cleanup) CLEANUP=1;; --purge) PURGE=1;;
    --rules) RULES=$2; shift;; --routes) ROUTES=$2; shift;; --iperf3) IPERF=$2; shift;;
    --out) OUT=$2; shift;; --round-secs) ROUND=$2; shift;; --rounds) ROUNDS=$2; shift;;
    --gap-secs) GAP=$2; shift;; --idle-secs) IDLE=$2; shift;; --scenarios) SCEN=$2; shift;;
    --label) LABEL=$2; shift;; --udp-len) UDPLEN=$2; shift;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
  shift
done

# x prints the command in dry-run mode and runs it otherwise.
x() { if [ $RUN = 1 ]; then "$@"; else echo "+ $*"; fi; }
note() { echo "$*" >&2; }
nsx() { _n=$1; shift; x ip netns exec "$_n" "$@"; }

# snapshot DIR: the host namespace's own state; counters and timers are masked.
snapshot() {
  mkdir -p "$1"
  ip -4 rule show > "$1/rule"
  ip -4 route show table all > "$1/route"
  ip -o link show | cut -d: -f2 | sort > "$1/link"
  nft list ruleset 2>/dev/null | sed -e 's/packets [0-9]* bytes [0-9]*//' -e 's/expires [0-9a-z]*//' > "$1/nft"
}
snapshot_digest() { cat "$1/rule" "$1/route" "$1/link" "$1/nft" | sha256sum | cut -d' ' -f1; }

PIDS=$W/pids
stop_pids() {
  [ -f $PIDS ] || return 0
  while read -r p; do [ -n "$p" ] && kill "$p" 2>/dev/null; done < $PIDS
  sleep 1
  while read -r p; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null; done < $PIDS
  : > $PIDS
}
teardown() {
  stop_pids
  for n in $CLI $RT $SRV; do ip netns del $n 2>/dev/null; done
}
verify_clean() {
  _bad=0
  for n in $CLI $RT $SRV; do ip netns list 2>/dev/null | grep -q "^$n" && { note "left over namespace $n"; _bad=1; }; done
  ip -o link show | grep -q "swy[cs][01]" && { note "left over veth"; _bad=1; }
  ps | grep "iperf3 " | grep -v grep >/dev/null && { note "iperf3 still running"; _bad=1; }
  return $_bad
}

if [ $CLEANUP = 1 ]; then
  if [ $RUN = 0 ]; then echo "+ kill pids in $PIDS; ip netns del $CLI $RT $SRV; rm -rf $W (with --purge)"; exit 0; fi
  teardown; verify_clean && echo CLEAN
  [ $PURGE = 1 ] && rm -rf $W
  exit 0
fi

[ -n "$RULES" ] && [ -n "$ROUTES" ] || { echo "--rules and --routes are required" >&2; exit 2; }
if [ $RUN = 1 ]; then
  [ -f "$RULES" ] && [ -f "$ROUTES" ] || { echo "rules or routes file missing" >&2; exit 2; }
  [ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 2; }
  ip netns list >/dev/null 2>&1 && ip link add swychk type veth peer name swychk2 2>/dev/null && ip link del swychk ||
    { echo "need ip-full with netns and the veth module" >&2; exit 2; }
  ip netns list | grep -q '^swy-' && { echo "namespaces swy-* exist; run --cleanup --run first" >&2; exit 2; }
fi

USE_IPERF=0
if [ "$IPERF" != none ] && [ -x "$IPERF" ]; then USE_IPERF=1; LD_LIBRARY_PATH=$(dirname "$IPERF"); export LD_LIBRARY_PATH; fi
[ $RUN = 0 ] && [ "$IPERF" != none ] && USE_IPERF=1
if [ $RUN = 1 ] && [ $USE_IPERF = 0 ]; then
  nc --help 2>&1 | grep -q -- '-l' || { echo "no iperf3, and this nc cannot listen (busybox without the -l option): no traffic tool, nothing to measure" >&2; exit 2; }
fi
echo "# mode=$([ $RUN = 1 ] && echo run || echo dry-run) traffic=$([ $USE_IPERF = 1 ] && echo iperf3 || echo dd+nc) scenarios=$SCEN rounds=$ROUNDS round=${ROUND}s idle=${IDLE}s"

x mkdir -p $W $OUT
[ $RUN = 1 ] && : > $PIDS

setup_ns() {
  x ip netns add $CLI; x ip netns add $RT; x ip netns add $SRV
  x ip link add swyc1 type veth peer name swyc0
  x ip link set swyc1 netns $CLI; x ip link set swyc0 netns $RT
  x ip link add swys0 type veth peer name swys1
  x ip link set swys0 netns $RT; x ip link set swys1 netns $SRV
  for n in $CLI $RT $SRV; do nsx $n ip link set lo up; done
  # The compiled rules only accept packets up to 1380 bytes (MaxPacketBytes), so the
  # veth ends use that MTU and no GSO: one skb is one wire-sized packet.
  nsx $CLI ip link set swyc1 mtu 1380 gso_max_size 1380 gso_max_segs 1
  nsx $RT ip link set swyc0 mtu 1380 gso_max_size 1380 gso_max_segs 1
  nsx $RT ip link set swys0 mtu 1380 gso_max_size 1380 gso_max_segs 1
  nsx $SRV ip link set swys1 mtu 1380 gso_max_size 1380 gso_max_segs 1
  nsx $CLI ip addr add 10.99.1.2/24 dev swyc1; nsx $CLI ip addr add 10.99.1.3/24 dev swyc1
  nsx $CLI ip link set swyc1 up; nsx $CLI ip route add default via 10.99.1.1
  # busybox nc cannot bind a source address: the dd+nc fallback reaches the
  # second source's path through a second server address and a route with src.
  nsx $CLI ip route add 10.99.2.3 via 10.99.1.1 src 10.99.1.3
  nsx $RT ip addr add 10.99.1.1/24 dev swyc0; nsx $RT ip addr add 10.99.2.1/24 dev swys0
  nsx $RT ip link set swyc0 up; nsx $RT ip link set swys0 up
  nsx $SRV ip addr add 10.99.2.2/24 dev swys1; nsx $SRV ip addr add 10.99.2.3/24 dev swys1; nsx $SRV ip link set swys1 up
  nsx $SRV ip route add 10.99.1.0/24 via 10.99.2.1
  nsx $RT sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.swyc0.rp_filter=0 net.ipv4.conf.swys0.rp_filter=0
}

# sampler FILE: one line per second, epoch + /proc/stat cpu + MemAvailable + conntrack.
sampler_loop() {
  _f=$1
  while :; do
    set -- $(head -n1 /proc/stat)
    m=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
    c=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
    echo "$(date +%s) $2 $3 $4 $5 $6 $7 $8 $9 $m $c" >> "$_f"
    sleep 1
  done
}
sampler_start() {
  if [ $RUN = 0 ]; then echo "+ sampler: once a second append epoch, /proc/stat cpu line, MemAvailable, nf_conntrack_count to $1"; return; fi
  sampler_loop "$1" & SAMP=$!; echo $SAMP >> $PIDS
}
sampler_stop() { [ $RUN = 1 ] && { kill $SAMP 2>/dev/null; wait $SAMP 2>/dev/null; }; return 0; }

MEM0=0; CTMAX=1
guard() { # echo reason and return 1 when a stop condition holds
  _m=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
  _c=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
  [ "$_m" -lt $((MEM0 / 2)) ] && { echo "MemAvailable $_m under half of $MEM0"; return 1; }
  [ "$_c" -gt $((CTMAX * 8 / 10)) ] && { echo "conntrack $_c over 80% of $CTMAX"; return 1; }
  return 0
}
ABORT=0
nap() { # nap SECONDS: sleep one second at a time so the guard can stop the run
  _i=0
  while [ $_i -lt $1 ]; do sleep 1; _i=$((_i + 1)); guard >/tmp/swy-bench/why 2>&1 || { ABORT=1; cat /tmp/swy-bench/why >&2; return 1; }; done
}

# summarize SAMPLES START END -> "busyPct softirqPct memAvailKb conntrack"
summarize() {
  awk -v s="$2" -v e="$3" '$1>=s && $1<=e { if (!n++) for (i=2;i<=9;i++) a[i]=$i; for (i=2;i<=9;i++) b[i]=$i; m=$10; c=$11 }
    END { t=0; for (i=2;i<=9;i++) t+=b[i]-a[i]; idle=(b[5]-a[5])+(b[6]-a[6]);
      if (t<=0) { print "0 0 0 0 0"; exit }
      printf "%.1f %.1f %d %d %.1f\n", 100*(t-idle)/t, 100*(b[8]-a[8])/t, m, c, 100*(b[9]-a[9])/t }' "$1"
}

# bits_to_mbps for iperf3 -J files: sum over the client files given.
tcp_mbps() { for f in "$@"; do awk '/"sum_received"/{r=1} r&&/"bits_per_second"/{gsub(/[^0-9.eE+-]/,"",$2); print $2; exit}' "$f"; done | awk '{s+=$1} END{printf "%.1f", s/1e6}'; }
udp_mbps() { for f in "$@"; do awk '/"sum_received"/{r=1} r&&/"bits_per_second"/{gsub(/[^0-9.eE+-]/,"",$2); v=$2} END{print v+0}' "$f"; done | awk '{s+=$1} END{printf "%.1f", s/1e6}'; }
udp_loss() { for f in "$@"; do awk '/"sum_received"/{r=1} r&&/"lost_percent"/{gsub(/[^0-9.eE+-]/,"",$2); v=$2} END{print v+0}' "$f"; done | awk '{s+=$1;n++} END{printf "%.2f", (n?s/n:0)}'; }

serve_start() {
  if [ $USE_IPERF = 1 ]; then
    for p in 5201 5202; do
      if [ $RUN = 1 ]; then ip netns exec $SRV "$IPERF" -s -p $p >/dev/null 2>&1 & echo $! >> $PIDS; else echo "+ ip netns exec $SRV $IPERF -s -p $p &"; fi
    done
    [ $RUN = 1 ] && sleep 1
  fi
}

# traffic SCEN ROUND PROTO: runs both clients for ROUND seconds, prints
# "mbps loss" on stdout and keeps the raw files.
traffic() {
  _s=$1; _r=$2; _p=$3; _t=$OUT/raw-$1-r$2-$3
  if [ $USE_IPERF = 1 ]; then
    if [ $_p = tcp ]; then _o="-P 2"; else _o="-u -b 0 -l $UDPLEN"; fi
    if [ $RUN = 0 ]; then
      echo "+ ip netns exec $CLI $IPERF -c 10.99.2.2 -B 10.99.1.2 -p 5201 -t $ROUND $_o -J > $_t.a.json  (and -B 10.99.1.3 -p 5202 > $_t.b.json) in parallel"
      return
    fi
    ip netns exec $CLI "$IPERF" -c 10.99.2.2 -B 10.99.1.2 -p 5201 -t $ROUND $_o -J > $_t.a.json 2>&1 & echo $! >> $PIDS
    ip netns exec $CLI "$IPERF" -c 10.99.2.2 -B 10.99.1.3 -p 5202 -t $ROUND $_o -J > $_t.b.json 2>&1 & echo $! >> $PIDS
    nap $((ROUND + 3)); wait_clients
    if [ $_p = tcp ]; then echo "$(tcp_mbps $_t.a.json $_t.b.json) 0"; else echo "$(udp_mbps $_t.a.json $_t.b.json) $(udp_loss $_t.a.json $_t.b.json)"; fi
    return
  fi
  [ $_p = udp ] && { echo "0 0"; return; }
  # dd + nc: four TCP streams, two per source address, counted at the receiver.
  [ $_p = udp ] && { echo "0 0"; return; }
  _i=0
  for dst in 10.99.2.2 10.99.2.2 10.99.2.3 10.99.2.3; do
    _i=$((_i + 1)); _port=$((5300 + _i))
    if [ $RUN = 0 ]; then echo "+ srv: nc -l -p $_port | dd of=/dev/null bs=65536 ; cli: nc $dst $_port < /dev/zero (stopped after $ROUND s)"; continue; fi
    ip netns exec $SRV sh -c "nc -l -p $_port | dd of=/dev/null bs=65536 2> $_t.$_i.dd" & echo $! >> $PIDS
  done
  [ $RUN = 0 ] && return
  sleep 1; _i=0; : > $W/senders
  for dst in 10.99.2.2 10.99.2.2 10.99.2.3 10.99.2.3; do
    _i=$((_i + 1)); _port=$((5300 + _i))
    ip netns exec $CLI sh -c "echo \$\$ >> $W/senders; exec nc $dst $_port < /dev/zero" &
  done
  nap $ROUND
  while read -r p; do kill "$p" 2>/dev/null; done < $W/senders
  sleep 2
  cat $_t.*.dd 2>/dev/null | awk '/bytes/{b+=$1} END{printf "%.1f 0\n", b*8/'$ROUND'/1e6}'
}
wait_clients() { sleep 1; }

round_json() { # SCEN ROUND PROTO MBPS LOSS START END
  set -- "$1" "$2" "$3" "$4" "$5" $(summarize $OUT/samples-$1.txt "$6" "$7")
  printf '{"round":%s,"proto":"%s","mbps":%s,"lossPct":%s,"cpuBusyPct":%s,"softirqPct":%s,"memAvailKb":%s,"conntrack":%s,"stealPct":%s}' "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10}"
}

run_scenario() {
  S=$1
  note "== scenario $S"
  teardown_x=0
  x sh -c ": > $PIDS"
  setup_ns
  nsx $RT nft add table inet swybench
  LOADSECS=0
  if [ $S = B ]; then
    _t0=$(date +%s)
    nsx $RT ip -batch "$ROUTES"
    nsx $RT nft -f "$RULES"
    _t1=$(date +%s); LOADSECS=$((_t1 - _t0))
  fi
  if [ $RUN = 1 ]; then
    ip netns exec $RT nft list ruleset | wc -l > $OUT/ruleset-lines-$S.txt
    ip netns exec $RT ip route show | wc -l > $OUT/routes-$S.txt
    ip netns exec $RT ip rule show > $OUT/rules-$S.txt
  fi
  serve_start
  sampler_start $OUT/samples-$S.txt
  [ $RUN = 1 ] && : > $OUT/rounds-$S.txt
  if [ $RUN = 1 ]; then
    MEM0=$(awk '/MemAvailable/{print $2}' /proc/meminfo); CTMAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 65536)
  fi
  [ $RUN = 1 ] && IDLE_PRE_S=$(date +%s)
  note "idle sample before ($IDLE s)"; [ $RUN = 1 ] && nap $IDLE
  [ $RUN = 1 ] && IDLE_PRE_E=$(date +%s)
  r=1
  while [ $r -le $ROUNDS ] && [ $ABORT = 0 ]; do
    for proto in tcp udp; do
      [ $USE_IPERF = 0 ] && [ $proto = udp ] && continue
      _s=$(date +%s)
      if [ $RUN = 0 ]; then traffic $S $r $proto; continue; fi
      res=$(traffic $S $r $proto)
      _e=$(date +%s)
      if [ $RUN = 1 ]; then
        round_json $S $r $proto ${res% *} ${res#* } $_s $_e >> $OUT/rounds-$S.txt; echo >> $OUT/rounds-$S.txt
        note "round $r $proto: $res"
        nap $GAP
      fi
      [ $ABORT = 1 ] && break
    done
    r=$((r + 1))
  done
  [ $RUN = 1 ] && IDLE_POST_S=$(date +%s)
  note "idle sample after ($IDLE s)"; [ $RUN = 1 ] && nap $IDLE
  if [ $RUN = 1 ]; then
    IDLE_POST_E=$(date +%s)
    echo "$(summarize $OUT/samples-$S.txt $IDLE_PRE_S $IDLE_PRE_E) $(summarize $OUT/samples-$S.txt $IDLE_POST_S $IDLE_POST_E) $LOADSECS" > $OUT/idle-$S.txt
  fi
  sampler_stop
  stop_pids
  [ $RUN = 1 ] && teardown
  [ $RUN = 0 ] && echo "+ ip netns del $CLI $RT $SRV   (kill started processes first)"
}

on_exit() { [ $RUN = 1 ] && { teardown; }; }
trap 'on_exit; exit 130' INT TERM

[ $RUN = 1 ] && { snapshot $W/snap-before; BEFORE=$(snapshot_digest $W/snap-before); } || BEFORE=dry-run
START=$(date +%s)
for S in $(echo "$SCEN" | tr ',' ' '); do
  [ $ABORT = 1 ] && break
  run_scenario $S
done
[ $RUN = 1 ] && teardown
sleep 2
[ $RUN = 1 ] && { snapshot $W/snap-after; AFTER=$(snapshot_digest $W/snap-after); } || AFTER=dry-run
[ $RUN = 0 ] && { echo "+ compare host digest before/after; write $OUT/result.json; --purge removes $W"; exit 0; }

CLEAN=yes; verify_clean || CLEAN=no
SAME=$([ "$BEFORE" = "$AFTER" ] && echo yes || echo no)
CHANGED=; for f in rule route link nft; do cmp -s $W/snap-before/$f $W/snap-after/$f || CHANGED="$CHANGED $f"; done
[ $SAME = no ] && diff $W/snap-before/link $W/snap-after/link >&2
{
  printf '{\n"label":"%s","traffic":"%s","iperf3":"%s","roundSecs":%s,"rounds":%s,"idleSecs":%s,"aborted":%s,\n' "$LABEL" "$([ $USE_IPERF = 1 ] && echo iperf3 || echo dd+nc)" "$("$IPERF" --version 2>/dev/null | head -n1)" $ROUND $ROUNDS $IDLE $([ $ABORT = 1 ] && echo true || echo false)
  printf '"env":{"kernel":"%s","cpu":"%s","cpus":%s,"startEpoch":%s,"loadavgAtEnd":"%s"},\n' "$(uname -r)" "$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ //')" "$(grep -c '^processor' /proc/cpuinfo)" $START "$(cut -d' ' -f1-3 /proc/loadavg)"
  printf '"inputs":{"rulesSha256":"%s","routesSha256":"%s"},\n"scenarios":{' "$(sha256sum "$RULES" | cut -d' ' -f1)" "$(sha256sum "$ROUTES" | cut -d' ' -f1)"
  sep=
  for S in $(echo "$SCEN" | tr ',' ' '); do
    [ -f $OUT/idle-$S.txt ] || continue
    set -- $(cat $OUT/idle-$S.txt)
    printf '%s"%s":{"loadSecs":%s,"rulesetLines":%s,"mainRoutes":%s,"idleBefore":{"cpuBusyPct":%s,"softirqPct":%s},"idleAfter":{"cpuBusyPct":%s,"softirqPct":%s},"rounds":[' "$sep" "$S" "${11}" "$(cat $OUT/ruleset-lines-$S.txt)" "$(cat $OUT/routes-$S.txt)" "$1" "$2" "$6" "$7"
    grep . $OUT/rounds-$S.txt | tr '\n' ',' | sed 's/,$//'
    printf ']}'; sep=,
  done
  printf '},\n"cleanup":{"namespacesAndProcessesGone":"%s","hostDigestUnchanged":"%s","changedParts":"%s","digestBefore":"%s","digestAfter":"%s"}\n}\n' "$CLEAN" "$SAME" "${CHANGED# }" "$BEFORE" "$AFTER"
} > $OUT/result.json
echo "result: $OUT/result.json  (host state unchanged: $SAME, clean: $CLEAN)"
[ $PURGE = 1 ] && echo "purge requested: copy $OUT first, then run: sh $0 --cleanup --run --purge"
exit 0
