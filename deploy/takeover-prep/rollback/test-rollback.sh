#!/bin/sh
# 离线 mock-root 测试：校验 swy-rollback-wrtdorm.sh 与 swy-rollback-opnsense.sh
# 的 POSIX 语法、默认 --dry-run 零改动、非法参数拒绝、--apply 各步骤行为与幂等性。
# 完全在 mktemp 临时目录内执行，不触碰宿主文件系统或任何服务。
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
WRT=$DIR/swy-rollback-wrtdorm.sh
OPN=$DIR/swy-rollback-opnsense.sh

TMP=$(mktemp -d "${TMPDIR:-/tmp}/swy-rollback-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

FAIL=0
PASS=0

ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$*" >&2; }

snapshot_dir() {
  _d=$1
  ( cd "$_d" && find . -type f | sort | while IFS= read -r _f; do
      sha256sum "$_f"
    done )
}

# ---- 1. 语法检查 ----
for _s in "$WRT" "$OPN" "$DIR/test-rollback.sh"; do
  if sh -n "$_s"; then
    ok "sh -n $_s"
  else
    bad "sh -n $_s"
  fi
done

# ---- 2. 创建 mock 命令行工具 ----
MOCK_BIN=$TMP/mock-bin
TRACE=$TMP/trace.log
mkdir -p "$MOCK_BIN"
: > "$TRACE"

for _cmd in birdc ip kill pfctl configctl service netstat unbound-control; do
  cat > "$MOCK_BIN/$_cmd" <<SH
#!/bin/sh
printf '%s %s\n' "$_cmd" "\$*" >> "$TRACE"
exit 0
SH
  chmod +x "$MOCK_BIN/$_cmd"
done

make_wrt_root() {
  _r=$1
  _b=$2
  mkdir -p "$_r/etc/init.d" "$_r/etc/crontabs" "$_r/etc/config" "$_r/etc/dnsmasq.d" \
           "$_r/etc/tun-failover" "$_r/etc/switchyard" "$_r/srv/switchyard" \
           "$_r/var/run" "$_r/tmp" "$_r/www/tun-panel"
  mkdir -p "$_b/etc/tun-failover" "$_b/etc/config" "$_b/etc/dnsmasq.d"

  for _svc in switchyard switchyard_egress_switch switchyard_dns_gate tun-failover cron dnsmasq claude-dns-gate claude-company-sync tun-panel uhttpd; do
    cat > "$_r/etc/init.d/$_svc" <<SH
#!/bin/sh
printf 'init.d/%s %s\n' "$_svc" "\$*" >> "$TRACE"
exit 0
SH
    chmod +x "$_r/etc/init.d/$_svc"
  done

  printf 'sentinel-etcd-data\n' > "$_r/srv/switchyard/data.keep"
  printf 'sentinel-switchyard-cfg\n' > "$_r/etc/switchyard/serve.json"
  printf 'panel-index\n' > "$_r/www/tun-panel/index.html"
  printf '12345\n' > "$_r/var/run/switchyard-shadow.pid"
  printf '{}\n' > "$_r/tmp/shadow-config.json"
  printf '{}\n' > "$_r/tmp/shadow-report.json"
  printf 'table\n' > "$_r/tmp/shadow-table.txt"
  printf 'active\n' > "$_r/var/run/switchyard-pilot.active"

  cat > "$_r/etc/config/switchyard-node" <<'EOF'
config dns_gate 'dns_gate'
	option enabled '1'

config egress_switch 'egress_switch'
	option enabled '1'
EOF
  cp "$_r/etc/config/switchyard-node" "$_b/etc/config/switchyard-node"
  sed -i "s/option enabled '1'/option enabled '0'/" "$_b/etc/config/switchyard-node"

  printf '{"mode":"current"}\n' > "$_r/etc/tun-controller.json"
  printf '{"mode":"baseline"}\n' > "$_b/etc/tun-controller.json"
  printf 'jp\n' > "$_r/etc/tun-failover/ceiling"
  printf 'warp\n' > "$_b/etc/tun-failover/ceiling"

  cat > "$_r/etc/crontabs/root" <<'EOF'
# 23 5 * * * /usr/bin/python3 /root/scripts/update_chnroutes.py
# */5 * * * * /usr/bin/python3 /root/scripts/claude_company_sync.py
0 4 * * * /root/scripts/other.sh
EOF
  printf '# SWY-ROLLBACK-DISABLED: server=/claude.invalid/127.0.0.1#5335\n' > "$_r/etc/dnsmasq.d/claude.conf"
  printf 'server=127.0.0.1#5355\n' > "$_r/etc/dnsmasq.conf"
  printf 'server=127.0.0.1#5335\n' > "$_b/etc/dnsmasq.conf"
  printf 'uhttpd-current\n' > "$_r/etc/config/uhttpd"
  printf 'uhttpd-baseline\n' > "$_b/etc/config/uhttpd"
}

make_opn_root() {
  _r=$1
  _b=$2
  mkdir -p "$_r/usr/local/etc/rc.d" "$_r/etc/rc.conf.d" "$_r/conf" \
           "$_r/usr/local/etc/unbound.opnsense.d" "$_r/var/run" "$_r/tmp" "$_r/var/db/switchyard"
  mkdir -p "$_b/conf" "$_b/usr/local/etc/unbound.opnsense.d" "$_b/pf/tables"

  for _svc in switchyard_stages switchyard_gateway; do
    cat > "$_r/usr/local/etc/rc.d/$_svc" <<SH
#!/bin/sh
printf 'rc.d/%s %s\n' "$_svc" "\$*" >> "$TRACE"
exit 0
SH
    chmod +x "$_r/usr/local/etc/rc.d/$_svc"
    printf '%s_enable="YES"\n' "$_svc" > "$_r/etc/rc.conf.d/$_svc"
  done

  printf '12346\n' > "$_r/var/run/switchyard-shadow.pid"
  printf '{}\n' > "$_r/tmp/shadow-config.json"
  printf '<opnsense>current</opnsense>\n' > "$_r/conf/config.xml"
  printf '<opnsense>baseline</opnsense>\n' > "$_b/conf/config.xml"
  printf 'pass all\n' > "$_r/usr/local/etc/pf.conf"
  printf 'block all\n' > "$_b/usr/local/etc/pf.conf"
  printf 'forward-zone:\n  name: "current"\n' > "$_r/usr/local/etc/unbound.opnsense.d/forward.conf"
  printf 'forward-zone:\n  name: "baseline"\n' > "$_b/usr/local/etc/unbound.opnsense.d/forward.conf"
  printf '203.0.113.30/32\n' > "$_b/pf/tables/WRT_WHITELIST_GUARD.txt"
  printf 'state-keep\n' > "$_r/var/db/switchyard/state.keep"
}

# ---- 3. 参数校验 ----
if sh "$WRT" >/dev/null 2>&1; then bad "wrtdorm missing --step should fail"; else ok "wrtdorm rejects missing --step"; fi
if sh "$WRT" --step 99 >/dev/null 2>&1; then bad "wrtdorm invalid --step should fail"; else ok "wrtdorm rejects invalid --step"; fi
if sh "$OPN" --step 99 >/dev/null 2>&1; then bad "opnsense invalid --step should fail"; else ok "opnsense rejects invalid --step"; fi

# ---- 4. wrtdorm --dry-run（隐式与显式）零改动 ----
WRT_R=$TMP/wrt-dry
WRT_B=$TMP/wrt-dry-bak
make_wrt_root "$WRT_R" "$WRT_B"
BEFORE=$(snapshot_dir "$WRT_R")
: > "$TRACE"
for _st in 1 2 3 4 5.1 5.2 5.3 5.4 all; do
  PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
    sh "$WRT" --step "$_st" >/dev/null
done
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --dry-run --step all >/dev/null
AFTER=$(snapshot_dir "$WRT_R")
if [ "$BEFORE" = "$AFTER" ] && [ ! -s "$TRACE" ]; then
  ok "wrtdorm --dry-run zero file changes and zero command invocations"
else
  bad "wrtdorm --dry-run mutated state or ran commands"
fi

# ---- 5. opnsense --dry-run（隐式与显式）零改动 ----
OPN_R=$TMP/opn-dry
OPN_B=$TMP/opn-dry-bak
make_opn_root "$OPN_R" "$OPN_B"
BEFORE=$(snapshot_dir "$OPN_R")
: > "$TRACE"
for _st in 1 2 3 4 5.1 5.2 5.3 5.4 all; do
  PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$OPN_R" SWY_ROLLBACK_BACKUP_DIR="$OPN_B" \
    sh "$OPN" --step "$_st" >/dev/null
done
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$OPN_R" SWY_ROLLBACK_BACKUP_DIR="$OPN_B" \
  sh "$OPN" --dry-run --step all >/dev/null
AFTER=$(snapshot_dir "$OPN_R")
if [ "$BEFORE" = "$AFTER" ] && [ ! -s "$TRACE" ]; then
  ok "opnsense --dry-run zero file changes and zero command invocations"
else
  bad "opnsense --dry-run mutated state or ran commands"
fi

# ---- 6. wrtdorm --apply 逐步骤验证 ----
WRT_R=$TMP/wrt-apply
WRT_B=$TMP/wrt-apply-bak
make_wrt_root "$WRT_R" "$WRT_B"
: > "$TRACE"

PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 1 --apply >/dev/null
if grep -q 'init.d/switchyard stop' "$TRACE" && [ -f "$WRT_R/srv/switchyard/data.keep" ] && [ -f "$WRT_R/etc/switchyard/serve.json" ]; then
  ok "wrtdorm step 1 stops services and preserves data dirs"
else
  bad "wrtdorm step 1 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 2 --apply >/dev/null
if [ ! -e "$WRT_R/var/run/switchyard-shadow.pid" ] && [ ! -e "$WRT_R/tmp/shadow-report.json" ] && grep -q '^kill 12345$' "$TRACE"; then
  ok "wrtdorm step 2 stops shadow pid and removes temp files"
else
  bad "wrtdorm step 2 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 3 --apply >/dev/null
if [ ! -e "$WRT_R/var/run/switchyard-pilot.active" ] && grep -q "option enabled '0'" "$WRT_R/etc/config/switchyard-node"; then
  ok "wrtdorm step 3 disables pilot and removes active marker"
else
  bad "wrtdorm step 3 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 4 --apply >/dev/null
_stop_line=$(grep -n 'init.d/switchyard_egress_switch stop' "$TRACE" | head -n1 | cut -d: -f1)
_start_line=$(grep -n 'init.d/tun-failover start' "$TRACE" | head -n1 | cut -d: -f1)
if [ -n "$_stop_line" ] && [ -n "$_start_line" ] && [ "$_stop_line" -lt "$_start_line" ] && \
   grep -q 'baseline' "$WRT_R/etc/tun-controller.json" && grep -q '^warp$' "$WRT_R/etc/tun-failover/ceiling"; then
  ok "wrtdorm step 4 stops switchyard_egress_switch before starting tun-failover and restores configs"
else
  bad "wrtdorm step 4 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 5.1 --apply >/dev/null
if grep -q '^23 5 \* \* \* .*update_chnroutes.py' "$WRT_R/etc/crontabs/root" && grep -q 'init.d/cron restart' "$TRACE"; then
  ok "wrtdorm step 5.1 restores update_chnroutes.py cron and restarts cron"
else
  bad "wrtdorm step 5.1 failed"
fi

# 幂等性验证
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 5.1 --apply >/dev/null
_cnt=$(grep -c 'update_chnroutes\.py' "$WRT_R/etc/crontabs/root")
if [ "$_cnt" -eq 1 ]; then
  ok "wrtdorm step 5.1 is idempotent"
else
  bad "wrtdorm step 5.1 duplicated cron lines: $_cnt"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 5.2 --apply >/dev/null
_dns_stop=$(grep -n 'init.d/switchyard_dns_gate stop' "$TRACE" | head -n1 | cut -d: -f1)
_gate_start=$(grep -n 'init.d/claude-dns-gate start' "$TRACE" | head -n1 | cut -d: -f1)
_masq_rst=$(grep -n 'init.d/dnsmasq restart' "$TRACE" | head -n1 | cut -d: -f1)
if [ -n "$_dns_stop" ] && [ -n "$_gate_start" ] && [ -n "$_masq_rst" ] && \
   [ "$_dns_stop" -lt "$_gate_start" ] && [ "$_gate_start" -lt "$_masq_rst" ] && \
   grep -q '^server=/claude.invalid/127.0.0.1#5335$' "$WRT_R/etc/dnsmasq.d/claude.conf" && \
   grep -q '127.0.0.1#5335' "$WRT_R/etc/dnsmasq.conf"; then
  ok "wrtdorm step 5.2 stops dns_gate, starts claude-dns-gate, restores dnsmasq, restarts dnsmasq in order"
else
  bad "wrtdorm step 5.2 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 5.3 --apply >/dev/null
if grep -q '^\*/5 \* \* \* \* .*claude_company_sync.py' "$WRT_R/etc/crontabs/root" && grep -q 'init.d/claude-company-sync start' "$TRACE"; then
  ok "wrtdorm step 5.3 restores claude_company_sync.py caller"
else
  bad "wrtdorm step 5.3 failed"
fi

: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_R" SWY_ROLLBACK_BACKUP_DIR="$WRT_B" \
  sh "$WRT" --step 5.4 --apply >/dev/null
if grep -q 'init.d/tun-panel start' "$TRACE" && grep -q 'uhttpd-baseline' "$WRT_R/etc/config/uhttpd" && [ -f "$WRT_R/www/tun-panel/index.html" ]; then
  ok "wrtdorm step 5.4 restarts tun-panel and retains /www/tun-panel"
else
  bad "wrtdorm step 5.4 failed"
fi

# ---- 7. wrtdorm --step all --apply ----
WRT_ALL=$TMP/wrt-all
WRT_ALL_B=$TMP/wrt-all-bak
make_wrt_root "$WRT_ALL" "$WRT_ALL_B"
: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$WRT_ALL" SWY_ROLLBACK_BACKUP_DIR="$WRT_ALL_B" \
  sh "$WRT" --step all --apply >/dev/null
_l54=$(grep -n 'init.d/tun-panel start' "$TRACE" | head -n1 | cut -d: -f1)
_l4=$(grep -n 'init.d/tun-failover start' "$TRACE" | head -n1 | cut -d: -f1)
_l1=$(grep -n 'init.d/switchyard stop' "$TRACE" | head -n1 | cut -d: -f1)
if [ -n "$_l54" ] && [ -n "$_l4" ] && [ -n "$_l1" ] && [ "$_l54" -lt "$_l4" ] && [ "$_l4" -lt "$_l1" ]; then
  ok "wrtdorm --step all executes in reverse order (5.4 -> ... -> 4 -> ... -> 1)"
else
  bad "wrtdorm --step all order incorrect"
fi

# ---- 8. opnsense --apply 逐步骤与 all 验证 ----
OPN_R=$TMP/opn-apply
OPN_B=$TMP/opn-apply-bak
make_opn_root "$OPN_R" "$OPN_B"
: > "$TRACE"
PATH="$MOCK_BIN:$PATH" SWY_ROLLBACK_ROOT="$OPN_R" SWY_ROLLBACK_BACKUP_DIR="$OPN_B" \
  sh "$OPN" --step all --apply >/dev/null
if grep -q 'switchyard_stages_enable="NO"' "$OPN_R/etc/rc.conf.d/switchyard_stages" && \
   grep -q 'switchyard_gateway_enable="NO"' "$OPN_R/etc/rc.conf.d/switchyard_gateway" && \
   grep -q 'baseline' "$OPN_R/conf/config.xml" && \
   grep -q '^block all$' "$OPN_R/usr/local/etc/pf.conf" && \
   grep -q 'baseline' "$OPN_R/usr/local/etc/unbound.opnsense.d/forward.conf" && \
   grep -q 'pfctl -t WRT_WHITELIST_GUARD -T replace' "$TRACE" && \
   grep -q 'configctl filter reload' "$TRACE" && \
   [ -f "$OPN_R/var/db/switchyard/state.keep" ] && \
   [ ! -e "$OPN_R/var/run/switchyard-shadow.pid" ]; then
  ok "opnsense --step all restores configs, disables services, reloads PF, replaces whitelist table, preserves state"
else
  bad "opnsense --step all failed"
fi

# 验证 pre-rollback 备份已生成且保留原始 current 内容
if find "$OPN_B" -path '*/pre-rollback-*/conf/config.xml' -exec grep -q 'current' {} \; ; then
  ok "opnsense saves pre-rollback copy with original content before overwrite"
else
  bad "opnsense missing pre-rollback backup or wrong content"
fi

# ---- 9. opnsense 非 / --root 未 mock 系统二进制护栏回归 ----
OPN_G=$TMP/opn-guard
OPN_GB=$TMP/opn-guard-bak
mkdir -p "$OPN_G/conf" "$OPN_G/usr/local/etc" "$OPN_GB/conf"
printf '<opnsense>cur</opnsense>\n' > "$OPN_G/conf/config.xml"
printf '<opnsense>bak</opnsense>\n' > "$OPN_GB/conf/config.xml"
printf 'block all\n' > "$OPN_G/usr/local/etc/pf.conf"
_has_sysbin=0
for _c in configctl pfctl service netstat; do
  if env PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin sh -c "command -v $_c" >/dev/null 2>&1; then
    _has_sysbin=1
    break
  fi
done
if [ "$_has_sysbin" -eq 1 ]; then
  _g_err=$TMP/opn-guard.err
  if env -u SWY_ROLLBACK_ROOT PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
      sh "$OPN" --root "$OPN_G" --backup-dir "$OPN_GB" --step 4 --apply >/dev/null 2>"$_g_err"; then
    bad "opnsense --root (non-/) should refuse unmocked host binary"
  elif grep -Eq 'refuse host binary /(bin|sbin|usr/bin|usr/sbin|usr/local/sbin)/(configctl|pfctl|service|netstat)' "$_g_err"; then
    ok "opnsense --root (non-/) refuses unmocked host binary without executing it"
  else
    bad "opnsense --root (non-/) failed without expected refusal message: $(cat "$_g_err")"
  fi
else
  ok "opnsense host binary guard test skipped (none of configctl/pfctl/service/netstat installed on host)"
fi

printf 'summary: pass=%d fail=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
