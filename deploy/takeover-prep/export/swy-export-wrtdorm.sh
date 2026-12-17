#!/bin/sh
# swy-export-wrtdorm.sh —— 宿舍 ImmortalWrt（wrtdorm）只读现状导出。
# 由 assemble.sh 从 wrtdorm.in + lib.sh 生成，勿直接编辑成品。
#
# 属于 icsm-1566 现网预备包。只收集接管所需现状，不执行任何写操作：不启停服务、不改
# UCI/nft/路由/BIRD、不 commit、不 reload。唯一的写入是把结果打成一个 tar.gz 放进
# $SWY_EXPORT_DIR（默认 /tmp，OpenWrt 上是 tmpfs，不占 flash）。
#
# 明确不采集（脚本里 DENY_GLOBS 与 scrub 双重保证）：WireGuard 私钥与预共享密钥
# （/etc/config/wg_private.key、wg_public.key 不读；`wg show all` 本身隐藏私钥，预共享显示 (hidden)）、
# sing-box 配置与 wgcf/warp 账号（只记 SHA-256 与大小）、Lucky 的 .lkcf、代理订阅与凭据、口令、
# SSH 私钥。所有文本再经 scrub 把含 private key/preshared/psk/password/secret/token/uuid 等字样的行
# 替换为 <REDACTED>，URL 里的 user:pass@ 去掉。
#
# 用法：sh swy-export-wrtdorm.sh [--list]      --list 打印完整白名单后退出
ROLE=wrtdorm

# ---- 完整命令白名单（逐字匹配；脚本只会执行这里列出的命令）----
WHITELIST='uname -a
date -u
uptime
id
ip -4 rule show
ip -6 rule show
ip -4 route show table all
ip -6 route show table all
ip -d link show
ip -4 addr show
ip -6 addr show
ip -s link show
ip -4 neigh show
nft list ruleset
nft -s list ruleset
nft -j list ruleset
uci -q show network
uci -q show firewall
uci -q show dhcp
uci -q show system
uci -q show uhttpd
uci -q show mosdns
uci -q show sqm
uci -q show wireless
wg show interfaces
wg show all
birdc show status
birdc show protocols
birdc show protocols all
birdc show route count
birdc show route
birdc show route where net = 0.0.0.0/0
birdc show symbols table
ubus call system board
ubus call service list
ps w
ss -tunlp
netstat -tunlp
opkg list-installed
crontab -l
sysctl net.ipv4.ip_forward
sysctl net.ipv4.conf.all.rp_filter
sysctl net.netfilter.nf_conntrack_count
sysctl net.netfilter.nf_conntrack_max
df -k'

# ---- 可读文件（glob）；DENY_GLOBS 优先 ----
FILE_ALLOW='/etc/openwrt_release
/etc/iproute2/rt_tables
/etc/os-release
/etc/board.json
/etc/dnsmasq.conf
/tmp/etc/dnsmasq.conf*
/etc/dnsmasq.d/*
/tmp/dnsmasq.d/*
/etc/mosdns/config.yaml
/etc/mosdns/config_custom.yaml
/etc/tun-controller.json
/tmp/tun-controller-state.json
/etc/tun-failover/ceiling
/etc/tun-failover/claude-*
/etc/tun-failover/full-tunnel-clients
/etc/tun-failover/events.json
/etc/bird.conf
/etc/bird/sub/*.conf
/etc/bird/routes/claude_dns_*.conf
/etc/bird/routes/chnroutes-update.json
/etc/bird/routes/claude_kernel_routes.state
/etc/crontabs/root
/etc/sysupgrade.conf
/etc/rc.local
/proc/loadavg
/proc/meminfo
/proc/net/dev
/proc/cpuinfo
/proc/sys/net/netfilter/nf_conntrack_count'

# ---- 可列目录（只 ls -l，不读内容）----
LIST_ALLOW='/etc/rc.d
/etc/init.d
/etc/dnsmasq.d
/etc/mosdns
/etc/mosdns/rules
/etc/tun-failover
/etc/bird
/etc/bird/sub
/etc/bird/routes
/etc/sing-box
/etc/crontabs
/root/scripts
/usr/local/bin
/www/tun-panel
/www/tun-panel/cgi-bin'

# ---- 只记 SHA-256 与大小的文件（含凭据，不输出内容）----
HASH_ALLOW='/etc/sing-box/config.json
/etc/mosdns/rules/*
/etc/init.d/sing-box
/etc/init.d/mosdns
/etc/init.d/bird
/etc/init.d/tun-failover
/etc/init.d/tun-panel
/root/scripts/tun_controller.py
/root/scripts/tun-failover.sh
/root/scripts/claude_dns_gate.py
/root/scripts/claude_company_sync.py
/root/scripts/update_chnroutes.py
/root/scripts/uu-bird-routes.py
/root/scripts/tun-full-tunnel-clients.sh
/root/scripts/wrtdorm-residential-selector.py
/www/tun-panel/cgi-bin/tun-panel
/usr/local/bin/mosdns-v5.3.4'

state_cmds() {
  sd ip -4 rule show
  sd ip -4 route show table all
  sd nft -s list ruleset
  sd uci -q show network
  sd uci -q show firewall
  sd uci -q show dhcp
}

# ---- 公共前导（lib.sh；assemble.sh 将其原样并入每个导出脚本，勿在成品里单独修改）----
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:${PATH:-}
LC_ALL=C
export LC_ALL PATH

OUTDIR=${SWY_EXPORT_DIR:-/tmp}
MAXBYTES=${SWY_EXPORT_MAXBYTES:-16777216}

# 永不读取的路径（glob，每行一个；即使被误写进白名单也拒绝）：私钥、预共享密钥、口令库、代理订阅与凭据配置。
DENY_GLOBS='*private*
*secret*
*.key
*.pem
*.p12
*shadow*
*passwd*
*id_rsa*
*id_ed25519*
*credential*
*/conf/config.xml
*/sing-box/config.json
*/sing-box/*.json
*.lkcf
*wgcf-account*
*/warp/key*
*subscription*
*/.ssh/*
*wg-portal*/config*
*wg-portal*.env'

case "${1:-}" in
  --list)
    printf '# 命令白名单（逐字匹配）\n%s\n# 动态命令\n%s\n# 可读文件（glob）\n%s\n# 可列目录（ls -l）\n%s\n# 仅哈希文件\n%s\n' \
      "$WHITELIST" "${DYNAMIC:-无}" "$FILE_ALLOW" "$LIST_ALLOW" "$HASH_ALLOW"
    exit 0 ;;
  -h|--help)
    printf '用法：sh %s [--list]\n只读采集，输出单个 tar.gz 到 $SWY_EXPORT_DIR（默认 /tmp）。--list 打印完整白名单。\n' "$0"
    exit 0 ;;
esac

stamp=$(date -u +%Y%m%dT%H%M%SZ)
host=$(hostname 2>/dev/null | tr -c 'A-Za-z0-9._\n-' '_')
BASE="swy-export-$ROLE-${host:-host}-$stamp"
WORK=$(mktemp -d "$OUTDIR/swy-export.XXXXXX") || { echo "无法在 $OUTDIR 创建临时目录" >&2; exit 1; }
ROOT="$WORK/$BASE"
mkdir -p "$ROOT" || exit 1
MANIFEST="$ROOT/MANIFEST.txt"
: > "$MANIFEST"
TMO=""
if command -v timeout >/dev/null 2>&1; then TMO="timeout 30"; fi

note() { printf '%s\n' "$*" >> "$MANIFEST"; }

# 把常见密钥类字段的值替换为 <REDACTED>：键名含 private key、preshared、psk、password、secret、
# token、credential、api key、auth key、uuid、subscription、cookie、bearer 的整行只保留键名；
# URL 中的 user:pass@ 一并去掉。采集阶段就剔除，不依赖本机后处理。
scrub() {
  awk '
  { low = tolower($0)
    if (low ~ /(private[-_ ]?key|preshared|pre-shared|psk|passw|secret|token|credential|api[-_ ]?key|auth[-_ ]?key|authkey|uuid|subscription|sub_url|cookie|bearer|passphrase|\.key[ \t]*=|^[ \t]*(option|list)[ \t]+key[ \t])/) {
      if (match($0, /[=:][ \t]*/)) { print substr($0, 1, RSTART + RLENGTH - 1) "<REDACTED>"; next }
      n = split($0, f, /[ \t]+/); k = 1; while (k <= n && f[k] == "") k++
      print f[k] " <REDACTED>"; next
    }
    gsub(/:\/\/[^\/@ ]+@/, "://<REDACTED>@")
    print }'
}

in_list() { # in_list 值 换行分隔的列表（逐字）
  printf '%s\n' "$2" | grep -Fxq -- "$1"
}

in_globs() { # in_globs 路径 换行分隔的 glob 列表
  _p=$1
  while IFS= read -r _g; do
    [ -n "$_g" ] || continue
    case "$_p" in $_g) return 0 ;; esac
  done <<GLOBS
$2
GLOBS
  return 1
}

denied() { in_globs "$1" "$DENY_GLOBS"; }

prep() { mkdir -p "$(dirname "$ROOT/$1")"; }

# ro 名称 命令... ：命令必须逐字在 WHITELIST 内，结果经 scrub 后写入 ROOT/名称。
ro() { _scrub=scrub
  if [ "$1" = "-raw" ]; then _scrub=cat; shift; fi
  _name=$1; shift
  if ! in_list "$*" "$WHITELIST"; then note "REFUSED $_name: $*"; return 1; fi
  prep "$_name"
  _t="$WORK/.cmd.out"; _e="$WORK/.cmd.err"
  $TMO "$@" > "$_t" 2> "$_e" < /dev/null; _rc=$?
  head -c "$MAXBYTES" "$_t" | $_scrub > "$ROOT/$_name"
  if [ -s "$_e" ]; then head -c 4096 "$_e" | scrub > "$ROOT/$_name.err"; fi
  note "rc=$_rc $_name <= $*"
  return 0
}

# rogrep 名称 模式 命令... ：同 ro，但只保留匹配 egrep 模式的行（进程列表等）。
rogrep() {
  _name=$1; _pat=$2; shift 2
  if ! in_list "$*" "$WHITELIST"; then note "REFUSED $_name: $*"; return 1; fi
  prep "$_name"
  _t="$WORK/.cmd.out"; _e="$WORK/.cmd.err"
  $TMO "$@" > "$_t" 2> "$_e" < /dev/null; _rc=$?
  grep -E -- "$_pat" "$_t" | head -c "$MAXBYTES" | scrub > "$ROOT/$_name"
  note "rc=$_rc $_name <= $* | grep -E $_pat"
  return 0
}

# rocount 名称 命令... ：只保存白名单命令的输出行数（状态表等体量大且不需要内容的场景）。
rocount() {
  _name=$1; shift
  if ! in_list "$*" "$WHITELIST"; then note "REFUSED $_name: $*"; return 1; fi
  prep "$_name"
  $TMO "$@" 2>/dev/null < /dev/null | wc -l | tr -d ' ' | sed 's/^/count=/' > "$ROOT/$_name"
  note "count $_name <= $*"
}

# rotable 名称 表名 ：pfctl -t 表名 -T show，只保存条目数与前 50 条。仅 OPNsense 脚本使用。
rotable() {
  _name=$1; _tbl=$2
  case "$_tbl" in ''|*[!A-Za-z0-9_.-]*) note "REFUSED table name"; return 1 ;; esac
  prep "$_name"
  _t="$WORK/.tbl.out"
  $TMO pfctl -t "$_tbl" -T show > "$_t" 2>/dev/null < /dev/null; _rc=$?
  { printf 'count=%s\n' "$(wc -l < "$_t" | tr -d ' ')"; cat "$_t"; } > "$ROOT/$_name"
  note "rc=$_rc $_name <= pfctl -t $_tbl -T show (count+all)"
}

# rdf 名称 路径 ：路径必须匹配 FILE_ALLOW 且不匹配 DENY_GLOBS；内容经 scrub。
rdf() {
  _name=$1; _path=$2
  if denied "$_path"; then note "DENIED $_path"; return 1; fi
  if ! in_globs "$_path" "$FILE_ALLOW"; then note "REFUSED file $_path"; return 1; fi
  if [ ! -f "$_path" ]; then note "absent $_path"; return 0; fi
  prep "$_name"
  head -c "$MAXBYTES" "$_path" 2>/dev/null | scrub > "$ROOT/$_name"
  note "file $_name <= $_path"
}

# rdall 前缀 目录 ：读取目录内每个允许的普通文件（不递归）。
rdall() {
  _pre=$1; _dir=$2
  for _f in "$_dir"/*; do
    [ -f "$_f" ] || continue
    in_globs "$_f" "$FILE_ALLOW" || continue
    rdf "$_pre/$(basename "$_f")" "$_f"
  done
}

# lsd 名称 目录 ：ls -l，目录必须在 LIST_ALLOW。
lsd() {
  _name=$1; _dir=$2
  if ! in_globs "$_dir" "$LIST_ALLOW"; then note "REFUSED list $_dir"; return 1; fi
  prep "$_name"
  ls -l "$_dir" 2>&1 | head -c "$MAXBYTES" | scrub > "$ROOT/$_name"
  note "list $_name <= $_dir"
}

hasher() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else sha256 -q "$1" | sed "s|\$| $1|"; fi
}

# hashf 名称 路径 ：只记录文件的 SHA-256 与大小，不输出内容（用于含凭据的配置）。
hashf() {
  _name=$1; _path=$2
  if ! in_globs "$_path" "$HASH_ALLOW"; then note "REFUSED hash $_path"; return 1; fi
  if [ ! -f "$_path" ]; then note "absent $_path"; return 0; fi
  prep "$_name"
  { hasher "$_path"; ls -l "$_path"; } > "$ROOT/$_name" 2>&1
  note "hash $_name <= $_path"
}

# sd 命令... ：只把白名单内命令的标准输出交给状态摘要，不落盘。
sd() { if in_list "$*" "$WHITELIST"; then $TMO "$@" 2>/dev/null < /dev/null; fi; }

# 状态摘要：采集前后各算一次（STATE_CMDS 在各角色脚本里由 state_cmds 函数给出），写入 MANIFEST，
# 证明脚本没有改变被观察的状态。nft 使用 -s（不含计数器），避免流量计数造成误差。
state_digest() {
  if command -v sha256sum >/dev/null 2>&1; then state_cmds | sha256sum | awk '{print $1}'; else state_cmds | sha256; fi
}

finish() {
  note "state-digest-after=$(state_digest)"
  if [ "$(grep -c '^state-digest-before=' "$MANIFEST")" = 1 ]; then
    _b=$(grep '^state-digest-before=' "$MANIFEST" | cut -d= -f2-)
    _a=$(grep '^state-digest-after=' "$MANIFEST" | cut -d= -f2-)
    if [ "$_b" = "$_a" ]; then note "state-unchanged=yes"; else note "state-unchanged=NO"; fi
  fi
  note "role=$ROLE finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  tar -cf - -C "$WORK" "$BASE" | gzip -c > "$OUTDIR/$BASE.tar.gz" || { echo "打包失败" >&2; exit 1; }
  case "$WORK" in "$OUTDIR"/swy-export.*) rm -rf "$WORK" ;; esac
  echo "$OUTDIR/$BASE.tar.gz"
  hasher "$OUTDIR/$BASE.tar.gz"
}

begin() {
  note "role=$ROLE started=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  note "state-digest-before=$(state_digest)"
}

begin

ro sys/uname.txt uname -a
ro sys/date.txt date -u
ro sys/uptime.txt uptime
ro sys/id.txt id
rdf ip/rt_tables /etc/iproute2/rt_tables
rdf sys/openwrt_release /etc/openwrt_release
rdf sys/board.json /etc/board.json
rdf sys/loadavg /proc/loadavg
rdf sys/meminfo /proc/meminfo
rdf sys/net-dev /proc/net/dev
rdf sys/cpuinfo /proc/cpuinfo
ro sys/df.txt df -k
ro sys/board-ubus.txt ubus call system board
ro sys/sysctl-forward.txt sysctl net.ipv4.ip_forward
ro sys/sysctl-rpfilter.txt sysctl net.ipv4.conf.all.rp_filter
ro sys/sysctl-conntrack-count.txt sysctl net.netfilter.nf_conntrack_count
ro sys/sysctl-conntrack-max.txt sysctl net.netfilter.nf_conntrack_max
ro sys/opkg-installed.txt opkg list-installed

# 路由：全部表（影子比对的离线输入依赖 ip/rule4.txt、ip/route4-all.txt、nft/ruleset.json）
ro ip/rule4.txt ip -4 rule show
ro ip/rule6.txt ip -6 rule show
ro ip/route4-all.txt ip -4 route show table all
ro ip/route6-all.txt ip -6 route show table all
ro ip/link-detail.txt ip -d link show
ro ip/link-stats.txt ip -s link show
ro ip/addr4.txt ip -4 addr show
ro ip/addr6.txt ip -6 addr show
ro ip/neigh4.txt ip -4 neigh show

# 防火墙
ro nft/ruleset.txt nft list ruleset
ro -raw nft/ruleset.json nft -j list ruleset

# UCI（network/firewall/dhcp/system 与相关包；不存在的包只留 .err）
ro uci/network.txt uci -q show network
ro uci/firewall.txt uci -q show firewall
ro uci/dhcp.txt uci -q show dhcp
ro uci/system.txt uci -q show system
ro uci/uhttpd.txt uci -q show uhttpd
ro uci/mosdns.txt uci -q show mosdns
ro uci/sqm.txt uci -q show sqm
ro uci/wireless.txt uci -q show wireless

# DNS：dnsmasq 与 mosdns/claude-dns 门控（规则文件只记哈希与大小）
rdf dns/dnsmasq.conf /etc/dnsmasq.conf
for f in /tmp/etc/dnsmasq.conf*; do [ -f "$f" ] && rdf "dns/runtime-$(basename "$f")" "$f"; done
rdall dns/dnsmasq.d /etc/dnsmasq.d
rdall dns/dnsmasq-runtime.d /tmp/dnsmasq.d
rdf dns/mosdns-config.yaml /etc/mosdns/config.yaml
rdf dns/mosdns-config-custom.yaml /etc/mosdns/config_custom.yaml
lsd dns/ls-mosdns.txt /etc/mosdns
lsd dns/ls-mosdns-rules.txt /etc/mosdns/rules
for f in /etc/mosdns/rules/*; do [ -f "$f" ] && hashf "dns/rules-hash/$(basename "$f").txt" "$f"; done
rogrep dns/listeners.txt ':(53|5335|5355|5356|9153|9092)[^0-9]' ss -tunlp
rogrep dns/listeners-netstat.txt ':(53|5335|5355|5356|9153|9092)[^0-9]' netstat -tunlp

# WireGuard（wg show 不含私钥；预共享显示为 (hidden)）
ro wg/interfaces.txt wg show interfaces
ro wg/show-all.txt wg show all

# BIRD
ro bird/status.txt birdc show status
ro bird/protocols.txt birdc show protocols
ro bird/protocols-all.txt birdc show protocols all
ro bird/route-count.txt birdc show route count
ro bird/route-default.txt birdc show route where net = 0.0.0.0/0
ro bird/route.txt birdc show route
ro bird/symbols-table.txt birdc show symbols table
rdf bird/bird.conf /etc/bird.conf
rdall bird/sub /etc/bird/sub
rdall bird/routes /etc/bird/routes
lsd bird/ls-routes.txt /etc/bird/routes
lsd bird/ls-sub.txt /etc/bird/sub

# tun / sing-box / 进程（只列，不读凭据）
rogrep proc/relevant.txt 'sing-box|bird|mosdns|dnsmasq|tun_controller|tun-failover|claude_dns_gate|claude_company_sync|update_chnroutes|uhttpd|crond|python|lucky|wg' ps w
hashf proc/hash-sing-box-config.txt /etc/sing-box/config.json
lsd proc/ls-sing-box.txt /etc/sing-box
ro proc/ubus-services.txt ubus call service list
lsd proc/ls-initd.txt /etc/init.d
lsd proc/ls-rcd.txt /etc/rc.d

# tun_controller / update_chnroutes / claude_dns_gate：运行状态、配置、cron、脚本哈希
rdf ctl/tun-controller.json /etc/tun-controller.json
rdf ctl/tun-controller-state.json /tmp/tun-controller-state.json
rdf ctl/ceiling /etc/tun-failover/ceiling
for f in /etc/tun-failover/claude-*; do [ -f "$f" ] && rdf "ctl/$(basename "$f")" "$f"; done
rdf ctl/full-tunnel-clients /etc/tun-failover/full-tunnel-clients
rdf ctl/events.json /etc/tun-failover/events.json
lsd ctl/ls-tun-failover.txt /etc/tun-failover
lsd ctl/ls-scripts.txt /root/scripts
lsd ctl/ls-panel.txt /www/tun-panel
lsd ctl/ls-panel-cgi.txt /www/tun-panel/cgi-bin
ro ctl/crontab-l.txt crontab -l
rdf ctl/crontabs-root /etc/crontabs/root
lsd ctl/ls-crontabs.txt /etc/crontabs
rdf ctl/sysupgrade.conf /etc/sysupgrade.conf
rdf ctl/rc.local /etc/rc.local
for f in /root/scripts/tun_controller.py /root/scripts/tun-failover.sh /root/scripts/claude_dns_gate.py \
         /root/scripts/claude_company_sync.py /root/scripts/update_chnroutes.py /root/scripts/uu-bird-routes.py \
         /root/scripts/tun-full-tunnel-clients.sh /root/scripts/wrtdorm-residential-selector.py \
         /www/tun-panel/cgi-bin/tun-panel /etc/init.d/sing-box /etc/init.d/mosdns /etc/init.d/bird \
         /etc/init.d/tun-failover /etc/init.d/tun-panel /usr/local/bin/mosdns-v5.3.4; do
  hashf "ctl/hash/$(basename "$f").txt" "$f"
done

finish
