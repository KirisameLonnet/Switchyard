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
  { printf 'count=%s\n' "$(wc -l < "$_t" | tr -d ' ')"; head -n 50 "$_t"; } > "$ROOT/$_name"
  note "rc=$_rc $_name <= pfctl -t $_tbl -T show (count+head50)"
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
