#!/bin/sh
# swy-rollback-opnsense.sh —— OPNsense（FreeBSD）分步一键回滚脚本（POSIX sh）。
# 对应 icsm-1400 / icsm-1430 与 docs/zh-CN/takeover-runbook.md。
#
# 适用场景：
#   - 2026-12-20 个人网络架构：wrtdorm 下游透明三层受管 OPNsense（vm105，
#     已关闭 WireGuard 与 Outbound NAT，WAN 192.168.1.10/24，LAN 192.168.10.0/24，
#     独立管理网卡/VLAN）。
#   - 双站部署：公司侧 OPNsense（保留与 LXC 110 / CT 120 协同时的回滚能力）。
#
# 安全设计：
#   - 默认 --dry-run，只打印将执行的操作，不修改任何文件或 PF 状态。
#   - 显式传入 --apply 才真正执行。
#   - 支持 --step 1|2|3|4|5.1|5.2|5.3|5.4|all（必填）。
#   - 支持 SWY_ROLLBACK_ROOT（或 --root DIR）覆盖根路径，用于离线 mock-root 测试。
#   - 不自动重新启用 WireGuard 或 Outbound NAT；拓扑变化须由 Lonnet 另行确认。
#
# 用法：
#   sh swy-rollback-opnsense.sh --step 4
#   sh swy-rollback-opnsense.sh --step 3 --apply [--backup-dir DIR] [--root DIR]
set -eu

MODE=dry-run
STEP=
ROOT=${SWY_ROLLBACK_ROOT:-/}
BACKUP_DIR=${SWY_ROLLBACK_BACKUP_DIR:-}
RUN_TS=$(date -u '+%Y%m%dT%H%M%SZ')

usage() {
  cat <<'EOF'
用法: swy-rollback-opnsense.sh --step <1|2|3|4|5.1|5.2|5.3|5.4|all> [--dry-run|--apply] [--root DIR] [--backup-dir DIR]

步骤说明:
  1    回滚 OPNsense 上 Switchyard rc 服务（switchyard_stages / switchyard_gateway）
  2    回滚影子比对（停止 node-egress-shadow，清理 /tmp 影子临时文件）
  3    回滚试点受管 PF 规则（禁用 switchyard_stages，恢复备份 pf.conf/规则并重载）
  4    回滚受管策略到基线备份（恢复 config.xml/pf.conf 备份，重载 PF 与核对 Unbound）
  5.1  无本地操作（update_chnroutes.py 仅在 wrtdorm 运行）
  5.2  若存在 Unbound 转发备份则恢复并重载；否则提示在 wrtdorm 执行 5.2
  5.3  若存在白名单 PF 表/cron 备份则恢复，否则保持别名原样不动
  5.4  无本地操作（9092 tun-panel 仅在 wrtdorm 运行）
  all  按逆序执行全部回滚：5.4 -> 5.3 -> 5.2 -> 5.1 -> 4 -> 3 -> 2 -> 1
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) MODE=dry-run ;;
    --apply) MODE=apply ;;
    --step)
      [ $# -ge 2 ] || { echo "missing value for --step" >&2; exit 2; }
      STEP=$2; shift ;;
    --root)
      [ $# -ge 2 ] || { echo "missing value for --root" >&2; exit 2; }
      ROOT=$2; shift ;;
    --backup-dir)
      [ $# -ge 2 ] || { echo "missing value for --backup-dir" >&2; exit 2; }
      BACKUP_DIR=$2; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
  shift
done

if [ -z "$STEP" ]; then
  echo "error: --step is required" >&2
  usage >&2
  exit 2
fi

case "$STEP" in
  1|2|3|4|5.1|5.2|5.3|5.4|all) ;;
  *)
    echo "error: invalid --step: $STEP" >&2
    usage >&2
    exit 2 ;;
esac

case "$ROOT" in
  /) ROOT_PFX= ;;
  */) ROOT_PFX=${ROOT%/} ;;
  *) ROOT_PFX=$ROOT ;;
esac

rp() {
  printf '%s%s\n' "$ROOT_PFX" "$1"
}

if [ -z "$BACKUP_DIR" ]; then
  BACKUP_DIR=$(rp /var/backups/switchyard-rollback)
fi

PRE_DIR=${BACKUP_DIR}/pre-rollback-${RUN_TS}

say() { printf '[opnsense][%s] %s\n' "$MODE" "$*"; }

save_pre() {
  _sp_src=$1
  _sp_rel=$2
  [ -e "$_sp_src" ] || return 0
  if [ "$MODE" = "dry-run" ]; then
    say "backup $_sp_src -> ${PRE_DIR}${_sp_rel}"
    return 0
  fi
  _sp_dst="${PRE_DIR}${_sp_rel}"
  # 同一次运行内多个步骤先后修改同一文件时，保留首次回滚前的原始内容。
  [ -e "$_sp_dst" ] && return 0
  mkdir -p "$(dirname "$_sp_dst")"
  cp -p "$_sp_src" "$_sp_dst"
}

restore_if_backed_up() {
  _rb_rel=$1
  _rb_bak="${BACKUP_DIR}${_rb_rel}"
  _rb_dst=$(rp "$_rb_rel")
  if [ -f "$_rb_bak" ]; then
    save_pre "$_rb_dst" "$_rb_rel"
    if [ "$MODE" = "dry-run" ]; then
      say "restore $_rb_bak -> $_rb_dst"
    else
      mkdir -p "$(dirname "$_rb_dst")"
      cp -p "$_rb_bak" "$_rb_dst"
      say "restored $_rb_dst from $_rb_bak"
    fi
    return 0
  fi
  return 1
}

rc_service() {
  _rc_svc=$1
  _rc_action=$2
  _rc_script=$(rp "/usr/local/etc/rc.d/$_rc_svc")
  if [ -x "$_rc_script" ]; then
    if [ "$MODE" = "dry-run" ]; then
      say "run $_rc_script $_rc_action"
    else
      say "exec $_rc_script $_rc_action"
      "$_rc_script" "$_rc_action" || say "warn: $_rc_script $_rc_action returned $?"
    fi
    return 0
  fi
  if [ -n "$ROOT_PFX" ]; then
    say "skip missing mock rc.d script: $_rc_script $_rc_action"
    return 0
  fi
  run_ext service "$_rc_svc" "$_rc_action"
}

disable_rc_conf_d() {
  _dr_svc=$1
  _dr_file=$(rp "/etc/rc.conf.d/$_dr_svc")
  [ -f "$_dr_file" ] || return 0
  save_pre "$_dr_file" "/etc/rc.conf.d/$_dr_svc"
  if [ "$MODE" = "dry-run" ]; then
    say "set ${_dr_svc}_enable=\"NO\" in $_dr_file"
    return 0
  fi
  _dr_tmp=$(mktemp "${_dr_file}.XXXXXX")
  awk -v key="${_dr_svc}_enable" '
    $0 ~ "^" key "=" { print key "=\"NO\""; found=1; next }
    { print }
    END { if (!found) print key "=\"NO\"" }
  ' "$_dr_file" > "$_dr_tmp"
  mv "$_dr_tmp" "$_dr_file"
  say "disabled ${_dr_svc} in $_dr_file"
}

find_in_path() {
  _fp_name=$1
  _fp_old_ifs=$IFS
  IFS=:
  for _fp_dir in $PATH; do
    [ -n "$_fp_dir" ] || _fp_dir=.
    if [ -x "$_fp_dir/$_fp_name" ] && [ ! -d "$_fp_dir/$_fp_name" ]; then
      IFS=$_fp_old_ifs
      printf '%s\n' "$_fp_dir/$_fp_name"
      return 0
    fi
  done
  IFS=$_fp_old_ifs
  return 1
}

is_host_sysbin() {
  case "$1" in
    /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/local/sbin/*)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

run_ext() {
  _re_cmd=$1
  shift
  if [ "$MODE" = "dry-run" ]; then
    say "run $_re_cmd $*"
    return 0
  fi
  if _re_bin=$(find_in_path "$_re_cmd"); then
    if [ -n "$ROOT_PFX" ]; then
      case "$_re_cmd" in
        kill)
          case "$_re_bin" in
            /bin/kill|/usr/bin/kill)
              say "skip host $_re_bin in mock-root mode"
              return 0 ;;
          esac ;;
        configctl|pfctl|service|netstat)
          if is_host_sysbin "$_re_bin"; then
            printf '[opnsense][%s] error: refuse host binary %s in mock-root mode (root=%s)\n' "$MODE" "$_re_bin" "$ROOT_PFX" >&2
            return 1
          fi ;;
      esac
    fi
    say "exec $_re_cmd $*"
    "$_re_bin" "$@" || say "warn: $_re_cmd $* returned $?"
  else
    say "skip unavailable command: $_re_cmd $*"
  fi
}

reload_pf() {
  if [ "$MODE" = "dry-run" ]; then
    say "reload PF filter (configctl filter reload or pfctl -f $(rp /usr/local/etc/pf.conf))"
    return 0
  fi
  if _rp_cfg=$(find_in_path configctl); then
    if [ -n "$ROOT_PFX" ] && is_host_sysbin "$_rp_cfg"; then
      printf '[opnsense][%s] error: refuse host binary %s in mock-root mode (root=%s)\n' "$MODE" "$_rp_cfg" "$ROOT_PFX" >&2
      return 1
    fi
    run_ext configctl filter reload
  elif [ -f "$(rp /usr/local/etc/pf.conf)" ]; then
    if [ -n "$ROOT_PFX" ] && _rp_pf=$(find_in_path pfctl) && is_host_sysbin "$_rp_pf"; then
      printf '[opnsense][%s] error: refuse host binary %s in mock-root mode (root=%s)\n' "$MODE" "$_rp_pf" "$ROOT_PFX" >&2
      return 1
    fi
    run_ext pfctl -f "$(rp /usr/local/etc/pf.conf)"
  else
    say "warn: neither configctl nor pf.conf available for reload"
  fi
}

step_1() {
  say "=== step 1: 回滚 OPNsense Switchyard 服务 ==="
  rc_service switchyard_stages stop
  disable_rc_conf_d switchyard_stages
  rc_service switchyard_gateway stop
  disable_rc_conf_d switchyard_gateway
  say "preserve $(rp /conf/config.xml) and $(rp /var/db/switchyard)"
  say "step 1 does not alter active PF rules; verify with pfctl -sr / pfctl -sT / netstat -rn -f inet"
}

step_2() {
  say "=== step 2: 回滚影子比对 ==="
  _pidfile=$(rp /var/run/switchyard-shadow.pid)
  if [ -f "$_pidfile" ]; then
    _pid=$(cat "$_pidfile" 2>/dev/null || true)
    if [ -n "$_pid" ]; then
      run_ext kill "$_pid"
    fi
    if [ "$MODE" = "dry-run" ]; then
      say "remove $_pidfile"
    else
      rm -f "$_pidfile"
      say "removed $_pidfile"
    fi
  else
    say "shadow pidfile not present: $_pidfile"
  fi
  for _f in $(rp /tmp/shadow-config.json) $(rp /tmp/shadow-report.json) $(rp /tmp/shadow-table.txt); do
    if [ -f "$_f" ]; then
      if [ "$MODE" = "dry-run" ]; then
        say "remove $_f"
      else
        rm -f "$_f"
        say "removed $_f"
      fi
    fi
  done
  say "verify PF digests unchanged (pfctl -sr / pfctl -sn / pfctl -sT / netstat -rn -f inet)"
}

step_3() {
  say "=== step 3: 回滚试点受管 PF 规则 ==="
  rc_service switchyard_stages stop
  disable_rc_conf_d switchyard_stages
  restore_if_backed_up /usr/local/etc/pf.conf || say "no backup for /usr/local/etc/pf.conf"
  reload_pf
  say "reminder: verify independent management NIC/VLAN path remains reachable"
}

step_4() {
  say "=== step 4: 回滚受管策略至基线备份 ==="
  rc_service switchyard_stages stop
  disable_rc_conf_d switchyard_stages
  rc_service switchyard_gateway stop
  disable_rc_conf_d switchyard_gateway
  restore_if_backed_up /conf/config.xml || say "no backup for /conf/config.xml"
  restore_if_backed_up /usr/local/etc/pf.conf || say "no backup for /usr/local/etc/pf.conf"
  reload_pf
  run_ext pfctl -sr
  run_ext pfctl -sT
  run_ext netstat -rn -f inet
  run_ext configctl unbound status
  say "note: WireGuard and Outbound NAT are NOT modified automatically"
}

step_5_1() {
  say "=== step 5.1: update_chnroutes.py 仅在 wrtdorm 运行，OPNsense 无本地回滚项 ==="
}

step_5_2() {
  say "=== step 5.2: 检查 OPNsense Unbound 转发配置备份 ==="
  _ub_bak="${BACKUP_DIR}/usr/local/etc/unbound.opnsense.d"
  _restored=0
  if [ -d "$_ub_bak" ]; then
    for _f in "$_ub_bak"/*.conf; do
      [ -f "$_f" ] || continue
      _rel="/usr/local/etc/unbound.opnsense.d/$(basename "$_f")"
      restore_if_backed_up "$_rel" && _restored=1 || true
    done
  fi
  if [ "$_restored" -eq 1 ]; then
    run_ext configctl unbound restart
  else
    say "no Unbound override backups under $_ub_bak; claude_dns_gate.py rollback runs on wrtdorm"
  fi
}

step_5_3() {
  say "=== step 5.3: 恢复白名单别名同步（OPNsense 侧） ==="
  _tbl_bak="${BACKUP_DIR}/pf/tables"
  _restored=0
  if [ -d "$_tbl_bak" ]; then
    for _tf in "$_tbl_bak"/*.txt; do
      [ -f "$_tf" ] || continue
      _tname=$(basename "$_tf" .txt)
      case "$_tname" in ''|*[!A-Za-z0-9_.-]*) continue ;; esac
      run_ext pfctl -t "$_tname" -T replace -f "$_tf"
      _restored=1
    done
  fi
  if [ "$_restored" -eq 0 ]; then
    say "no PF table backups under $_tbl_bak; aliases remain untouched (run step 5.3 on wrtdorm to restore sync caller)"
  fi
}

step_5_4() {
  say "=== step 5.4: 9092 tun-panel 仅在 wrtdorm 运行，OPNsense 无本地回滚项 ==="
}

run_step() {
  case "$1" in
    1) step_1 ;;
    2) step_2 ;;
    3) step_3 ;;
    4) step_4 ;;
    5.1) step_5_1 ;;
    5.2) step_5_2 ;;
    5.3) step_5_3 ;;
    5.4) step_5_4 ;;
    all)
      step_5_4
      step_5_3
      step_5_2
      step_5_1
      step_4
      step_3
      step_2
      step_1
      ;;
  esac
}

say "root=${ROOT_PFX:-/} backupDir=${BACKUP_DIR} step=${STEP}"
run_step "$STEP"
say "done"
