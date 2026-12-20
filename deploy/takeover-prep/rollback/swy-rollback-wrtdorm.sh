#!/bin/sh
# swy-rollback-wrtdorm.sh —— 宿舍 wrtdorm（ImmortalWrt）分步一键回滚脚本（POSIX sh）。
# 对应 icsm-1400 / icsm-1430 与 docs/zh-CN/takeover-runbook.md。
#
# 安全设计：
#   - 默认 --dry-run，只打印将执行的操作，不修改任何文件或服务。
#   - 显式传入 --apply 才真正修改文件系统并调用服务控制命令。
#   - 支持 --step 1|2|3|4|5.1|5.2|5.3|5.4|all（必填）。
#   - 支持 SWY_ROLLBACK_ROOT（或 --root DIR）覆盖根路径，用于离线 mock-root 测试。
#   - 永不删除 /srv/switchyard/、/etc/switchyard/ 或 /www/tun-panel/ 数据目录。
#
# 用法：
#   sh swy-rollback-wrtdorm.sh --step 4
#   sh swy-rollback-wrtdorm.sh --step 5.2 --apply [--backup-dir DIR] [--root DIR]
set -eu

MODE=dry-run
STEP=
ROOT=${SWY_ROLLBACK_ROOT:-/}
BACKUP_DIR=${SWY_ROLLBACK_BACKUP_DIR:-}
RUN_TS=$(date -u '+%Y%m%dT%H%M%SZ')

usage() {
  cat <<'EOF'
用法: swy-rollback-wrtdorm.sh --step <1|2|3|4|5.1|5.2|5.3|5.4|all> [--dry-run|--apply] [--root DIR] [--backup-dir DIR]

步骤说明:
  1    回滚控制面部署（停止并禁用 switchyard、switchyard_egress_switch、switchyard_dns_gate）
  2    回滚影子比对（停止 node-egress-shadow 进程，清理 /tmp 影子临时文件）
  3    回滚 1-2 台设备试点（关闭试点开关，撤销试点标记，保留 legacy tun-failover）
  4    回滚默认出口接管（停 switchyard_egress_switch，恢复配置备份并重启 tun-failover）
  5.1  恢复 update_chnroutes.py cron 任务并重启 cron
  5.2  停 switchyard_dns_gate，恢复 claude_dns_gate.py 与 dnsmasq 上游并重启 dnsmasq
  5.3  恢复 claude_company_sync.py 调用方（cron/init）并重启 cron
  5.4  恢复 9092 面板（tun-panel 与 uhttpd）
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

# 规范化 ROOT（去掉尾部斜杠；ROOT=/ 时置空前缀）。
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

say() { printf '[wrtdorm][%s] %s\n' "$MODE" "$*"; }

# 保存回滚前副本，避免覆盖现场证据。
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

# 若备份目录存在对应文件则恢复。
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

# 调用 init.d 脚本；在非 / 的 mock root 下绝不误触宿主 /etc/init.d。
initd() {
  _id_svc=$1
  shift
  _id_script=$(rp "/etc/init.d/$_id_svc")
  if [ -x "$_id_script" ]; then
    if [ "$MODE" = "dry-run" ]; then
      say "run $_id_script $*"
    else
      say "exec $_id_script $*"
      "$_id_script" "$@"
    fi
    return 0
  fi
  if [ -n "$ROOT_PFX" ]; then
    say "skip missing mock init script: $_id_script $*"
    return 0
  fi
  say "warn: init script not found or not executable: $_id_script $*"
  return 0
}

# 严格按 PATH 查找可执行文件，绕过 kill 等 shell 内建命令以便 mock 测试。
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

run_ext() {
  _re_cmd=$1
  shift
  if [ "$MODE" = "dry-run" ]; then
    say "run $_re_cmd $*"
    return 0
  fi
  if _re_bin=$(find_in_path "$_re_cmd"); then
    # 在 mock root 模式下禁止调用宿主 /bin/kill 或 /usr/bin/kill 误杀真实进程。
    if [ -n "$ROOT_PFX" ] && [ "$_re_cmd" = "kill" ]; then
      case "$_re_bin" in
        /bin/kill|/usr/bin/kill)
          say "skip host $_re_bin in mock-root mode"
          return 0 ;;
      esac
    fi
    say "exec $_re_cmd $*"
    "$_re_bin" "$@" || say "warn: $_re_cmd $* returned $?"
  else
    say "skip unavailable command: $_re_cmd $*"
  fi
}

# 将 /etc/crontabs/root 中被注释的目标脚本行恢复为启用状态（幂等）。
uncomment_cron_line() {
  _pattern=$1
  _cron=$(rp /etc/crontabs/root)
  [ -f "$_cron" ] || { say "cron file not found: $_cron"; return 0; }
  if grep -qE "^[^#].*${_pattern}" "$_cron"; then
    say "cron line for ${_pattern} already active in $_cron"
    return 0
  fi
  if ! grep -qE "^#[[:space:]]*.*${_pattern}" "$_cron"; then
    say "no commented cron line matching ${_pattern} in $_cron"
    return 0
  fi
  save_pre "$_cron" /etc/crontabs/root
  if [ "$MODE" = "dry-run" ]; then
    say "uncomment line matching ${_pattern} in $_cron"
    return 0
  fi
  _tmp=$(mktemp "${_cron}.XXXXXX")
  awk -v pat="$_pattern" '
    !done && $0 ~ "^#[[:space:]]*" && $0 ~ pat {
      sub(/^#[[:space:]]*(SWY-ROLLBACK-DISABLED:[[:space:]]*)?/, "")
      done = 1
    }
    { print }
  ' "$_cron" > "$_tmp"
  chmod 600 "$_tmp"
  mv "$_tmp" "$_cron"
  say "uncommented ${_pattern} in $_cron"
}

step_1() {
  say "=== step 1: 回滚 wrtdorm 控制面服务 ==="
  initd switchyard_egress_switch stop
  initd switchyard_egress_switch disable
  initd switchyard_dns_gate stop
  initd switchyard_dns_gate disable
  initd switchyard stop
  initd switchyard disable
  say "preserve data directories: $(rp /srv/switchyard) and $(rp /etc/switchyard)"
  say "step 1 does not alter ip rule/route/nft forwarding state; verify with read-only export"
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
  say "verify native digests unchanged (ip rule / ip route / nft ruleset)"
}

step_3() {
  say "=== step 3: 回滚 1-2 台设备试点 ==="
  _cfg=$(rp /etc/config/switchyard-node)
  if restore_if_backed_up /etc/config/switchyard-node; then
    :
  elif [ -f "$_cfg" ]; then
    save_pre "$_cfg" /etc/config/switchyard-node
    if [ "$MODE" = "dry-run" ]; then
      say "disable egress_switch section in $_cfg"
    else
      _tmp=$(mktemp "${_cfg}.XXXXXX")
      awk '
        /^config[[:space:]]+egress_switch/ { in_sec=1 }
        /^config[[:space:]]+/ && !/^config[[:space:]]+egress_switch/ { in_sec=0 }
        in_sec && /option[[:space:]]+enabled[[:space:]]+.1./ {
          sub(/option[[:space:]]+enabled[[:space:]]+.1./, "option enabled '\''0'\''")
        }
        { print }
      ' "$_cfg" > "$_tmp"
      mv "$_tmp" "$_cfg"
      say "disabled egress_switch in $_cfg"
    fi
  fi
  _marker=$(rp /var/run/switchyard-pilot.active)
  if [ -f "$_marker" ]; then
    save_pre "$_marker" /var/run/switchyard-pilot.active
    if [ "$MODE" = "dry-run" ]; then
      say "remove pilot marker $_marker"
    else
      rm -f "$_marker"
      say "removed pilot marker $_marker"
    fi
  fi
  initd switchyard_egress_switch stop
  initd switchyard_egress_switch disable
  say "legacy tun-failover remains intact for non-pilot and rolled-back devices"
}

step_4() {
  say "=== step 4: 回滚默认出口接管并恢复 tun-failover ==="
  # 先停 Switchyard 出口切换，避免与 tun-failover 并发写 BIRD/路由。
  initd switchyard_egress_switch stop
  initd switchyard_egress_switch disable
  restore_if_backed_up /etc/tun-controller.json || say "no backup for /etc/tun-controller.json; keeping existing file"
  restore_if_backed_up /etc/tun-failover/ceiling || say "no backup for /etc/tun-failover/ceiling; keeping existing file"
  initd tun-failover enable
  initd tun-failover start
  run_ext birdc show protocols
  run_ext ip -4 route show table main
  if [ "$MODE" = "apply" ]; then
    _state=$(rp /tmp/tun-controller-state.json)
    if [ -f "$_state" ]; then
      say "verified state file present: $_state"
    else
      say "warn: $_state not yet present (wait for tun-failover probe cycle)"
    fi
  fi
  say "reminder: verify downstream transparent L3 route 192.168.10.0/24 via 192.168.1.10"
}

step_5_1() {
  say "=== step 5.1: 恢复 update_chnroutes.py ==="
  if restore_if_backed_up /etc/crontabs/root; then
    :
  else
    uncomment_cron_line 'update_chnroutes\.py'
  fi
  initd cron restart
  say "reminder: confirm only one writer invokes birdc configure"
}

step_5_2() {
  say "=== step 5.2: 恢复 claude_dns_gate.py 与 dnsmasq 上游 ==="
  # 先停 switchyard_dns_gate 释放 127.0.0.1:5335。
  initd switchyard_dns_gate stop
  initd switchyard_dns_gate disable
  if [ -x "$(rp /etc/init.d/claude-dns-gate)" ]; then
    initd claude-dns-gate enable
    initd claude-dns-gate start
  elif [ -x "$(rp /etc/init.d/claude_dns_gate)" ]; then
    initd claude_dns_gate enable
    initd claude_dns_gate start
  else
    say "warn: neither claude-dns-gate nor claude_dns_gate init script found under $(rp /etc/init.d)"
  fi
  restore_if_backed_up /etc/dnsmasq.conf || true
  restore_if_backed_up /etc/config/dhcp || true
  # 若无整文件备份，尝试恢复 dnsmasq.d 中标记停用的 127.0.0.1#5335 行。
  _d=$(rp /etc/dnsmasq.d)
  if [ -d "$_d" ]; then
    for _cf in "$_d"/*.conf; do
      [ -f "$_cf" ] || continue
      if grep -q 'SWY-ROLLBACK-DISABLED:.*5335' "$_cf"; then
        _rel=${_cf#"$ROOT_PFX"}
        save_pre "$_cf" "$_rel"
        if [ "$MODE" = "dry-run" ]; then
          say "restore disabled 5335 line in $_cf"
        else
          _tmp=$(mktemp "${_cf}.XXXXXX")
          sed 's/^#[[:space:]]*SWY-ROLLBACK-DISABLED:[[:space:]]*//' "$_cf" > "$_tmp"
          mv "$_tmp" "$_cf"
          say "restored 5335 line in $_cf"
        fi
      fi
    done
  fi
  initd dnsmasq restart
  say "reminder: verify DNS resolution and protected-domain route-before-answer semantics"
}

step_5_3() {
  say "=== step 5.3: 恢复 claude_company_sync.py ==="
  if restore_if_backed_up /etc/crontabs/root; then
    :
  else
    uncomment_cron_line 'claude_company_sync\.py'
  fi
  if [ -x "$(rp /etc/init.d/claude-company-sync)" ]; then
    initd claude-company-sync enable
    initd claude-company-sync start
  fi
  initd cron restart
}

step_5_4() {
  say "=== step 5.4: 恢复 9092 面板 (tun-panel) ==="
  restore_if_backed_up /etc/config/uhttpd || true
  initd tun-panel enable
  initd tun-panel start
  if [ -x "$(rp /etc/init.d/uhttpd)" ]; then
    initd uhttpd restart
  fi
  if [ -d "$(rp /www/tun-panel)" ]; then
    say "verified panel assets retained: $(rp /www/tun-panel)"
  else
    say "warn: panel directory missing: $(rp /www/tun-panel)"
  fi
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
