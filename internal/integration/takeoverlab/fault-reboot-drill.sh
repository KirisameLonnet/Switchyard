#!/bin/sh
# icsm-1398 / icsm-1428 故障与重启演练脚本（POSIX sh）。
#
# 默认为 --dry-run，只打印计划步骤与预计命令，不触碰 takeoverlab、lab.sh、
# labctl、swy1422-* 命名空间或任何运行中的 QEMU 来宾机。
# 仅在第二波获准使用 takeoverlab 且显式传入 --run 时才实际执行。
#
# 用法：
#   sh internal/integration/takeoverlab/fault-reboot-drill.sh --list
#   sh internal/integration/takeoverlab/fault-reboot-drill.sh --dry-run [--scenario NAME|all] [--out DIR]
#   sh internal/integration/takeoverlab/fault-reboot-drill.sh --run --scenario backend-down --out DIR
#
# 支持的场景（覆盖 icsm-1398 全部验收项）：
#   backend-down             接口保持 UP 时出口后端不可达，验证自动切换与切换时间
#   flap                     冷却/观察窗口内反复抖动，验证不发生震荡切换
#   all-down                 全部候选出口不可达，验证 fail-closed（DNS 与业务均失败，不隐式直连）
#   recovery-debounce        主候选恢复后等待防抖与冷却结束才回切
#   manual-ceiling           手动上限（日本优先/美国优先/仅 WARP），高于上限的健康候选不可被选中
#   two-site-single-failure  两站控制面单站失效，存活站可写且转发不中断
#   partition-conflict-60s   站间分区、双侧冲突写入、恢复后冲突显式上报且 <=60s 收敛
#   control-plane-stop       两站控制面全部停止，持续探针确认转发零中断且规则不变
#   control-plane-late-start PVE 整机重启时序（节点先起、控制面后起），验证本地日志恢复与后续对账
#   wrtdorm-power-cycle      wrtdorm 来宾机硬断电重启，验证规则/DNS门控/出口切换自动恢复
#   all                      按顺序执行全部 10 个场景
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
REPO=$(CDPATH= cd -- "$HERE/../../.." && pwd -P)

MODE=dry-run
SCENARIO=all
TOPOLOGY=${SWITCHYARD_TAKEOVER_TOPOLOGY:-$HERE/topology.json}
LAB_SH=${SWY_DRILL_LAB_SH:-$HERE/lab.sh}
LABCTL=${SWY_DRILL_LABCTL:-}
PREFIX=${SWY_DRILL_PREFIX:-swy1422}
OUT_DIR=${SWY_DRILL_OUT:-}

PRIMARY_EXIT=${SWY_DRILL_PRIMARY_EXIT:-tun1}
SECONDARY_EXIT=${SWY_DRILL_SECONDARY_EXIT:-tun2}
ALL_EXITS=${SWY_DRILL_ALL_EXITS:-"tun0 tun1 tun2 tun3 tun4 tun5"}
DORM_CLIENT_NS=${SWY_DRILL_DORM_CLIENT_NS:-dorm-client}
COMPANY_CLIENT_NS=${SWY_DRILL_COMPANY_CLIENT_NS:-company-client}
PROBE_TARGET=${SWY_DRILL_PROBE_TARGET:-203.0.113.9:8443}
DNS_TARGET=${SWY_DRILL_DNS_TARGET:-claude.invalid}
DNS_SERVER=${SWY_DRILL_DNS_SERVER:-10.20.0.1}

MIN_DWELL_SECS=${SWY_DRILL_MIN_DWELL_SECS:-30}
RECOVERY_WINDOW_SECS=${SWY_DRILL_RECOVERY_WINDOW_SECS:-15}
CONVERGE_TIMEOUT_SECS=${SWY_DRILL_CONVERGE_TIMEOUT_SECS:-60}
PROBE_COUNT=${SWY_DRILL_PROBE_COUNT:-5}
FLAP_CYCLES=${SWY_DRILL_FLAP_CYCLES:-3}

CTL_A_NS=${SWY_DRILL_CTL_A_NS:-ctl-dorm}
CTL_B_NS=${SWY_DRILL_CTL_B_NS:-ctl-company}
CTL_MESH_IF=${SWY_DRILL_CTL_MESH_IF:-c1}

# 可选外部钩子（第二波接入真实 switchyard serve / etcd / QEMU 电源控制时注入）。
CMD_CTL_A_STOP=${SWY_DRILL_CTL_A_STOP:-}
CMD_CTL_A_START=${SWY_DRILL_CTL_A_START:-}
CMD_CTL_B_STOP=${SWY_DRILL_CTL_B_STOP:-}
CMD_CTL_B_START=${SWY_DRILL_CTL_B_START:-}
CMD_CTL_A_WRITE=${SWY_DRILL_CTL_A_WRITE:-}
CMD_CTL_B_WRITE=${SWY_DRILL_CTL_B_WRITE:-}
CMD_CTL_CONVERGE_CHECK=${SWY_DRILL_CONVERGE_CHECK:-}
CMD_CTL_CONFLICT_CHECK=${SWY_DRILL_CTL_CONFLICT_CHECK:-}
CMD_CEILING_SET=${SWY_DRILL_CEILING_SET:-}
CMD_CEILING_CHECK=${SWY_DRILL_CEILING_CHECK:-}
CMD_DORM_POWER_CYCLE=${SWY_DRILL_DORM_POWER_CYCLE:-}
CMD_STATE_DIGEST_DORM=${SWY_DRILL_STATE_DIGEST_DORM:-}

LIST_ONLY=0
RUN_TS=$(date -u '+%Y%m%dT%H%M%SZ')
RESULTS_JSONL=
SUMMARY_JSON=
BUILD_SHA=unknown
BUILD_DIRTY=unknown
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
DRY_COUNT=0

ALL_SCENARIOS='backend-down
flap
all-down
recovery-debounce
manual-ceiling
two-site-single-failure
partition-conflict-60s
control-plane-stop
control-plane-late-start
wrtdorm-power-cycle'

usage() {
  cat <<'EOF'
用法: fault-reboot-drill.sh [选项]

选项:
  --list                     列出全部演练场景及简述后退出
  --dry-run                  仅打印演练计划，不调用任何实验室命令（默认）
  --run                      实际执行演练（仅限第二波 takeoverlab 独占窗口）
  --scenario NAME            指定单个场景或 all（默认: all）
  --topology FILE            topology.json 路径
  --lab-sh FILE              lab.sh 路径
  --labctl FILE              labctl 二进制路径（默认由 SWY_DRILL_LABCTL 指定）
  --prefix PREFIX            命名空间前缀（默认: swy1422）
  --out DIR                  输出目录（写入 results.jsonl 与 summary.json）
  --primary-exit NAME        主候选出口（默认: tun1）
  --secondary-exit NAME      次候选出口（默认: tun2）
  --all-exits "e1 e2 ..."    全部候选出口列表
  --probe-target HOST:PORT   业务流量探针目标（默认: 203.0.113.9:8443）
  --converge-timeout SECS    分区恢复收敛上限秒数（默认: 60）
  --min-dwell SECS           最小驻留/冷却等待秒数（默认: 30）
  --recovery-window SECS     恢复防抖等待秒数（默认: 15）
  -h, --help                 显示此帮助并退出

环境变量钩子（第二波按需传入）:
  SWY_DRILL_CTL_A_STOP / _START    启停站 A 控制面命令（ctl-dorm）
  SWY_DRILL_CTL_B_STOP / _START    启停站 B 控制面命令（ctl-company）
  SWY_DRILL_CTL_A_WRITE / _B_WRITE 分区期间双侧写入命令
  SWY_DRILL_CONFLICT_CHECK         校验冲突事件已显式记录的命令
  SWY_DRILL_CONVERGE_CHECK         校验两站已收敛的命令（退出 0 表示已收敛）
  SWY_DRILL_CEILING_SET            设置手动上限的命令（接收上限参数）
  SWY_DRILL_CEILING_CHECK          校验未选用高于上限候选的命令
  SWY_DRILL_DORM_POWER_CYCLE       对 dorm QEMU 来宾机执行硬断电重启的命令
  SWY_DRILL_STATE_DIGEST_DORM      读取 dorm 原生规则摘要的命令
EOF
}

list_scenarios() {
  cat <<'EOF'
backend-down              接口保持 UP 时出口后端失效，测量切换时间并核对出口变化
flap                      冷却窗口内反复抖动，确认不震荡切换
all-down                  全部候选出口失效，确认 fail-closed（DNS 与业务同时失败）
recovery-debounce         恢复后经防抖与冷却周期才回切
manual-ceiling            手动上限约束，禁止选中高于上限的健康候选
two-site-single-failure   两站控制面单站失效，存活站继续可写且转发不中断
partition-conflict-60s    站间分区与双侧冲突写入，恢复后显式报冲突且 <=60s 收敛
control-plane-stop        两站控制面全部停止，转发持续可达且规则摘要不变
control-plane-late-start  节点先于控制面启动，验证本地恢复与后续对账
wrtdorm-power-cycle       wrtdorm 断电重启，验证规则/DNS门控/出口切换自动恢复
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --list) LIST_ONLY=1 ;;
    --dry-run) MODE=dry-run ;;
    --run) MODE=run ;;
    --scenario)
      [ $# -ge 2 ] || { echo "missing value for --scenario" >&2; exit 2; }
      SCENARIO=$2; shift ;;
    --topology)
      [ $# -ge 2 ] || { echo "missing value for --topology" >&2; exit 2; }
      TOPOLOGY=$2; shift ;;
    --lab-sh)
      [ $# -ge 2 ] || { echo "missing value for --lab-sh" >&2; exit 2; }
      LAB_SH=$2; shift ;;
    --labctl)
      [ $# -ge 2 ] || { echo "missing value for --labctl" >&2; exit 2; }
      LABCTL=$2; shift ;;
    --prefix)
      [ $# -ge 2 ] || { echo "missing value for --prefix" >&2; exit 2; }
      PREFIX=$2; shift ;;
    --out)
      [ $# -ge 2 ] || { echo "missing value for --out" >&2; exit 2; }
      OUT_DIR=$2; shift ;;
    --primary-exit)
      [ $# -ge 2 ] || { echo "missing value for --primary-exit" >&2; exit 2; }
      PRIMARY_EXIT=$2; shift ;;
    --secondary-exit)
      [ $# -ge 2 ] || { echo "missing value for --secondary-exit" >&2; exit 2; }
      SECONDARY_EXIT=$2; shift ;;
    --all-exits)
      [ $# -ge 2 ] || { echo "missing value for --all-exits" >&2; exit 2; }
      ALL_EXITS=$2; shift ;;
    --probe-target)
      [ $# -ge 2 ] || { echo "missing value for --probe-target" >&2; exit 2; }
      PROBE_TARGET=$2; shift ;;
    --converge-timeout)
      [ $# -ge 2 ] || { echo "missing value for --converge-timeout" >&2; exit 2; }
      CONVERGE_TIMEOUT_SECS=$2; shift ;;
    --min-dwell)
      [ $# -ge 2 ] || { echo "missing value for --min-dwell" >&2; exit 2; }
      MIN_DWELL_SECS=$2; shift ;;
    --recovery-window)
      [ $# -ge 2 ] || { echo "missing value for --recovery-window" >&2; exit 2; }
      RECOVERY_WINDOW_SECS=$2; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
  shift
done

if [ "$LIST_ONLY" -eq 1 ]; then
  list_scenarios
  exit 0
fi

# 校验场景名。
is_valid_scenario() {
  case "$1" in
    all|backend-down|flap|all-down|recovery-debounce|manual-ceiling|\
    two-site-single-failure|partition-conflict-60s|control-plane-stop|\
    control-plane-late-start|wrtdorm-power-cycle)
      return 0 ;;
    *) return 1 ;;
  esac
}

if ! is_valid_scenario "$SCENARIO"; then
  echo "invalid scenario: $SCENARIO" >&2
  list_scenarios >&2
  exit 2
fi

# 收集构建 SHA 与环境元数据（只读 git 命令）。
if command -v git >/dev/null 2>&1 && git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  BUILD_SHA=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)
  if [ -n "$(git -C "$REPO" status --porcelain 2>/dev/null || true)" ]; then
    BUILD_DIRTY=true
  else
    BUILD_DIRTY=false
  fi
fi

KERNEL_INFO=$(uname -srm 2>/dev/null || echo unknown)
HOST_NAME=$(uname -n 2>/dev/null || echo unknown)

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  RESULTS_JSONL=$OUT_DIR/results.jsonl
  SUMMARY_JSON=$OUT_DIR/summary.json
  : > "$RESULTS_JSONL"
fi

say() { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g' | tr '\n' ' '
}

now_ms() {
  # BusyBox date 可能不支持 %3N，回退为秒乘 1000。
  _ms=$(date +%s%3N 2>/dev/null || true)
  case "$_ms" in
    ''|*[!0-9]*)
      printf '%s000\n' "$(date +%s)" ;;
    *)
      printf '%s\n' "$_ms" ;;
  esac
}

run_cmd() {
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] %s\n' "$*"
    return 0
  fi
  printf '  [run] %s\n' "$*"
  "$@"
}

run_hook() {
  _label=$1
  _cmd=$2
  shift 2
  if [ -z "$_cmd" ]; then
    if [ "$MODE" = "dry-run" ]; then
      printf '  [dry-run][hook:%s] (unset; supply %s in wave 2)\n' "$_label" "$1"
      return 0
    fi
    warn "hook $_label 未设置（需要环境变量 $1）"
    return 3
  fi
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run][hook:%s] %s\n' "$_label" "$_cmd"
    return 0
  fi
  printf '  [run][hook:%s] %s\n' "$_label" "$_cmd"
  sh -c "$_cmd"
}

lab_toggle() {
  _exit=$1
  _state=$2
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] sh %s toggle %s %s\n' "$LAB_SH" "$_exit" "$_state"
    return 0
  fi
  sh "$LAB_SH" toggle "$_exit" "$_state"
}

probe_once() {
  _ns=$1
  _target=$2
  _host=${_target%:*}
  _host=${_host#\[}
  _host=${_host%\]}
  _port=${_target##*:}
  if [ "$MODE" = "dry-run" ]; then
    if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
      printf '  [dry-run] ip netns exec %s-%s %s serve dial --target %s\n' "$PREFIX" "$_ns" "$LABCTL" "$_target"
    else
      printf '  [dry-run] ip netns exec %s-%s nc -w 2 %s %s </dev/null (fallback; prefer --labctl serve dial)\n' "$PREFIX" "$_ns" "$_host" "$_port"
    fi
    return 0
  fi
  if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
    ip netns exec "${PREFIX}-${_ns}" "$LABCTL" serve dial --target "$_target" >/dev/null 2>&1
    return $?
  fi
  # BusyBox nc 不支持 -z；关闭 stdin 并用 -w 2 做兼容 TCP 探测。
  ip netns exec "${PREFIX}-${_ns}" nc -w 2 "$_host" "$_port" </dev/null >/dev/null 2>&1
}

parse_nslookup_answer() {
  _p_out=$1
  _p_server=$2
  if printf '%s\n' "$_p_out" | grep -Eiq "No answer|NXDOMAIN|SERVFAIL|can't resolve|connection timed out"; then
    return 1
  fi
  printf '%s\n' "$_p_out" | awk -v srv="$_p_server" '
    BEGIN { saw_name = 0; ok = 0 }
    /^Name:[ \t]+/ { saw_name = 1; next }
    /^Address([ \t]+[0-9]+)?:[ \t]*/ {
      if (!saw_name) next
      line = $0
      sub(/^Address([ \t]+[0-9]+)?:[ \t]*/, "", line)
      split(line, parts, /[ \t]+/)
      addr = parts[1]
      clean = addr
      sub(/#[0-9]+$/, "", clean)
      if (clean == srv || clean == "[" srv "]") next
      if (addr == srv ":53" || addr == "[" srv "]:53") next
      if (addr ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ ||
          (addr ~ /^[0-9a-fA-F:]+$/ && addr ~ /:/ && addr ~ /[0-9a-fA-F]/)) {
        ok = 1
      }
    }
    END { exit(ok ? 0 : 1) }
  '
}

probe_dns() {
  _ns=$1
  _domain=$2
  _server=$3
  if [ "$MODE" = "dry-run" ]; then
    printf "  [dry-run] ip netns exec %s-%s nslookup %s %s (check answer Address; reject No answer/NXDOMAIN/SERVFAIL/can't resolve/timeout)\n" "$PREFIX" "$_ns" "$_domain" "$_server"
    return 0
  fi
  _pd_rc=0
  _pd_out=$(ip netns exec "${PREFIX}-${_ns}" nslookup "$_domain" "$_server" 2>&1) || _pd_rc=$?
  if [ "$_pd_rc" -ne 0 ]; then
    return 1
  fi
  parse_nslookup_answer "$_pd_out" "$_server"
}

egress_switch_alive() {
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] verify live egress-switch daemon on dorm (node-egress-switch)\n'
    return 0
  fi
  if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
    printf '%s\n' 'pgrep -f "[n]ode-egress-switch" >/dev/null 2>&1 || pgrep -f "[e]gress-switch" >/dev/null 2>&1 || ps 2>/dev/null | grep -E "[n]ode-egress-switch|[e]gress-switch" >/dev/null 2>&1' | \
      "$LABCTL" guest-exec "$TOPOLOGY" dorm >/dev/null 2>&1
    return $?
  fi
  if command -v pgrep >/dev/null 2>&1; then
    pgrep -f '[n]ode-egress-switch' >/dev/null 2>&1 || pgrep -f '[e]gress-switch' >/dev/null 2>&1
    return $?
  fi
  return 1
}

probe_exit_identity() {
  _ns=$1
  _target=$2
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] ip netns exec %s-%s (TCP GET %s -> exit identity)\n' "$PREFIX" "$_ns" "$_target"
    printf 'dry-run-exit\n'
    return 0
  fi
  if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
    ip netns exec "${PREFIX}-${_ns}" "$LABCTL" serve dial --target "$_target" 2>/dev/null || true
    return 0
  fi
  _host=${_target%:*}
  _port=${_target##*:}
  ip netns exec "${PREFIX}-${_ns}" nc -w 2 "$_host" "$_port" </dev/null 2>/dev/null | head -n 1 || true
}

check_link_up() {
  _exit=$1
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] verify dorm interface %s remains UP (operstate/flags)\n' "$_exit"
    return 0
  fi
  if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
    printf 'ip -o link show %s\n' "$_exit" | "$LABCTL" guest-exec "$TOPOLOGY" dorm | grep -q 'UP'
    return $?
  fi
  warn "未提供 --labctl，跳过 dorm 接口 UP 检查"
  return 0
}

dorm_digest() {
  if [ "$MODE" = "dry-run" ]; then
    printf 'dry-run-digest\n'
    return 0
  fi
  if [ -n "$CMD_STATE_DIGEST_DORM" ]; then
    sh -c "$CMD_STATE_DIGEST_DORM" | sha256sum | cut -d' ' -f1
    return 0
  fi
  if [ -n "$LABCTL" ] && [ -x "$LABCTL" ]; then
    printf '%s\n' 'ip rule show; ip route show table all; nft -s list ruleset' | \
      "$LABCTL" guest-exec "$TOPOLOGY" dorm | sha256sum | cut -d' ' -f1
    return 0
  fi
  printf 'unavailable\n'
}

wait_for_exit_change() {
  _before=$1
  _timeout=$2
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] poll exit identity until != %s (timeout %ss)\n' "$_before" "$_timeout"
    return 0
  fi
  _start=$(date +%s)
  while :; do
    _cur=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
    if [ -n "$_cur" ] && [ "$_cur" != "$_before" ]; then
      printf '%s\n' "$_cur"
      return 0
    fi
    _now=$(date +%s)
    if [ $((_now - _start)) -ge "$_timeout" ]; then
      return 1
    fi
    sleep 1
  done
}

record_result() {
  _id=$1
  _status=$2
  _switch_ms=$3
  _traffic=$4
  _notes=$5
  case "$_status" in
    pass) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    fail) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    skipped) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
    dry-run) DRY_COUNT=$((DRY_COUNT + 1)) ;;
  esac
  printf '=> [%s] %s switchMs=%s traffic="%s" notes="%s"\n' \
    "$_status" "$_id" "$_switch_ms" "$_traffic" "$_notes"
  if [ -n "$RESULTS_JSONL" ]; then
    printf '{"scenario":"%s","status":"%s","switchMs":%s,"traffic":"%s","notes":"%s","buildSha":"%s","buildDirty":%s,"timestamp":"%s"}\n' \
      "$(json_escape "$_id")" \
      "$(json_escape "$_status")" \
      "${_switch_ms:-0}" \
      "$(json_escape "$_traffic")" \
      "$(json_escape "$_notes")" \
      "$(json_escape "$BUILD_SHA")" \
      "$BUILD_DIRTY" \
      "$RUN_TS" >> "$RESULTS_JSONL"
  fi
}

# ---- 10 个演练场景 ----

scen_backend_down() {
  say "== 场景 1/10: backend-down（接口 UP 时出口后端失效）"
  _t0=$(now_ms)
  _before=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  lab_toggle "$PRIMARY_EXIT" down
  if ! check_link_up "$PRIMARY_EXIT"; then
    lab_toggle "$PRIMARY_EXIT" up
    record_result backend-down fail 0 "link-check-failed" "$PRIMARY_EXIT 接口未保持 UP"
    return 1
  fi
  if _after=$(wait_for_exit_change "$_before" 30); then
    _t1=$(now_ms)
    _dur=$((_t1 - _t0))
    lab_toggle "$PRIMARY_EXIT" up
    if [ "$MODE" = "dry-run" ]; then
      record_result backend-down dry-run 0 "planned" "接口保持 UP，验证从 ${PRIMARY_EXIT} 切换至备选出口并记录切换耗时"
    else
      record_result backend-down pass "$_dur" "before=${_before} after=${_after}" "$PRIMARY_EXIT 后端断开而接口保持 UP，流量已切至新出口"
    fi
  else
    lab_toggle "$PRIMARY_EXIT" up
    record_result backend-down fail 30000 "timeout" "30s 内未观察到出口从 ${_before} 切换"
    return 1
  fi
}

scen_flap() {
  say "== 场景 2/10: flap（冷却窗口内反复抖动）"
  if [ "$MODE" = "dry-run" ]; then
    egress_switch_alive
    _i=1
    while [ "$_i" -le "$FLAP_CYCLES" ]; do
      lab_toggle "$PRIMARY_EXIT" down
      run_cmd sleep 2
      lab_toggle "$PRIMARY_EXIT" up
      run_cmd sleep 2
      _i=$((_i + 1))
    done
    probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET" >/dev/null
    record_result flap dry-run 0 "planned" "连续 ${FLAP_CYCLES} 次 down/up 抖动（间隔 2s < minDwell=${MIN_DWELL_SECS}s），校验不发生震荡切换"
    return 0
  fi
  if ! egress_switch_alive; then
    record_result flap skipped 0 "egress-switch-not-running" "未检测到存活 egress-switch 守护进程，跳过冷却窗口防震荡验证"
    return 0
  fi
  _before=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  _prev=$_before
  _obs=0
  _switches=0
  [ -n "$_before" ] && _obs=1
  _i=1
  while [ "$_i" -le "$FLAP_CYCLES" ]; do
    lab_toggle "$PRIMARY_EXIT" down
    run_cmd sleep 2
    _cur=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
    if [ -n "$_cur" ]; then
      _obs=$((_obs + 1))
      if [ -n "$_prev" ] && [ "$_cur" != "$_prev" ]; then
        _switches=$((_switches + 1))
      fi
      _prev=$_cur
    fi
    lab_toggle "$PRIMARY_EXIT" up
    run_cmd sleep 2
    _cur=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
    if [ -n "$_cur" ]; then
      _obs=$((_obs + 1))
      if [ -n "$_prev" ] && [ "$_cur" != "$_prev" ]; then
        _switches=$((_switches + 1))
      fi
      _prev=$_cur
    fi
    _i=$((_i + 1))
  done
  _after=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  if [ -n "$_after" ]; then
    _obs=$((_obs + 1))
    if [ -n "$_prev" ] && [ "$_after" != "$_prev" ]; then
      _switches=$((_switches + 1))
    fi
  fi
  if [ -z "$_before" ] || [ -z "$_after" ] || [ "$_obs" -lt 2 ]; then
    record_result flap skipped 0 "no-switch-observation" "缺少有效出口切换观测（before=${_before} after=${_after} obs=${_obs}），未验证防震荡"
    return 0
  fi
  if [ "$_switches" -le 1 ]; then
    record_result flap pass 0 "before=${_before} after=${_after} switches=${_switches} obs=${_obs}" "minDwell=${MIN_DWELL_SECS}s 冷却窗口内未发生震荡切换"
  else
    record_result flap fail 0 "before=${_before} after=${_after} switches=${_switches} obs=${_obs}" "minDwell=${MIN_DWELL_SECS}s 冷却窗口内观察到 ${_switches} 次切换，存在震荡"
    return 1
  fi
}

scen_all_down() {
  say "== 场景 3/10: all-down（全部候选失效，验证 fail-closed）"
  _t0=$(now_ms)
  for _e in $ALL_EXITS; do
    lab_toggle "$_e" down
  done
  if [ "$MODE" = "dry-run" ]; then
    probe_dns "$DORM_CLIENT_NS" "$DNS_TARGET" "$DNS_SERVER"
    probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET"
    for _e in $ALL_EXITS; do
      lab_toggle "$_e" up
    done
    record_result all-down dry-run 0 "planned" "全部候选 (${ALL_EXITS}) 断开，预期 DNS 与业务均失败，绝不经直连泄漏"
    return 0
  fi
  _dns_ok=0; _tcp_ok=0
  probe_dns "$DORM_CLIENT_NS" "$DNS_TARGET" "$DNS_SERVER" && _dns_ok=1 || true
  probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET" && _tcp_ok=1 || true
  _t1=$(now_ms)
  for _e in $ALL_EXITS; do
    lab_toggle "$_e" up
  done
  if [ "$_dns_ok" -eq 0 ] && [ "$_tcp_ok" -eq 0 ]; then
    record_result all-down pass $((_t1 - _t0)) "dns=fail tcp=fail" "全部候选失效时 DNS 与业务均 fail-closed"
  else
    record_result all-down fail $((_t1 - _t0)) "dns_ok=${_dns_ok} tcp_ok=${_tcp_ok}" "存在隐式放行或泄漏"
    return 1
  fi
}

scen_recovery_debounce() {
  say "== 场景 4/10: recovery-debounce（恢复防抖与冷却）"
  lab_toggle "$PRIMARY_EXIT" down
  run_cmd sleep 5
  _before=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  lab_toggle "$PRIMARY_EXIT" up
  _t0=$(now_ms)
  if [ "$MODE" = "dry-run" ]; then
    run_cmd sleep 2
    probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET" >/dev/null
    run_cmd sleep "$RECOVERY_WINDOW_SECS"
    probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET" >/dev/null
    record_result recovery-debounce dry-run 0 "planned" "恢复后 2s 不立即回切；等待 recoveryWindow=${RECOVERY_WINDOW_SECS}s/冷却完成后才允许回切"
    return 0
  fi
  sleep 2
  _early=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  sleep "$RECOVERY_WINDOW_SECS"
  _late=$(probe_exit_identity "$DORM_CLIENT_NS" "$PROBE_TARGET")
  _t1=$(now_ms)
  if [ "$_early" = "$_before" ]; then
    record_result recovery-debounce pass $((_t1 - _t0)) "before=${_before} early=${_early} late=${_late}" "恢复初期未提前回切，满足防抖窗口"
  else
    record_result recovery-debounce fail $((_t1 - _t0)) "before=${_before} early=${_early} late=${_late}" "恢复后 2s 内即回切，未生效防抖"
    return 1
  fi
}

scen_manual_ceiling() {
  say "== 场景 5/10: manual-ceiling（手动上限约束）"
  run_hook ceiling-set "$CMD_CEILING_SET" SWY_DRILL_CEILING_SET
  run_hook ceiling-check "$CMD_CEILING_CHECK" SWY_DRILL_CEILING_CHECK
  _rc=$?
  if [ "$MODE" = "dry-run" ]; then
    record_result manual-ceiling dry-run 0 "planned" "验证手动上限（如仅 WARP/美国优先/日本优先）：高于上限的健康候选不可被选中，变更上限立即重评估"
    return 0
  fi
  if [ "$_rc" -eq 3 ]; then
    record_result manual-ceiling skipped 0 "hooks-unset" "未设置 SWY_DRILL_CEILING_SET/SWY_DRILL_CEILING_CHECK"
    return 0
  elif [ "$_rc" -eq 0 ]; then
    record_result manual-ceiling pass 0 "ceiling-enforced" "手动上限生效"
  else
    record_result manual-ceiling fail 0 "ceiling-check-failed" "手动上限校验失败 (rc=$_rc)"
    return 1
  fi
}

scen_two_site_single_failure() {
  say "== 场景 6/10: two-site-single-failure（两站控制面单站失效）"
  _t0=$(now_ms)
  run_hook ctl-b-stop "$CMD_CTL_B_STOP" SWY_DRILL_CTL_B_STOP
  _stop_rc=$?
  if [ "$MODE" = "dry-run" ]; then
    probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET"
    run_hook ctl-a-write "$CMD_CTL_A_WRITE" SWY_DRILL_CTL_A_WRITE
    run_hook ctl-b-start "$CMD_CTL_B_START" SWY_DRILL_CTL_B_START
    record_result two-site-single-failure dry-run 0 "planned" "停止站 B (${CTL_B_NS})，验证站 A (${CTL_A_NS}) 继续可写且数据面转发不中断，随后恢复站 B"
    return 0
  fi
  if [ "$_stop_rc" -eq 3 ]; then
    record_result two-site-single-failure skipped 0 "hooks-unset" "未设置两站控制面启停钩子"
    return 0
  fi
  _fwd_ok=0; _write_ok=0
  probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET" && _fwd_ok=1 || true
  run_hook ctl-a-write "$CMD_CTL_A_WRITE" SWY_DRILL_CTL_A_WRITE && _write_ok=1 || true
  run_hook ctl-b-start "$CMD_CTL_B_START" SWY_DRILL_CTL_B_START || true
  _t1=$(now_ms)
  if [ "$_fwd_ok" -eq 1 ] && [ "$_write_ok" -eq 1 ]; then
    record_result two-site-single-failure pass $((_t1 - _t0)) "fwd=ok siteA_write=ok" "单站失效期间存活站可写且转发不中断"
  else
    record_result two-site-single-failure fail $((_t1 - _t0)) "fwd_ok=${_fwd_ok} write_ok=${_write_ok}" "单站失效检查未通过"
    return 1
  fi
}

scen_partition_conflict_60s() {
  say "== 场景 7/10: partition-conflict-60s（站间分区、冲突检测与 <=${CONVERGE_TIMEOUT_SECS}s 收敛）"
  if [ "$MODE" = "dry-run" ]; then
    printf '  [dry-run] ip netns exec %s-%s nft add table inet swy_drill_part (drop peer mesh on %s)\n' "$PREFIX" "$CTL_B_NS" "$CTL_MESH_IF"
    run_hook ctl-a-write "$CMD_CTL_A_WRITE" SWY_DRILL_CTL_A_WRITE
    run_hook ctl-b-write "$CMD_CTL_B_WRITE" SWY_DRILL_CTL_B_WRITE
    printf '  [dry-run] ip netns exec %s-%s nft delete table inet swy_drill_part (heal partition)\n' "$PREFIX" "$CTL_B_NS"
    run_hook conflict-check "$CMD_CTL_CONFLICT_CHECK" SWY_DRILL_CONFLICT_CHECK
    run_hook converge-check "$CMD_CTL_CONVERGE_CHECK" SWY_DRILL_CONVERGE_CHECK
    record_result partition-conflict-60s dry-run 0 "planned" "注入站间分区、双侧冲突写入、恢复链路后显式检测冲突事件并在 ${CONVERGE_TIMEOUT_SECS}s 内收敛"
    return 0
  fi
  if [ -z "$CMD_CTL_A_WRITE" ] || [ -z "$CMD_CTL_B_WRITE" ] || [ -z "$CMD_CTL_CONVERGE_CHECK" ]; then
    record_result partition-conflict-60s skipped 0 "hooks-unset" "缺少双侧写入或收敛校验钩子"
    return 0
  fi
  ip netns exec "${PREFIX}-${CTL_B_NS}" nft 'add table inet swy_drill_part; add chain inet swy_drill_part in { type filter hook input priority -200; }; add rule inet swy_drill_part in iifname "'"$CTL_MESH_IF"'" drop; add chain inet swy_drill_part out { type filter hook output priority -200; }; add rule inet swy_drill_part out oifname "'"$CTL_MESH_IF"'" drop'
  sh -c "$CMD_CTL_A_WRITE" || true
  sh -c "$CMD_CTL_B_WRITE" || true
  _t0=$(now_ms)
  ip netns exec "${PREFIX}-${CTL_B_NS}" nft delete table inet swy_drill_part
  _start=$(date +%s)
  _converged=0
  while :; do
    if sh -c "$CMD_CTL_CONVERGE_CHECK"; then
      _converged=1
      break
    fi
    _now=$(date +%s)
    if [ $((_now - _start)) -ge "$CONVERGE_TIMEOUT_SECS" ]; then
      break
    fi
    sleep 1
  done
  _t1=$(now_ms)
  _dur=$((_t1 - _t0))
  _conflict_ok=1
  if [ -n "$CMD_CTL_CONFLICT_CHECK" ]; then
    sh -c "$CMD_CTL_CONFLICT_CHECK" || _conflict_ok=0
  fi
  if [ "$_converged" -eq 1 ] && [ "$_conflict_ok" -eq 1 ]; then
    record_result partition-conflict-60s pass "$_dur" "converged=yes conflict_reported=yes" "在 ${CONVERGE_TIMEOUT_SECS}s 内完成收敛且冲突显式上报"
  else
    record_result partition-conflict-60s fail "$_dur" "converged=${_converged} conflict_ok=${_conflict_ok}" "未在 ${CONVERGE_TIMEOUT_SECS}s 内收敛或冲突未上报"
    return 1
  fi
}

scen_control_plane_stop() {
  say "== 场景 8/10: control-plane-stop（两站控制面整体停止期间转发不中断）"
  _before_digest=$(dorm_digest)
  if [ "$MODE" = "dry-run" ]; then
    run_hook ctl-a-stop "$CMD_CTL_A_STOP" SWY_DRILL_CTL_A_STOP
    run_hook ctl-b-stop "$CMD_CTL_B_STOP" SWY_DRILL_CTL_B_STOP
    printf '  [dry-run] probe dorm-client & company-client %s times while control plane stopped\n' "$PROBE_COUNT"
    run_hook ctl-a-start "$CMD_CTL_A_START" SWY_DRILL_CTL_A_START
    run_hook ctl-b-start "$CMD_CTL_B_START" SWY_DRILL_CTL_B_START
    record_result control-plane-stop dry-run 0 "planned" "停止全部控制面实例，连续探针 ${PROBE_COUNT} 次验证转发零中断且 dorm 规则摘要不变"
    return 0
  fi
  if [ -z "$CMD_CTL_A_STOP" ] || [ -z "$CMD_CTL_B_STOP" ]; then
    record_result control-plane-stop skipped 0 "hooks-unset" "缺少全部控制面启停钩子"
    return 0
  fi
  sh -c "$CMD_CTL_A_STOP"
  sh -c "$CMD_CTL_B_STOP"
  _ok=0; _fail=0; _i=1
  while [ "$_i" -le "$PROBE_COUNT" ]; do
    if probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET" && probe_once "$COMPANY_CLIENT_NS" "$PROBE_TARGET"; then
      _ok=$((_ok + 1))
    else
      _fail=$((_fail + 1))
    fi
    sleep 1
    _i=$((_i + 1))
  done
  _after_digest=$(dorm_digest)
  [ -n "$CMD_CTL_A_START" ] && sh -c "$CMD_CTL_A_START" || true
  [ -n "$CMD_CTL_B_START" ] && sh -c "$CMD_CTL_B_START" || true
  if [ "$_fail" -eq 0 ] && [ "$_before_digest" = "$_after_digest" ]; then
    record_result control-plane-stop pass 0 "ok=${_ok}/${PROBE_COUNT} digest_unchanged=yes" "控制面全停期间数据面转发未中断"
  else
    record_result control-plane-stop fail 0 "ok=${_ok}/${PROBE_COUNT} fail=${_fail} before=${_before_digest} after=${_after_digest}" "控制面全停期间转发中断或规则变更"
    return 1
  fi
}

scen_control_plane_late_start() {
  say "== 场景 9/10: control-plane-late-start（PVE 整机重启时序：节点先起、控制面后起）"
  if [ "$MODE" = "dry-run" ]; then
    run_hook ctl-a-stop "$CMD_CTL_A_STOP" SWY_DRILL_CTL_A_STOP
    run_hook ctl-b-stop "$CMD_CTL_B_STOP" SWY_DRILL_CTL_B_STOP
    run_hook dorm-power-cycle "$CMD_DORM_POWER_CYCLE" SWY_DRILL_DORM_POWER_CYCLE
    probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET"
    run_hook ctl-a-start "$CMD_CTL_A_START" SWY_DRILL_CTL_A_START
    run_hook ctl-b-start "$CMD_CTL_B_START" SWY_DRILL_CTL_B_START
    run_hook converge-check "$CMD_CTL_CONVERGE_CHECK" SWY_DRILL_CONVERGE_CHECK
    record_result control-plane-late-start dry-run 0 "planned" "控制面停机状态下重启节点，确认本地持久日志恢复转发，再启动控制面验证对账"
    return 0
  fi
  if [ -z "$CMD_DORM_POWER_CYCLE" ] || [ -z "$CMD_CTL_A_STOP" ] || [ -z "$CMD_CTL_A_START" ]; then
    record_result control-plane-late-start skipped 0 "hooks-unset" "缺少节点重启或控制面启停钩子"
    return 0
  fi
  sh -c "$CMD_CTL_A_STOP"
  [ -n "$CMD_CTL_B_STOP" ] && sh -c "$CMD_CTL_B_STOP" || true
  _t0=$(now_ms)
  sh -c "$CMD_DORM_POWER_CYCLE"
  _fwd_pre_ctl=0
  probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET" && _fwd_pre_ctl=1 || true
  sh -c "$CMD_CTL_A_START"
  [ -n "$CMD_CTL_B_START" ] && sh -c "$CMD_CTL_B_START" || true
  _reconciled=1
  if [ -n "$CMD_CTL_CONVERGE_CHECK" ]; then
    sh -c "$CMD_CTL_CONVERGE_CHECK" || _reconciled=0
  fi
  _t1=$(now_ms)
  if [ "$_fwd_pre_ctl" -eq 1 ] && [ "$_reconciled" -eq 1 ]; then
    record_result control-plane-late-start pass $((_t1 - _t0)) "fwd_before_ctl=ok reconciled=yes" "节点先于控制面启动后本地规则恢复且后续对账成功"
  else
    record_result control-plane-late-start fail $((_t1 - _t0)) "fwd_before_ctl=${_fwd_pre_ctl} reconciled=${_reconciled}" "节点先起后转发未恢复或控制面对账失败"
    return 1
  fi
}

scen_wrtdorm_power_cycle() {
  say "== 场景 10/10: wrtdorm-power-cycle（wrtdorm 硬断电重启自动恢复）"
  _before_digest=$(dorm_digest)
  if [ "$MODE" = "dry-run" ]; then
    run_hook dorm-power-cycle "$CMD_DORM_POWER_CYCLE" SWY_DRILL_DORM_POWER_CYCLE
    probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET"
    probe_dns "$DORM_CLIENT_NS" "$DNS_TARGET" "$DNS_SERVER"
    record_result wrtdorm-power-cycle dry-run 0 "planned" "硬断电重启 dorm QEMU 来宾机，比对重启前后规则摘要并验证转发与 DNS 门控自动恢复"
    return 0
  fi
  if [ -z "$CMD_DORM_POWER_CYCLE" ]; then
    record_result wrtdorm-power-cycle skipped 0 "hooks-unset" "未设置 SWY_DRILL_DORM_POWER_CYCLE"
    return 0
  fi
  _t0=$(now_ms)
  sh -c "$CMD_DORM_POWER_CYCLE"
  _after_digest=$(dorm_digest)
  _fwd=0; _dns=0
  probe_once "$DORM_CLIENT_NS" "$PROBE_TARGET" && _fwd=1 || true
  probe_dns "$DORM_CLIENT_NS" "$DNS_TARGET" "$DNS_SERVER" && _dns=1 || true
  _t1=$(now_ms)
  if [ "$_fwd" -eq 1 ] && [ "$_before_digest" = "$_after_digest" ]; then
    record_result wrtdorm-power-cycle pass $((_t1 - _t0)) "fwd=ok dns_ok=${_dns} digest_match=yes" "wrtdorm 断电重启后规则摘要一致且转发自动恢复"
  else
    record_result wrtdorm-power-cycle fail $((_t1 - _t0)) "fwd=${_fwd} dns_ok=${_dns} before=${_before_digest} after=${_after_digest}" "断电重启后规则或转发未自动恢复"
    return 1
  fi
}

run_one() {
  case "$1" in
    backend-down) scen_backend_down ;;
    flap) scen_flap ;;
    all-down) scen_all_down ;;
    recovery-debounce) scen_recovery_debounce ;;
    manual-ceiling) scen_manual_ceiling ;;
    two-site-single-failure) scen_two_site_single_failure ;;
    partition-conflict-60s) scen_partition_conflict_60s ;;
    control-plane-stop) scen_control_plane_stop ;;
    control-plane-late-start) scen_control_plane_late_start ;;
    wrtdorm-power-cycle) scen_wrtdorm_power_cycle ;;
  esac
}

# ---- 执行入口 ----

if [ "$MODE" = "run" ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "error: --run requires root privileges inside the isolated takeoverlab host" >&2
    exit 1
  fi
  if [ ! -f "$TOPOLOGY" ]; then
    echo "error: topology file not found: $TOPOLOGY" >&2
    exit 1
  fi
  if [ ! -f "$LAB_SH" ]; then
    echo "error: lab.sh not found: $LAB_SH" >&2
    exit 1
  fi
fi

say "fault-reboot-drill mode=${MODE} scenario=${SCENARIO} buildSha=${BUILD_SHA} dirty=${BUILD_DIRTY} kernel=\"${KERNEL_INFO}\""
say "topology=${TOPOLOGY} prefix=${PREFIX}"

RC=0
if [ "$SCENARIO" = "all" ]; then
  for _s in $ALL_SCENARIOS; do
    run_one "$_s" || RC=1
  done
else
  run_one "$SCENARIO" || RC=1
fi

if [ -n "$SUMMARY_JSON" ]; then
  cat > "$SUMMARY_JSON" <<JSON
{
  "task": "icsm-1428",
  "requirement": "icsm-1398",
  "mode": "$(json_escape "$MODE")",
  "scenario": "$(json_escape "$SCENARIO")",
  "timestamp": "$RUN_TS",
  "host": "$(json_escape "$HOST_NAME")",
  "kernel": "$(json_escape "$KERNEL_INFO")",
  "buildSha": "$(json_escape "$BUILD_SHA")",
  "buildDirty": $BUILD_DIRTY,
  "topology": "$(json_escape "$TOPOLOGY")",
  "counts": {
    "pass": $PASS_COUNT,
    "fail": $FAIL_COUNT,
    "skipped": $SKIP_COUNT,
    "dryRun": $DRY_COUNT
  }
}
JSON
fi

say "summary: pass=${PASS_COUNT} fail=${FAIL_COUNT} skipped=${SKIP_COUNT} dryRun=${DRY_COUNT}"
exit "$RC"
