#!/bin/sh
# Exercises the etcd start path of etc/init.d/switchyard with stubbed procd.
# Run with any POSIX sh, including busybox ash.
set -eu

script="$(dirname "$0")/etc/init.d/switchyard"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

config_load() { :; }
config_get_bool() { eval "$1=1"; }
config_get() {
	case "$3" in
		binary) eval "$1=/bin/sh" ;;
		config_file) eval "$1=\$work/etcd.yaml" ;;
		*) eval "$1=\${4:-}" ;;
	esac
}
logger() { shift 2; printf '%s\n' "$*" >>"$work/log"; }
procd_open_instance() { :; }
procd_set_param() { [ "$1" != command ] || { shift; printf '%s\n' "$*" >>"$work/command"; }; }
procd_close_instance() { :; }

# The only line that needs the router's filesystem is the library include.
sed '/^\. \/lib\/functions\.sh$/d' "$script" >"$work/init"
# shellcheck disable=SC1091
. "$work/init"
ETCD_WORKDIR="$work/root"

failures=0
# run NAME YAML started|refused LOG_PATTERN ("" means no log line)
run() {
	: >"$work/log"
	: >"$work/command"
	printf '%b' "$2" >"$work/etcd.yaml"
	start_etcd intent
	got=refused
	[ ! -s "$work/command" ] || got=started
	ok=1
	[ "$got" = "$3" ] || ok=0
	if [ -n "$4" ]; then
		grep -q -- "$4" "$work/log" || ok=0
	else
		[ ! -s "$work/log" ] || ok=0
	fi
	if [ "$got" = started ] && [ "$(cat "$work/command")" != "/bin/sh --config-file $work/etcd.yaml" ]; then
		ok=0
	fi
	if [ "$ok" = 1 ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: $got"
		cat "$work/command" "$work/log"
		failures=1
	fi
}
reset() {
	rm -rf "$work/root" "$work/data"
	mkdir -p "$work/root"
}

reset
run "no data-dir warns and starts" 'name: m1\n' started "no data-dir.*$work/root/m1\\.etcd"
run "unnamed member uses default.etcd" 'data-dir: ~\n' started "$work/root/default\\.etcd"
[ -z "$(ls -A "$work/root")" ] || { echo "FAIL script touched the data location"; failures=1; }
run "fresh data-dir starts quietly" "name: m1\\ndata-dir: $work/data\\n" started ""

mkdir -p "$work/root/m1.etcd/member" "$work/data"
run "old data blocks an empty data-dir" "name: m1\\ndata-dir: $work/data\\n" refused "not started.*$work/root/m1\\.etcd"
run "quoted values and comments" "name: 'm1' # member\\ndata-dir: \"$work/absent\" # new\\r\\n" refused "data-dir $work/absent "
run "missing data-dir still starts beside old data" 'name: m1\n' started "no data-dir"
run "data-dir naming the old location" "name: m1\\ndata-dir: $work/root/m1.etcd\\n" started ""
run "relative data-dir resolves under the working directory" 'name: m1\ndata-dir: m1.etcd\n' started ""
mkdir -p "$work/data/member"
run "migrated data starts" "name: m1\\ndata-dir: $work/data\\n" started ""
[ -d "$work/root/m1.etcd/member" ] && [ -d "$work/data/member" ] || { echo "FAIL data was moved"; failures=1; }

exit "$failures"
