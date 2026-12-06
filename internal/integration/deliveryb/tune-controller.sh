#!/bin/sh
set -eu
lab=${SWITCHYARD_PERSONAL_LAB:?}
case "$lab" in /*) ;; *) exit 1;; esac
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
controller_cpus=${SWITCHYARD_CONTROLLER_CPUS:-10,11}
controller=$(cat "$lab/controller-state/container")
case "$controller" in *[!a-f0-9]*|'') exit 1;; esac
if docker update --cpuset-cpus="$controller_cpus" --cpu-shares=8192 "$controller"; then
    pinned_by_cgroup=1
else
    pinned_by_cgroup=0
fi
docker top "$controller" -eo pid,comm | awk '$2=="etcd" || $2=="switchyard" {print $1,$2}' > "$lab/controller-scheduler-targets.tsv"
test "$(awk '$2=="etcd" {n++} END {print n+0}' "$lab/controller-scheduler-targets.tsv")" = 2
test "$(awk '$2=="switchyard" {n++} END {print n+0}' "$lab/controller-scheduler-targets.tsv")" = 2
while read -r pid name; do
    test "$(cat "/proc/$pid/comm")" = "$name"
    for task in /proc/"$pid"/task/[0-9]*; do
        tid=${task##*/}
        if test -e "$task/stat"; then
            if ! sudo -n renice -n -5 -p "$tid"; then
                test ! -e "$task/stat"
            fi
            if test -e "$task/stat" && ! sudo -n ionice -c2 -n0 -p "$tid"; then
                test ! -e "$task/stat"
            fi
        fi
    done
    if [ "$pinned_by_cgroup" = 0 ]; then sudo -n taskset -apc "$controller_cpus" "$pid"; fi
    taskset -pc "$pid"
    ps -p "$pid" -o pid=,ni=,comm=
    sudo -n ionice -p "$pid"
    test "$(ps -p "$pid" -o ni= | tr -d ' ')" = -5
done < "$lab/controller-scheduler-targets.tsv"
docker inspect --format 'cpuset={{.HostConfig.CpusetCpus}} shares={{.HostConfig.CpuShares}}' "$controller"
