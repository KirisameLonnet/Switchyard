#!/bin/sh
# Run separately against disposable Kubernetes and k3s environments.
set -eu
if [ "$#" -ne 7 ]; then
  echo "usage: $0 CONTEXT NAMESPACE RELEASE VALUES BASE_IMAGE NEXT_IMAGE INTENT_STATEFULSET" >&2
  exit 2
fi
: "${SWITCHYARD_TRAFFIC_CHECK:?set an executable that checks the isolated dual-stack forwarding, live connection and node process identity}"
: "${SWITCHYARD_MAJORITY_CHECK:?set an executable for a scoped read and write on the isolated API}"
test -x "$SWITCHYARD_TRAFFIC_CHECK"
test -x "$SWITCHYARD_MAJORITY_CHECK"
context=$1
namespace=$2
release=$3
values=$4
base_image=$5
next_image=$6
etcd=$7
test "$base_image" != "$next_image"
chart=$(CDPATH= cd -- "$(dirname -- "$0")/../chart/switchyard" && pwd)
kube() { kubectl --context "$context" -n "$namespace" "$@"; }
helm_release() {
  helm --kube-context "$context" --namespace "$namespace" upgrade --install "$release" "$chart" \
    --values "$values" --set-string image.reference="$1" --wait --timeout 5m
}
disposable=$(kube get namespace "$namespace" -o jsonpath='{.metadata.labels.switchyard\.dev/verification}')
test "$disposable" = disposable
disposable=$(kube get statefulset "$etcd" -o jsonpath='{.metadata.labels.switchyard\.dev/verification}')
test "$disposable" = disposable
test "$(kube get statefulset "$etcd" -o jsonpath='{.spec.replicas}')" = 3
test "$(kube get statefulset "$etcd" -o jsonpath='{.status.readyReplicas}')" = 3
helm_release "$base_image"
"$SWITCHYARD_TRAFFIC_CHECK"
"$SWITCHYARD_MAJORITY_CHECK"
upgraded=0
restore=0
monitor=
work=$(mktemp -d)
cleanup() {
  if [ -n "$monitor" ]; then kill "$monitor" 2>/dev/null || :; fi
  if [ "$restore" = 1 ]; then kube scale statefulset "$etcd" --replicas=3 >&2; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

(
  while "$SWITCHYARD_TRAFFIC_CHECK"; do sleep 2; done
  touch "$work/traffic-failed"
) &
monitor=$!
helm_release "$next_image"
for workload in $(kube get deployments -l "app.kubernetes.io/instance=$release,app.kubernetes.io/name=switchyard" -o name); do
  kube rollout status "$workload" --timeout=5m
  upgraded=$((upgraded + 1))
done
test "$upgraded" -gt 0
test ! -f "$work/traffic-failed"

restore=1
kube scale statefulset "$etcd" --replicas=2
kube wait --for=delete "pod/$etcd-2" --timeout=90s
kube rollout status "statefulset/$etcd" --timeout=90s
"$SWITCHYARD_MAJORITY_CHECK"
"$SWITCHYARD_TRAFFIC_CHECK"
test ! -f "$work/traffic-failed"
kube scale statefulset "$etcd" --replicas=3
kube rollout status "statefulset/$etcd" --timeout=3m
test "$(kube get statefulset "$etcd" -o jsonpath='{.status.readyReplicas}')" = 3
restore=0
"$SWITCHYARD_MAJORITY_CHECK"
"$SWITCHYARD_TRAFFIC_CHECK"
test ! -f "$work/traffic-failed"
