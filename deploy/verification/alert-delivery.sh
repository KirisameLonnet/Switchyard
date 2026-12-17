#!/bin/sh
# Alert delivery check for icsm-1394 / icsm-1420: every event class the spec lists
# is triggered and the time until the webhook sink receives the push is measured.
#
#   sh deploy/verification/alert-delivery.sh [OUT_DIR]
#
# Runs the repository's own alerts.yaml and alertmanager.yml in Prometheus and
# Alertmanager containers (image digests pinned below, host networking, loopback
# only). The webhook address is written to a temporary file that is mounted where
# the configuration expects its secret; nothing credential-like enters the repo.
# Events are fired through the product's real emitting code (internal/observability)
# by internal/integration/alertlab, a controlled injection, not by breaking real
# components. Requires docker and a Go toolchain.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../.." && pwd -P)
PROM_IMAGE=${PROM_IMAGE:-prom/prometheus:v3.11.3-distroless@sha256:cff72a3f49918f41c4b5c8a6174dd8433036bebf7878120da538b3720ba3fa0d}
AM_IMAGE=${AM_IMAGE:-prom/alertmanager@sha256:27c475db5fb156cab31d5c18a4251ac7ed567746a2483ff264516437a39b15ba}
work=$(mktemp -d "${TMPDIR:-/tmp}/swy-alert-delivery.XXXXXX")
out=${1:-$work/out}
mkdir -p "$out" "$work/secrets" "$work/prom-data" "$work/conf"
user="$(id -u):$(id -g)"
say() { printf '%s\n' "$*" >&2; }

cleanup() {
  docker rm -f swy-alert-prom swy-alert-am >/dev/null 2>&1 || true
  [ -z "${recv:-}" ] || kill "$recv" 2>/dev/null || true
  [ -z "${exp:-}" ] || kill "$exp" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

( cd "$repo" && CGO_ENABLED=0 go build -buildvcs=false -o "$work/alertlab" ./internal/integration/alertlab )
"$work/alertlab" receiver --listen 127.0.0.1:19110 --log "$out/receiver.jsonl" &
recv=$!
"$work/alertlab" exporter --listen 127.0.0.1:19100 --control 127.0.0.1:19101 --log "$out/triggers.jsonl" &
exp=$!

# Placeholders for every file-based credential the configuration names.
printf 'http://127.0.0.1:19110/hook' > "$work/secrets/webhook_url"
printf 'unused' > "$work/secrets/telegram_bot_token"
printf 'unused' > "$work/secrets/smtp_password"
cp "$repo/deploy/alertmanager/alertmanager.yml" "$work/conf/alertmanager.yml"
# 生产规则的 for: 是 1m 到 15m；送达验证只验证链路，在临时副本里统一缩到 15s，不改仓库规则。
sed -E 's/^([[:space:]]*for:)[[:space:]]*[0-9]+[smh]$/\1 15s/' "$repo/deploy/observability/alerts.yaml" > "$work/conf/alerts.yaml"
cat > "$work/conf/prometheus.yml" <<'YML'
global:
  scrape_interval: 5s
  evaluation_interval: 5s
rule_files:
  - /etc/prom/alerts.yaml
alerting:
  alertmanagers:
    - static_configs:
        - targets: ['127.0.0.1:19093']
scrape_configs:
  - job_name: switchyard-lab
    static_configs:
      - targets: ['127.0.0.1:19100']
YML
chmod -R a+rX "$work/conf" "$work/secrets"

docker run -d --name swy-alert-am --network host --user "$user" \
  -v "$work/conf/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro" \
  -v "$work/secrets:/etc/alertmanager/secrets:ro" \
  "$AM_IMAGE" --config.file=/etc/alertmanager/alertmanager.yml --web.listen-address=127.0.0.1:19093 \
  --cluster.listen-address= --storage.path=/tmp >/dev/null
docker run -d --name swy-alert-prom --network host --user "$user" \
  -v "$work/conf/prometheus.yml:/etc/prom/prometheus.yml:ro" -v "$work/conf/alerts.yaml:/etc/prom/alerts.yaml:ro" \
  -v "$work/prom-data:/prometheus" \
  "$PROM_IMAGE" --config.file=/etc/prom/prometheus.yml --storage.tsdb.path=/prometheus --web.listen-address=127.0.0.1:19090 >/dev/null
docker image inspect "$PROM_IMAGE" "$AM_IMAGE" --format '{{index .RepoDigests 0}} {{.Id}}' > "$out/images.txt" 2>&1 || true
docker exec swy-alert-prom /bin/prometheus --version 2>&1 | head -1 > "$out/versions.txt" || true
docker exec swy-alert-am /bin/alertmanager --version 2>&1 | head -1 >> "$out/versions.txt" || true

for i in $(seq 1 30); do
  curl -fs http://127.0.0.1:19090/-/ready >/dev/null 2>&1 && curl -fs http://127.0.0.1:19093/-/ready >/dev/null 2>&1 && break
  sleep 1
done
say "stack ready; letting Prometheus collect healthy samples"
sleep 25

: > "$out/results.tsv"
printf 'category\talertname\tseconds_to_delivery\n' >> "$out/results.tsv"
worst=0
for pair in \
  egress-fault:SwitchyardEgressDown egress-switch:SwitchyardEgressSwitch \
  external-conflict:SwitchyardExternalModificationConflict cert-expiring:SwitchyardCertificateExpiring \
  peer-site-lost:SwitchyardPeerSiteUnreachable replication-interrupted:SwitchyardSiteReplicationInterrupted \
  intent-conflict:SwitchyardIntentReplicationConflict account-conflict:SwitchyardAccountReplicationConflict \
  account-interrupted:SwitchyardAccountReplicationInterrupted backup-failed:SwitchyardBackupFailed
do
  cat=${pair%%:*}; alert=${pair##*:}
  at=$(curl -fs "http://127.0.0.1:19101/trigger/$cat")
  say "triggered $cat at $at, waiting for $alert"
  got=""
  for i in $(seq 1 120); do
    line=$(grep "\"alertname\":\"$alert\"" "$out/receiver.jsonl" 2>/dev/null | grep '"status":"firing"' | head -n1 || true)
    if [ -n "$line" ]; then
      got=$(printf '%s' "$line" | sed -n 's/.*"unixNano":\([0-9]*\).*/\1/p')
      break
    fi
    sleep 1
  done
  if [ -z "$got" ]; then
    printf '%s\t%s\tNOT DELIVERED within 120s\n' "$cat" "$alert" >> "$out/results.tsv"
    worst=999
  else
    ms=$(( (got - at) / 1000000 ))
    printf '%s\t%s\t%s.%03d\n' "$cat" "$alert" $((ms / 1000)) $((ms % 1000)) >> "$out/results.tsv"
    [ $((ms / 1000)) -le "$worst" ] || worst=$((ms / 1000))
  fi
  curl -fs http://127.0.0.1:19101/reset >/dev/null
done
cat "$out/results.tsv"
curl -fs http://127.0.0.1:19090/api/v1/rules > "$out/prometheus-rules.json" || true
say "slowest delivery: ${worst}s (acceptance: every class within 60s)"
[ "$worst" -le 60 ]
