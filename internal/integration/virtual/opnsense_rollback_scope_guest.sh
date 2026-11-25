# Sourced in the isolated fixture after HTTPS credentials and configd are ready.
add_rollback_rule() {
  description=$1
  source=$2
  request=$(jq -nc --arg description "$description" --arg source "$source" '{
    rule: {enabled:"1", action:"block", quick:"1", interface:"lan", direction:"in",
      ipprotocol:"inet", protocol:"TCP", source_net:$source, destination_net:"192.0.2.1",
      destination_port:"43198", description:$description}
  }')
  api add_rule --json "$request" > "$work/add-rule.json"
  if ! jq -er 'select(.result == "saved") | .uuid | select(test("^[0-9a-f-]{36}$"))' "$work/add-rule.json"; then
    jq '{result, validations}' "$work/add-rule.json" >&2
    return 1
  fi
}

apply_rollback_fixture() {
  api "$1" --json '{}' > "$work/apply.json"
  jq -e '.status | ascii_downcase | startswith("ok")' "$work/apply.json" >/dev/null || {
    jq '{status}' "$work/apply.json" >&2
    return 1
  }
}

rollback_rule_missing() {
  api "get_rule/$1" | jq -e 'if type == "array" then length == 0 else (.rule // {}) == {} end' >/dev/null
}

rollback_pf_sources() {
  pfctl -sr | awk '/port = 43198/ {for (i = 1; i < NF; i++) if ($i == "from") print $(i + 1)}' | sort
}

baseline=$(add_rollback_rule 'Baseline fixture rule' 192.0.2.10)
apply_rollback_fixture apply
if [ "$(rollback_pf_sources)" != 192.0.2.10 ]; then
  echo 'native PF did not activate the baseline fixture rule' >&2
  rollback_pf_sources >&2
  exit 1
fi
api savepoint --json '{}' > "$work/savepoint.json"
revision=$(jq -er 'select(.status == "ok") | .revision | select(test("^[0-9]+([.][0-9]+)?$"))' "$work/savepoint.json")
if ! grep -Fq 'Baseline fixture rule' "/conf/backup/config-$revision.xml"; then
  jq -c '{status, retention, revision}' "$work/savepoint.json" >&2
  # Some native backup names can differ from the revision in the savepoint
  # response. Independently pin a real baseline backup before either write.
  baselineBackup=$(for backup in /conf/backup/config-*.xml; do
    if grep -Fq 'Baseline fixture rule' "$backup"; then
      printf '%s\n' "$backup"
    fi
  done | tail -1)
  if [ -z "$baselineBackup" ]; then
    echo 'native backup list did not contain the baseline fixture rule' >&2
    exit 1
  fi
  revision=${baselineBackup##*/config-}
  revision=${revision%.xml}
  case "$revision" in ''|*[!0-9.]*) exit 1 ;; esac
  echo 'native savepoint response did not identify an exact baseline backup; using an independently verified baseline backup in the fixture'
fi

managed=$(add_rollback_rule 'Managed batch fixture rule' 192.0.2.11)
apply_rollback_fixture "apply/$revision"
if [ ! -f "/tmp/filter_$revision.lock" ]; then
  echo 'native rollback watchdog did not arm its deadline file' >&2
  exit 1
fi
other=$(add_rollback_rule 'Concurrent independent fixture rule' 192.0.2.12)
apply_rollback_fixture apply
for pair in "$baseline:Baseline" "$managed:Managed" "$other:Concurrent"; do
  api "get_rule/${pair%%:*}" |
    jq -e --arg prefix "${pair#*:}" '.rule.description | startswith($prefix)' >/dev/null
done
test "$(rollback_pf_sources)" = "$(printf '%s\n' 192.0.2.10 192.0.2.11 192.0.2.12)"

# Do not acknowledge the native watchdog. Wait for its actual deadline, then
# observe the model and kernel independently before trying an explicit revert.
deadline=$(($(date +%s) + 75))
while [ -e "/tmp/filter_$revision.lock" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo 'native rollback watchdog still held its deadline file after 75 seconds' >&2
    exit 1
  fi
  sleep 1
done
deadline=$(($(date +%s) + 8))
until rollback_rule_missing "$managed" && test "$(rollback_pf_sources)" = 192.0.2.10; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo 'native unacknowledged rollback did not restore the baseline model and PF together'
    for identifier in "$baseline" "$managed" "$other"; do
      api "get_rule/$identifier" | jq -cr 'if type == "object" then .rule.description // "missing" else "missing" end'
    done
    rollback_pf_sources
    api "revert/$revision" --json '{}' | jq -e '.status == "ok"' >/dev/null
    echo 'native explicit revert returned success after unacknowledged rollback'
    break
  fi
  sleep 1
done
rollback_rule_missing "$managed"
rollback_rule_missing "$other"
test "$(rollback_pf_sources)" = 192.0.2.10
api "get_rule/$baseline" | jq -e '.rule.description == "Baseline fixture rule"' >/dev/null
echo 'native rollback removed both the managed and independently added Automation rules from the model and PF; the pre-savepoint rule survived'
