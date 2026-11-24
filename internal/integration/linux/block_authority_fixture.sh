#!/bin/sh
# Sourced only after the parent test has checked the disposable namespace.

etcd_endpoint() {
  case "$1" in recovery) base_port=12381 ;; intent) base_port=12391 ;; *) return 1 ;; esac
  printf 'https://127.0.0.1:%s' "$((base_port + 2 * (${2:-1} - 1)))"
}

etcd_peer() {
  case "$1" in recovery) base_port=12382 ;; intent) base_port=12392 ;; *) return 1 ;; esac
  printf 'http://127.0.0.1:%s' "$((base_port + 2 * ($2 - 1)))"
}

cluster_members() {
  if [ "$mode" = quorum ]; then printf '%s\n' '1 2 3'; else printf '%s\n' '1'; fi
}

etcd_control() {
  cluster=$1
  actor=$2
  shift 2
  "$work/etcdctl" --endpoints "$(etcd_endpoint "$cluster")" --cacert "$work/$cluster-ca.pem" \
    --cert "$work/$cluster-$actor.pem" --key "$work/$cluster-$actor.key" --dial-timeout 300ms --command-timeout 2s "$@"
}

start_block_cluster() {
  which_cluster=$1
  openssl req -new -x509 -days 1 -noenc -newkey ed25519 -subj "/CN=$which_cluster isolated CA" \
    -keyout "$work/$which_cluster-ca.key" -out "$work/$which_cluster-ca.pem" >/dev/null 2>&1
  for identity in server root block-reader; do
    base="$work/$which_cluster-$identity"
    if [ "$identity" = server ]; then
      openssl req -new -noenc -newkey ed25519 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' \
        -addext 'extendedKeyUsage=serverAuth' -keyout "$base.key" -out "$base.csr" >/dev/null 2>&1
    else
      openssl req -new -noenc -newkey ed25519 -subj "/CN=$identity" -addext 'extendedKeyUsage=clientAuth' \
        -keyout "$base.key" -out "$base.csr" >/dev/null 2>&1
    fi
    openssl x509 -req -days 1 -copy_extensions copy -in "$base.csr" -CA "$work/$which_cluster-ca.pem" \
      -CAkey "$work/$which_cluster-ca.key" -CAcreateserial -out "$base.pem" >/dev/null 2>&1
  done
  peer_list=''
  for member in $(cluster_members); do
    peer_list="${peer_list}${peer_list:+,}$which_cluster-$member=$(etcd_peer "$which_cluster" "$member")"
  done
  victims=''
  for member in $(cluster_members); do
    endpoint=$(etcd_endpoint "$which_cluster" "$member")
    raft=$(etcd_peer "$which_cluster" "$member")
    GOMAXPROCS=2 "$work/etcd" --name "$which_cluster-$member" --data-dir "$work/$which_cluster-$member-data" \
      --listen-client-urls "$endpoint" --advertise-client-urls "$endpoint" \
      --listen-peer-urls "$raft" --initial-advertise-peer-urls "$raft" \
      --initial-cluster "$peer_list" --initial-cluster-token "$which_cluster-initial-block" \
      --trusted-ca-file "$work/$which_cluster-ca.pem" --client-cert-auth=true \
      --cert-file "$work/$which_cluster-server.pem" --key-file "$work/$which_cluster-server.key" \
      --log-level=error > "$work/$which_cluster-$member.log" 2>&1 &
    test_etcd_processes="$test_etcd_processes $!"
    if [ "$member" -le 2 ]; then victims="$victims $!"; fi
  done
  case "$which_cluster" in recovery) recovery_victims=$victims ;; intent) intent_victims=$victims ;; esac
  wait_block_cluster "$which_cluster"
}

wait_block_cluster() {
  for attempt in $(seq 1 15); do
    if etcd_control "$1" root endpoint health --cluster >/dev/null 2>&1; then return; fi
  done
  echo "isolated $1 cluster failed health checks" >&2
  tail -n 15 "$work/$1"-*.log >&2
  return 1
}

configure_reader_permissions() {
  scope_cluster=$1
  shift
  etcd_control "$scope_cluster" root user add root --no-password >/dev/null
  etcd_control "$scope_cluster" root user grant-role root root >/dev/null
  etcd_control "$scope_cluster" root role add block-reader >/dev/null
  for key in "$@"; do
    etcd_control "$scope_cluster" root role grant-permission block-reader read "$key" >/dev/null
  done
  etcd_control "$scope_cluster" root user add block-reader --no-password >/dev/null
  etcd_control "$scope_cluster" root user grant-role block-reader block-reader >/dev/null
  etcd_control "$scope_cluster" root auth enable >/dev/null
}

encoded_key() {
  printf %s "$1" | base64 -w0 | tr '/+' '_-' | tr -d '='
}

cluster_config() {
  cfg_cluster=$1
  cfg_actor=$2
  endpoints=''
  for member in $(cluster_members); do
    endpoints="${endpoints}${endpoints:+,}$(etcd_endpoint "$cfg_cluster" "$member")"
  done
  jq -cn --arg endpoints "$endpoints" --arg root '/switchyard-test' \
    --rawfile ca "$work/$cfg_cluster-ca.pem" --arg cert "$work/$cfg_cluster-$cfg_actor.pem" --arg key "$work/$cfg_cluster-$cfg_actor.key" \
    '{endpoints:($endpoints | split(",")), root:$root, caPem:$ca, clientCertFile:$cert, clientKeyFile:$key}'
}

check_node_rejection() {
  expected=$1
  if "$work/switchyard" node-apply --config "$work/activate.json" --plan "$work/plan.json" > "$work/node-rejection" 2>&1 ||
     ! grep -q "$expected" "$work/node-rejection"; then
    echo "node did not fail within expected boundary: $expected" >&2
    cat "$work/node-rejection" >&2
    return 1
  fi
}

exercise_native_quorum_failure() {
  fault_cluster=$1
  if [ "$fault_cluster" = intent ]; then
    other_cluster=recovery
    stopped=$intent_victims
    replay_error='live node block authorization did not match'
  else
    other_cluster=intent
    stopped=$recovery_victims
    replay_error='authority is unavailable or this writer is fenced'
  fi
  # This is a fresh intent key. Its namespace has no native resources and
  # the fixture only exercises publication and replay of the reservation.
  fresh_id="quorum-$fault_cluster"
  jq --arg id "$fresh_id" '.operationId=$id | .namespaceId=$id' "$work/permit.json" > "$work/quorum-permit.json"
  fresh_key="$tenant_key/block-operations/$(encoded_key "$fresh_id")"
  [ "$(etcd_control intent root get "$fresh_key" -w json | jq -r '(.count // 0)')" = 0 ]
  set -- $stopped
  [ "$#" -eq 2 ]
  for pid in "$@"; do kill -STOP "$pid"; done
  if "$work/switchyard" authorize-block --config "$work/block-authority.json" --permit "$work/quorum-permit.json" > "$work/fault-publication" 2>&1; then
    echo "new block authorization succeeded without $fault_cluster quorum" >&2
    return 1
  fi
  check_node_rejection "$replay_error"
  etcd_control "$other_cluster" root get '/isolated-linear-read' >/dev/null
  probe "without-$fault_cluster-quorum" 192.0.2.2 198.51.100.2 1
  probe "without-$fault_cluster-quorum" 192.0.2.3 198.51.100.2 0
  probe "without-$fault_cluster-quorum" 2001:db8:1::2 2001:db8:2::2 1
  probe "without-$fault_cluster-quorum" 2001:db8:1::3 2001:db8:2::2 0
  for pid in "$@"; do kill -CONT "$pid"; done
  wait_block_cluster "$fault_cluster"
  # A timed-out request may acquire an outcome when quorum returns.
  observed_version=$(etcd_control intent root get "$fresh_key" -w json | jq -r '(.kvs[0].version // 0)')
  case "$observed_version" in 0|1) ;; *) echo "unexpected reservation version after $fault_cluster recovery" >&2; return 1 ;; esac
  echo "$fault_cluster recovery observed reservation version $observed_version before retry"
  for attempt in 1 2; do
    "$work/switchyard" authorize-block --config "$work/block-authority.json" --permit "$work/quorum-permit.json"
  done
  [ "$(etcd_control intent root get "$fresh_key" -w json | jq -r '.kvs[0].version')" = 1 ]
  "$work/switchyard" node-apply --config "$work/activate.json" --plan "$work/plan.json" > "$work/quorum-replay.json"
  cmp "$work/reconciled-1" "$work/quorum-replay.json"
  nft -j list chain inet switchyard_test tenant_a > "$work/quorum-chain"
  cmp "$work/committed-chain" "$work/quorum-chain"
  echo "original native rules persisted through $fault_cluster quorum loss; recovery admitted exactly one fresh reservation and replayed the old receipt"
}

exercise_block_activation() {
  ip link set lo up
  export GOMAXPROCS=2
  start_block_cluster recovery
  start_block_cluster intent
  writer_mirror='/switchyard-test/authority/writer-head'
  head_key='/recovery/active'
  epoch=isolated-block-epoch
  epoch_key="$head_key/epochs/$(encoded_key "$epoch")"
  checkpoint_key="$head_key/checkpoints/$(encoded_key "$epoch")"
  tenant_key="/switchyard-test/tenants/$(encoded_key tenant-a)"
  node_key="$tenant_key/nodes/$(encoded_key router)/namespaces/$(encoded_key test-router)/initial-block"
  operation_key="$tenant_key/block-operations/$(encoded_key first-block)"
  configure_reader_permissions recovery "$head_key" "$epoch_key" "$checkpoint_key"
  configure_reader_permissions intent "$writer_mirror" "$node_key" "$operation_key"
  # jq loses precision on large JSON numbers; preserve the exact numeric IDs.
  recovery_id=$(etcd_control recovery root endpoint status -w json | sed -n 's/.*"cluster_id":\([0-9][0-9]*\).*/\1/p')
  intent_id=$(etcd_control intent root endpoint status -w json | sed -n 's/.*"cluster_id":\([0-9][0-9]*\).*/\1/p')
  [ -n "$recovery_id" ] && [ -n "$intent_id" ] && [ "$recovery_id" != "$intent_id" ]
  intent_spki=$(openssl x509 -in "$work/intent-server.pem" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f 1)
  writer_cert=$(openssl x509 -in "$work/intent-root.pem" -outform DER | sha256sum | cut -d ' ' -f 1)
  admin_intent=$(cluster_config intent root)
  admin_recovery=$(cluster_config recovery root)
  node_intent=$(cluster_config intent block-reader)
  node_recovery=$(cluster_config recovery block-reader)
  # Build JSON with exact uint64 cluster identities.
  printf '{"etcd":%s,"recoveryAuthority":{"etcd":%s,"clusterId":%s,"headKey":"%s","authorityId":"isolated-test","epoch":"%s"}}\n' \
    "$admin_intent" "$admin_recovery" "$recovery_id" "$head_key" "$epoch" > "$work/block-authority.json"
  printf '{"etcd":%s,"recoveryAuthority":{"etcd":%s,"clusterId":%s,"headKey":"%s","authorityId":"isolated-test","epoch":"%s"},"initialHead":{"authorityId":"isolated-test","epoch":"%s","generation":1,"state":"active","intentClusterId":%s,"intentServerKeySha256":["%s"],"writerCertificateSha256":["%s"]}}\n' \
    "$admin_intent" "$admin_recovery" "$recovery_id" "$head_key" "$epoch" "$epoch" "$intent_id" "$intent_spki" "$writer_cert" > "$work/block-provision.json"
  "$work/switchyard" provision-authority --config "$work/block-provision.json"
  mkdir -m 0700 "$work/journal"
  mkfifo "$work/hold-readback"
  cat > "$work/test-nft" <<'SH'
#!/bin/sh
set -eu
fixture_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
real_nft=$(cat "$fixture_dir/native-nft-path")
if [ -f "$fixture_dir/inject-crash" ] && [ "$*" = '-j -- list ruleset' ] &&
   "$real_nft" -j list chain inet switchyard_test tenant_a | grep -q '192.0.2.2'; then
  printf '%s\n' "$$" > "$fixture_dir/committed-readback"
  read -r unused < "$fixture_dir/hold-readback"
fi
exec "$real_nft" "$@"
SH
  printf '%s\n' "$nft_path" > "$work/native-nft-path"
  chmod 0700 "$work/test-nft"
  exact_lease=$(jq -c .lease "$work/node.json")
  printf '{"nftPath":"%s","planHash":"%s","lease":%s,"authority":{"etcd":%s,"recoveryAuthority":{"etcd":%s,"clusterId":%s,"headKey":"%s","authorityId":"isolated-test","epoch":"%s"}},"operationId":"first-block","journalDir":"%s"}\n' \
    "$work/test-nft" "$plan_hash" "$exact_lease" "$node_intent" "$node_recovery" "$recovery_id" "$head_key" "$epoch" "$work/journal" > "$work/activate.json"

  check_node_rejection 'live node block authorization did not match'
  [ "$(nft -j list chain inet switchyard_test tenant_a | sha256sum | cut -d ' ' -f 1)" = "$digest" ]
  expiration=$(date -u -d '+150 seconds' '+%Y-%m-%dT%H:%M:%SZ')
  jq -cn --arg hash "$plan_hash" --arg expires "$expiration" --arg epoch "$epoch" \
    '{tenantId:"tenant-a",nodeId:"router",namespaceId:"test-router",leaseId:"test-tenant-a",operationId:"first-block",authorityEpoch:$epoch,planHash:$hash,expiresAt:$expires}' > "$work/permit.json"
  jq '.expiresAt="2000-01-01T00:00:00Z"' "$work/permit.json" > "$work/expired-permit.json"
  if "$work/switchyard" authorize-block --config "$work/block-authority.json" --permit "$work/expired-permit.json" >/dev/null 2>&1; then
    echo 'expired permit was published' >&2
    return 1
  fi
  for attempt in 1 2; do
    "$work/switchyard" authorize-block --config "$work/block-authority.json" --permit "$work/permit.json"
  done
  [ "$(etcd_control intent block-reader get "$node_key" -w json | jq -r .count)" = 1 ]
  [ "$(etcd_control intent block-reader get "$operation_key" -w json | jq -r .count)" = 1 ]
  jq '.operationId="different-operation"' "$work/permit.json" > "$work/changed-permit.json"
  if "$work/switchyard" authorize-block --config "$work/block-authority.json" --permit "$work/changed-permit.json" >/dev/null 2>&1; then
    echo 'a second operation was published for the same initial scope' >&2
    return 1
  fi
  if etcd_control intent block-reader put "$node_key" 'outside-role' > "$work/acl-error" 2>&1 ||
     ! grep -qi 'permission denied' "$work/acl-error" ||
     etcd_control recovery block-reader put "$head_key" 'outside-role' > "$work/acl-error" 2>&1 ||
     ! grep -qi 'permission denied' "$work/acl-error" ||
     etcd_control intent block-reader get "$tenant_key/nodes/unassigned" > "$work/acl-error" 2>&1 ||
     ! grep -qi 'permission denied' "$work/acl-error"; then
    echo 'node credentials grant access outside their assignment' >&2
    return 1
  fi
  (
    flock -x 9
    check_node_rejection 'node block journal is locked'
  ) 9> "$work/journal/.lock"
  touch "$work/inject-crash"
  "$work/switchyard" node-apply --config "$work/activate.json" --plan "$work/plan.json" > "$work/lost-receipt" 2> "$work/killed-agent-error" &
  test_apply=$!
  for attempt in $(seq 1 120); do
    if [ -s "$work/committed-readback" ]; then break; fi
    if ! kill -0 "$test_apply" 2>/dev/null; then break; fi
    sleep .025
  done
  if [ ! -s "$work/committed-readback" ]; then
    echo 'agent did not reach the native post-commit crash point' >&2
    cat "$work/killed-agent-error" >&2
    return 1
  fi
  test_waiter=$(cat "$work/committed-readback")
  kill -KILL "$test_apply"
  wait "$test_apply" 2>/dev/null && return 1
  test_apply=''
  kill -KILL "$test_waiter" 2>/dev/null || :
  test_waiter=''
  rm -- "$work/inject-crash"
  [ ! -s "$work/lost-receipt" ]
  jq -e '.observedDigest == null' "$work/journal/initial-block.json" >/dev/null
  mkdir -m 0700 "$work/pending-journal"
  cp "$work/journal/initial-block.json" "$work/pending-journal/initial-block.json"
  nft -j list chain inet switchyard_test tenant_a > "$work/committed-chain"
  for attempt in 1 2; do
    "$work/switchyard" node-apply --config "$work/activate.json" --plan "$work/plan.json" > "$work/reconciled-$attempt"
  done
  cmp "$work/reconciled-1" "$work/reconciled-2"
  observed_digest=$(sha256sum < "$work/committed-chain" | cut -d ' ' -f 1)
  jq -e --arg hash "$plan_hash" --arg observed "$observed_digest" '.reconciled and .operationId == "first-block" and .planHash == $hash and .observedDigest == $observed' "$work/reconciled-1" >/dev/null
  nft -j list chain inet switchyard_test tenant_a > "$work/reconciled-chain"
  cmp "$work/committed-chain" "$work/reconciled-chain"
  if [ "$mode" = quorum ]; then
    exercise_native_quorum_failure intent
    exercise_native_quorum_failure recovery
  fi

  inspect_block() {
    "$work/switchyard" node-inspect --config "$1" --plan "$work/plan.json"
  }
  reject_inspect() {
    if inspect_block "$1" > "$work/inspection-error" 2>&1 || ! grep -q "$2" "$work/inspection-error"; then
      echo 'unexpected native watermark inspection result' >&2
      cat "$work/inspection-error" >&2
      return 1
    fi
  }
  reject_inspect "$work/activate.json" 'sealed intent checkpoint unavailable'
  "$work/switchyard" maintenance --config "$work/block-authority.json"
  check_node_rejection 'authority is unavailable or this writer is fenced'
  reject_inspect "$work/activate.json" 'sealed intent checkpoint unavailable'
  "$work/switchyard" checkpoint-authority --config "$work/block-authority.json" > "$work/block-checkpoint.json"
  checkpoint_digest=$(jq -er .stateSha256 "$work/block-checkpoint.json")
  jq --arg journal "$work/pending-journal" '.journalDir=$journal' "$work/activate.json" > "$work/pending-inspection.json"
  reject_inspect "$work/pending-inspection.json" 'node block state requires reconciliation'
  jq '.operationId="different-operation"' "$work/activate.json" > "$work/unknown-inspection.json"
  reject_inspect "$work/unknown-inspection.json" 'sealed intent checkpoint unavailable'
  cp "$work/journal/initial-block.json" "$work/journal-before-inspection"
  inspect_block "$work/activate.json" > "$work/block-watermark.json"
  jq -e --arg hash "$plan_hash" --arg observed "$observed_digest" --arg checkpoint "$checkpoint_digest" \
    '.permit.operationId == "first-block" and .permit.planHash == $hash and .checkpointSha256 == $checkpoint and .observedDigest == $observed' \
    "$work/block-watermark.json" >/dev/null
  cmp "$work/journal/initial-block.json" "$work/journal-before-inspection"
  nft add rule inet switchyard_test tenant_a counter
  drift_handle=$(nft -a -j list chain inet switchyard_test tenant_a | jq -er '.nftables[-1].rule.handle')
  reject_inspect "$work/activate.json" 'node block state requires reconciliation'
  nft delete rule inet switchyard_test tenant_a handle "$drift_handle"
  inspect_block "$work/activate.json" > "$work/rechecked-watermark.json"
  cmp "$work/block-watermark.json" "$work/rechecked-watermark.json"
  echo 'maintenance inspection verified the checkpoint, durable local watermark and live kernel; pending state and native drift were rejected'
  echo 'real node-apply enforced scoped mTLS permissions, recovered its native batch after SIGKILL, and stopped after maintenance'
}
