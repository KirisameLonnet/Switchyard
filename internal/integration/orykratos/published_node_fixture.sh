#!/bin/sh
# Sourced by test_isolated.sh after validating the network-none PG container.

start_native_node() {
  native_commands=$*
  command -v jq >/dev/null
  mkdir "$work/native-toolkit"
  # Run the installed nftables and iproute2 versions with their own loader
  # and libraries inside the disposable test container.
  native_tools='nft ip'
  if [ "$native_commands" = routed ] || [ "$native_commands" = binding ]; then native_tools="$native_tools ping"; fi
  if [ "$mode" = serve-mixed-native ]; then native_tools="$native_tools ethtool"; fi
  if [ "$mode" = serve-routed-nat ]; then native_tools="$native_tools iptables-nft"; fi
  for tool in $native_tools; do
    executable=$(command -v "$tool")
    cp -L "$executable" "$work/native-toolkit/$tool.bin"
    LC_ALL=C ldd "$executable" | awk '
      $2 == "=>" && substr($3, 1, 1) == "/" {print $3; next}
      substr($1, 1, 1) == "/" && $1 ~ /ld-linux/ {print $1}' > "$work/native-dependencies"
    while read -r library; do
      cp -L "$library" "$work/native-toolkit/"
    done < "$work/native-dependencies"
    cat > "$work/native-toolkit/$tool" <<'WRAPPER'
#!/bin/sh
case "$0" in
  /tmp/native-toolkit/nft) program=nft ;;
  /tmp/native-toolkit/ip) program=ip ;;
  /tmp/native-toolkit/ping) program=ping ;;
  /tmp/native-toolkit/ethtool) program=ethtool ;;
  /tmp/native-toolkit/iptables-nft)
    export XTABLES_LIBDIR=/tmp/native-toolkit/xtables
    exec /tmp/native-toolkit/ld-linux-x86-64.so.2 --library-path /tmp/native-toolkit --argv0 iptables-nft /tmp/native-toolkit/iptables-nft.bin "$@" ;;
  *) exit 2 ;;
esac
exec /tmp/native-toolkit/ld-linux-x86-64.so.2 --library-path /tmp/native-toolkit "/tmp/native-toolkit/$program.bin" "$@"
WRAPPER
    chmod 0755 "$work/native-toolkit/$tool"
  done
  if [ "$mode" = serve-routed-nat ]; then
    xtables_path=$(pkg-config --variable=xtlibdir xtables 2>/dev/null || :)
    xtables_path=${xtables_path:-/usr/lib/xtables}
    mkdir "$work/native-toolkit/xtables"
    cp -L "$xtables_path/libxt_SNAT.so" "$xtables_path/libxt_standard.so" "$work/native-toolkit/xtables/"
  fi
  if [ "$native_commands" = routed ]; then
    : "${SWITCHYARD_BIRD_ROOT:?set SWITCHYARD_BIRD_ROOT to the verified BIRD toolkit prefix}"
    for tool in bird birdc; do
      executable="$SWITCHYARD_BIRD_ROOT/usr/bin/$tool"
      cp -L "$executable" "$work/native-toolkit/$tool"
      LC_ALL=C LD_LIBRARY_PATH="$SWITCHYARD_BIRD_ROOT/usr/lib" ldd "$executable" | awk '
        $2 == "=>" && substr($3, 1, 1) == "/" {print $3}' > "$work/native-dependencies"
      while read -r library; do
        cp -L "$library" "$work/native-toolkit/"
      done < "$work/native-dependencies"
    done
  fi
  test -x "$work/native-toolkit/ld-linux-x86-64.so.2"

  native_pids=32
  # The mixed test runs a Go follower and an operator CLI concurrently.
  # pids.max counts their OS threads as well as native command processes.
  if [ "$mode" = serve-mixed-native ] || [ "$mode" = serve-role-binding-native ]; then native_pids=96; fi
  node=$(docker create --pull=never --network "container:$pg" --user 0 --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges --pids-limit "$native_pids" --memory 128m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m \
    --entrypoint /usr/bin/tail "$pgimage" -f /dev/null)
  case "$node" in *[!0-9a-f]*|'') node=''; echo 'invalid native node container id' >&2; return 1 ;; esac
  test "$(docker inspect --format '{{.HostConfig.PidsLimit}}' "$node")" = "$native_pids"
  docker inspect "$node" | jq -e --arg network "container:$pg" '
    .[0] as $node | $node.HostConfig as $host |
    $host.NetworkMode == $network and ($node.Mounts | length) == 0 and
    ($host.Binds | length) == 0 and ($host.PortBindings | length) == 0 and
    $host.Privileged == false and ($host.CapDrop == ["ALL"] or $host.CapDrop == ["CAP_ALL"]) and
    ($host.CapAdd == ["NET_ADMIN"] or $host.CapAdd == ["CAP_NET_ADMIN"])' >/dev/null
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - native-toolkit switchyard | docker cp - "$node:/tmp"
  docker start "$node" >/dev/null
}

prepare_published_node() {
  start_native_node
  docker exec -i "$node" /bin/sh -se > "$work/native-input.json" <<'SETUP'
test "$(ls -1 /sys/class/net)" = lo
nft=/tmp/native-toolkit/nft
ip=/tmp/native-toolkit/ip
test "$("$nft" -j list ruleset | grep -c '"metainfo"')" = 1
test -z "$("$nft" list ruleset)"
mkdir -m 0700 /tmp/native-journal
"$ip" link add lan type veth peer name lan-peer
"$ip" link set lan up
"$ip" link set lan-peer up
"$nft" -f - <<'NFT'
add table inet switchyard_test
add chain inet switchyard_test installed_forward { type filter hook forward priority 0; policy accept; }
add chain inet switchyard_test tenant_a { comment "switchyard:fixture-lease"; }
add chain inet switchyard_test unrelated
add rule inet switchyard_test installed_forward jump tenant_a
add rule inet switchyard_test unrelated ip saddr 203.0.113.0/24 drop
NFT
"$nft" -j list chain inet switchyard_test unrelated > /tmp/unrelated-before
digest=$("$nft" -j list chain inet switchyard_test tenant_a | sha256sum | cut -d ' ' -f 1)
version=$("$nft" --version | awk '{print $2}')
printf '{"NFTVersion":"%s","BaseDigest":"%s","Device":%s,"Inode":%s}\n' \
  "$version" "$digest" "$(stat -Lc '%d' /proc/self/ns/net)" "$(stat -Lc '%i' /proc/self/ns/net)"
SETUP
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - native-input.json | docker cp - "$ory:/tmp"
}

wait_published_node_marker() {
  marker=$1
  for attempt in $(seq 1 "${2:-180}"); do
    if docker exec --user 10000 "$ory" test -f "/tmp/$marker"; then return 0; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  printf 'native fixture did not reach %s\n' "$marker" >&2
  return 1
}

exercise_published_node() {
  wait_published_node_marker native-ready
  docker cp "$ory:/tmp/switchyard-node-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - switchyard-node-fixture | docker cp - "$node:/tmp"
  node_config=/tmp/switchyard-node-fixture/node.json
  foreign_config=/tmp/switchyard-node-fixture/foreign.json
  native_nft=/tmp/native-toolkit/nft
  if docker exec "$node" /tmp/switchyard node-apply --config "$foreign_config" > "$work/native-rejection" 2>&1 ||
     ! grep -q 'permission denied' "$work/native-rejection"; then
    echo 'cross-tenant node client did not encounter the exact read boundary' >&2
    cat "$work/native-rejection" >&2
    return 1
  fi
  test -s "$work/native-rejection"
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test tenant_a |
    jq -e '[.nftables[]|.rule|select(.!=null)] | length == 0' >/dev/null

  # Treat the initial CLI output as lost to the caller after the real native
  # apply. The next process must recover from the persistent node journal.
  docker exec "$node" /tmp/switchyard node-apply --config "$node_config" > /dev/null
  docker exec "$node" /tmp/switchyard node-apply --config "$node_config" > "$work/native-receipt.json"
  jq -e --slurpfile config "$work/switchyard-node-fixture/node.json" '
    .operationId == "published-first" and .targetRevision == 2 and .reconciled == true and
    (.workId | test("^work-[a-f0-9]{64}$")) and .planHash == $config[0].planHash and
    (.observedDigest | test("^[a-f0-9]{64}$"))' "$work/native-receipt.json" >/dev/null
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test tenant_a > "$work/native-installed.json"
  jq -e '
    [.nftables[] | .rule | select(. != null) | .expr] as $rules |
    ($rules | length) == 2 and
    all($rules[]; any(.[]; has("drop"))) and
    ([$rules[][] | select(.match.left.payload.field? == "saddr") | .match.right |
      if type == "string" then split("/")[0] else .prefix.addr end] | sort) == ["192.0.2.2", "2001:db8:1::2"]' "$work/native-installed.json" >/dev/null
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test unrelated > "$work/native-unrelated.json"
  docker exec "$node" cat /tmp/unrelated-before | cmp - "$work/native-unrelated.json"
  echo 'official node-apply fetched the publication, changed only the leased kernel chain and reconciled the lost receipt'

  docker exec --user 10000 "$ory" touch /tmp/native-applied
  wait_published_node_marker native-obsolete
  if docker exec "$node" /tmp/switchyard node-apply --config "$node_config" > "$work/native-rejection" 2>&1 ||
     ! grep -q 'initial block publication is stale' "$work/native-rejection"; then
    echo 'obsolete assignment was not refused by the real node' >&2
    cat "$work/native-rejection" >&2
    return 1
  fi
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test tenant_a | cmp - "$work/native-installed.json"
  docker exec --user 10000 "$ory" touch /tmp/native-stale
  if [ "$mode" = serve-recovery-password ]; then
    wait_identity_marker recovery-password-early
    restore_identity_database identity_old
    docker exec --user 10000 "$ory" touch /tmp/recovery-password-early-restored
  fi
  wait_published_node_marker native-sealed
  docker exec "$node" /tmp/switchyard node-inspect --config "$node_config" > "$work/native-watermark.json"
  jq -e --slurpfile receipt "$work/native-receipt.json" '
    .permit.releaseWorkId == $receipt[0].workId and .permit.targetRevision == 2 and
    .observedDigest == $receipt[0].observedDigest and (.checkpointSha256 | test("^[a-f0-9]{64}$"))' "$work/native-watermark.json" >/dev/null
  node_seed=/tmp/switchyard-node-fixture/recovery.seed
  docker exec "$node" /bin/sh -ec 'umask 077; head -c 32 /dev/zero > /tmp/foreign-recovery.seed'
  if docker exec "$node" /tmp/switchyard node-inspect --config "$node_config" --recovery-id native-recovery-1 \
      --sign-key /tmp/foreign-recovery.seed > "$work/native-rejection" 2>&1 ||
     ! grep -q 'node recovery proof is invalid' "$work/native-rejection"; then
    echo 'native agent signed with a foreign recovery key' >&2
    return 1
  fi
  send_native_proof 1
  wait_published_node_marker native-new-round
  if docker exec "$node" /tmp/switchyard node-inspect --config "$node_config" --recovery-id native-recovery-1 \
      --sign-key "$node_seed" > "$work/native-rejection" 2>&1 ||
     ! grep -q 'node recovery proof is invalid' "$work/native-rejection"; then
    echo 'native agent signed a superseded recovery challenge' >&2
    return 1
  fi
  send_native_proof 2
}

send_native_proof() {
  proof_number=$1
  proof_file="native-proof-$proof_number.json"
  docker exec "$node" /tmp/switchyard node-inspect --config "$node_config" --recovery-id "native-recovery-$proof_number" \
    --sign-key "$node_seed" > "$work/$proof_file"
  jq -e --slurpfile watermark "$work/native-watermark.json" '
    .measurement.observedDigest == $watermark[0].observedDigest and
    .measurement.challenge.checkpointSha256 == $watermark[0].checkpointSha256 and
    (.signature | length == 86)' "$work/$proof_file" >/dev/null
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "$proof_file" | docker cp - "$ory:/tmp"
}

exercise_node_takeover() {
  wait_published_node_marker native-takeover-ready
  docker cp "$ory:/tmp/switchyard-node-fixture/takeover" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - takeover | docker cp - "$node:/tmp/switchyard-node-fixture"
  takeover=/tmp/switchyard-node-fixture/takeover/config.json
  takeover_foreign=/tmp/switchyard-node-fixture/takeover/foreign.json
  if docker exec "$node" /tmp/switchyard node-stage-takeover --config "$takeover_foreign" --sign-key "$node_seed" > "$work/native-rejection" 2>&1 ||
     ! grep -q 'node recovery proof is invalid' "$work/native-rejection"; then
    echo 'node takeover accepted a foreign successor' >&2
    return 1
  fi
  docker exec "$node" "$native_nft" add rule inet switchyard_test tenant_a ip saddr 192.0.2.55 drop comment '"takeover-drift"'
  if docker exec "$node" /tmp/switchyard node-stage-takeover --config "$takeover" --sign-key "$node_seed" > "$work/native-rejection" 2>&1 ||
     ! grep -q 'node block state requires reconciliation' "$work/native-rejection"; then
    echo 'node takeover did not reject actual native drift' >&2
    cat "$work/native-rejection" >&2
    return 1
  fi
  drift_handle=$(docker exec "$node" "$native_nft" -j -a list chain inet switchyard_test tenant_a |
    jq -er '.nftables[] | .rule | select(.comment == "takeover-drift") | .handle')
  docker exec "$node" "$native_nft" delete rule inet switchyard_test tenant_a handle "$drift_handle"
  docker exec "$node" /tmp/switchyard node-stage-takeover --config "$takeover" --sign-key "$node_seed" > /dev/null
  docker exec "$node" /tmp/switchyard node-stage-takeover --config "$takeover" --sign-key "$node_seed" > "$work/native-takeover-proof.json"
  docker exec "$node" cat /tmp/native-journal/initial-block.json |
    jq -e --slurpfile proof "$work/native-takeover-proof.json" '
      .takeover == $proof[0] and .takeover.measurement.challenge.nextGeneration == 2 and
      .observedDigest == .takeover.measurement.observedDigest' >/dev/null
  if docker exec "$node" /tmp/switchyard node-apply --config "$node_config" > "$work/native-rejection" 2>&1; then
    echo 'old node command succeeded after persisting the successor fence' >&2
    return 1
  fi
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test tenant_a | cmp - "$work/native-installed.json"
  docker exec "$node" "$native_nft" -j list chain inet switchyard_test unrelated | cmp - "$work/native-unrelated.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - native-takeover-proof.json | docker cp - "$ory:/tmp"
  echo 'official node-stage-takeover fenced the native node, rejected drift and recovered a lost receipt without changing the kernel'
}
