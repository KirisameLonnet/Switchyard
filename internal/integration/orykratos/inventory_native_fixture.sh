#!/bin/sh
# Actual Linux netlink/sysfs collection in the disposable network-none lab.
prepare_inventory_native() {
  start_native_node
  docker exec -i "$node" /bin/sh -se > "$work/inventory-native-input.json" <<'SETUP'
test "$(ls -1 /sys/class/net)" = lo
/tmp/native-toolkit/ip link add inventory0 type dummy
/tmp/native-toolkit/ip link set inventory0 alias 'Original native description'
/tmp/native-toolkit/ip addr add 192.0.2.1/24 dev inventory0
/tmp/native-toolkit/ip -6 addr add 2001:db8::1/64 dev inventory0
/tmp/native-toolkit/ip link set inventory0 up
mkdir -m 0700 /tmp/inventory-journal
printf '{"namespaceDevice":%s,"namespaceInode":%s}\n' "$(stat -Lc '%d' /proc/self/ns/net)" "$(stat -Lc '%i' /proc/self/ns/net)"
SETUP
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - inventory-native-input.json | docker cp - "$ory:/tmp"
}

exercise_inventory_native() {
  wait_published_node_marker inventory-native-ready
  docker cp "$ory:/tmp/inventory-node-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - inventory-node-fixture | docker cp - "$node:/tmp"
  for phase in initial renamed deleted recreated other-point; do
    case "$phase" in
      renamed) docker exec "$node" /tmp/native-toolkit/ip link set inventory0 name renamed0 ;;
      deleted) docker exec "$node" /tmp/native-toolkit/ip link del renamed0 ;;
      recreated)
        docker exec "$node" /tmp/native-toolkit/ip link add inventory0 type dummy
        docker exec "$node" /tmp/native-toolkit/ip link set inventory0 alias 'Rebuilt native description' ;;
    esac
    point=a
    if [ "$phase" = other-point ]; then point=b; fi
    docker exec -e GOMAXPROCS=2 "$node" /tmp/switchyard node-linux-inventory \
      --config "/tmp/inventory-node-fixture/$point.json" --sign-key /tmp/inventory-node-fixture/inventory.seed > "$work/inventory-$phase.json"
    : > "$work/inventory-$phase.ready"
    tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "inventory-$phase.json" "inventory-$phase.ready" | docker cp - "$ory:/tmp"
    wait_published_node_marker "inventory-checked-$phase"
  done
}
