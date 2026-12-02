#!/bin/sh
# Disposable fixture, invoked with unshare --user --map-root-user --mount --net.
set -eu
work=$1
lab=$2
test "$(id -u)" = 0
test "$(awk 'NR==1 {print $3}' /proc/self/uid_map)" = 1
test "$(ip -o link show | wc -l)" = 1
test -x "$lab"
cd "$work"
umask 077
mount -t tmpfs tmpfs /run
if [ ! -x /usr/bin/wg ]; then
  wg=$(command -v wg)
  mkdir -m 0700 "$work/wireguard-bin" "$work/wireguard-overlay"
  cp "$wg" "$work/wireguard-bin/wg"
  mount -t overlay overlay -o "lowerdir=/usr/bin,upperdir=$work/wireguard-bin,workdir=$work/wireguard-overlay,userxattr" /usr/bin
fi
ip link set lo up
children=''
trap 'test -z "$children" || kill $children 2>/dev/null || :' EXIT HUP INT TERM

for host in a b c x y exitb exitc; do
  ip netns add "$host"
  ip -n "$host" link set lo up
  ip netns exec "$host" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
for router in a b c; do
  ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
done
link() {
  ip link add left0 type veth peer name right0
  ip link set left0 netns "$1" name "$2"
  ip link set right0 netns "$4" name "$5"
  ip -n "$1" addr add "$3" dev "$2"
  ip -n "$4" addr add "$6" dev "$5"
  ip -n "$1" link set "$2" up
  ip -n "$4" link set "$5" up
}
wireguard() {
  node=$1
  iface=$2
  address=$3
  peerNode=$4
  peerDevice=$5
  port=$6
  endpoint=$7
  allowed=$8
  ip -n "$node" link add "$iface" type wireguard
  ip netns exec "$node" wg set "$iface" listen-port "$port" private-key "$node-$iface.private" \
    peer "$(cat "$peerNode-$peerDevice.public")" persistent-keepalive 12 allowed-ips "$allowed" endpoint "$endpoint:$port"
  ip -n "$node" addr add "$address" dev "$iface"
  ip -n "$node" link set "$iface" up
}
key() {
  wg genkey >"$1.private"
  wg pubkey <"$1.private" >"$1.public"
}
key a-wgab
key b-wgba
key b-wgbc
key c-wgcb
link a ab 198.18.0.1/30 b ba 198.18.0.2/30
link b bc 198.18.1.1/30 c cb 198.18.1.2/30
link a lanx 192.0.2.33/28 x eth0 192.0.2.42/28
link a lany 192.0.2.49/28 y eth0 192.0.2.58/28
link b wan 198.18.10.2/30 exitb eth0 198.18.10.1/30
link c cu 198.18.3.2/30 exitc eth0 198.18.3.1/30
wireguard a wgab 198.18.32.1/30 b wgba 51820 198.18.0.2 203.0.113.80/32,203.0.113.90/32
wireguard b wgba 198.18.32.2/30 a wgab 51820 198.18.0.1 192.0.2.42/32,192.0.2.58/32
wireguard b wgbc 198.18.33.1/30 c wgcb 51821 198.18.1.2 203.0.113.90/32
wireguard c wgcb 198.18.33.2/30 b wgbc 51821 198.18.1.1 192.0.2.42/32,192.0.2.58/32

for node in c exitc; do
  ip netns exec "$node" ip tuntap add dev tun0 mode tun
  ip -n "$node" link set tun0 up
done
ip -n c addr add 198.18.20.2/30 dev tun0
ip -n exitc addr add 198.18.20.1/30 dev tun0
ip netns exec c "$lab" tun --name tun0 --listen 198.18.3.2:51900 --peer 198.18.3.1:51900 >tun-c.log 2>&1 &
children="$children $!"
ip netns exec exitc "$lab" tun --name tun0 --listen 198.18.3.1:51900 --peer 198.18.3.2:51900 >tun-endpoint.log 2>&1 &
children="$children $!"

ip -n x route add default via 192.0.2.33
ip -n y route add default via 192.0.2.49
ip -n a route add 203.0.113.80/32 dev wgab proto static
ip -n a route add 203.0.113.90/32 dev wgab proto static
ip -n b route add 203.0.113.90/32 dev wgbc proto static
ip -n b route add 203.0.113.80/32 via 198.18.10.1 dev wan proto static
ip -n c route add 203.0.113.90/32 via 198.18.20.1 dev tun0 proto static
ip -n b route add default via 198.18.10.1 dev wan proto static
ip -n c route add default via 198.18.20.1 dev tun0 proto static
for client in 192.0.2.42 192.0.2.58; do
  ip -n b route add "$client/32" dev wgba proto static
  ip -n c route add "$client/32" dev wgcb proto static
done
ip -n exitb addr add 203.0.113.80/32 dev lo
ip -n exitc addr add 203.0.113.90/32 dev lo
ip -n exitb route add 192.0.2.0/24 via 198.18.10.2
ip -n exitc route add 192.0.2.0/24 via 198.18.20.2

cat >endpoint <<'SITE'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r line; do test "$line" != "$cr" || break; done
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n%s\n' "$1"
SITE
chmod 0700 endpoint
ip netns exec exitb socat -T 5 TCP4-LISTEN:8080,bind=203.0.113.80,reuseaddr,fork,max-children=8 "EXEC:$work/endpoint B" &
children="$children $!"
ip netns exec exitc socat -T 5 TCP4-LISTEN:8080,bind=203.0.113.90,reuseaddr,fork,max-children=8 "EXEC:$work/endpoint C" &
children="$children $!"
for name in x y; do
  test "$(ip netns exec "$name" curl -fsS --retry 2 --retry-connrefused --max-time 4 http://203.0.113.80:8080/)" = B
  test "$(ip netns exec "$name" curl -fsS --retry 2 --retry-connrefused --max-time 4 http://203.0.113.90:8080/)" = C
done
printf '%s\n' "$$" >"$work/underlay.pid"
touch "$work/underlay-ready"
while [ ! -f "$work/done" ]; do sleep 1; done
