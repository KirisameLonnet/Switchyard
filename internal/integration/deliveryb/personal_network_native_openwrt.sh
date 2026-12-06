#!/bin/sh
# Simulated operator baseline, provisioned before Switchyard observation.
# Addresses and identities are laboratory values, never production settings.
set -eu
# This lab deliberately tests firewall-enforced per-client policy. Preserve
# evidence that stock flow offload is refused, then explicitly configure the
# simulated operator's baseline; Switchyard must never toggle it implicitly.
uci set firewall.@defaults[0].flow_offloading=0
uci set firewall.@defaults[0].flow_offloading_hw=0
uci commit firewall
/etc/init.d/firewall reload
cat > /etc/bird.conf <<'BIRD'
router id 10.64.10.1;
protocol device { scan time 1; }
protocol kernel native_kernel {
  persist; scan time 1;
  ipv4 { import none; export all; };
}
protocol static native_underlay {
  ipv4;
  route 198.51.100.0/24 via 192.0.2.1;
}
protocol static native_domestic {
  ipv4;
  route 203.0.113.10/32 via 192.0.2.1;
}
protocol static native_proxy {
  ipv4;
  route 0.0.0.0/0 via "tun0";
}
protocol static native_residential {
  ipv4;
  route 203.0.113.90/32 via "tun2";
}
BIRD
bird -p -c /etc/bird.conf
uci set network.wan.defaultroute=0
uci set network.native_client=rule
uci set network.native_client.src=10.64.10.15/32
uci set network.native_client.lookup=204
uci set network.native_client.priority=96
uci set network.native_exit=route
uci set network.native_exit.interface=tun1
uci set network.native_exit.target=0.0.0.0/0
uci set network.native_exit.table=204
uci commit network
/etc/init.d/network reload
/etc/init.d/bird restart
# Management is a connected asset-transfer network, never a client exit.
ip route del default via 10.0.2.2 dev eth0 2>/dev/null || true
