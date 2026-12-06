#!/bin/sh
set -eu
umask 077
root=/etc/switchyard/fw4.d
mkdir -p "$root"
printf 'chain swy_reverse_lab { }\nchain swy_reverse_lab_cls { }\n' > "$root/swy_reverse_lab_defs.nft"
printf 'jump swy_reverse_lab comment "switchyard:reverse_lab:forward"\n' > "$root/swy_reverse_lab_forward.nft"
printf 'jump swy_reverse_lab_cls comment "switchyard:reverse_lab:prerouting"\n' > "$root/swy_reverse_lab_pre.nft"
include() {
    section="swy_reverse_lab_$1"
    uci set "firewall.$section=include"
    uci set "firewall.$section.type=nftables"
    uci set "firewall.$section.path=$root/$section.nft"
    uci set "firewall.$section.position=$2"
    if [ -n "${3:-}" ]; then uci set "firewall.$section.chain=$3"; fi
}
include defs table-pre
include forward chain-pre forward
include pre chain-pre mangle_prerouting
uci batch <<'UCI'
set network.swy_policy_home_lookup=rule
set network.swy_policy_home_lookup.priority=70
set network.swy_policy_home_lookup.lookup=22000
set network.swy_policy_home_lookup.mark=0x20000/0xff0000
set network.swy_policy_home_terminal=rule
set network.swy_policy_home_terminal.priority=71
set network.swy_policy_home_terminal.mark=0x20000/0xff0000
set network.swy_policy_home_terminal.action=unreachable
set network.swy_policy_home_route=route
set network.swy_policy_home_route.interface=tun2
set network.swy_policy_home_route.gateway=172.19.0.10
set network.swy_policy_home_route.target=0.0.0.0/0
set network.swy_policy_home_route.table=22000
set network.swy_policy_proxy_a_lookup=rule
set network.swy_policy_proxy_a_lookup.priority=72
set network.swy_policy_proxy_a_lookup.lookup=22001
set network.swy_policy_proxy_a_lookup.mark=0x30000/0xff0000
set network.swy_policy_proxy_a_terminal=rule
set network.swy_policy_proxy_a_terminal.priority=73
set network.swy_policy_proxy_a_terminal.mark=0x30000/0xff0000
set network.swy_policy_proxy_a_terminal.action=unreachable
set network.swy_policy_proxy_a_route=route
set network.swy_policy_proxy_a_route.interface=tun0
set network.swy_policy_proxy_a_route.gateway=172.19.0.2
set network.swy_policy_proxy_a_route.target=0.0.0.0/0
set network.swy_policy_proxy_a_route.table=22001
set network.swy_policy_proxy_b_lookup=rule
set network.swy_policy_proxy_b_lookup.priority=74
set network.swy_policy_proxy_b_lookup.lookup=22002
set network.swy_policy_proxy_b_lookup.mark=0x40000/0xff0000
set network.swy_policy_proxy_b_terminal=rule
set network.swy_policy_proxy_b_terminal.priority=75
set network.swy_policy_proxy_b_terminal.mark=0x40000/0xff0000
set network.swy_policy_proxy_b_terminal.action=unreachable
set network.swy_policy_proxy_b_route=route
set network.swy_policy_proxy_b_route.interface=tun1
set network.swy_policy_proxy_b_route.gateway=172.19.0.6
set network.swy_policy_proxy_b_route.target=0.0.0.0/0
set network.swy_policy_proxy_b_route.table=22002
set network.swy_policy_direct_lookup=rule
set network.swy_policy_direct_lookup.priority=76
set network.swy_policy_direct_lookup.lookup=22003
set network.swy_policy_direct_lookup.mark=0x50000/0xff0000
set network.swy_policy_direct_terminal=rule
set network.swy_policy_direct_terminal.priority=77
set network.swy_policy_direct_terminal.mark=0x50000/0xff0000
set network.swy_policy_direct_terminal.action=unreachable
set network.swy_policy_direct_route=route
set network.swy_policy_direct_route.interface=wan
set network.swy_policy_direct_route.gateway=192.0.2.1
set network.swy_policy_direct_route.target=0.0.0.0/0
set network.swy_policy_direct_route.table=22003
commit network
commit firewall
UCI
/etc/init.d/network reload
fw4 check
/etc/init.d/firewall reload
