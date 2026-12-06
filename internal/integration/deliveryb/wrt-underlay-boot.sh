#!/bin/sh /etc/rc.common
START=18
USE_PROCD=1
start_service() {
    procd_open_instance controller
    procd_set_param command /sbin/swy-lab-enrollment-transport
    procd_set_param respawn
    procd_close_instance
    start_peer tun0 52001 10.64.30.11
    start_peer tun1 52002 10.64.30.12
    start_peer tun2 52011 10.64.30.11
}
start_peer() {
    ip link show "$1" >/dev/null 2>&1 || ip tuntap add dev "$1" mode tun
    procd_open_instance "$1"
    procd_set_param command /sbin/swy-lab-transport tun --name "$1" --listen "0.0.0.0:$2" --peer "$3:$2"
    procd_set_param respawn
    procd_close_instance
}
