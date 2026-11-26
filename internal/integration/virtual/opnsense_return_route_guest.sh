# Sourced only inside the disposable guest while its VNET ingress is live.
inspect_return() {
  /mnt/probe/switchyard node-opnsense-inspect --return-destination "$1"
}
reject_return() {
  if inspect_return "$1" > "$work/rejected-return.json"; then return 1; fi
  test ! -s "$work/rejected-return.json"
}
match_return() {
  if inspect_return "$1" | jq -e --arg destination "$1" --arg prefix "$2" --arg gateway "${3:-}" --arg connected "${4:-}" '
    .schemaVersion == "switchyard.opnsense-return-route.v2" and .fib == 0 and .device == "epair0a"
    and .destination == $destination and .prefix == $prefix and .gateway == $gateway and .gatewayPrefix == $connected' >/dev/null; then
    return
  fi
  case "$1" in *:*) family=inet6 ;; *) family=inet ;; esac
  /sbin/route -n get "-$family" "$1" -fib 0
  /usr/bin/netstat --libxo json -rnW -F 0 -f "$family"
  return 1
}

match_return 192.0.2.42 192.0.2.0/24
route -n add 203.0.113.128/25 192.0.2.42
match_return 203.0.113.180 203.0.113.128/25 192.0.2.42 192.0.2.0/24
route -n change 203.0.113.128/25 192.0.2.44
match_return 203.0.113.180 203.0.113.128/25 192.0.2.44 192.0.2.0/24
route -n add -host 203.0.113.180 192.0.2.44
match_return 203.0.113.180 203.0.113.180/32 192.0.2.44 192.0.2.0/24
route -n delete -host 203.0.113.180
route -n change 203.0.113.128/25 192.0.2.42
match_return 203.0.113.180 203.0.113.128/25 192.0.2.42 192.0.2.0/24
route -n add 203.0.113.128/25 192.0.2.44
reject_return 203.0.113.180
route -n delete 203.0.113.128/25 192.0.2.44
match_return 203.0.113.180 203.0.113.128/25 192.0.2.42 192.0.2.0/24
route -n add -host 203.0.113.180 127.0.0.1 -blackhole
reject_return 203.0.113.180
route -n delete -host 203.0.113.180
route -n delete 203.0.113.128/25
reject_return 203.0.113.180

ifconfig epair0a inet6 2001:db8:110::1/64 no_dad alias
jexec swy-ingress ifconfig epair0b inet6 2001:db8:110::42/64 no_dad alias
match_return 2001:db8:110::42 2001:db8:110::/64
route -n add -inet6 2001:db8:111::/64 2001:db8:110::42
match_return 2001:db8:111::a 2001:db8:111::/64 2001:db8:110::42 2001:db8:110::/64
route -n add -inet6 -host 2001:db8:111::a 2001:db8:110::42
match_return 2001:db8:111::a 2001:db8:111::a/128 2001:db8:110::42 2001:db8:110::/64
route -n delete -inet6 -host 2001:db8:111::a
route -n delete -inet6 2001:db8:111::/64
reject_return 2001:db8:111::a
jexec swy-ingress ifconfig epair0b inet6 2001:db8:110::42 -alias
ifconfig epair0a inet6 2001:db8:110::1 -alias
echo 'native FIB-0 return observation bound both families, detected a same-device gateway and more-specific route change, and rejected multipath, missing and blackhole routes'
