#!/bin/sh
# Sourced inside test_bird_route_isolated.sh after native namespace checks.

exercise_bird_egress() {
  verify_egress() {
    printf 'Linux PrepareEgress: %s\n' "$1"
    SWITCHYARD_EGRESS_PARENT_NS="$parent_ns" SWITCHYARD_EGRESS_CASE="$1" "$work/egress-test" \
      -test.run '^TestInspectEgressProgramIsolated$' -test.v
  }
  for family in -4 -6; do
    ip "$family" rule add priority 120 fwmark 0x13/0xff table 102
    ip "$family" rule add priority 130 fwmark 0x13/0xff type unreachable
  done
  verify_egress ready
  verify_egress v1-digest
  verify_egress different-program
  verify_egress no-egress
  verify_egress wrong-namespace

  ip -4 route add 192.0.2.2/32 via 192.0.2.55 dev lan
  verify_egress broken-return
  ip -4 route del 192.0.2.2/32
  ip -6 rule add priority 300 from 2001:db8:80::1 lookup 254
  verify_egress late-reply-rule
  ip -6 rule del priority 300

  ip -4 rule add priority 105 fwmark 0x12/0xff table main
  verify_egress competing-rule
  ip -4 rule del priority 105
  ip -4 rule del priority 110
  verify_egress missing-terminal
  ip -4 rule add priority 110 fwmark 0x12/0xff type unreachable

  verify_egress wrong-gateway
  ip -4 route add blackhole 203.0.113.81/32 table 101
  verify_egress interior-v4
  ip -4 route del blackhole 203.0.113.81/32 table 101
  ip -6 route add prohibit 2001:db8:80::48/128 table 101
  verify_egress interior-v6
  ip -6 route del prohibit 2001:db8:80::48/128 table 101

  ip -4 route add default table 101 metric 9000 nexthop via 198.51.100.2 dev chosen nexthop via 198.51.100.6 dev fallback
  verify_egress ambiguous-exact
  ip -4 route del default table 101 metric 9000
  ip -6 route add blackhole 2001:db8:81::/64 table 102
  verify_egress live-alternate
  ip -6 route del blackhole 2001:db8:81::/64 table 102

  birdc disable target4 >/dev/null
  birdc disable target6 >/dev/null
  wait_for_exports 0
  verify_egress missing-egress
  birdc enable target4 >/dev/null
  birdc enable target6 >/dev/null
  wait_for_exports 1
  verify_egress ready
}
