#!/bin/sh
set -eu
pfctl -vvsr >/tmp/mixed-pf-counters
awk '
  /^@[0-9]+ / {
    label = ""
    if ($0 ~ /in quick on vtnet0 inet proto tcp from 192\.0\.2\.0\/24 to 203\.0\.113\.66 port = 1808[12] /)
      family = "inet"
    else if ($0 ~ /in quick on vtnet0 inet6 proto tcp from 2001:db8:100::\/64 to 2001:db8:300::66 port = 1808[12] /)
      family = "inet6"
    else next
    if ($2 == "pass" && $0 ~ /port = 18081 /)
      label = family " pass"
    else if ($2 == "block" && $3 == "drop" && $0 ~ /port = 18082 /)
      label = family " block"
  }
  label != "" && /Packets:/ {
    for (field = 1; field < NF; field++)
      if ($field == "Packets:" && $(field + 1) > 0) {
        print "PF " label " packets " $(field + 1)
        seen[label]++
        break
      }
    label = ""
  }
  END { exit !(seen["inet pass"] && seen["inet block"] && seen["inet6 pass"] && seen["inet6 block"]) }
' /tmp/mixed-pf-counters || { cat /tmp/mixed-pf-counters; exit 1; }
