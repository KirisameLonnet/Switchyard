# Invoked only inside the guarded OPNsense fixture after LAN has moved to
# the isolated QEMU management NIC and a native rule has been staged.
native_gui_apply() {
  independent_rule=$1
  test -s /mnt/probe/browser-password
  if pfctl -P -s rules | grep -Fq "$independent_rule"; then
    echo 'the independent rule was already active before the browser clicked Apply' >&2
    return 1
  fi
  /usr/local/opnsense/scripts/shell/password.php root -h 0 < /mnt/probe/browser-password > "$work/browser-auth.log" 2>&1
  configctl webgui restart 0 > "$work/browser-listener.log"
  for attempt in $(seq 1 24); do
    if sockstat -4 -l | grep -E 'lighttpd.*10[.]0[.]2[.]15:443([[:space:]]|$)' >/dev/null; then break; fi
    sleep .2
  done
  sockstat -4 -l | grep -E 'lighttpd.*10[.]0[.]2[.]15:443([[:space:]]|$)' >/dev/null
  pin=$(openssl x509 -in /usr/local/etc/lighttpd_webgui/cert.pem -pubkey -noout |
    openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
  test "${#pin}" -eq 44
  printf 'SWY_PF_GUI_APPLY=%s\n' "$pin"
  IFS= read -r reply
  test "$reply" = SWY_PF_GUI_APPLIED
  pfctl -P -s rules | grep -Fq "$independent_rule"
  pfctl -nf /tmp/rules.debug
}
