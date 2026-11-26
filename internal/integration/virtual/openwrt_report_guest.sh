# Runs in the isolated OpenWrt guest after native local confirmation.
report_openwrt_installation() {
  signing_key=/tmp/swy-openwrt-node/routed-signing.seed
  bad_key=/tmp/swy-bad-signing.seed
  proof=/tmp/swy-openwrt-proof.json
  dd if=/dev/zero of="$bad_key" bs=32 count=1 2>/dev/null
  if apply --sign-key "$bad_key" > /tmp/swy-bad-key.json 2>/tmp/swy-bad-key.err; then
    printf 'OpenWrt signed with an unregistered key\n' >&2
    return 1
  fi
  test ! -s /tmp/swy-bad-key.json
  grep -q 'routed installation receipt' /tmp/swy-bad-key.err
  apply --sign-key "$signing_key" > "$proof"
  apply --sign-key "$signing_key" > /tmp/swy-proof-repeat.json
  cmp "$proof" /tmp/swy-proof-repeat.json
  test "$(jsonfilter -i "$proof" -e '@.installation.definitionsSha256')" = "$(sha256sum "$block_fragment" | cut -d ' ' -f1)"
  printf 'SWY_OPENWRT_SIGNED='
  cat "$proof"
  read -r report
  test "$report" = SWY_OPENWRT_REPORT

  send_openwrt_proof() {
    switchyard node-openwrt-report --config "/tmp/swy-openwrt-node/work-$1.json" --receipt "$2"
  }
  reject_openwrt_proof() {
    if send_openwrt_proof "$1" "$2" > /tmp/swy-proof-denied.json 2> /tmp/swy-proof-denied.err; then
      printf 'OpenWrt report unexpectedly admitted %s\n' "$1" >&2
      return 1
    fi
    test ! -s /tmp/swy-proof-denied.json
    grep -Fq "code = $3" /tmp/swy-proof-denied.err
  }
  sed 's/"signature":"./"signature":"!/' "$proof" > /tmp/swy-forged-proof.json
  reject_openwrt_proof assigned /tmp/swy-forged-proof.json FailedPrecondition
  reject_openwrt_proof unassigned "$proof" PermissionDenied
  reject_openwrt_proof other-scope "$proof" PermissionDenied
  reject_openwrt_proof expired "$proof" Unavailable
  reject_openwrt_proof wrong-server "$proof" Unavailable
  send_openwrt_proof assigned "$proof"
  send_openwrt_proof replica "$proof"
  printf 'SWY_OPENWRT_REPORTED=ok\n'
}
