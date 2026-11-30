#!/bin/sh
# Runs from the read-only fixture disk inside the isolated QEMU guest.
set -eu
umask 077
formal=0
if [ -r /mnt/probe/formal-node.sh ]; then
  formal=1
  ifconfig -l | grep -wq vtnet0
  ifconfig vtnet0 inet 10.0.2.15/24 up
  netstat -rn -f inet | awk '$1 == "default" { print "unexpected guest default route"; exit 1 }'
fi
ifconfig -l | tr ' ' '\n' | awk -v formal="$formal" '
  $0 == "vtnet0" && formal { next }
  !/^(lo0|enc0|pflog0|pfsync0)$/ { print "unexpected guest interface: " $0; exit 1 }
  $0 == "lo0" { seen = 1 }
  END { if (!seen) exit 1 }'
work=$(mktemp -d /tmp/switchyard-observe.XXXXXX)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
if [ -r /mnt/probe/staged-activation-power-cut.sh ]; then
  geom -t
  test "$(sysctl -n dev.vtblk.0.writecache_mode)" = 0
  config_storage_before=$(sha256 -q /conf/config.xml)
  pf_storage_before=$(pfctl -P -a '*' -s rules | sha256 -q)
  sysctl dev.vtblk.0.writecache_mode=1
  if /mnt/probe/switchyard node-opnsense-watch > "$work/storage-out" 2> "$work/storage-error"; then
    echo 'native recovery service accepted volatile UFS writeback storage'
    exit 1
  fi
  grep -q 'UFS durable writes require verified VirtIO writethrough storage' "$work/storage-error" || {
    cat "$work/storage-error" >&2; exit 1;
  }
  test "$(sha256 -q /conf/config.xml)" = "$config_storage_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_storage_before"
  sysctl dev.vtblk.0.writecache_mode=0
  test "$(sysctl -n dev.vtblk.0.writecache_mode)" = 0
  echo 'native node-opnsense-watch refused actual UFS writeback storage before mutation; fixture restored verified writethrough'
fi
if [ -x /mnt/probe/agent.test ]; then
  df -T /tmp
  if [ -r /mnt/probe/confirm-readback.sh ]; then
    # The current-observation fixture still needs the node's own journal and
    # successor-revision rules to hold on the real native platform.
    /mnt/probe/agent.test -test.run '^TestAdvancingOPNsenseRevision$' -test.v -test.timeout 18s
  else
    /mnt/probe/agent.test -test.run '^TestNodeJournalSurvivesOwnerCrash$' -test.v -test.timeout 18s
  fi
fi

test -f /conf/config.xml || install -m 0600 /usr/local/etc/config.xml.sample /conf/config.xml
/usr/local/opnsense/service/template_ctl.py OPNsense/WebGui
/usr/local/etc/rc.subr.d/php
ifconfig lo0 inet 127.0.0.1/8 up
lan=$(ifconfig epair create)
test "$lan" = epair0a
ifconfig "$lan" inet 192.0.2.1/24 up
mkdir -p /usr/local/etc/lighttpd_webgui
cat > "$work/prepare.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
$root = $config->object();
$root->interfaces->lan->if = 'epair0a';
$root->system->webgui->interfaces = 'lan';
if (is_readable('/mnt/probe/rollback-scope.sh')) {
    $root->system->backupcount = '20';
}
if (is_readable('/mnt/probe/scoped-rule.sh')) {
    $root->interfaces->lan->ipaddr = '192.0.2.1';
    $root->interfaces->lan->subnet = '24';
}
$config->save();
$auth = new \OPNsense\Auth\API();
$key = $auth->createKey('root');
if (!is_array($key) || !isset($key['key'], $key['secret'])) {
    exit(1);
}
file_put_contents($argv[1], 'user = "' . $key['key'] . ':' . $key['secret'] . '"' . PHP_EOL);
PHP
php "$work/prepare.php" "$work/curl.conf"
if [ -f /mnt/probe/apply-gateway ]; then
  install -d -m 0755 /usr/local/opnsense/scripts/Switchyard
  install -m 0644 /mnt/probe/scoped-filter.php /usr/local/opnsense/scripts/Switchyard/scoped_filter.php
  install -m 0644 /mnt/probe/actions_switchyard.conf /usr/local/opnsense/service/conf/actions.d/actions_switchyard.conf
  install -d -m 0755 /etc/rc.conf.d
  install -m 0644 /mnt/probe/switchyard_gateway.rc.conf /etc/rc.conf.d/switchyard_gateway
  install -m 0555 /mnt/probe/switchyard_gateway /usr/local/etc/rc.d/switchyard_gateway
  install -m 0555 /mnt/probe/switchyard /usr/local/sbin/switchyard
fi
service configd onestart
kldstat -n pf.ko >/dev/null || kldload pf
printf 'set skip on lo0\nblock in on epair0a all\n' > "$work/pf.conf"
pfctl -nf "$work/pf.conf"
pfctl -f "$work/pf.conf"
pfctl -e
if ! configctl filter list non_mvc_rules > "$work/catalog.json" ||
   ! jq -e 'type == "array" and length >= 2' "$work/catalog.json" >/dev/null; then
  /usr/local/opnsense/scripts/filter/list_non_mvc_rules.php > /dev/null
  exit 1
fi

observe() { /mnt/probe/switchyard node-opnsense-inspect --gateway "$1"; }
if [ ! -r /mnt/probe/confirm-readback.sh ] && [ ! -r /mnt/probe/staged-activation-power-cut.sh ]; then
  # The power profile completes native boot, which removes the sample's
  # nonexistent WAN_DHCP6. Its actual named gateways are checked below.
  observe WAN_DHCP6 > "$work/present.json"
  observe SWITCHYARD_ABSENT > "$work/absent.json"
  expected_rules=$(pfctl -a '*' -s rules | sha256 -q)
  jq -e --arg digest "$expected_rules" '
    .systemVersion == "26.1.11_10" and .kernelVersion == "14.3-RELEASE-p16" and .fibCount == 1 and
    .pfEnabled and .pfRulesSha256 == $digest and .frrVersion == "10.6.1" and .frrPluginVersion == "1.53_3" and
    .unboundDnstap == "unavailable" and .dnsmasqFirewallAliasIpset == "available" and
    .automationSearchScope == "mixed-rule-catalog" and .automationWriteScope == "automation-model" and
    .legacyRuleCount == 2 and .nonAutomationRuleCount >= 2 and .gatewayListed and
    (.diagnostics | index("unbound-dnstap-unavailable") != null)
  ' "$work/present.json" >/dev/null || { cat "$work/present.json"; exit 1; }
  jq -e 'has("gatewayListed") and (.gatewayListed | not) and
    (.diagnostics | index("gateway-not-found") != null)' "$work/absent.json" >/dev/null
  if observe '../invalid' > "$work/invalid"; then exit 1; fi
fi

# The native web application binds only to this guest. The throwaway API key
# stays in a private curl config, and the exact generated TLS certificate is
# used to verify the local HTTPS peer.
/usr/local/etc/rc.restart_webgui
api() {
  path=$1
  shift
  native_api "firewall/filter/$path" "$@"
}
native_api() {
  endpoint=$1
  shift
  timeout=8
  if [ -r /mnt/probe/confirm-readback.sh ]; then timeout=14; fi
  curl --silent --show-error --fail --max-time "$timeout" "$@" \
    --config "$work/curl.conf" --cacert /usr/local/etc/lighttpd_webgui/cert.pem \
    --resolve OPNsense.internal:443:127.0.0.1 "https://OPNsense.internal/api/$endpoint" || {
      status=$?
      printf 'native API request failed at %s (curl status %s)\n' "$endpoint" "$status" >&2
      return "$status"
    }
}
api 'search_rule?rowCount=1000' --retry 6 --retry-connrefused --retry-delay 1 > "$work/search.json"
if [ ! -r /mnt/probe/confirm-readback.sh ]; then
  legacy=$(jq -er '[.rows[] | select(.legacy == true and .description == "Default allow LAN to any rule") |
    .uuid | select(type == "string" and length > 0)][0]' "$work/search.json") || {
    jq '{total, legacy: [.rows[]? | select(.legacy == true) | {description, uuid, is_automatic}]}' "$work/search.json"
    exit 1
  }
  case "$legacy" in *[!a-zA-Z0-9_-]*|'') printf 'unexpected legacy rule identifier shape\n' >&2; exit 1;; esac
  api "get_rule/$legacy" > "$work/automation-row.json"
  jq -e 'if type == "array" then length == 0 else (.rule // {}) == {} end' "$work/automation-row.json" >/dev/null || {
    jq 'type' "$work/automation-row.json"
    exit 1
  }
  echo 'native authenticated Automation search returned a legacy rule that is absent from the writable model'
fi

if [ -r /mnt/probe/rollback-scope.sh ]; then
  . /mnt/probe/rollback-scope.sh
fi
if [ -r /mnt/probe/scoped-rule.sh ]; then
  . /mnt/probe/scoped-rule.sh
fi
if [ -r /mnt/probe/scoped-batch.sh ]; then
  . /mnt/probe/scoped-batch.sh
fi
if [ -r /mnt/probe/scoped-packet-path.sh ]; then
  . /mnt/probe/scoped-packet-path.sh
fi

service configd onestop
if [ -r /mnt/probe/confirm-readback.sh ]; then exit 0; fi
observe SWITCHYARD_ABSENT > "$work/unknown.json"
jq -e 'has("gatewayListed") | not' "$work/unknown.json" >/dev/null
jq -e '(.diagnostics | index("gateway-inventory-unknown") != null) and
  (has("legacyRuleCount") | not) and (has("nonAutomationRuleCount") | not)' "$work/unknown.json" >/dev/null
echo 'official observer distinguished a listed gateway, an absent gateway and unavailable native inventory'
cat "$work/present.json"
