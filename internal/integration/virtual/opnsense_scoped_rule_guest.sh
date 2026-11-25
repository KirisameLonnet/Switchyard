# Sourced after native HTTPS credentials and configd are ready.
scoped_filter() {
  php /mnt/probe/scoped-filter.php "$@"
}

scoped_model_apply() {
  api apply --json '{}' > "$work/scoped-apply.json"
  jq -e '.status | ascii_downcase | startswith("ok")' "$work/scoped-apply.json" >/dev/null
  pfctl -nf /tmp/rules.debug
}

add_scoped_gateway() {
  request=$(jq -nc --arg name "$1" --arg gateway "$2" --arg interface "${3:-lan}" --arg family "${4:-inet}" '{
    gateway_item:{name:$name,gateway:$gateway,interface:$interface,ipprotocol:$family,monitor_disable:"1"}
  }')
  native_api routing/settings/add_gateway --json "$request" > "$work/scoped-add-gateway.json"
  jq -e '.result == "saved"' "$work/scoped-add-gateway.json" >/dev/null || {
    jq '{result, validations}' "$work/scoped-add-gateway.json" >&2
    return 1
  }
}

add_scoped_rule() {
  request=$(jq -nc --arg description "$1" --arg action "$2" --arg source "$3" --arg gateway "${4:-}" --arg port "${5:-43199}" '{
    rule:{description:$description,action:$action,enabled:"1",quick:"1",interface:"lan",direction:"in",
      ipprotocol:"inet",protocol:"TCP",source_net:$source,destination_net:"203.0.113.70",
      destination_port:$port,gateway:$gateway}
  }')
  add_scoped_rule_request "$request"
}

add_scoped_rule_request() {
  api add_rule --json "$1" > "$work/scoped-add-rule.json"
  jq -er 'select(.result == "saved") | .uuid | select(test("^[0-9a-f-]{36}$"))' "$work/scoped-add-rule.json" || {
    jq '{result, validations}' "$work/scoped-add-rule.json" >&2
    return 1
  }
}

scoped_route_line() {
  pfctl -sr | awk '/192[.]0[.]2[.]42/ && /203[.]0[.]113[.]70/ && /43199/ { print }'
}

expect_scoped_rejection() {
  expected=$1
  shift
  if scoped_filter "$@" > "$work/scoped-rejected.json"; then return 1; fi
  jq -e --arg status "$expected" '.status == $status' "$work/scoped-rejected.json" >/dev/null || {
    cat "$work/scoped-rejected.json" >&2
    return 1
  }
}

if [ -r /mnt/probe/confirm-readback.sh ]; then return 0; fi

add_scoped_gateway SWY_A 192.0.2.14
add_scoped_gateway SWY_B 192.0.2.15
add_scoped_gateway SWY_C 192.0.2.16
# Gateway choices are a configd lookup cached independently from the model.
service configd onerestart
php -r 'require_once("script/load_phalcon.php"); echo (new OPNsense\Core\Backend())->configdRun("interface gateways list -g");' > "$work/scoped-gateways.json"
if ! jq -e 'type == "object" and has("SWY_A") and has("SWY_B") and has("SWY_C")' "$work/scoped-gateways.json" >/dev/null; then
  echo 'configd gateway options:' >&2
  cat "$work/scoped-gateways.json" >&2
  echo 'direct gateway options:' >&2
  php /usr/local/opnsense/scripts/routes/gateways.php -g >&2
  native_api 'routing/settings/search_gateway?rowCount=100' |
    jq -cM '.rows | map({name, interface, ipprotocol, gateway, disabled})' >&2
  exit 1
fi
id=$(add_scoped_rule 'switchyard:guest-lease' pass 192.0.2.42 SWY_A)
denied=$(add_scoped_rule 'Independent deny before change' block 192.0.2.43)
scoped_model_apply
original=$(scoped_route_line)
if ! printf '%s\n' "$original" | grep -Eq '^pass in quick .*route-to.*192[.]0[.]2[.]14'; then
  echo "native scoped rule precondition missing in PF: $original" >&2
  exit 1
fi
before=$(pfctl -sr)
if ! scoped_filter read "$id" guest-lease > "$work/scoped-baseline.json"; then
  cat "$work/scoped-baseline.json" >&2
  exit 1
fi
digest=$(jq -er 'select(.status == "observed" and .rule.gateway == "SWY_A") | .rule.digest | select(test("^[0-9a-f]{64}$"))' "$work/scoped-baseline.json")
expect_scoped_rejection ownership-conflict read "$id" foreign-lease
expect_scoped_rejection ownership-conflict read "$denied" guest-lease
expect_scoped_rejection unknown-rule read 4d2ce0fc-bfff-49f2-9469-6c43c8774fd1 guest-lease
expect_scoped_rejection gateway-conflict set "$id" guest-lease "$digest" SWY_A SWY_B lan 192.0.2.14

scoped_filter set "$id" guest-lease "$digest" SWY_A SWY_B lan 192.0.2.15 > "$work/scoped-b.json" &
writer_b=$!
scoped_filter set "$id" guest-lease "$digest" SWY_A SWY_C lan 192.0.2.16 > "$work/scoped-c.json" &
writer_c=$!
wait "$writer_b" || :
wait "$writer_c" || :
if ! jq -es 'map(.status) | sort == ["rule-conflict","saved"]' "$work/scoped-b.json" "$work/scoped-c.json" >/dev/null; then
  jq -s . "$work/scoped-b.json" "$work/scoped-c.json" >&2
  exit 1
fi
chosen=$(jq -ers '.[] | select(.status == "saved") | .rule.gateway' "$work/scoped-b.json" "$work/scoped-c.json")
case "$chosen" in SWY_B) hop=192.0.2.15 ;; SWY_C) hop=192.0.2.16 ;; *) exit 1 ;; esac
test "$(scoped_route_line)" = "$original"
config_digest=$(sha256 -q /conf/config.xml)
scoped_filter set "$id" guest-lease "$digest" SWY_A "$chosen" lan "$hop" |
  jq -e --arg chosen "$chosen" '.status == "already-current" and .rule.gateway == $chosen' >/dev/null
test "$(sha256 -q /conf/config.xml)" = "$config_digest"
scoped_model_apply
actual=$(scoped_route_line)
printf '%s\n' "$actual" | grep -Fq "$hop"
test "$(pfctl -sr | sed "s/$hop/192.0.2.14/g")" = "$before"
echo 'native scoped rule selected exactly one concurrent gateway write; only the intended route-to changed in PF'

other=$(add_scoped_rule 'Independent deny during change' block 192.0.2.44)
api "set_rule/$id" --json '{"rule":{"destination_port":"43200"}}' | jq -e '.result == "saved"' >/dev/null
expect_scoped_rejection rule-conflict set "$id" guest-lease "$digest" "$chosen" SWY_A lan 192.0.2.14
api "set_rule/$id" --json '{"rule":{"destination_port":"43199"}}' | jq -e '.result == "saved"' >/dev/null
scoped_filter set "$id" guest-lease "$digest" "$chosen" SWY_A lan 192.0.2.14 |
  jq -e '.status == "saved" and .rule.gateway == "SWY_A"' >/dev/null
scoped_model_apply
test "$(scoped_route_line)" = "$original"
for pair in "$denied:192.0.2.43" "$other:192.0.2.44"; do
  api "get_rule/${pair%%:*}" | jq -e '.rule.description | startswith("Independent deny")' >/dev/null
  pfctl -sr | grep '^block ' | grep -Fq "${pair#*:}"
done
echo 'native scoped rule rejected external changes to the owned predicate, then restored only its gateway with both independent denials preserved'
