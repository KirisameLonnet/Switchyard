'use strict';
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { createHash, createPublicKey, generateKeyPairSync, randomBytes, verify } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { setTimeout: delay } = require('node:timers/promises');
const assert = require('node:assert/strict');

const lab = process.env.SWITCHYARD_PERSONAL_LAB;
assert(lab && path.isAbsolute(lab) && path.dirname(fs.realpathSync(lab)) === '/var/tmp', 'SWITCHYARD_PERSONAL_LAB must name the current temporary GNS3 directory');
const topology = JSON.parse(fs.readFileSync(path.join(lab, 'topology.json')));
assert.equal(topology.project.name, 'Switchyard 1188 Final ' + path.basename(lab).split('.').at(-1));
const build = JSON.parse(fs.readFileSync(path.join(lab, 'build.json')));
const port = Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT ?? 18117);
assert(Number.isInteger(port) && port >= 1024 && port <= 65535);
const asset = 'http://10.0.2.2:' + port;
const stateDir = '/etc/switchyard-node';
const journalDir = '/var/lib/switchyard-mesh-stages';
const logDir = '/var/log/switchyard-mesh-a';
const binary = stateDir + '/switchyard-agent';
const nodes = { a: ['residential', 'mesh-a'], b: ['relay-a', 'relay-a'], c: ['relay-b', 'mesh-c'] };
const router = k => nodes[k][0];
const ns = 'swy_mh';
const work = path.join(lab, 'mesh-final');
fs.mkdirSync(work, { recursive: true, mode: 0o700 });
const save = (name, doc) => fs.writeFileSync(path.join(work, name), JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
const read = name => JSON.parse(fs.readFileSync(path.join(work, name)));
const endpoints = { b: '203.0.113.171', c: '203.0.113.172' };
const clients = { x: '192.0.2.42', y: '192.0.2.58' };

async function call(node, fields) {
  assert(topology.nodes[node], 'unknown test VM ' + node);
  const socket = net.createConnection(path.join(lab, 'control.sock'));
  socket.write(JSON.stringify({ node, timeout: 45000, ...fields }) + '\n');
  let bytes = '';
  for await (const part of socket) bytes += part;
  const value = JSON.parse(bytes);
  assert(value.ok, node + ': ' + value.error);
  return value.result;
}
async function command(node, command, stage) {
  const result = await call(node, { command });
  save(node + '-' + stage + '.json', result);
  assert.equal(result.code, 0, node + ': ' + stage + ' exited with ' + result.code);
  return result.output;
}
async function upload(node, guestPath, file) {
  const result = await call(node, { action: 'upload', path: guestPath, base64: Buffer.from(file).toString('base64') });
  assert.equal(result.code, 0, node + ': could not upload ' + guestPath);
}

function key() {
  const pair = generateKeyPairSync('x25519');
  return {
    private: pair.privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32).toString('base64'),
    public: pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'),
  };
}
const pairAB = [
  { router: 'a', device: 'mh_ab', address: '198.18.48.1', overlay: '198.18.52.1', allowed: [endpoints.b + '/32', endpoints.c + '/32'], port: 52420 },
  { router: 'b', device: 'mh_ba', address: '198.18.48.2', overlay: '198.18.52.2', allowed: [clients.x + '/32', clients.y + '/32'], port: 52420 },
];
const pairBC = [
  { router: 'b', device: 'mh_bc', address: '198.18.49.1', overlay: '198.18.53.1', allowed: [endpoints.c + '/32'], port: 52421 },
  { router: 'c', device: 'mh_cb', address: '198.18.49.2', overlay: '198.18.53.2', allowed: [clients.x + '/32', clients.y + '/32'], port: 52421 },
];
const pairs = [pairAB, pairBC];
const meshNFT = `table inet owned_mesh {
  chain preroute {
    type filter hook prerouting priority -150; policy accept;
    jump classify
  }
  chain forward {
    type filter hook forward priority -5; policy accept;
    jump protect
  }
  chain classify { comment "switchyard:mesh-prerouting"; }
  chain protect { comment "switchyard:mesh-forwarding"; }
}`;
const pubDigest = key => createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex');

async function prepareNative() {
  const source = '/usr/bin/tc';
  const libraries = execFileSync('ldd', [source], { encoding: 'utf8' }).split('\n').flatMap(line =>
    line.trim().split(/\s+/).filter(value => value.startsWith('/')));
  assert(libraries.some(name => name.endsWith('/ld-linux-x86-64.so.2')), 'resident tc loader missing');
  const bundle = fs.mkdtempSync(work + '/tc-bundle-');
  for (const file of [source, ...libraries]) fs.copyFileSync(file, path.join(bundle, path.basename(file)), fs.constants.COPYFILE_FICLONE);
  const tcDigest = createHash('sha256').update(fs.readFileSync(source)).digest('hex');
  execFileSync('tar', ['-czf', path.join(lab, 'media', 'mesh-tc.tgz'), '-C', bundle, '.']);

  await Promise.all(Object.entries(nodes).map(async ([role, [node]]) => {
    const rootForward = role === 'a' ?
      "nft add rule inet lab_home_guard forward iifname mhctl ip daddr 10.0.2.2 oifname eth0 counter accept" : ':';
    await command(node, `set -eu
mount -o remount,size=288M /
df -h /
test ! -e /run/netns/${ns}
ip netns add ${ns}
ip -n ${ns} link set lo up
ip netns exec ${ns} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link add mhctl type veth peer name mhctln
ip link set mhctln netns ${ns}
ip link set mhctl up
ip addr add 198.18.47.1/30 dev mhctl
ip -n ${ns} link set mhctln up
ip -n ${ns} addr add 198.18.47.2/30 dev mhctln
ip -n ${ns} route replace 10.0.2.2/32 via 198.18.47.1
nft add table ip mh_management
nft 'add chain ip mh_management post { type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip mh_management post iifname mhctl oifname eth0 ip daddr 10.0.2.2 masquerade
${rootForward}
mkdir -p -m 0700 /opt/swy-mesh-tc
wget -q -T 15 -O /tmp/mesh-tc.tgz ${asset}/mesh-tc.tgz
tar -xzf /tmp/mesh-tc.tgz -C /opt/swy-mesh-tc
printf '%s  %s\\n' '${tcDigest}' /opt/swy-mesh-tc/tc | sha256sum -c -
chmod 755 /opt/swy-mesh-tc/tc /opt/swy-mesh-tc/ld-linux-x86-64.so.2
install -d /usr/bin
cat > /tmp/mh-tc-wrapper <<'MESH_TC'
#!/bin/sh
exec /opt/swy-mesh-tc/ld-linux-x86-64.so.2 --library-path /opt/swy-mesh-tc /opt/swy-mesh-tc/tc "$@"
MESH_TC
chmod 755 /tmp/mh-tc-wrapper
mv -f /tmp/mh-tc-wrapper /usr/bin/tc
ip netns exec ${ns} /usr/bin/tc -j qdisc show
wget -q -T 8 -O /tmp/mesh-enrollment-transport ${asset}/enrollment-transport-linux
chmod 700 /tmp/mesh-enrollment-transport
ip netns exec ${ns} /tmp/mesh-enrollment-transport >/tmp/mesh-enrollment-transport.log 2>&1 </dev/null &
ip netns exec ${ns} nft -f - <<'MESH_NFT'
${meshNFT}
MESH_NFT
ip netns exec ${ns} wget -q -T 12 -O /dev/null ${asset}/personallab
printf 'MESH_BASE_READY\\n'
`, 'base');
  }));

  const native = {};
  for (const pair of pairs) {
    const keys = pair.map(key);
    const observations = pair.map((link, idx) => ({
      interface: link.device, localPublicKeySha256: pubDigest(keys[idx].public),
      peerPublicKeySha256: pubDigest(keys[1-idx].public), endpoint: pair[1-idx].address + ':' + link.port,
      mtu: 1380, allowedIps: link.allowed,
    }));
    for (const [idx, link] of pair.entries()) {
      native[link.router + '-' + link.device] = {
        interface: link.device, wireGuard: { local: observations[idx], remote: observations[1-idx], routeProtocol: 'static' },
      };
    }
    // relay-a participates in two links, so do not race two console writes on it.
    await Promise.all(pair.map(async (link, idx) => {
      const remote = pair[1-idx];
      const node = router(link.router);
      const outer = link.device + '_u';
      const priv = '/tmp/' + link.device + '.key';
      await upload(node, priv, keys[idx].private + '\n');
      await command(node, `set -eu
ip link add link eth1 name ${outer} type macvlan mode bridge
ip link set ${outer} netns ${ns}
ip -n ${ns} addr add ${link.address}/30 dev ${outer}
ip -n ${ns} link set ${outer} up
ip -n ${ns} link add ${link.device} type wireguard
ip netns exec ${ns} wg set ${link.device} listen-port ${link.port} private-key ${priv} peer '${keys[1-idx].public}' allowed-ips '${link.allowed.join(',')}' endpoint ${remote.address}:${link.port} persistent-keepalive 5
rm -f ${priv}
ip -n ${ns} addr add ${link.overlay}/30 dev ${link.device}
ip -n ${ns} link set ${link.device} mtu 1380 up
`, link.device);
    }));
  }
  save('uplinks.json', native);

  await Promise.all([
    command(router('a'), `set -eu
for client in x y; do
  if [ "$client" = x ]; then addr=${clients.x}; router=192.0.2.33; else addr=${clients.y}; router=192.0.2.49; fi
  ip netns add "swy_mh_$client"
  ip link add "mh_lan$client" type veth peer name "mh_host$client"
  ip link set "mh_lan$client" netns ${ns}
  ip link set "mh_host$client" netns "swy_mh_$client"
  ip -n ${ns} addr add "$router/28" dev "mh_lan$client"
  ip -n ${ns} link set "mh_lan$client" up
  ip -n "swy_mh_$client" link set lo up
  ip -n "swy_mh_$client" addr add "$addr/28" dev "mh_host$client"
  ip -n "swy_mh_$client" link set "mh_host$client" up
  ip -n "swy_mh_$client" route add default via "$router"
  ip netns exec "swy_mh_$client" ping -q -c 1 -W 2 "$router"
done
ip -n ${ns} route replace ${endpoints.b}/32 dev mh_ab proto static
ip -n ${ns} route replace ${endpoints.c}/32 dev mh_ab proto static
`, 'ingress'),
    command(router('b'), `set -eu
ip link add link eth2 name mh_wan type macvlan mode bridge
ip link set mh_wan netns ${ns}
ip -n ${ns} addr add 198.18.1.171/24 dev mh_wan
ip -n ${ns} link set mh_wan up
ip -n ${ns} route replace default via 198.18.1.1 dev mh_wan proto static
ip -n ${ns} route replace ${endpoints.b}/32 via 198.18.1.1 dev mh_wan proto static
ip -n ${ns} route replace ${endpoints.c}/32 dev mh_bc proto static
for src in ${clients.x} ${clients.y}; do ip -n ${ns} route replace "$src/32" dev mh_ba proto static; done
`, 'exit'),
    command(router('c'), `set -eu
ip link add link eth2 name mh_teth type macvlan mode bridge
ip link set mh_teth netns ${ns}
ip -n ${ns} addr add 198.18.1.172/24 dev mh_teth
ip -n ${ns} link set mh_teth up
ip netns exec ${ns} ip tuntap add dev mh_tun mode tun
ip -n ${ns} addr add 198.18.51.2/30 dev mh_tun
ip -n ${ns} link set mh_tun mtu 1380 up
ip netns exec ${ns} /tmp/personallab tun --name mh_tun --listen 198.18.1.172:52430 --peer 198.18.1.1:52430 >/tmp/mh_tun.log 2>&1 </dev/null &
ip -n ${ns} route replace ${endpoints.c}/32 via 198.18.51.1 dev mh_tun proto static
ip -n ${ns} route replace default via 198.18.51.1 dev mh_tun proto static
for src in ${clients.x} ${clients.y}; do ip -n ${ns} route replace "$src/32" dev mh_cb proto static; done
`, 'exit'),
    command('internet', `set -eu
ip tuntap add dev mh_srv mode tun
ip addr add 198.18.51.1/30 dev mh_srv
ip link set mh_srv mtu 1380 up
/tmp/personallab tun --name mh_srv --listen 198.18.1.1:52430 --peer 198.18.1.172:52430 >/tmp/mh_srv.log 2>&1 </dev/null &
ip addr add ${endpoints.b}/32 dev lo
ip addr add ${endpoints.c}/32 dev lo
ip route replace ${clients.x}/32 via 198.18.1.171 dev eth3 proto static
ip route replace ${clients.y}/32 via 198.18.51.2 dev mh_srv proto static
nft -f - <<'MESH_WITNESS'
table inet mh_witness {
  chain path {
    type filter hook input priority -10; policy accept;
    iifname "eth3" ip daddr ${endpoints.b} ip saddr ${clients.x} tcp dport 8080 counter accept
    iifname "mh_srv" ip daddr ${endpoints.c} ip saddr ${clients.y} tcp dport 8080 counter accept
    ip daddr { ${endpoints.b}, ${endpoints.c} } tcp dport 8080 counter drop
  }
}
MESH_WITNESS

wget -q -O /tmp/mesh-http-witness ${asset}/mesh-http-witness
chmod 700 /tmp/mesh-http-witness
/tmp/mesh-http-witness ${endpoints.b}:8080 B >/tmp/mh_http_b.log 2>&1 </dev/null &
/tmp/mesh-http-witness ${endpoints.c}:8080 C >/tmp/mh_http_c.log 2>&1 </dev/null &
`, 'site'),
  ]);
  await probe('x', endpoints.b, 'B', 'baseline-b', true);
  await probe('y', endpoints.c, 'C', 'baseline-c', true);
  save('underlay-ready.json', { lab, candidateCommit: build.candidateCommit, testTcSha256: tcDigest, clients, endpoints });
}

async function configureAgent() {
  assert(read('underlay-ready.json').lab === lab);
  const browser = JSON.parse(fs.readFileSync(path.join(lab, 'browser-progress.json')));
  const uplinks = read('uplinks.json');
  const cases = {
    a: { uplinks: [uplinks['a-mh_ab']], flows: [
      [clients.x, endpoints.b, 'mh_lanx'], [endpoints.b, clients.x, 'mh_ab'],
      [clients.y, endpoints.c, 'mh_lany'], [endpoints.c, clients.y, 'mh_ab'],
    ] },
    b: { uplinks: [uplinks['b-mh_bc'], { interface: 'mh_wan', connectedPrefix: '198.18.1.0/24' }], flows: [
      [clients.x, endpoints.b, 'mh_ba'], [endpoints.b, clients.x, 'mh_wan'],
      [clients.y, endpoints.c, 'mh_ba'], [endpoints.c, clients.y, 'mh_bc'],
    ] },
    c: { uplinks: [{ interface: 'mh_tun', connectedPrefix: '198.18.51.0/30' }], flows: [
      [clients.y, endpoints.c, 'mh_cb'], [endpoints.c, clients.y, 'mh_tun'],
    ] },
  };
  const verified = {};
  await Promise.all(Object.entries(nodes).map(async ([k, [node, alias]]) => {
    const record = browser.nodes.find(value => value.alias === alias);
    assert(record?.enrollmentId && record?.nodeId && record.platform === 'Linux' && record.state === 'ready', 'missing enrolled Linux ' + alias);
    const versionOutput = await command(node, `printf 'MESH_SCOPE '; ip netns exec ${ns} stat -Lc '%d %i' /proc/self/ns/net; printf 'MESH_NFT '; nft --version; printf 'MESH_BINARY '; sha256sum ${binary}; command -v nft`, 'platform');
    const scope = versionOutput.match(/MESH_SCOPE (\d+) (\d+)/);
    const nft = versionOutput.match(/MESH_NFT nftables (v\S+)/);
    const digest = versionOutput.match(/MESH_BINARY ([a-f0-9]{64})/);
    const nftPath = versionOutput.match(/^([^\r\n]+\x2fnft)\r?$/m)?.[1];
    assert(scope && nft && digest && nftPath, node + ' could not resolve native facts');
    assert.equal(digest[1], build.latestCrossBuildSha256['switchyard-linux-amd64'], node + ' installed package');
    const nodeScope = {
      namespaceDevice: Number(scope[1]), namespaceInode: Number(scope[2]),
      tenantId: 'tenant-a', nodeId: record.nodeId, namespaceId: 'root', table: 'owned_mesh',
    };
    const lease = (chain, hookChain, hookPriority, leaseId) => ({ ...nodeScope, chain, hookChain, hookPriority, leaseId });
    const profile = {
      journalDirectory: journalDir, nftPath, returnTable: 254,
      meshRoutePool: { tableFirst: 50000, priorityFirst: 10000, markMask: 3840, slots: 8 },
      leases: {
        prerouting: lease('classify', 'preroute', -150, 'mesh-prerouting'),
        forwarding: lease('protect', 'forward', -5, 'mesh-forwarding'),
      },
      meshNftVersion: nft[1], meshUplinks: cases[k].uplinks,
      forwardingProbes: cases[k].flows.map(([source, destination, ingress]) => ({ source, destination, ingress })),
    };
    await upload(node, '/tmp/mesh-profile.json', JSON.stringify(profile));
    const unit = 'switchyard_node_' + record.enrollmentId.slice(0, 16);
    assert.match(unit, /^switchyard_node_[a-f0-9]{16}$/);
    const agentLogging = k === 'a' ? `umask 077
install -d -m 0700 ${logDir}
: >${logDir}/stdout.log
: >${logDir}/stderr.log
grep -q '^supervisor=supervise-daemon$' /etc/init.d/${unit}
printf '\\noutput_log=%s\\nerror_log=%s\\n' '${logDir}/stdout.log' '${logDir}/stderr.log' >>/etc/conf.d/${unit}
` : '';
    await command(node, `set -eu
install -d -m 0700 ${journalDir}
install -m 0600 /tmp/mesh-profile.json ${stateDir}/route-executor.json
rm -f /tmp/mesh-profile.json
/sbin/rc-service ${unit} stop
${agentLogging}ip netns exec ${ns} /sbin/rc-service ${unit} start
/sbin/rc-service ${unit} status
`, 'start-signed-inventory');
    verified[k] = { node, alias, nodeId: record.nodeId, binarySha256: digest[1] };
  }));
  save('nodes.json', verified);
  const observed = await captureAStageEvidence('profile-start');
  assert(observed.loggingConfigured, 'A OpenRC stage logging is not armed');
}

// Read only the probe fields and the public half of the local receipt key.
// In particular, do not emit the enrollment state or any staged projection.
async function captureAStageEvidence(label) {
  const marker = 'SWY_STAGE_EVIDENCE_' + randomBytes(12).toString('hex');
  const result = await call(router('a'), { command: `set -eu
test -f ${logDir}/stdout.log
test -f ${logDir}/stderr.log
encode() { base64 | tr -d '\\r\\n'; }
printf '%s:' '${marker}'
{
  printf '{"schema":"switchyard.mesh-stage-diagnostics.v1","loggingConfigured":true,"guestTime":"%s","eventLines":"' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  tail -n 48 ${logDir}/stdout.log | encode
  printf '","errorLines":"'
  tail -n 48 ${logDir}/stderr.log | grep 'route stage unavailable:' | cut -c 1-620 | encode
  printf '","publicKey":"'
  sed -n 's|.*"receiptPrivateKey":"\\([A-Za-z0-9+/=]*\\)".*|\\1|p' ${stateDir}/identity.json | base64 -d | tail -c 32 | encode
  printf '","checkpointLines":"'
  for checkpoint in ${journalDir}/route-activate-*.json ${journalDir}/route-activation-history-*.json; do
    test -f "$checkpoint" || continue
    name=\${checkpoint##*/}
    bytes=$(wc -c < "$checkpoint")
    digest=$(sha256sum "$checkpoint" | cut -d' ' -f1)
    printf 'MESH_CHECKPOINT %s %s %s\\n' "$name" "$bytes" "$digest"
    awk -v name="$name" '
      function field(json,key,  tag,p,value) {
        tag="\\"" key "\\":\\""
        p=index(json,tag)
        if (!p) return ""
        value=substr(json,p+length(tag))
        sub(/\\".*/,"",value)
        return value
      }
      NR==1 {
        readback=index($0,"\\"readback\\":{")>0
        compensated=index($0,"\\"compensated\\":true")>0
        print "MESH_ATTEMPT " name " " field($0,"operationId") " " field($0,"expiresAt") " " readback " " compensated
        key="\\"receipt\\":{\\"receipt\\":{"
        i=index($0,key)
        if (!i) next
        proof=substr($0,i+length("\\"receipt\\":"))
        if (match(proof,/\\"signature\\":\\"[A-Za-z0-9_-]+\\"/) && RSTART+RLENGTH<=32768)
          print "MESH_RECEIPT " name " " substr(proof,1,RSTART+RLENGTH)
        else print "MESH_RECEIPT_UNAVAILABLE " name
      }' "$checkpoint"
  done | encode
  printf '"}'
} | encode
printf ':%s\\n' '${marker}'
` });
  const framed = result.output.match(new RegExp(marker + ':([A-Za-z0-9+/=\\r\\n]+):' + marker));
  const guest = framed ? JSON.parse(Buffer.from(framed[1].replace(/[\r\n]/g, ''), 'base64').toString('utf8')) : {};
  const loggingConfigured = result.code === 0 && guest.schema === 'switchyard.mesh-stage-diagnostics.v1' &&
    guest.loggingConfigured === true;
  const decode = value => Buffer.from(value || '', 'base64').toString('utf8');
  const events = decode(guest.eventLines).split(/\r?\n/).flatMap(line => {
    try {
      const { stage, operationId, state } = JSON.parse(line);
      return stage && state ? [{ stage, operationId, state }] : [];
    } catch { return []; }
  });
  const summary = {
    label, capturedAt: new Date().toISOString(), loggingConfigured, nodeCommandExit: result.code,
    guestTime: guest.guestTime, events, errors: decode(guest.errorLines).split(/\r?\n/).filter(Boolean), checkpoints: {},
  };
  if (!loggingConfigured) summary.captureError = 'Guest did not return the structured OpenRC stage evidence record';
  const rawKey = Buffer.from(guest.publicKey || '', 'base64');
  const transferKey = rawKey.length === 32 && createPublicKey({ type: 'spki', format: 'der',
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawKey]) });
  summary.localPublicKeyAvailable = !!transferKey;
  for (const line of decode(guest.checkpointLines).split(/\r?\n/)) {
    if (line.startsWith('MESH_CHECKPOINT ')) {
      const [, file, bytes, sha256] = line.trim().split(/\s+/);
      summary.checkpoints[file] = { bytes: Number(bytes), sha256 };
    } else if (line.startsWith('MESH_ATTEMPT ')) {
      const [, file, operationId, expiresAt, nativeReadback, compensated] = line.split(' ');
      Object.assign(summary.checkpoints[file], { operationId, expiresAt, nativeReadback: nativeReadback === '1', compensated: compensated === '1' });
    } else if (line.startsWith('MESH_RECEIPT ')) {
      const match = /^MESH_RECEIPT (\S+) (.+)$/.exec(line);
      if (!match) continue;
      const [, filename, text] = match;
      const checkpoint = summary.checkpoints[filename];
      try {
        const { receipt, signature } = JSON.parse(text);
        const permit = receipt.permit;
        const canonical = JSON.stringify(receipt).replace(/[<>&\u2028\u2029]/g, value => '\\u' + value.charCodeAt(0).toString(16).padStart(4, '0'));
        checkpoint.signedReceipt = {
          workId: permit.assignment.release.workId, operationId: permit.operationId, stage: permit.target.stage,
          issuedAt: permit.issuedAt, expiresAt: permit.expiresAt, observedAt: receipt.observedAt,
          journalSha256: receipt.journalSha256, observationSha256: receipt.observationSha256,
          sha256: createHash('sha256').update(text).digest('hex'),
          signatureVerifiedWithLocalKey: !!transferKey && verify(null, Buffer.from(canonical), transferKey, Buffer.from(signature, 'base64url')),
        };
      } catch (error) {
        checkpoint.receiptReadError = error.message;
      }
    } else if (line.startsWith('MESH_RECEIPT_UNAVAILABLE ')) {
      const filename = line.slice('MESH_RECEIPT_UNAVAILABLE '.length);
      summary.checkpoints[filename].receiptReadError = 'Receipt exceeds limit or does not have the signed format';
    }
  }
  fs.appendFileSync(path.join(work, 'a-stage-timeline.ndjson'), JSON.stringify(summary) + '\n', { mode: 0o600 });
  return summary;
}

async function probe(client, destination, expect, stage, retry = false) {
  for (let i = 0; i < (retry ? 15 : 1); i++) {
    const output = await command(router('a'), `body=$(ip netns exec swy_mh_${client} wget -q -T 4 -O - http://${destination}:8080/); status=$?; printf 'MESH_HTTP %s %s\\n' "$status" "$body"; exit 0`, stage);
    const got = output.match(/MESH_HTTP (\d+) ([^\r\n]*)/);
    assert(got, 'missing HTTP result from ' + client);
    if ((expect === 'blocked' && got[1] !== '0' && got[2] === '') || (got[1] === '0' && got[2] === expect)) {
      return { client, destination, expect, exit: Number(got[1]), body: got[2] };
    }
    if (!retry || i === 14) throw Error(`actual ${client} -> ${destination}: expected ${expect}, got ${got[1]} ${got[2]}`);
    await delay(1000);
  }
}
async function probeFault() {
  const receipt = read('work-progress.json').routedInstallation;
  const accepted = Object.values(read('nodes.json')).map(node => node.nodeId);
  assert.equal(receipt?.phase, 'ROUTED_INSTALLATION_PHASE_CONFIRMED');
  assert(receipt.stages.length === 12 && receipt.stages.every(row => row.state === 'confirmed' && accepted.includes(row.nodeId)));
  const observations = [];
  const check = async (client, dest, expected, stage, retry = false) => {
    observations.push({ stage, ...await probe(client, endpoints[dest], expected, stage, retry) });
    save('packets.json', { observations, signedStages: receipt.stages });
  };
  await check('x', 'b', 'B', 'x-local');
  await check('y', 'c', 'C', 'y-tunnel');
  await check('x', 'c', 'blocked', 'x-cross-denied');
  await check('y', 'b', 'blocked', 'y-cross-denied');
  try {
    await command(router('b'), 'ip -n swy_mh link set mh_bc_u down', 'bc-down');
    await check('y', 'c', 'blocked', 'y-fault-closed');
    await check('x', 'b', 'B', 'x-unaffected');
  } finally {
    await command(router('b'), 'ip -n swy_mh link set mh_bc_u up', 'bc-up');
  }
  await check('y', 'c', 'C', 'y-recovered', true);
  await check('x', 'b', 'B', 'x-still-local');
  await command('internet', 'nft list table inet mh_witness', 'witness-counters');
}

async function waitForMeshLogin(page, origin) {
  const loginFlow = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === origin && url.pathname === '/self-service/login/browser' &&
      response.request().method() === 'GET' && response.status() === 200;
  }, { timeout: 30_000 });
  await Promise.all([loginFlow, page.goto(origin + '/login', { waitUntil: 'domcontentloaded' })]);
}

async function captureOfficialMeshScreenshot(page, filename) {
  const directory = process.env.SWY_OFFICIAL_SCREENSHOTS;
  if (!directory) return;
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const destination = path.join(directory, filename);
  await page.screenshot({ path: destination, animations: 'disabled', fullPage: true });
  return destination;
}

module.exports = { captureAStageEvidence, captureOfficialMeshScreenshot, waitForMeshLogin };

if (require.main === module) {
  const mode = process.argv[2];
  const run = { native: prepareNative, profile: configureAgent, packets: probeFault, stageLogs: () => captureAStageEvidence('manual') }[mode];
  assert(run, 'use native, profile, packets or stageLogs');
  run().catch(error => { console.error(error.message); process.exitCode = 1; });
}
