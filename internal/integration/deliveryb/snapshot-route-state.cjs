'use strict';
const { mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const net = require('node:net');
const path = require('node:path');

const linux = `date -u +%Y-%m-%dT%H:%M:%SZ
printf '\\n=== IPV4 POLICY RULES ===\\n'; ip -4 -details rule show
printf '\\n=== IPV6 POLICY RULES ===\\n'; ip -6 -details rule show
printf '\\n=== IPV4 MAIN ===\\n'; ip -4 route show table main
printf '\\n=== IPV6 MAIN ===\\n'; ip -6 route show table main
printf '\\n=== IPV4 TABLE 22000 ===\\n'; ip -4 route show table 22000
printf '\\n=== IPV6 TABLE 22006 ===\\n'; ip -6 route show table 22006
printf '\\n=== IPV4 ALL TABLES ===\\n'; ip -4 route show table all
printf '\\n=== IPV6 ALL TABLES ===\\n'; ip -6 route show table all
printf '\\n=== INTERFACES ===\\n'; ip -details link show
printf '\\n=== BIRD KERNEL TABLES ===\\n'; grep -En 'kernel table|protocol kernel|export (all|none|filter)' /etc/bird.conf
printf '\\n=== FW4 DECLARATION AND LEASE HASHES ===\\n'
for file in /etc/config/network /etc/config/firewall /etc/switchyard/fw4.d/*.nft; do
    [ ! -f "$file" ] || sha256sum "$file"
done
printf '\\n=== FW4 GENERATED ===\\n'; command -v fw4 >/dev/null && fw4 print
printf '\\n=== NFT STATELESS RULESET ===\\n'; nft --stateless list ruleset
true`;
const freebsd = `date -u +%Y-%m-%dT%H:%M:%SZ
printf '\\n=== IPV4 ROUTES ===\\n'; netstat -rn -f inet
printf '\\n=== IPV6 ROUTES ===\\n'; netstat -rn -f inet6
printf '\\n=== INTERFACES ===\\n'; ifconfig -a
printf '\\n=== PF ROOT FILTER ===\\n'; /sbin/pfctl -sr
printf '\\n=== PF ROOT NAT ===\\n'; /sbin/pfctl -sn
printf '\\n=== PF ANCHOR FILTER ===\\n'; /sbin/pfctl -a '*' -sr
printf '\\n=== PF ANCHOR NAT ===\\n'; /sbin/pfctl -a '*' -sn
echo '=== PF ANCHORS AND TABLES ==='
/sbin/pfctl -sA
/sbin/pfctl -a '*' -sA
/sbin/pfctl -sT
/sbin/pfctl -sT | grep -E '^sy_|^swy|^switchyard|^__.*network$' | while read -r name; do
    echo "table=$name"
    /sbin/pfctl -t "$name" -T show
done
echo '=== PF SCOPED DECLARATION ==='
sha256 /conf/config.xml /tmp/rules.debug
grep -n 'switchyard:' /tmp/rules.debug
true`;

function readGuest(lab, node) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(path.join(lab, 'control.sock'));
    socket.setTimeout(46000, () => socket.destroy(Error(node+' snapshot exceeded 46s')));
    let reply = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.write(JSON.stringify({
      node, command: node === 'opnsense' ? freebsd : linux, timeout: 30000,
    })+'\n'));
    socket.on('data', chunk => { reply += chunk; });
    socket.on('end', () => {
      try {
        const response = JSON.parse(reply);
        if (!response.ok) throw Error(response.error);
        resolve(response.result);
      } catch (error) { reject(error); }
    });
  });
}

async function snapshot(lab, label, nodes) {
  const topology = JSON.parse(readFileSync(path.join(lab, 'topology.json')));
  if (!/^swy1188-night-run\.[A-Za-z0-9]+$/.test(path.basename(lab)) ||
      topology.project.name !== 'Switchyard 1188 Final '+path.basename(lab).split('.').at(-1) ||
      !/^[a-zA-Z0-9._-]+$/.test(label) ||
      !nodes.every(node => topology.nodes[node]?.node_type === 'qemu')) throw Error('invalid temporary snapshot scope');
  const directory = path.join(lab, 'failure-route-snapshots');
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const captured = await Promise.all(nodes.map(async node => {
    const startedAt = new Date().toISOString();
    const file = path.join(directory, label+'-'+node+'.json');
    let view;
    try {
      view = { startedAt, finishedAt: new Date().toISOString(), node, ...await readGuest(lab, node) };
      view.finishedAt = new Date().toISOString();
    } catch (error) {
      view = { startedAt, finishedAt: new Date().toISOString(), node, failure: error.message };
    }
    const raw = JSON.stringify(view, null, 2)+'\n';
    writeFileSync(file, raw, { mode: 0o600 });
    return {node, file, sha256:createHash('sha256').update(raw).digest('hex'), result:view.failure?'failed':'captured'};
  }));
  writeFileSync(path.join(directory, label+'.json'), JSON.stringify(captured, null, 2)+'\n', { mode:0o600 });
  return captured;
}

module.exports = snapshot;
if (require.main === module) {
  snapshot(process.env.SWITCHYARD_PERSONAL_LAB, process.argv[2], process.argv.slice(3))
    .then(result => process.stdout.write(JSON.stringify(result)+'\n'))
    .catch(error => { console.error(error.message); process.exitCode=1; });
}
