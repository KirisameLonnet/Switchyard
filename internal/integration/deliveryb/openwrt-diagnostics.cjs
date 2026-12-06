'use strict';

const assert = require('node:assert/strict');
const { writeFileSync, readFileSync, realpathSync } = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const lab = realpathSync(process.env.SWITCHYARD_PERSONAL_LAB);
const topology = JSON.parse(readFileSync(path.join(lab, 'topology.json'), 'utf8'));
assert.equal(topology.project.name, 'Switchyard 1188 Final ' + path.basename(lab).split('.').at(-1));

function command(script) {
  return new Promise((resolve, reject) => {
    const connection = net.createConnection(path.join(lab, 'control.sock'));
    let output = '';
    connection.on('error', reject);
    connection.on('connect', () => connection.write(JSON.stringify({node: 'openwrt', command: script, timeout: 30000}) + '\n'));
    connection.on('data', chunk => { output += chunk; });
    connection.on('end', () => {
      try {
        const response = JSON.parse(output);
        assert(response.ok, response.error);
        resolve(response.result);
      } catch (error) {
        reject(error);
      }
    });
  });
}

async function main() {
  if (process.argv[2] === 'arm') {
    const result = await command(String.raw`set -eu
service=
for candidate in /etc/init.d/switchyard_node_*; do
    if printf '%s\n' "$candidate" | grep -Eq '^/etc/init.d/switchyard_node_[0-9a-f]{16}$'; then
        test -z "$service"
        service=$candidate
    fi
done
test -f "$service"
grep -Fxq USE_PROCD=1 "$service"
if ! grep -Fq 'procd_set_param stderr 1' "$service"; then
    sed -i '/procd_set_param respawn/a\    procd_set_param stderr 1' "$service"
    sh -n "$service"
    "$service" restart
fi
grep -F 'procd_set_param stderr 1' "$service"`);
    writeFileSync(path.join(lab,'wrt-diagnostic-arm.json'),JSON.stringify(result,null,2)+'\n',{mode:0o600});
    assert.equal(result.code, 0, 'enable OpenWrt agent diagnostics in the temporary guest');
  } else {
    assert.equal(process.argv[2], 'capture');
    const result = await command("logread | grep -E 'OpenWrt (terminal|policy|native)|switchyard-agent|switchyard_node' | tail -50");
    const diagnostics = result.output.split(/\r?\n/).filter(line =>
      /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) \w{3} +\d+/.test(line) &&
      /OpenWrt (?:terminal|policy|native)|switchyard-agent|switchyard_node/.test(line));
    writeFileSync(path.join(lab,'wrt-cross-preflight-journal.json'),JSON.stringify({code:result.code, diagnostics},null,2)+'\n',{mode:0o600});
    assert.equal(result.code, 0, 'retrieve OpenWrt guest system log');
  }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
