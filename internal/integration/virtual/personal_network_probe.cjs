'use strict';
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const lab = process.env.SWITCHYARD_PERSONAL_LAB || '/var/tmp/swy-personal-1171';
const topology = JSON.parse(fs.readFileSync(path.join(lab, 'topology.json')));
const stage = process.argv[2] || 'native-baseline';
async function command(node, command, timeout = 60000) {
  const socket = net.createConnection(path.join(lab, 'control.sock'));
  socket.write(JSON.stringify({ node, command, timeout }) + '\n');
  let body = ''; for await (const c of socket) body += c;
  const response = JSON.parse(body);
  if (!response.ok) throw Error(`${node}: ${response.error}`);
  return response.result;
}
async function main() {
  const clients = Object.keys(topology.nodes).filter(n => /^(lan|wg)-(wrt|pf)-[1-5]$/.test(n));
  const result = { stage, runId: randomUUID(), at: new Date().toISOString(), projectId: topology.project.project_id, clients: [] };
  await Promise.all(clients.map(async node => {
    const script = ['set +e', ...[['domestic', '10'], ['foreign', '20'], ['residential', '90']].flatMap(([service, suffix]) => [
      `echo BEGIN_${service}`,
      `timeout -s KILL 7 wget -T 5 -q -O - http://203.0.113.${suffix}/${stage}/${result.runId}/${node}/${service}`,
      `echo END_${service}=$?`,
    ])].join('\n');
    const response = await command(node, script);
    const requests = [];
    for (const service of ['domestic', 'foreign', 'residential']) {
      const match = response.output.match(new RegExp(`BEGIN_${service}\\r?\\n([\\s\\S]*?)END_${service}=(\\d+)`));
      if (!match) throw Error(`${node}: missing ${service} result`);
      const line = match[1].split(/\r?\n/).find(l => l.startsWith('{'));
      requests.push({ service, exitCode: Number(match[2]), response: line ? JSON.parse(line) : null });
    }
    result.clients.push({ node, requests });
    console.log(node, requests.map(r => `${r.service}=${r.response?.source || 'rejected/unreachable'}`).join(' '));
  }));
  result.clients.sort((a, b) => a.node.localeCompare(b.node));
  const routers = await Promise.all(['openwrt', 'opnsense'].map(async node => {
    const shell = node === 'openwrt' ? 'wg show all latest-handshakes; ip rule show; ip route show table all; nft list ruleset' : 'wg show all latest-handshakes; netstat -rn -f inet; pfctl -sr; pfctl -sn';
    const data = await command(node, shell);
    fs.writeFileSync(path.join(lab, `${stage}-${node}-native.txt`), data.output, { mode: 0o600 });
    return { node, code: data.code };
  }));
  result.routers = routers;
  const log = await command('restricted-site', 'cat /tmp/site-access.jsonl');
  result.websiteRequests = log.output.split(/\r?\n/).flatMap(line => {
    const i = line.indexOf('{'); if (i < 0) return [];
    try { return [JSON.parse(line.slice(i))]; } catch { return []; }
  }).filter(r => r.request?.startsWith(`/${stage}/${result.runId}/`));
  fs.writeFileSync(path.join(lab, `${stage}.json`), JSON.stringify(result, null, 2) + '\n', { mode: 0o600 });
}
main().catch(e => { console.error(e); process.exitCode = 1; });
