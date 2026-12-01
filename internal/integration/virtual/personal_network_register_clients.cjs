'use strict';
// Prepare all fifteen role registrations from accepted native reports, then
// optionally apply them through the shipped operator CLI. No etcd writes here.
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {execFileSync} = require('node:child_process');
const lab = process.env.SWITCHYARD_PERSONAL_LAB || '/var/tmp/swy-personal-1171';
async function acceptedReports(node) {
  const socket = net.createConnection(path.join(lab, 'control.sock'));
  socket.write(JSON.stringify({node, command: 'tail -n 8 /tmp/personal-inventory.jsonl'}) + '\n');
  let body = ''; for await (const part of socket) body += part;
  const reply = JSON.parse(body);
  if (!reply.ok || reply.result.code) throw Error('Cannot read accepted reports from ' + node);
  const latest = new Map();
  for (const line of reply.result.output.split(/\r?\n/)) {
    if (!line.startsWith('{')) continue;
    let proof; try {proof = JSON.parse(line);} catch {continue;}
    const observation = proof.observation;
    if (!observation?.snapshot?.clients) continue;
    if (Date.now() - Date.parse(observation.observedAt) > 120000) continue;
    latest.set(observation.scope.ingressPointId, {observation, digest: createHash('sha256').update(line).digest('hex')});
  }
  if (!latest.has('lan') || !latest.has('wireguard')) throw Error('Both fresh native access-point reports are required for ' + node);
  return [...latest.values()];
}
async function main() {
  const apply = process.argv.includes('--apply');
  const authority = process.env.SWITCHYARD_PERSONAL_OPERATOR_CONFIG;
  if (apply && !authority) throw Error('Set the private operator configuration before applying registrations');
  const destination = path.join(lab, 'client-registrations');
  fs.mkdirSync(destination, {recursive: true, mode: 0o700});
  const manifests = [];
  for (const node of ['openwrt', 'opnsense']) {
    for (const {observation, digest} of await acceptedReports(node)) {
      for (const client of observation.snapshot.clients.clients) {
        if (client.visibility !== 'individual' || client.state === 'conflict') throw Error('Ambiguous native client must be resolved before registration');
        const record = {
          tenantId: observation.scope.tenantId, nodeId: observation.scope.nodeId,
          ingressPointId: observation.scope.ingressPointId,
          subjectId: 'client-' + client.candidateId.slice(0, 24),
          alias: client.nativeName || 'WireGuard · ' + client.addresses[0],
          discovery: {namespaceId: observation.scope.namespaceId, source: observation.source,
            candidateId: client.candidateId, observationSha256: digest},
        };
        const file = path.join(destination, record.subjectId + '.json');
        if (fs.existsSync(file)) {
          const previous = JSON.parse(fs.readFileSync(file));
          if (previous.discovery.candidateId !== record.discovery.candidateId) throw Error('Registration identity collision');
          // Preserve the exact request after an unknown acknowledgement.
          if (fs.existsSync(file + '.attempted')) Object.assign(record, previous);
        }
        fs.writeFileSync(file, JSON.stringify(record), {mode: 0o600});
        manifests.push({node, subjectId: record.subjectId, alias: record.alias, file});
      }
    }
  }
  if (manifests.length !== 15 || new Set(manifests.map(row => row.subjectId)).size !== 15) throw Error('The real fifteen-client census is incomplete');
  fs.writeFileSync(path.join(destination, 'manifest.json'), JSON.stringify(manifests, null, 2), {mode: 0o600});
  if (apply) for (const row of manifests) {
    fs.writeFileSync(row.file + '.attempted', new Date().toISOString(), {mode: 0o600});
    execFileSync(process.env.SWITCHYARD_PERSONAL_CLI || path.join(lab, 'media/switchyard-linux'),
      ['register-ingress-subject', '--config', authority, '--subject', row.file], {stdio: ['ignore', 'ignore', 'pipe']});
    console.log('REGISTERED', row.alias);
  }
  console.log(apply ? 'Fifteen role registrations submitted through Switchyard.' : 'Prepared fifteen real client registrations; no authority state changed.');
}
module.exports = {acceptedReports};
if (require.main === module) main().catch(error => {console.error(error.message); process.exitCode = 1;});
