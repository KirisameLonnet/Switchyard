'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

async function run() {
  const lab = process.env.SWITCHYARD_PERSONAL_LAB;
  assert(lab && /^swy1188-night-run\.[a-zA-Z0-9]+$/.test(path.basename(lab)));
  assert(fs.existsSync(path.join(lab, 'devices.ready')));
  const roster = JSON.parse(fs.readFileSync(path.join(lab, 'browser-devices.json')));
  const devices = roster.nodes.flatMap(row => row.registered ?? []);
  assert.equal(devices.filter(row => row.alias.startsWith('lan-')).length, 10);
  assert.equal(devices.filter(row => row.alias.startsWith('wg-')).length, 5);
  const topology = JSON.parse(fs.readFileSync(path.join(lab, 'topology.json')));
  assert.equal(topology.project.name, 'Switchyard 1188 Final ' + lab.split('.').at(-1));
  const projectID = topology.project.project_id;
  assert.match(projectID, /^[a-f0-9-]{36}$/);
  const prefix = 'http://127.0.0.1:3081/v2/projects/' + projectID;
  const project = await (await fetch(prefix, { signal: AbortSignal.timeout(6000) })).json();
  assert.equal(project.name, topology.project.name);
  assert.equal(project.project_id, projectID);
  const activeClients = new Set(['lan-pf-1', 'lan-pf-2', 'lan-pf-3', 'wg-pf-1']);
  const stopped = [];
  for (const [name, node] of Object.entries(topology.nodes)) {
    if (!/^(lan|wg)-(pf|wrt)-[1-5]$/.test(name) || activeClients.has(name)) continue;
    assert.equal(node.node_type, 'qemu');
    const url = prefix + '/nodes/' + node.node_id;
    const response = await fetch(url + '/stop', { method: 'POST', signal: AbortSignal.timeout(20000) });
    assert(response.ok, 'stop unused temporary client ' + name + ' HTTP ' + response.status);
    const current = await (await fetch(url, { signal: AbortSignal.timeout(6000) })).json();
    assert.equal(current.status, 'stopped', name);
    stopped.push(name);
  }
  assert.equal(stopped.length, 11);
  console.log(JSON.stringify({ projectID, rosterCount: devices.length, activeClients: [...activeClients], stopped, at: new Date().toISOString() }, null, 2));
}
run().catch(error => { console.error(error.message); process.exitCode = 1; });
