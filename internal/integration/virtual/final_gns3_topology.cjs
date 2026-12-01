'use strict';

const { spawn } = require('node:child_process');
const { createWriteStream, existsSync, writeFileSync } = require('node:fs');
const { setTimeout: delay } = require('node:timers/promises');

const api = 'http://127.0.0.1:18719/v2';
const serial = (directory, file = 'console.sock') =>
  `-cpu host -display none -chardev socket,id=fixture,path=/work/${directory}/${file},server=on,wait=on -serial chardev:fixture`;
const management = '-netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management';
const server = spawn(process.argv[2], ['--host', '127.0.0.1', '--port', '18719', '--config', '/work/gns3/gns3.conf']);
const transcript = createWriteStream('/work/gns3/server.log', { mode: 0o600 });
server.stdout.pipe(transcript, { end: false });
server.stderr.pipe(transcript, { end: false });
let serverError;
server.on('error', error => { serverError = error; });

async function request(method, path, body) {
  const response = await fetch(api + path, {
    method, body: body === undefined ? undefined : JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(45_000),
  });
  const raw = await response.text();
  if (!response.ok) throw new Error(`GNS3 ${method} ${path} returned ${response.status}: ${raw}`);
  return raw ? JSON.parse(raw) : undefined;
}

async function waitFor(check, name, timeout = 150_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (serverError || server.exitCode !== null) throw serverError || new Error('private GNS3 server exited');
    const result = await check();
    if (result) return result;
    await delay(100);
  }
  throw new Error(`Timed out waiting for ${name}`);
}

const ports = [
  { name: 'mixed-ingress', directory: 'pf-exchange', endpoint: 'ingress', routerSuffix: 'vm', peerSuffix: 'peer' },
  { name: 'mixed-exit', directory: 'pf-exchange', endpoint: 'exit', routerSuffix: 'vm', peerSuffix: 'peer' },
  { name: 'openwrt-ingress', directory: 'openwrt-exchange', endpoint: 'in', routerSuffix: 'router.sock', peerSuffix: 'peer.sock' },
  { name: 'openwrt-exit', directory: 'openwrt-exchange', endpoint: 'out', routerSuffix: 'router.sock', peerSuffix: 'peer.sock' },
];

async function lab() {
  let project, suspended;
  const bridges = [];
  try {
    const version = await waitFor(async () => {
      try { return await request('GET', '/version'); } catch { return undefined; }
    }, 'private server', 20_000);
    if (version.version !== '2.2.61') throw new Error(`Wrong GNS3 version ${version.version}`);
    const root = await request('POST', '/projects', { name: 'Switchyard isolated three-platform acceptance' });
    project = '/projects/' + root.project_id;
    const create = (body) => request('POST', project + '/nodes', { compute_id: 'local', x: 0, y: 0, ...body });
    const router = (name, properties) => create({
      name, node_type: 'qemu', console_type: 'none',
      properties: {
        platform: 'x86_64', qemu_path: '/work/gns3/qemu-system-x86_64',
        cpus: 1, ram: 768, adapter_type: 'virtio-net-pci', adapters: 2, linked_clone: true, ...properties,
      },
    });
    const linux = await router('linux', {
      cdrom_image: 'alpine-virt.iso', kernel_image: 'vmlinuz-virt', initrd: 'initramfs-virt',
      kernel_command_line: 'console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660 switchyard-topology=isolated',
      options: serial('gns3', 'linux.sock') + ' ' + management +
        ' -drive file=/work/gns3/linux-payload.iso,format=raw,if=ide,index=3,media=cdrom,readonly=on',
    });
    const pf = await router('opnsense', {
      ram: 2048, cpus: 2, hda_disk_image: 'opnsense-lab.qcow2', hda_disk_interface: 'virtio',
      options: serial('pf-exchange') + ' -machine q35 ' + management +
        ' -drive if=virtio,format=raw,readonly=on,file=/work/pf-exchange/observer.iso',
    });
    // The wrapper supplies management before both GNS3 data adapters so
    // netifd sees eth0 management, eth1 ingress and eth2 egress.
    const openwrt = await router('openwrt', {
      cpus: 2, hda_disk_image: 'openwrt-lab.qcow2', hda_disk_interface: 'virtio',
      options: serial('openwrt-exchange') + ' -machine q35' +
        ' -drive if=virtio,format=raw,readonly=on,file=/work/openwrt-exchange/payload.img',
    });
    const end = (node, adapter_number) => ({ node_id: node.node_id, adapter_number, port_number: 0 });
    const link = (first, second) => request('POST', project + '/links', { nodes: [first, second] });
    const transit = await link(end(linux, 1), end(pf, 0));
    const records = [{ link: transit.link_id, from: 'linux:chosen', to: 'opnsense:vtnet0' }];
    const endpoints = [end(linux, 0), end(pf, 1), end(openwrt, 0), end(openwrt, 1)];
    for (const [i, sense] of ports.entries()) {
      const cloud = await create({
        name: sense.name, node_type: 'cloud', console_type: 'none',
        properties: { ports_mapping: [{
          name: sense.name, port_number: 0, type: 'udp', lport: 21000 + 2 * i, rhost: '127.0.0.1', rport: 21001 + 2 * i,
        }] },
      });
      const edge = await link(endpoints[i], end(cloud, 0));
      records.push({ link: edge.link_id, from: sense.name, to: ['linux:lan', 'opnsense:vtnet1', 'openwrt:eth1', 'openwrt:eth2'][i] });
      const prefix = sense.endpoint + (i > 1 ? '-' : '.');
      const directory = '/work/' + sense.directory + '/';
      const bridge = spawn('/work/ethernetlab', [
        'gns3-wire', directory + prefix + sense.routerSuffix, directory + prefix + sense.peerSuffix,
        '/exchange/' + prefix + sense.peerSuffix,
        '127.0.0.1:' + (21001 + 2 * i), '127.0.0.1:' + (21000 + 2 * i),
      ], { stdio: 'inherit' });
      bridge.on('error', error => { serverError = error; });
      bridge.on('exit', code => { if (code !== null) serverError ||= new Error(`Ethernet bridge exited for ${sense.name}`); });
      bridges.push(bridge);
    }
    const links = await request('GET', project + '/links');
    if (links.length !== records.length || records.some(record => !links.some(edge => edge.link_id === record.link))) {
      throw new Error('GNS3 did not persist the exact fixture link graph');
    }
    writeFileSync('/work/gns3/topology.json', JSON.stringify({ gns3: version.version, project: root.project_id, links: records }, null, 2) + '\n');
    const start = node => request('POST', project + '/nodes/' + node.node_id + '/start');
    await start(linux);
    await waitFor(() => existsSync('/work/gns3/pf-media-ready'), 'PF client payload');
    await start(pf);
    const transitPath = project + '/links/' + transit.link_id;
    await waitFor(() => existsSync('/work/gns3/suspend-transit'), 'transit loss request');
    await request('PUT', transitPath, { suspend: true });
    suspended = transitPath;
    writeFileSync('/work/gns3/transit-down', '');
    await waitFor(() => existsSync('/work/gns3/resume-transit'), 'transit recovery request');
    await request('PUT', transitPath, { suspend: false });
    suspended = undefined;
    writeFileSync('/work/gns3/transit-up', '');
    await waitFor(() => existsSync('/work/gns3/openwrt-media-ready'), 'OpenWrt client payload');
    await start(openwrt);
    await waitFor(() => existsSync('/work/gns3/complete'), 'confirmed installation on all platforms');
    console.log('GNS3 restored the same Linux/OPNsense transit after lost packets and kept both OpenWrt links in the project.');
  } finally {
    if (suspended) await request('PUT', suspended, { suspend: false }).catch(() => {});
    if (project) await request('POST', project + '/close').catch(error => console.error(error));
    for (const bridge of bridges) bridge.kill('SIGTERM');
    server.kill('SIGTERM');
    transcript.end();
  }
}

lab().catch(error => {
  writeFileSync('/work/gns3/failed', '');
  console.error(error);
  process.exitCode = 1;
});
