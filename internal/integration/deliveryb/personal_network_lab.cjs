'use strict';

// Persistent GNS3 appliances and serial command transport. Private keys and
// transcripts live outside the checkout in a mode-0700 runtime directory.
const fs = require('node:fs');
const net = require('node:net');
const { execFileSync } = require('node:child_process');
const { generateKeyPairSync, randomUUID } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const path = require('node:path');
const lab = process.env.SWITCHYARD_PERSONAL_LAB || __dirname;
const api = 'http://127.0.0.1:3081/v2';
const state = path.join(lab, 'topology.json');
const control = path.join(lab, 'control.sock');
const write = (file, content) => fs.writeFileSync(path.join(lab, file), content, { mode: 0o600 });
const quote = s => "'" + String(s).replaceAll("'", "'\\''") + "'";
async function request(method, endpoint, body) {
  const response = await fetch(api + endpoint, { method, headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(60000) });
  const raw = await response.text();
  if (!response.ok) throw Error(`${method} ${endpoint}: ${response.status} ${raw}`);
  return raw ? JSON.parse(raw) : null;
}
class Console {
  constructor(name) {
    this.name = name; this.buffer = ''; this.queue = Promise.resolve();
    this.socket = net.createConnection(path.join(lab, `${name}.sock`));
    this.log = fs.createWriteStream(path.join(lab, `${name}.serial`), { flags: 'a', mode: 0o600 });
    this.socket.on('data', chunk => { this.log.write(chunk); this.buffer = (this.buffer + chunk).slice(-(2 ** 20)); });
    this.socket.on('error', e => { this.failure = e; });
    this.socket.on('end', () => { this.failure = Error(`${name}: console closed`); });
    this.socket.on('close',()=>{this.failure ||= Error(`${name}: console closed`);this.log.end();});
  }
  send(s) { this.socket.write(s + '\r'); }
  async line(shell, timeout=60000) {
    const token=randomUUID().replaceAll('-','');this.buffer='';
    this.send(`${shell}; printf '\\nLAB_${token}=%s\\n' "$?"`);
    const found=await this.read(new RegExp(`\\r?\\nLAB_${token}=(\\d+)\\r?\\n`),timeout);return Number(found[1]);
  }
  async read(pattern, timeout = 120000) {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      if (this.failure) throw this.failure;
      const found = this.buffer.match(pattern);
      if (found) { this.buffer = this.buffer.slice(found.index + found[0].length); return found; }
      await delay(100);
    }
    throw Error(`${this.name}: timeout ${pattern}; tail=${this.buffer.slice(-1200)}`);
  }
  command(script, timeout = 60000) {
    const run = async () => {
      const content = Buffer.from(script);
      const line = shell => this.line(shell,timeout);
      if (await line(': > /tmp/lab-command')) throw Error('Cannot create guest command');
      const size = this.name === 'openwrt' ? 80 : this.name==='opnsense'?100:900;
      for (let i = 0; i < content.length; i += size) {
        const part = content.subarray(i, i + size);
        const decode = this.name === 'openwrt'
          ? `printf '%b' ${quote([...part].map(v => '\\0' + v.toString(8).padStart(3, '0')).join(''))} >> /tmp/lab-command`
          : `printf %s ${quote(part.toString('base64'))} | base64 -d >> /tmp/lab-command`;
        if (await line(decode)) throw Error('Cannot transfer guest command');
      }
      return { code: await line('sh /tmp/lab-command') };
    };
    const result = this.queue.then(async () => {
      const chunks = [];
      const capture = c => chunks.push(c);
      this.socket.on('data', capture);
      try { const r = await run(); r.output = Buffer.concat(chunks).toString().replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ''); return r; }
      finally { this.socket.off('data', capture); }
    });
    this.queue = result.catch(() => {});
    return result;
  }
  upload(filename,encoded) {
    const result=this.queue.then(async()=>{
      if(await this.line('stty -echo; umask 077; : > /tmp/personal-upload.b64'))throw Error('Cannot prepare private guest upload');
      for(const part of encoded.match(/.{1,160}/g)||[]){if(await this.line(`printf %s ${quote(part)} >> /tmp/personal-upload.b64`))throw Error('Private guest upload failed');}
      const code=await this.line(`base64 -d /tmp/personal-upload.b64 > ${quote(filename)} && rm /tmp/personal-upload.b64`);
      return {code,bytes:Buffer.from(encoded,'base64').length};
    });this.queue=result.catch(()=>{});return result;
  }
}
function key() {
  const pair = generateKeyPairSync('x25519');
  return { private: pair.privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32).toString('base64'),
    public: pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64') };
}
async function up() {
  if (fs.existsSync(state)) throw Error('Persistent project already exists; use command/status instead of replacing it.');
  for (let i = 0; ; i++) {
    try { await request('GET', '/version'); break; }
    catch (e) { if (i >= 100) throw e; await delay(200); }
  }
  const keys = {};
  for (const n of ['wrt-site', 'pf-site', 'wrt-clients', 'pf-clients', 'relay-a', 'relay-b', 'home-a', 'home-b', 'home-route',
    'wrt-proxy-a', 'wrt-proxy-b', 'wrt-home', 'wg-wrt-1', 'wg-wrt-2', 'wg-wrt-3', 'wg-pf-1', 'wg-pf-2',
    'wrt-mesh-transit', 'relay-mesh-transit']) keys[n] = key();
  write('keys.json', JSON.stringify(keys, null, 2));
  const name = process.env.SWITCHYARD_PERSONAL_PROJECT_NAME || 'Switchyard personal network — 15 clients';
  const previous = (await request('GET', '/projects')).find(p => p.name === name);
  if (previous && (await request('GET', '/projects/' + previous.project_id + '/nodes')).length) {
    throw Error('Existing nonempty project requires explicit recovery; it will not be replaced.');
  }
  const temporaryProjectParent = process.env.SWITCHYARD_PERSONAL_PROJECT_TMPFS;
  const projectPath = temporaryProjectParent && path.join(temporaryProjectParent, path.basename(lab));
  if (projectPath) {
    if (temporaryProjectParent !== '/dev/shm' || !/^swy1188-night-run\.[A-Za-z0-9]+$/.test(path.basename(lab))) {
      throw Error('refusing temporary project storage outside the isolated run');
    }
  }
  const root = previous || await request('POST', '/projects', { name, ...(projectPath ? { path: projectPath } : {}) });
  if (projectPath && root.path === projectPath) fs.chmodSync(projectPath, 0o700);
  if (root.status !== 'opened') await request('POST', '/projects/' + root.project_id + '/open');
  const project = '/projects/' + root.project_id;
  const nodes = {}, links = [];
  const add = async (name, properties, x, y, kind = 'linux') => {
    const opts = `-cpu host -display none -chardev socket,id=labserial,path=${lab}/${name}.sock,server=on,wait=on -serial chardev:labserial`;
    nodes[name] = await request('POST', project + '/nodes', {
      compute_id: 'local', name, node_type: 'qemu', console_type: 'none', x, y,
      properties: { platform: 'x86_64', qemu_path: path.join(lab, 'qemu-system-x86_64'), cpus: 1, ram: 256,
        adapter_type: 'virtio-net-pci', adapters: 1, linked_clone: true,
        ...(kind === 'linux' ? { cdrom_image: 'alpine-virt.iso', kernel_image: 'vmlinuz-virt', initrd: 'initramfs-virt',
          kernel_command_line: `console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660 swy-personal=${name}` } : {}),
        ...properties, options: opts + (kind === 'linux' ? ` -drive file=${lab}/payload.iso,format=raw,if=ide,index=3,media=cdrom,readonly=on` : '') },
    });
    nodes[name].labKind = kind;
    return nodes[name];
  };
  const sw = async (name, x, y, ports = 16) => {
    nodes[name] = await request('POST', project + '/nodes', { compute_id: 'local', name, node_type: 'ethernet_switch', console_type: 'none', x, y,
      properties: { ports_mapping: Array.from({ length: ports }, (_, port_number) => ({ port_number, name: `Ethernet${port_number}`, type: 'access', vlan: 1 })) } });
  };
  const connect = async (a, ai, b, bi) => {
    const end = (name, n) => nodes[name].node_type === 'ethernet_switch' ? { node_id: nodes[name].node_id, adapter_number: 0, port_number: n } : { node_id: nodes[name].node_id, adapter_number: n, port_number: 0 };
    const link = await request('POST', project + '/links', { nodes: [end(a, ai), end(b, bi)] });
    links.push({ id: link.link_id, a: `${a}:${ai}`, b: `${b}:${bi}` });
  };
  await sw('Dorm LAN', -600, 150); await sw('Company LAN', 600, 150);
  await sw('Dorm WAN', -350, -350); await sw('Company WAN', 350, -350);
  await sw('Dorm transit', -450, 430); await sw('Exit WAN', 0, 700);
  await add('openwrt', { cpus: 2, ram: 768, adapters: 3, hda_disk_image: 'immortalwrt.qcow2', hda_disk_interface: 'virtio' }, -350, 0, 'openwrt');
  await add('opnsense', { cpus: 2, ram: 2048, adapters: 2, hda_disk_image: 'opnsense.qcow2', hda_disk_interface: 'virtio' }, 350, 0, 'opnsense');
  await add('internet', { ram: 384, adapters: 4 }, 0, -350);
  await add('restricted-site', {}, 0, 940);
  await connect('internet', 0, 'Dorm WAN', 0); await connect('internet', 1, 'Company WAN', 0); await connect('internet', 2, 'Exit WAN', 0);
  await connect('internet', 3, 'restricted-site', 0);
  await connect('openwrt', 0, 'Dorm WAN', 1); await connect('openwrt', 1, 'Dorm LAN', 0); await connect('openwrt', 2, 'Dorm transit', 0);
  await connect('opnsense', 0, 'Company WAN', 1); await connect('opnsense', 1, 'Company LAN', 0);
  for (const [index, name] of ['relay-a', 'relay-b', 'residential'].entries()) {
    await add(name, { ram: 384, adapters: 2 }, -450 + index * 230, 520);
    await connect(name, 0, 'Dorm transit', index + 1); await connect(name, 1, 'Exit WAN', index + 1);
  }
  for (const side of ['wrt', 'pf']) {
    for (let i = 1; i <= 5; i++) {
      const name = `lan-${side}-${i}`;
      await add(name, {}, (side === 'wrt' ? -880 : 550) + (i - 1) * 130, 300);
      await connect(name, 0, side === 'wrt' ? 'Dorm LAN' : 'Company LAN', i);
    }
    for (let i = 1; i <= (side === 'wrt' ? 3 : 2); i++) {
      const name = `wg-${side}-${i}`;
      await add(name, {}, (side === 'wrt' ? -800 : 550) + (i - 1) * 140, -550);
      await connect(name, 0, side === 'wrt' ? 'Dorm WAN' : 'Company WAN', i + 1);
    }
  }
  write('topology.json', JSON.stringify({ api, project: root, nodes, links, createdAt: new Date().toISOString(), phase: 'booting' }, null, 2));
  await operate(nodes, project, false);
}
async function operate(nodes, project, resume) {
  fs.mkdirSync(path.join(lab, 'state'), { recursive: true, mode: 0o700 });
  await request('PUT', project, { auto_close: false });
  await request('POST', project + '/open');
  const sessions = new Map();
  const commandServer = net.createServer(socket => {
    let body = '';
    socket.on('data', c => { body += c; if (body.includes('\n')) {
      socket.removeAllListeners('data');
      (async () => {
        const r = JSON.parse(body);
        if (r.action === 'status') return JSON.parse(fs.readFileSync(state));
        if(r.action==='reconnect'){
          const old=sessions.get(r.node);if(!old)throw Error('Unknown guest console');old.socket.destroy();
          const renewed=new Console(r.node);sessions.set(r.node,renewed);renewed.socket.write('\x03\r');
          if(r.node==='opnsense'){
            const prompt=/(?:^|\r?\n)[^\r\n]{0,64}# *$|login:\s*$|Enter an option[^\r\n]*/i;
            let incoming=await renewed.read(prompt,30000);
            if(/login/i.test(incoming[0])){
              renewed.send('root');
              await renewed.read(/Password:\s*$/i,10000);
              const fixturePassword=process.env.SWITCHYARD_PERSONAL_PF_CONSOLE_FACTORY;
              if(!fixturePassword)throw Error('Missing isolated OPNsense console credentials');
              renewed.send(fixturePassword);
              incoming=await renewed.read(prompt,20000);
            }
            if(/Enter an option/i.test(incoming[0])){
              renewed.send('8');
              await renewed.read(/(?:^|\r?\n)[^\r\n]{0,64}# *$/,15000);
            }else if(/login/i.test(incoming[0]))throw Error('Cannot authenticate the isolated OPNsense serial console');
            renewed.send('stty -echo');
          } else if(r.node==='openwrt'){
            const prompt=/root@[^\s:]+:[^\r\n#]*# /;
            const incoming=await renewed.read(/Please press Enter to activate this console|root@[^\s:]+:[^\r\n#]*# /,30000);
            if(incoming[0].startsWith('Please')){
              renewed.send('');
              await renewed.read(prompt,20000);
            }
            renewed.send('stty -echo');
          }
          const result=await renewed.command('echo console-reconnected');renewed.ready=result.code===0;return result;
        }
        if (r.action === 'boot') { await boot(nodes[r.node]); return { node: r.node, ready: true }; }
        const session = sessions.get(r.node);
        if (!session) throw Error('Guest console not connected');
        for (let i = 0; !session.ready; i++) {
          if (session.failure) throw session.failure;
          if (i > 1800) throw Error('Guest shell is not ready');
          await delay(100);
        }
        if(r.action==='upload')return session.upload(r.path,r.base64);
        return session.command(r.command, r.timeout || 60000);
      })().then(r => socket.end(JSON.stringify({ ok: true, result: r }) + '\n'), e => socket.end(JSON.stringify({ ok: false, error: e.message }) + '\n'));
    } });
  });
  commandServer.listen(control); fs.chmodSync(control, 0o600);
  async function boot(node) {
    const current = await request('GET', project + '/nodes/' + node.node_id);
    const running = current.status === 'started';
    if (!running) await request('POST', project + '/nodes/' + node.node_id + '/start');
    if (node.node_type !== 'qemu') return;
    for (let i = 0; !fs.existsSync(path.join(lab, node.name + '.sock')); i++) { if (i > 300) throw Error('Missing serial socket'); await delay(100); }
    const c = new Console(node.name); sessions.set(node.name, c);
    if (resume && running && fs.existsSync(path.join(lab, `state/${node.name}.ready`))) {
      const r = await c.command('echo reconnected');
      if (r.code) throw Error(r.output);
      c.ready = true;
      return;
    }
    if (node.labKind === 'openwrt') {
      c.send('');
      const found = await c.read(/Please press Enter to activate this console|root@[^\s:]+:[^\r\n#]*# /, 120000);
      if (found[0].startsWith('Please')) { c.send(''); await c.read(/root@[^\s:]+:[^\r\n#]*# /); }
    } else if (node.labKind === 'opnsense') {
      if (resume && running) { c.send(''); await c.read(/#\s*$/); }
      else { await c.read(/ingle [Uu]ser/, 120000); c.send('2'); await c.read(/Enter full pathname of shell|RETURN for \/bin\/sh/); c.send(''); await c.read(/#\s*$/); }
      c.send('mount -uw /; mount -a -t ufs; stty -echo; echo LAB_MOUNTED');
      await c.read(/\r?\nLAB_MOUNTED\r?\n/);
      const r = await c.command('mount -uw /; mount -a -t ufs; test -f /conf/config.xml || cp /usr/local/etc/config.xml.sample /conf/config.xml');
      if (r.code) throw Error(r.output);
    } else {
      await c.read(/localhost login: /, 120000); c.send('root'); await c.read(/localhost:~# /);
      const r = await c.command(`set -e; stty -echo; hostname ${quote(node.name)}; mkdir -p /mnt/lab; mount -t iso9660 -r /dev/sr1 /mnt/lab; apk add --force-non-repository --no-network --allow-untrusted /mnt/lab/apk/*.apk; modprobe wireguard; modprobe tun`);
      if (r.code) throw Error(`${node.name}: ${r.output}`);
    }
    write(`state/${node.name}.ready`, new Date().toISOString());
    c.ready = true;
    console.log('READY', node.name);
  }
  const selectedClients = process.env.SWITCHYARD_PERSONAL_ACTIVE_CLIENTS?.split(/\s+/).filter(Boolean);
  const isClient = name => /^(lan|wg)-(pf|wrt)-[1-5]$/.test(name);
  if (selectedClients?.some(name => !isClient(name) || nodes[name]?.node_type !== 'qemu')) {
    throw Error('Invalid temporary batch client list');
  }
  const all = Object.values(nodes).filter(node => !selectedClients || !isClient(node.name) || selectedClients.includes(node.name));
  const staggeredBoot = process.env.SWITCHYARD_PERSONAL_SEQUENTIAL_BOOT === '1';
  const batchSize = staggeredBoot ? 1 : 5;
  for (let i = 0; i < all.length; i += batchSize) {
    const batch = all.slice(i, i + batchSize);
    const results = await Promise.allSettled(batch.map(boot));
    for (let j = 0; j < results.length; j++) {
      if (results[j].status === 'rejected') console.error('CONSOLE', batch[j].name, results[j].reason.message);
    }
    if (staggeredBoot && batch[0].node_type === 'qemu') await delay(1200);
  }
  const ready=all.filter(n=>n.node_type==='qemu').every(n=>sessions.get(n.name)?.ready);
  const final = JSON.parse(fs.readFileSync(state)); final.phase = ready?'consoles-ready':'partially-ready'; write('topology.json', JSON.stringify(final, null, 2));
  console.log(ready?'All appliance consoles are ready.':'Some consoles need reconnecting.','Serial control:', control);
}
async function client(message) {
  const socket = net.createConnection(control);
  socket.write(JSON.stringify(message) + '\n');
  let buffer = '';
  for await (const c of socket) buffer += c;
  const response = JSON.parse(buffer);
  if (!response.ok) throw Error(response.error);
  console.log(JSON.stringify(response.result, null, 2));
}
if (process.argv[2] === 'up') up().catch(e => { console.error(e); process.exitCode = 1; });
else if (process.argv[2] === 'resume') {
  const saved = JSON.parse(fs.readFileSync(state));
  fs.rmSync(control, { force: true });
  operate(saved.nodes, '/projects/' + saved.project.project_id, true).catch(e => { console.error(e); process.exitCode = 1; });
}
else if (process.argv[2] === 'command') client({ node: process.argv[3], command: process.argv[4], timeout: Number(process.argv[5] || 60000) }).catch(e => { console.error(e); process.exitCode = 1; });
else if (process.argv[2] === 'status') client({ action: 'status' }).catch(e => { console.error(e); process.exitCode = 1; });
else console.error('Usage: node personal_network_lab.cjs up | status | command NODE SHELL [TIMEOUT_MS]');
