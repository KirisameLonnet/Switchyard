'use strict';

const { spawn } = require('node:child_process');
const { createWriteStream, readFileSync } = require('node:fs');
const { createConnection } = require('node:net');
const { setTimeout: delay } = require('node:timers/promises');

const apiBase = 'http://127.0.0.1:18719/v2';
const serverLog = createWriteStream('server.log', { mode: 0o600 });
const server = spawn(process.argv[2], ['--host', '127.0.0.1', '--port', '18719', '--config', 'gns3.conf']);
server.stdout.pipe(serverLog, { end: false });
server.stderr.pipe(serverLog, { end: false });
server.on('error', error => { process.stderr.write(`${error}\n`); process.exitCode = 1; });

async function request(method, path, body, timeout = 12000) {
  let response;
  try {
    response = await fetch(apiBase + path, {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(timeout),
    });
  } catch (error) {
    throw new Error(`GNS3 ${method} ${path} failed: ${error.message}`, { cause: error });
  }
  const raw = await response.text();
  if (!response.ok) throw new Error(`GNS3 ${method} ${path} returned ${response.status}: ${raw}`);
  return raw ? JSON.parse(raw) : undefined;
}

class Guest {
  constructor(name, port) {
    if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error(`invalid ${name} console port`);
    this.name = name;
    this.console = createConnection({ host: '127.0.0.1', port });
    this.transcript = createWriteStream(`${name}.serial`, { mode: 0o600 });
    this.console.pipe(this.transcript);
    this.buffer = '';
    this.failure = undefined;
    this.console.on('data', chunk => {
      this.buffer = (this.buffer + chunk.toString('utf8')).slice(-32768).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
      this.notify?.();
    });
    this.console.on('error', error => { this.failure = error; this.notify?.(); });
    this.console.on('close', () => { this.failure ??= new Error('console closed'); this.notify?.(); });
  }

  read(pattern, timeout) {
    return new Promise((resolve, reject) => {
      const stop = setTimeout(() => finish(new Error(`timed out waiting for ${this.name} console: ${pattern}`)), timeout);
      const finish = (error, result) => {
        clearTimeout(stop);
        this.notify = undefined;
        if (error) reject(error);
        else resolve(result);
      };
      this.notify = () => {
        const match = pattern.exec(this.buffer);
        if (match) {
          const output = this.buffer.slice(0, match.index);
          this.buffer = this.buffer.slice(match.index + match[0].length);
          finish(undefined, { output, match });
        } else if (this.failure) finish(this.failure);
      };
      this.notify();
    });
  }

  write(command) { this.console.write(`${command}\r`); }

  async run(command) {
    this.write(`(${command}); printf '\\nSWY_LAB_RESULT=%d\\n' "$?"`);
    const { output, match } = await this.read(/\nSWY_LAB_RESULT=(\d+)\r?\n/, 18000);
    if (Number(match[1]) !== 0) throw new Error(`${this.name} command failed: ${command}\n${output}`);
    return output;
  }

  async alpine() {
    await this.read(/localhost login: /, 80000);
    this.write('root');
    await this.read(/localhost:~# /, 10000);
    await this.run('test "$(cat /etc/alpine-release)" = 3.24.4 && uname -r && test -d /sys/class/net/eth0');
  }

  async opnsense() {
    await this.read(/ingle [Uu]ser/, 80000);
    this.write('2');
    await this.read(/Enter full pathname of shell|RETURN for \/bin\/sh/, 30000);
    this.write('');
    await this.read(/#\s*$/, 20000);
    await this.run('test "$(opnsense-version)" = "OPNsense 26.1.11_10 (amd64)" && uname -r && ifconfig -l | grep -w vtnet0 | grep -w vtnet1 | grep -w vtnet2 | grep -w vtnet3');
  }
}

function qemuNode(name, properties) {
  return {
    name, node_type: 'qemu', compute_id: 'local', console_type: 'telnet',
    x: 0, y: 0,
    properties: {
      platform: 'x86_64', qemu_path: `${process.cwd()}/qemu-system-x86_64`, cpus: 1,
      adapter_type: 'virtio-net-pci', linked_clone: true, ...properties,
    },
  };
}

async function waitServer() {
  for (let attempt = 0; attempt < 120 && server.exitCode === null; attempt++) {
    let version;
    try { version = await request('GET', '/version'); } catch { /* not listening yet */ }
    if (version) {
      if (version.version !== '2.2.61') throw new Error(`wrong GNS3 version: ${version.version}`);
      return version.version;
    }
    await delay(100);
  }
  throw new Error('private GNS3 server did not become ready');
}

async function lab() {
  const guests = [];
  let path;
  try {
    const version = await waitServer();
    const { project_id: project } = await request('POST', '/projects', { name: 'Switchyard isolated routed lab' });
    path = `/projects/${project}`;
    const createVM = (name, properties) => request('POST', `${path}/nodes`, qemuNode(name, properties), 60000);
    const alpine = {
      ram: 768, adapters: 1, cdrom_image: 'alpine-virt.iso', kernel_image: 'vmlinuz-virt', initrd: 'initramfs-virt',
      kernel_command_line: 'console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660',
    };
    const segments = [
      { name: 'ingress-a', gateway4: '192.0.2.1', host4: '192.0.2.2', mask4: 25, prefix6: '2001:db8:100' },
      { name: 'egress-a', gateway4: '198.51.100.1', host4: '198.51.100.2', mask4: 30, prefix6: '2001:db8:200', exit: true },
      { name: 'ingress-b', gateway4: '192.0.2.129', host4: '192.0.2.130', mask4: 25, prefix6: '2001:db8:101' },
      { name: 'egress-b', gateway4: '198.51.100.5', host4: '198.51.100.6', mask4: 30, prefix6: '2001:db8:201', exit: true },
    ];
    const router = await createVM('opnsense', {
      ram: 2048, adapters: segments.length, hda_disk_image: 'opnsense-lab.qcow2', hda_disk_interface: 'virtio',
    });
    const transit = await createVM('alpine-transit', { ...alpine, adapters: 2 });
    const endpoints = await Promise.all(segments.map(segment => createVM(segment.name, alpine)));
    const end = (node, adapter_number) => ({ node_id: node.node_id, adapter_number, port_number: 0 });
    const links = [];
    for (const [port, node] of endpoints.entries()) {
      const peer = port === 0 ? transit : node;
      links.push(await request('POST', `${path}/links`, { nodes: [end(router, port), end(peer, 0)] }));
    }
    links.push(await request('POST', `${path}/links`, { nodes: [end(transit, 1), end(endpoints[0], 0)] }));
    const persisted = await request('GET', `${path}/links`);
    if (persisted.length !== links.length || links.some(link => !persisted.some(row => row.link_id === link.link_id))) {
      throw new Error('private project did not persist all isolated links');
    }
    for (const node of [router, transit, ...endpoints]) {
      await request('POST', `${path}/nodes/${node.node_id}/start`, undefined, 60000);
      guests.push(new Guest(node.name, node.console));
    }
    const [pf, linuxRouter, ...linux] = guests;
    await Promise.all([pf.opnsense(), linuxRouter.alpine(), ...linux.map(guest => guest.alpine())]);
    const target4 = '203.0.113.80';
    const target6 = '2001:db8:400::80';
    const transitIngress = { gateway4: '203.0.113.129', host4: '203.0.113.130', mask4: 26, prefix6: '2001:db8:300' };
    const pfIngress = segments[0];
    const configureRouter = async () => {
      for (const [port, segment] of segments.entries()) {
        await pf.run(`ifconfig vtnet${port} inet ${segment.gateway4}/${segment.mask4} up && ` +
          `ifconfig vtnet${port} inet6 ${segment.prefix6}::1/64 no_dad alias`);
      }
      await pf.run('sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1');
      await pf.run(`route -n add -net 203.0.113.128/26 ${pfIngress.host4} && ` +
        `route -n add -inet6 -net ${transitIngress.prefix6}::/64 ${pfIngress.prefix6}::2`);
    };
    await Promise.all([
      configureRouter(),
      linuxRouter.run([
        'ip link set eth0 up', 'ip link set eth1 up', 'sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1',
        'sysctl -w net.ipv6.conf.eth0.accept_dad=0 net.ipv6.conf.eth1.accept_dad=0',
        `ip addr add ${pfIngress.host4}/${pfIngress.mask4} dev eth0`, `ip -6 addr add ${pfIngress.prefix6}::2/64 dev eth0`,
        `ip addr add ${transitIngress.gateway4}/${transitIngress.mask4} dev eth1`, `ip -6 addr add ${transitIngress.prefix6}::1/64 dev eth1`,
        `ip route add default via ${pfIngress.gateway4}`, `ip -6 route add default via ${pfIngress.prefix6}::1`,
      ].join(' && ')),
      ...linux.map((guest, port) => {
        const segment = port === 0 ? transitIngress : segments[port];
        const { mask4, host4, gateway4, prefix6, exit } = segment;
        const setup = [
          'ip link set eth0 up', 'sysctl -w net.ipv6.conf.eth0.accept_dad=0',
          `ip addr add ${host4}/${mask4} dev eth0`, `ip -6 addr add ${prefix6}::2/64 dev eth0`,
          `ip route add default via ${gateway4}`, `ip -6 route add default via ${prefix6}::1`,
        ];
        if (exit) setup.push(`ip link set lo up`, `ip addr add ${target4}/32 dev lo`, `ip -6 addr add ${target6}/128 dev lo`);
        return guest.run(setup.join(' && '));
      }),
    ]);
    const primary = segments[1];
    const alternate = segments[3];
    const ingress = [linux[0], linux[2]];
    const changePath = (action, exit) => pf.run(
      `route -n ${action} -host ${target4} ${exit.host4} && route -n ${action} -inet6 -host ${target6} ${exit.prefix6}::2 && ` +
      `route -n get -host ${target4} | grep -F '${exit.host4}' && route -n get -inet6 -host ${target6} | grep -F '${exit.prefix6}::2'`,
    );
    const dualStack = `ping -c 2 -W 2 ${target4} && ping6 -c 2 -W 2 ${target6}`;
    const checkReachable = () => Promise.all(ingress.map(guest => guest.run(dualStack)));
    await changePath('add', primary);
    await checkReachable();
    const transitLink = `${path}/links/${links[0].link_id}`;
    await request('PUT', transitLink, { suspend: true });
    await Promise.all([
      ingress[0].run(`ping -c 1 -W 1 ${transitIngress.gateway4} && ping6 -c 1 -W 1 ${transitIngress.prefix6}::1 && ` +
        `! ping -c 1 -W 1 ${target4} && ! ping6 -c 1 -W 1 ${target6}`),
      ingress[1].run(dualStack),
    ]);
    await request('PUT', transitLink, { suspend: false });
    await checkReachable();
    const primaryLink = `${path}/links/${links[1].link_id}`;
    await request('PUT', primaryLink, { suspend: true });
    await Promise.all(ingress.map(guest => guest.run(
      `! ping -c 1 -W 1 ${target4} && ! ping6 -c 1 -W 1 ${target6} && ping -c 1 -W 1 ${alternate.host4} && ping6 -c 1 -W 1 ${alternate.prefix6}::2`,
    )));
    await changePath('change', alternate);
    await checkReachable();
    await request('PUT', primaryLink, { suspend: false });
    await changePath('change', primary);
    await checkReachable();
    if ((readFileSync('server.log', 'utf8').match(/-enable-kvm/g) ?? []).length < guests.length) throw new Error('KVM launch of all six guests was not observed');
    console.log(`GNS3 ${version}: Alpine 3.24.4 and OPNsense 26.1.11_10 both forwarded IPv4 and IPv6 on one path. The separate ingress reached OPNsense directly.`);
    console.log('Suspending the Linux to OPNsense transit link interrupted the chained ingress while its local gateway and the other ingress remained reachable.');
    console.log('Suspending the real primary uplink broke only the selected path. Both ingresses reached the same dual-stack target via the alternate, then the restored primary.');
  } catch (error) {
    for (const guest of guests) process.stderr.write(`${guest.name} serial tail:\n${guest.buffer.slice(-2500)}\n`);
    throw error;
  } finally {
    for (const guest of guests) guest.console.destroy();
    if (path) {
      try { await request('POST', `${path}/close`); } catch (error) { process.stderr.write(`${error}\n`); }
    }
    server.kill('SIGTERM');
  }
}

lab().catch(error => { process.stderr.write(`${error.stack}\n`); process.exitCode = 1; });
