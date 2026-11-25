const { spawn } = require('node:child_process');
const { createWriteStream } = require('node:fs');

const phases = {
  sets: [
    'opnsense-update -bk -r 26.1.11 -l /mnt/offline/sets',
    'for part in base kernel; do grep -x 26.1.11 "/usr/local/opnsense/version/$part" || exit 1; done',
  ],
  packages: [
    'uname -r | grep -x 14.3-RELEASE-p16',
    'mkdir -p /tmp/offline-repos',
    'printf "%s\\n" \'SwitchyardOffline: { url:"file:///mnt/offline/repo",\' > /tmp/offline-repos/offline.conf',
    'printf "%s\\n" \'signature_type:"fingerprints", fingerprints:"/usr/local/etc/pkg/fingerprints/OPNsense", enabled:yes }\' >> /tmp/offline-repos/offline.conf',
    'pkg-static -R /tmp/offline-repos update -f',
    'pkg-static -R /tmp/offline-repos install -r SwitchyardOffline -y opnsense-26.1.11_10 os-frr-1.53_3',
  ],
  verify: [
    'uname -r | grep -x 14.3-RELEASE-p16',
    'opnsense-version | grep -x "OPNsense 26.1.11_10 (amd64)"',
    'pkg-static query "%n %v" opnsense | grep -x "opnsense 26.1.11_10"',
    'pkg-static query "%n %v" frr10 | grep -x "frr10 10.6.1"',
    'pkg-static query "%n %v" os-frr | grep -x "os-frr 1.53_3"',
    'test -d /usr/local/opnsense/mvc/app/models/OPNsense/Quagga',
    'kldstat -n pf.ko || kldload pf',
    'pfctl -e && pfctl -s info | grep "^Status: Enabled"',
    'zebra --version | grep -x "zebra version 10.6.1"',
    'bgpd --version | grep -x "bgpd version 10.6.1"',
  ],
  inspect: [
    'mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd2 /mnt/probe',
    '/bin/sh /mnt/probe/observe.sh',
  ],
};
const phase = process.argv[2];
if (!Object.hasOwn(phases, phase)) process.exit(2);
const commands = [
  'mount -uw / && mount -a -t ufs',
  'mkdir -p /mnt/offline && mount -t cd9660 -o ro /dev/vtbd1 /mnt/offline',
  ...phases[phase],
  'sync',
];
const vm = spawn('/toolkit/usr/bin/qemu-system-x86_64', [
  '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '2048', '-smp', '2',
  '-nodefaults', '-nic', 'none', '-display', 'none', '-serial', 'stdio', '-no-reboot',
  '-L', '/toolkit/usr/share/qemu',
  '-drive', 'if=virtio,format=qcow2,file=/work/os.qcow2',
  '-drive', 'if=virtio,format=raw,readonly=on,file=/media/offline.iso',
  ...(phase === 'inspect' ? ['-drive', 'if=virtio,format=raw,readonly=on,file=/work/observer.iso'] : []),
], { stdio: ['pipe', 'pipe', 'pipe'] });
vm.stdout.pipe(createWriteStream(`${phase}-serial.log`, { mode: 0o600 }));
vm.stderr.pipe(createWriteStream(`${phase}-qemu.log`, { mode: 0o600 }));

let state = 'loader';
let observed = '';
let successful = false;
const deadline = setTimeout(() => vm.kill('SIGTERM'), 300_000);
const send = command => vm.stdin.write(`${command}\r`);
function sendStep() {
  const command = commands.shift();
  send(`(${command}) && echo SWY_GUEST_STEP_OK || echo SWY_GUEST_STEP_FAILED`);
}
vm.stdout.on('data', chunk => {
  observed = (observed + chunk.toString()).slice(-30_000).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
  if (state === 'loader' && /ingle [Uu]ser/.test(observed)) {
    state = 'shell';
    send('2');
  } else if (state === 'shell' && /Enter full pathname of shell|RETURN for \/bin\/sh/.test(observed)) {
    state = 'ready';
    observed = '';
    send('');
  } else if (state === 'ready' && /#\s*$/.test(observed)) {
    state = 'run';
    observed = '';
    sendStep();
  } else if (state === 'run' && /\nSWY_GUEST_STEP_(OK|FAILED)\r?\n/.test(observed)) {
    const ok = /\nSWY_GUEST_STEP_OK\r?\n/.test(observed);
    observed = '';
    if (ok && commands.length !== 0) {
      sendStep();
    } else {
      successful = ok;
      state = 'shutdown';
      send('shutdown -p now');
    }
  }
});
vm.on('error', error => {
  console.error(error.message);
});
vm.on('close', code => {
  clearTimeout(deadline);
  if (!successful || code !== 0) process.exitCode = 1;
});
