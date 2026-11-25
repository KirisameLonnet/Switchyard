'use strict';

const { spawn } = require('node:child_process');
const { createWriteStream } = require('node:fs');

const qemu = spawn('/toolkit/usr/bin/qemu-system-x86_64', [
  '-enable-kvm', '-cpu', 'host', '-m', '768', '-no-reboot', '-nic', 'none',
  '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
  '-kernel', '/work/boot/vmlinuz-virt', '-initrd', '/work/boot/initramfs-virt',
  '-cdrom', '/media/alpine.iso',
  '-drive', 'file=/work/fixture.iso,format=raw,if=ide,index=3,media=cdrom,readonly=on',
  '-append', 'console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660',
], { env: { PATH: '/usr/bin', LD_LIBRARY_PATH: '/toolkit/usr/lib' } });
const transcript = createWriteStream('/work/wireguard-serial.log', { mode: 0o600 });
qemu.stderr.pipe(process.stderr);
qemu.stdout.pipe(transcript);
qemu.stdin.on('error', () => { process.exitCode = 1; });

let console = '';
let step = 0;
let outcome;
const deadline = setTimeout(() => qemu.kill('SIGTERM'), 55000);
qemu.stdout.on('data', chunk => {
  console = (console + chunk.toString('utf8')).slice(-32768);
  if (step === 0 && /localhost login: *$/.test(console)) {
    step++;
    console = '';
    qemu.stdin.write('root\n');
  }
  if (step === 1 && /localhost:~# /.test(console)) {
    step++;
    console = '';
    qemu.stdin.write('mkdir /mnt/switchyard; mount -r -t iso9660 /dev/sr1 /mnt/switchyard && sh /mnt/switchyard/fixture.sh; echo SWY_WG_RESULT=$?\n');
  }
  if (step === 2) {
    const result = /\nSWY_WG_RESULT=(\d+)\r?\n/.exec(console);
    if (result) {
      step++;
      outcome = Number(result[1]);
      qemu.stdin.write('poweroff -f\n');
    }
  }
});
qemu.on('error', error => { process.stderr.write(`${error}\n`); process.exitCode = 1; });
qemu.on('close', code => {
  clearTimeout(deadline);
  transcript.end();
  if (code !== 0 || outcome !== 0) process.exitCode = 1;
});
