const { spawn } = require('node:child_process');
const { createWriteStream, existsSync, openSync } = require('node:fs');
const { createConnection } = require('node:net');
const { setTimeout: delay } = require('node:timers/promises');

async function run() {
  const qemuLog = openSync('qemu.log', 'w');
  const qemu = spawn('/toolkit/usr/bin/qemu-system-x86_64', [
    '-nodefaults', '-enable-kvm', '-cpu', 'host', '-m', '512', '-smp', '2',
    '-display', 'none', '-nic', 'none', '-monitor', 'none',
    '-serial', 'unix:/work/console,server=on,wait=on',
    '-drive', 'if=virtio,format=qcow2,file=/work/os.qcow2',
    '-drive', 'if=virtio,format=raw,readonly=on,file=/work/payload.img',
  ], { stdio: ['ignore', qemuLog, qemuLog] });
  const log = createWriteStream('serial.log', { flags: 'wx' });
  let console;
  let timeout;
  try {
    const deadline = Date.now() + 5000;
    while (!existsSync('/work/console') && qemu.exitCode === null && Date.now() < deadline) {
      await delay(50);
    }
    console = createConnection('/work/console');
    await new Promise((resolve, reject) => {
      const deadline = process.argv[2] === 'lease-prepare' ? 150000 : 60000;
      timeout = setTimeout(() => reject(new Error('OpenWrt verification timed out')), deadline);
      let buffer = '';
      let activated = false;
      let started = false;
      console.on('error', reject);
      console.on('end', () => reject(new Error('OpenWrt serial disconnected')));
      console.on('data', chunk => {
        log.write(chunk);
        buffer = (buffer + chunk.toString()).slice(-8192);
        if (!activated && buffer.includes('Please press Enter to activate this console')) {
          activated = true;
          console.write('\r');
        }
        if (!started && /(?:^|\r?\n)root@[^\s:]+:[^\r\n#]*# /.test(buffer)) {
          started = true;
          console.write("echo SWY_OPENWRT_BOUNDARY_BEGIN; mkdir /tmp/swy && mount -t ext4 -o ro /dev/vdb /tmp/swy && sh /tmp/swy/verify.sh; rc=$?; printf 'SWY_OPENWRT_BOUNDARY_%s=%s\\n' END \"$rc\"\r");
        }
        const result = buffer.match(/\r?\nSWY_OPENWRT_BOUNDARY_END=(\d+)\r?\n/);
        if (!result) return;
        if (result[1] === '0') resolve();
        else reject(new Error(`OpenWrt verification returned ${result[1]}`));
      });
    });
  } finally {
    clearTimeout(timeout);
    console?.destroy();
    qemu.kill();
    await new Promise(resolve => log.end(resolve));
  }
}

run().catch(err => {
  process.stderr.write(`${err.stack}\n`);
  process.exitCode = 1;
});
