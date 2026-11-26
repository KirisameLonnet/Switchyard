const { execFileSync } = require('node:child_process');
const { createWriteStream, existsSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const [directory, control] = process.argv.slice(2);

function publish(path, value) {
  execFileSync('docker', ['exec', '-i', '--user', '10000', control, 'sh', '-ec',
    'umask 077; cat > "$1.tmp"; mv "$1.tmp" "$1"', 'sh', path], { input: JSON.stringify(value), timeout: 4000 });
}

async function until(ready, timeout, step) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (ready()) return;
    await delay(150);
  }
  throw new Error(`OpenWrt timed out waiting for ${step}`);
}

async function run() {
  const path = join(directory, 'console.sock');
  await until(() => existsSync(path), 8000, 'QEMU serial socket');
  const socket = createConnection(path);
  const log = createWriteStream(join(directory, 'native.serial'), { flags: 'wx', mode: 0o600 });
  socket.on('data', chunk => log.write(chunk));
  let buffer = '';
  let exit;
  socket.on('data', chunk => { buffer = (buffer + chunk.toString()).slice(-64000); });
  socket.on('error', err => { exit = err; });
  socket.on('end', () => { exit ||= new Error('OpenWrt serial disconnected'); });
  function send(line) { socket.write(`${line}\r`); }
  async function read(pattern, timeout, step) {
    let found;
    await until(() => {
      if (exit) throw exit;
      found = buffer.match(pattern);
      return Boolean(found);
    }, timeout, step);
    buffer = buffer.slice(found.index + found[0].length);
    return found[1];
  }
  try {
    await read(/(Please press Enter to activate this console)/, 55000, 'stock guest console');
    send('');
    await read(/(root@[^\s:]+:[^\r\n#]*# )/, 12000, 'stock root shell');
    send('mkdir /tmp/swy && mount -t ext4 -o ro /dev/vdb /tmp/swy && sh /tmp/swy/verify.sh; rc=$?; printf \'SWY_OPENWRT_%s=%s\\n\' EXIT "$rc"');
    const observation = await read(/^SWY_OPENWRT_(?:OBSERVATION|EXIT)=(.+)\r?\n/m, 30000, 'native lease observation');
    if (!observation.startsWith('{')) throw new Error(`OpenWrt observation failed: ${observation}`);
    publish('/tmp/swy-openwrt-observation.json', JSON.parse(observation));
    await until(() => {
      try {
        execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', '/tmp/swy-openwrt-issued'], { timeout: 4000 });
        return true;
      } catch { return false; }
    }, 25000, 'formal permit issuance');
    send('SWY_OPENWRT_RUN');
    const result = await read(/^SWY_OPENWRT_(?:RESULT|EXIT)=(.+)\r?\n/m, 75000, 'verified native activation or recovery');
    if (!result.startsWith('{')) throw new Error(`OpenWrt application failed: ${result}`);
    const status = await read(/^SWY_OPENWRT_EXIT=(\d+)\r?\n/m, 4000, 'exiting the native assertions');
    if (status !== '0') throw new Error(`OpenWrt native assertions exited with ${status}`);
    publish('/tmp/swy-openwrt-result.json', JSON.parse(result));
  } finally {
    socket.destroy();
    await new Promise(resolve => log.end(resolve));
  }
}

run().catch(err => {
  process.stderr.write(`${err.stack}\n`);
  process.exitCode = 1;
});
