const { execFileSync } = require('node:child_process');
const { createWriteStream, existsSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const [directory, control, platform = "openwrt"] = process.argv.slice(2);

async function run() {
  const path = join(directory, 'console.sock');
  const deadline = Date.now() + 150000;
  while (!existsSync(path) && Date.now() < deadline) await delay(100);
  const socket = createConnection(path);
  const log = createWriteStream(join(directory, 'native.serial'), { flags: 'wx', mode: 0o600 });
  let buffer = '', failure;
  socket.on('data', chunk => { log.write(chunk); buffer = (buffer + chunk.toString()).slice(-1000000).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ''); });
  socket.on('error', err => { failure = err; });
  socket.on('end', () => { failure ||= new Error('OpenWrt serial disconnected'); });
  async function read(pattern) {
    while (Date.now() < deadline) {
      if (failure) throw failure;
      const match = buffer.match(pattern);
      if (match) { buffer = buffer.slice(match.index + match[0].length); return match[1]; }
      await delay(100);
    }
    throw new Error('OpenWrt inventory joint test timed out');
  }
  function send(line) { socket.write(`${line}\r`); }
  function publish(path, raw) {
    execFileSync('docker', ['exec', '-i', '--user', '10000', control, 'sh', '-ec',
      'umask 077; cat > "$1.tmp"; mv "$1.tmp" "$1"', 'sh', path], { input: raw, timeout: 4000 });
  }
  async function shell() {
    if (platform === 'opnsense') {
      await read(/(ingle [Uu]ser)/); send('2');
      await read(/(Enter full pathname of shell|RETURN for \/bin\/sh)/); send('');
      await read(/(#\s*$)/);
    } else {
    await read(/(Please press Enter to activate this console)/); send('');
    await read(/(root@[^\s:]+:[^\r\n#]*# )/);
    }
  }
  try {
    await shell();
    if (platform === "opnsense") send("mount -uw / && mount -a -t ufs && mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd1 /mnt/probe && sh /mnt/probe/verify.sh; echo SWY_INVENTORY_EXIT=$?");
    else send("mkdir /tmp/swy && mount -t ext4 -r /dev/vdb /tmp/swy && sh /tmp/swy/verify.sh; echo SWY_INVENTORY_EXIT=$?");
    for (const phase of ['initial', 'renamed', 'deleted', 'recreated', 'other-point', 'rebooted']) {
      if (phase === 'rebooted') {
        await read(/^(SWY_INVENTORY_REBOOT)\r?\n/m);
        await shell();
        send((platform === 'opnsense' ? 'mount -uw / && mount -a -t ufs && ' : '') + 'sh /etc/switchyard/inventory-verify.sh; echo SWY_INVENTORY_EXIT=$?');
      }
      const raw = await read(new RegExp(`^SWY_INVENTORY_(?:${phase}|EXIT)=(.+)\\r?\\n`, 'm'));
      const proof = JSON.parse(raw);
      if (!proof.observation || !proof.signature) throw new Error(`OpenWrt ${phase} failed: ${raw}`);
      // Preserve original JSON numeric spelling; only the trailing line ending is removed.
      publish(`/tmp/inventory-${phase}.json`, raw);
      publish(`/tmp/inventory-${phase}.ready`, 'ready');
      while (Date.now() < deadline) {
        try {
          execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', `/tmp/inventory-checked-${phase}`], { timeout: 4000, stdio: 'ignore' });
          break;
        } catch { await delay(100); }
      }
      if (Date.now() >= deadline) throw new Error(`Control did not accept OpenWrt ${phase}`);
      send(`SWY_INVENTORY_CHECKED_${phase}`);
    }
    await read(/^(SWY_INVENTORY_DONE)\r?\n/m);
  } finally {
    socket.destroy();
    await new Promise(resolve => log.end(resolve));
  }
}
run().catch(err => { process.stderr.write(`${err.stack}\n`); process.exitCode = 1; });
