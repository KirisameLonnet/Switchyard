'use strict';

const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const { createWriteStream, existsSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');

const [exchange, container, mode] = process.argv.slice(2);
const docker = promisify(execFile);

async function until(read, deadline, what) {
  for (const stop = Date.now() + deadline; Date.now() < stop;) {
    const result = await read();
    if (result) return result;
    await delay(100);
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function publish(file, value) {
  JSON.parse(value);
  const cmd = spawn('docker', ['exec', '-i', '--user', '10000', container, 'sh', '-ec',
    'umask 077; cat > "$1.tmp"; mv "$1.tmp" "$1"', 'sh', file], { stdio: ['pipe', 'inherit', 'inherit'] });
  cmd.stdin.end(`${value}\n`);
  const [status] = await once(cmd, 'close');
  if (status !== 0) throw new Error(`could not publish ${file}`);
}

async function readControlFile(path) {
  try {
    const reply = await docker('docker', ['exec', '--user', '10000', container, 'cat', path], { timeout: 2000 });
    return reply.stdout;
  } catch (err) {
    if (err.code !== 1) throw err;
  }
}

async function run() {
  const path = join(exchange, 'console.sock');
  await until(() => existsSync(path), 8000, 'isolated KVM console socket');
  const serial = createConnection({ path });
  const transcript = createWriteStream(join(exchange, 'native.serial'), { mode: 0o600 });
  serial.pipe(transcript);
  let buffer = '', error;
  serial.on('data', chunk => { buffer = (buffer + chunk.toString('utf8')).slice(-65536); });
  serial.on('error', err => { error = err; });
  serial.on('close', () => { error ??= new Error('WireGuard guest console closed'); });
  const read = (pattern, deadline, label) => until(() => {
    const match = pattern.exec(buffer);
    if (match) {
      buffer = buffer.slice(match.index + match[0].length);
      return match;
    }
    const failed = /^SWY_WG_LIVE_RESULT=([1-9]\d*)\r?\n/m.exec(buffer);
    if (failed) throw new Error(`signed WireGuard guest failed with status ${failed[1]}`);
    if (error) throw error;
  }, deadline, label);
  const send = value => serial.write(`${value}\n`);
  async function sendConfig(path) {
    const config = await until(() => readControlFile(path), 45000, path);
    const lines = Buffer.from(config).toString('base64').match(/.{1,256}/g);
    for (const line of lines) {
      send(line);
      await read(/^SWY_WG_CHUNK_READ\r?\n/m, 2500, 'guest config chunk acknowledgement');
    }
    send('');
  }
  async function readReceipt() {
    return (await read(/^SWY_WG_SIGNED_RECEIPT=(\{[^\r\n]+\})\r?\n/m, 45000, 'signed native result'))[1];
  }
  try {
    await read(/localhost login: */, 42000, 'signed Alpine boot');
    send('root');
    await read(/localhost:~# /, 8000, 'isolated root console');
    send('mkdir /mnt/switchyard; mount -r -t iso9660 /dev/sr1 /mnt/switchyard && sh /mnt/switchyard/fixture.sh; echo SWY_WG_LIVE_RESULT=$?');
    const [, inputs] = await read(/^SWY_WG_FROZEN_INPUTS=(\{[^\r\n]+\})\r?\n/m, 35000, 'frozen native input envelope');
    const [, scope] = await read(/^SWY_WG_LIVE_SCOPE=(\{[^\r\n]+\})\r?\n/m, 8000, 'native scope');
    await read(/^SWY_WG_AWAIT_CONFIG\r?\n/m, 8000, 'guest waiting for the formal permit');
    await publish('/tmp/wg-native-scope.json', scope);
    await publish('/tmp/wg-native-inputs.json', inputs);
    for (const path of ['/tmp/wg-native-wrong-scope.json', '/tmp/wg-native-config.json']) {
      await sendConfig(path);
    }
    const receipt = await readReceipt();
    if (mode === 'serve-wireguard-choice-node') {
      await publish('/tmp/wg-native-receipt.json', receipt);
      for (const stage of ['standby', 'blocked', 'return']) {
        const [, frozen] = await read(/^SWY_WG_FROZEN_INPUTS=(\{[^\r\n]+\})\r?\n/m, 35000, `${stage} frozen observations`);
        await read(new RegExp(`^SWY_WG_AWAIT_CONFIG=${stage}\\r?\\n`, 'm'), 8000, `${stage} stage`);
        await publish(`/tmp/wg-choose-${stage}-inputs.json`, frozen);
        await sendConfig(`/tmp/wg-choose-${stage}-config.json`);
        await publish(`/tmp/wg-choose-${stage}-receipt.json`, await readReceipt());
      }
      await read(/^SWY_WG_LIVE_RESULT=0\r?\n/m, 8000, 'guest completion');
      process.stdout.write('Real dual-stack counters confirmed primary, independent standby, explicit block, and coordinated recovery to primary.\n');
      return;
    }
    await read(/^SWY_WG_LIVE_RESULT=0\r?\n/m, 8000, 'guest completion');
    await publish('/tmp/wg-native-receipt.json', receipt);
    process.stdout.write('The same signed guest staged and applied the formally released Work. Real dual-stack probes and both native faults passed.\n');
  } finally {
    serial.destroy();
    transcript.end();
    await once(transcript, 'finish');
  }
}

run().catch(error => {
  process.stderr.write(`${error.stack}\n`);
  process.exitCode = 1;
});
