const { createConnection } = require('node:net');
const { createWriteStream, existsSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

async function until(check, timeout, reason) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = check();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${reason}`);
}

async function run(exchange) {
  const socket = join(exchange, 'console.sock');
  await until(() => existsSync(socket), 8000, 'private QEMU serial socket');
  const console = createConnection({ path: socket });
  console.pipe(createWriteStream(join(exchange, 'opnsense.serial'), { mode: 0o600 }));
  let output = '', failure;
  console.on('data', chunk => {
    output = (output + chunk.toString()).slice(-65536).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
  });
  console.on('error', err => { failure = err; });
  console.on('close', () => { failure ??= new Error('QEMU serial console closed'); });
  const read = (pattern, timeout) => until(() => {
    if (failure) throw failure;
    const found = pattern.exec(output);
    if (found) {
      output = output.slice(found.index + found[0].length);
      return found[1] || found[0];
    }
  }, timeout, pattern);
  const send = line => console.write(`${line}\r`);
  const command = async (line, timeout = 12000) => {
    send(`(${line}); echo SWY_MIXED_RC=$?`);
    const status = await read(/^SWY_MIXED_RC=(\d+)\r?\n/m, timeout);
    if (status !== '0') throw new Error(`Guest command exited with status ${status}: ${line}`);
  };
  const waitFor = filename => until(() => {
    if (failure) throw failure;
    return existsSync(join(exchange, filename));
  }, 30000, filename);
  try {
    await read(/ingle [Uu]ser/, 45000);
    send('2');
    await read(/Enter full pathname of shell|RETURN for \/bin\/sh/, 30000);
    send('');
    await read(/#\s*$/, 20000);
    await command('mount -uw / && mount -a -t ufs && mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd1 /mnt/probe');
    await command('/bin/sh /mnt/probe/mixed-transit.sh', 30000);
    writeFileSync(join(exchange, 'opnsense-ready'), '', { mode: 0o600 });
    for (const fault of ['fault-v4', 'fault-v6']) {
      await waitFor(fault);
      await command(`/bin/sh /mnt/probe/mixed-transit.sh ${fault}`);
      writeFileSync(join(exchange, `${fault}-pf-rechecked`), '', { mode: 0o600 });
    }
    await waitFor('traffic-done');
    await command('/bin/sh /mnt/probe/pf-evidence.sh');
  } finally {
    console.end();
  }
}

const exchange = process.argv[2];
run(exchange).catch(error => {
  writeFileSync(join(exchange, 'opnsense-failed'), '', { mode: 0o600 });
  process.stderr.write(`${error.stack}\n`);
  process.exitCode = 1;
});
