'use strict';

const { createWriteStream, existsSync, readFileSync, renameSync, writeFileSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const directory = process.argv[2];

async function wait(check, timeout, name) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = check();
    if (result) return result;
    if (existsSync(join(directory, 'failed'))) throw new Error('isolated GNS3 stopped');
    await delay(75);
  }
  throw new Error(`Alpine guest timed out waiting for ${name}`);
}

async function run() {
  const path = join(directory, 'linux.sock');
  await wait(() => existsSync(path), 75_000, 'serial socket');
  const console = createConnection(path);
  const transcript = createWriteStream(join(directory, 'linux.serial'), { mode: 0o600 });
  console.pipe(transcript);
  let stream = '', failure;
  console.on('data', chunk => { stream = (stream + chunk.toString()).slice(-65536); });
  console.on('error', error => { failure = error; });
  console.on('end', () => { failure ||= new Error('Alpine guest serial disconnected'); });
  const send = command => console.write(command + '\r');
  const read = (pattern, timeout) => wait(() => {
    if (failure) throw failure;
    const found = pattern.exec(stream);
    if (!found) {
      const failed = /^SWY_LINUX_SETUP=([1-9][0-9]*)\r?\n/m.exec(stream);
      if (failed) throw new Error(`Alpine native setup exited ${failed[1]}`);
      return undefined;
    }
    stream = stream.slice(found.index + found[0].length);
    return found[1] ?? found[0];
  }, timeout, pattern.toString());
  async function command(line, timeout) {
    send(`(${line}); printf '\\nSWY_LINUX_STATUS=%s\\n' "$?"`);
    const status = await read(/^SWY_LINUX_STATUS=(\d+)\r?\n/m, timeout);
    if (status !== '0') throw new Error(`Alpine guest command exited ${status}`);
  }
  try {
    await read(/localhost login: /, 65_000);
    send('root');
    await read(/localhost:~# /, 10_000);
    send('mkdir /mnt/switchyard && mount -t iso9660 -r /dev/sr1 /mnt/switchyard && ' +
      'sh /mnt/switchyard/final_gns3_linux_guest.sh; printf "\\nSWY_LINUX_SETUP=%s\\n" "$?"');
    const local = {};
    for (const label of ['SCOPE', 'CLASS', 'GUARD', 'NFT', 'RETURN4', 'RETURN6']) {
      local[label] = await read(new RegExp(`^SWY_LINUX_${label}=(.+)\\r?\\n`, 'm'), 33_000);
    }
    if (await read(/^SWY_LINUX_SETUP=(\d+)\r?\n/m, 8000) !== '0' ||
        !/^[a-f0-9]{64}$/.test(local.CLASS) || !/^[a-f0-9]{64}$/.test(local.GUARD) || !/^v\d+\.\d+\.\d+$/.test(local.NFT)) {
      throw new Error('invalid native Alpine declaration readback');
    }
    writeFileSync(join(directory, 'linux-readback.tmp'), JSON.stringify({
      scope: JSON.parse(local.SCOPE), classification: local.CLASS, forwarding: local.GUARD, nft: local.NFT,
      return4: JSON.parse(local.RETURN4), return6: JSON.parse(local.RETURN6),
    }) + '\n');
    renameSync(join(directory, 'linux-readback.tmp'), join(directory, 'linux-readback.json'));

    const payload = join(directory, 'linux-client.tar');
    await wait(() => existsSync(join(directory, 'linux-client-ready')), 100_000, 'scoped Linux Work configuration');
    await command('stty -echo; umask 077; : > /tmp/swy-linux-client.b64', 8000);
    const encoded = readFileSync(payload).toString('base64');
    for (const chunk of encoded.match(/.{1,2000}/g)) {
      await command(`printf %s '${chunk}' >> /tmp/swy-linux-client.b64`, 8000);
    }
    await command('base64 -d /tmp/swy-linux-client.b64 | tar xf - -C /tmp && rm /tmp/swy-linux-client.b64 ' +
      '&& test -s /tmp/linux-stage-fixture/first.json', 8000);
    await command('stty echo; /tmp/switchyard node-routed-follow-stages --config /tmp/linux-stage-fixture/first.json ' +
      '--sign-key /tmp/linux-stage-fixture/signing.seed >/tmp/linux-follower.jsonl 2>/tmp/linux-follower.err &', 8000);
    writeFileSync(join(directory, 'linux-following'), '');
    await wait(() => existsSync(join(directory, 'linux-read-rules')), 100_000, 'formal Work and real packet probes');
    await command('/tmp/native-toolkit/nft list table inet route_fixture && cat /tmp/linux-follower.jsonl /tmp/linux-follower.err', 8000);
  } finally {
    console.destroy();
    await new Promise(resolve => transcript.end(resolve));
  }
}

run().catch(error => {
  writeFileSync(join(directory, 'linux-failed'), '');
  console.error(error);
  process.exitCode = 1;
});
