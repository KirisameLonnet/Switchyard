const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createWriteStream, existsSync, writeFileSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const [exchange, container, fault] = process.argv.slice(2);

async function until(check, timeout, description) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = check();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${description}`);
}

async function publishPrivateJSON(filename, value) {
  const command = spawn('docker', ['exec', '-i', '--user', '10000', container, 'sh', '-ec',
    'umask 077; cat > "$1.tmp"; mv "$1.tmp" "$1"', 'sh', `/tmp/${filename}`],
  { stdio: ['pipe', 'inherit', 'inherit'] });
  command.stdin.end(`${value}\n`);
  const [code] = await once(command, 'close');
  if (code !== 0) throw new Error(`Could not publish ${filename}`);
}

async function privateControlText(name) {
  const command = spawn('docker', ['exec', '--user', '10000', container, 'cat', `/tmp/${name}`], { stdio: ['ignore', 'pipe', 'inherit'] });
  const chunks = [];
  command.stdout.on('data', chunk => chunks.push(chunk));
  const [code] = await once(command, 'close');
  if (code !== 0) throw new Error('Could not read private native fixture input');
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function run() {
  const path = join(exchange, 'console.sock');
  await until(() => existsSync(path), 8000, 'private OPNsense serial socket');
  const serial = createConnection({ path });
  const transcript = createWriteStream(join(exchange, 'opnsense.serial'), { mode: 0o600 });
  serial.pipe(transcript);
  let output = '', error;
  serial.on('data', chunk => {
    output = (output + chunk.toString('utf8')).slice(-65536).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
  });
  serial.on('error', failure => { error = failure; });
  serial.on('close', () => { error ??= new Error('OPNsense serial disconnected'); });
  const read = (pattern, timeout) => until(() => {
    const match = pattern.exec(output);
    if (match) {
      output = output.slice(match.index + match[0].length);
      return match[1] ?? match[0];
    }
    const exit = /^SWY_MIXED_GUEST_EXIT=(\d+)\r?\n/m.exec(output);
    if (exit) throw new Error(`OPNsense mixed fixture exited with ${exit[1]}`);
    if (error) throw error;
  }, timeout, pattern);
  const send = line => serial.write(`${line}\r`);
  try {
    await read(/ingle [Uu]ser/, 45000);
    send('2');
    await read(/Enter full pathname of shell|RETURN for \/bin\/sh/, 30000);
    send('');
    await read(/#\s*$/, 20000);
    send('mount -uw / && mount -a -t ufs && mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd1 /mnt/probe');
    await read(/\n[^\r\n]*#\s*$/, 12000);
    send('/bin/sh /mnt/probe/mixed-work.sh; echo SWY_MIXED_GUEST_EXIT=$?');
    for (const family of ['ipv4', 'ipv6']) {
      const observed = await read(new RegExp(`^([^\\r\\n]*"switchyardFixture":"mixed-pf-observation","family":"${family}"[^\\r\\n]*)\\r?\\n`, 'm'), 60000);
      JSON.parse(observed);
      await publishPrivateJSON(`mixed-pf-${family}.json`, observed);
    }
    if (fault === 'opnsense-unsigned') {
      const unsigned = await read(/^(\{"switchyardFixture":"mixed-pf-unsigned"[^\r\n]*)\r?\n/m, 55000);
      const { permit } = JSON.parse(unsigned);
      await publishPrivateJSON('mixed-unsigned-activation.json', JSON.stringify(permit));
      await until(() => {
        if (error) throw error;
        return existsSync(join(exchange, 'resume-unsigned'));
      }, 50000, 'controller to observe the expired unsigned PF activation');
      send('SWY_MIXED_RESUME_UNSIGNED');
    }
    await read(/^SWY_MIXED_PF_ACTIVE\r?\n/m, 70000);
    writeFileSync(join(exchange, 'opnsense-active'), '', { mode: 0o600 });
    if (fault === 'recovery-source' || fault === 'recovery-takeover') {
      await until(() => existsSync(join(exchange, 'recovery-source-start')), 40000, 'sealed native recovery source');
      send('SWY_MIXED_RECOVERY_SOURCE');
      await read(/^SWY_MIXED_RECOVERY_PROJECTION_READY\r?\n/m, 15000);
      const projected = spawn('docker', ['exec', '--user', '10000', container, 'cat', '/tmp/mixed-native-recovery-pf-url'], { stdio: ['ignore', 'pipe', 'inherit'] });
      const chunks = [];
      projected.stdout.on('data', chunk => chunks.push(chunk));
      const [code] = await once(projected, 'close');
      if (code !== 0) throw new Error('Could not read the exact PF recovery projection');
      const projectionURL = Buffer.concat(chunks).toString('utf8').trim();
      if (!/^http:\/\/10\.0\.2\.2:\d+\/projection$/.test(projectionURL)) throw new Error('Invalid private projection URL');
      send(projectionURL);
      // Signed JSON contains uint64 cluster IDs. Keep the exact payload;
      // parsing and stringifying through JS numbers would change its signature.
      const observed = await read(/^\{"switchyardFixture":"mixed-pf-route-recovery","proof":(\{[^\r\n]*\})\}\r?\n/m, 30000);
      await publishPrivateJSON('mixed-native-recovery-pf.json', observed);
    }
    if (fault === 'recovery-takeover') {
      await until(() => existsSync(join(exchange, 'takeover-start')), 65000, 'restored native takeover challenge');
      const bundleURL = await privateControlText('mixed-native-takeover-pf-url');
      if (!/^http:\/\/10\.0\.2\.2:\d+\/bundle\/[0-9a-f]{48}\.tar$/.test(bundleURL)) throw new Error('Invalid private takeover bundle URL');
      send('SWY_MIXED_TAKEOVER');
      send(bundleURL);
      const observed = await read(/^\{"switchyardFixture":"mixed-pf-route-takeover","proof":(\{[^\r\n]*\})\}\r?\n/m, 40000);
      await publishPrivateJSON('mixed-native-takeover-pf.json', observed);
      await until(() => existsSync(join(exchange, 'takeover-authority-active')), 60000, 'independently active successor');
      send('SWY_MIXED_TAKEOVER_ACTIVE');
      await read(/^SWY_MIXED_PF_TAKEOVER_ACTIVE\r?\n/m, 25000);
      writeFileSync(join(exchange, 'opnsense-takeover-active'), '', { mode: 0o600 });
    }
    if (fault === 'upgrade' || fault === 'recovery-takeover') {
      for (const version of (fault === 'upgrade' ? [2, 3] : [2])) {
        await until(() => existsSync(join(exchange, `upgrade-snapshot-${version}`)), 90000, 'next native capability snapshot');
        send(`SWY_MIXED_UPGRADE_SNAPSHOT_${version}`);
        for (const family of ['ipv4', 'ipv6']) {
          const observed = await read(new RegExp(`^([^\\r\\n]*"switchyardFixture":"mixed-pf-observation","family":"${family}"[^\\r\\n]*)\\r?\\n`, 'm'), 20000);
          JSON.parse(observed);
          await publishPrivateJSON(`mixed-upgrade-${version}-pf-${family}.json`, observed);
        }
        await until(() => existsSync(join(exchange, `upgrade-start-${version}`)), 30000, 'new mixed publication');
        send(`SWY_MIXED_UPGRADE_START_${version}`);
        const active = await read(/^SWY_MIXED_PF_UPGRADE_ACTIVE=(\d+)\r?\n/m, 70000);
        if (Number(active) !== version) throw new Error('different native PF version');
        if (fault === 'recovery-takeover') {
          await read(/^SWY_MIXED_PF_RETIRED_REJECTED\r?\n/m, 18000);
          writeFileSync(join(exchange, 'opnsense-retired-rejected'), '', { mode: 0o600 });
        }
      }
    }
    if (fault === 'linux-confirmed') {
      await until(() => existsSync(join(exchange, 'check-offline')), 60000, 'Work listeners stopped');
      send('SWY_MIXED_CHECK_OFFLINE');
      await read(/^SWY_MIXED_PF_OFFLINE_CHECKED\r?\n/m, 18000);
      await publishPrivateJSON('mixed-authority-offline-checked', 'true');
      await until(() => existsSync(join(exchange, 'check-held')), 60000, 'PF dependency protection');
      send('SWY_MIXED_CHECK_HELD');
      await read(/^SWY_MIXED_PF_NATIVE_HELD\r?\n/m, 12000);
      await publishPrivateJSON('mixed-pf-native-held', 'true');
      await until(() => existsSync(join(exchange, 'resume-guard')), 45000, 'operator-approved PF resume');
      send('SWY_MIXED_RESUME_GUARD');
      await read(/^SWY_MIXED_PF_NATIVE_RESUMED\r?\n/m, 24000);
    }
    if (fault === 'opnsense-confirmed') {
      await until(() => existsSync(join(exchange, 'edit-confirmed')), 90000, 'confirmed baseline traffic and bounded Work outage');
      send('SWY_MIXED_EDIT_CONFIRMED');
      await read(/^SWY_MIXED_PF_CONFLICT_EDITED\r?\n/m, 18000);
      await publishPrivateJSON('mixed-confirmed-gateway-edited', 'true');
      await until(() => existsSync(join(exchange, 'restore-confirmed')), 45000, 'verified native conflict');
      send('SWY_MIXED_RESTORE_CONFIRMED');
      await read(/^SWY_MIXED_PF_CONFLICT_RESTORED\r?\n/m, 18000);
      await publishPrivateJSON('mixed-confirmed-gateway-restored', 'true');
    }
    await until(() => {
      if (error) throw error;
      return existsSync(join(exchange, 'traffic-complete'));
    }, fault === 'linux-unsigned' ? 75000 : fault === 'opnsense-confirmed' ? 60000 : 30000, 'mixed TCP packets');
  } finally {
    serial.destroy();
    await new Promise(resolve => transcript.end(resolve));
  }
}

run().catch(error => {
  writeFileSync(join(exchange, 'opnsense-failed'), '', { mode: 0o600 });
  process.stderr.write(`${error.stack}\n`);
  process.exitCode = 1;
});
