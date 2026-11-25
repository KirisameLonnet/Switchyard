const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const { existsSync, createWriteStream } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');

const [exchange, container, applyGateway] = process.argv.slice(2);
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
  const cmd = spawn('docker', ['exec', '-i', '--user', '10000', container, 'sh', '-ec',
    'umask 077; cat > "$1.tmp"; mv "$1.tmp" "$1"', 'sh', file], { stdio: ['pipe', 'inherit', 'inherit'] });
  cmd.stdin.end(`${JSON.stringify(value)}\n`);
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
  const console = createConnection({ path });
  const transcript = createWriteStream(join(exchange, 'native.serial'), { mode: 0o600 });
  console.pipe(transcript);
  let buffer = '', error;
  console.on('data', chunk => {
    buffer = (buffer + chunk.toString('utf8')).slice(-32768).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
  });
  console.on('error', err => { error = err; });
  console.on('close', () => { error ??= new Error('console closed'); });
  const read = (pattern, deadline) => until(() => {
    const match = pattern.exec(buffer);
    if (match) {
      buffer = buffer.slice(match.index + match[0].length);
      return match;
    }
    if (error) throw error;
  }, deadline, pattern);
  const send = value => console.write(`${value}\r`);
  try {
    await read(/ingle [Uu]ser/, 45000);
    send('2');
    await read(/Enter full pathname of shell|RETURN for \/bin\/sh/, 30000);
    send('');
    await read(/#\s*$/, 20000);
    send('mount -uw / && mount -a -t ufs && mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd1 /mnt/probe');
    await read(/\n[^\r\n]*#\s*$/, 12000);
    send('/bin/sh /mnt/probe/observe.sh; echo SWY_PF_SHELL_EXIT=$?');
    const [observation] = await read(/^(?:\{"switchyardFixture":"pf-scoped-release",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 100000);
    if (!observation.startsWith('{')) throw new Error(`OPNsense observation failed: ${observation}`);
    await read(/^SWY_PF_AWAIT_REQUEST\r?\n/m, 8000);
    await publish('/tmp/pf-release-observation.json', JSON.parse(observation));
    const request = await until(() => readControlFile('/tmp/pf-node-request.json'), 45000, 'current scoped permit request');
    send(Buffer.from(JSON.stringify(JSON.parse(request))).toString('base64'));
    const [reply] = await read(/^(?:\{"switchyardFixture":"pf-live-node-prepared",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 27000);
    if (!reply.startsWith('{')) throw new Error(`OPNsense node command failed: ${reply}`);
    await publish('/tmp/pf-node-result.json', JSON.parse(reply).result);
    process.stdout.write('Live OPNsense used the shipped node-opnsense-prepare entry point with both actual mTLS authorities.\n');
    process.stdout.write('The guest rejected a foreign lease; its native configuration, active PF, allowed packet and denied packet stayed the same.\n');
    await until(() => readControlFile('/tmp/pf-management-down'), 10000, 'disabled management TLS endpoint');
    send('SWY_PF_MANAGEMENT_DOWN');
    const [denied] = await read(/^(?:SWY_PF_MANAGEMENT_DENIED|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 12000);
    if (!denied.startsWith('SWY_PF_MANAGEMENT_DENIED')) throw new Error(`OPNsense did not refuse management path: ${denied}`);
    await publish('/tmp/pf-management-denied', true);
    await until(() => readControlFile('/tmp/pf-management-up'), 10000, 'restored management TLS endpoint');
    send('SWY_PF_MANAGEMENT_UP');
    const [recovered] = await read(/^(?:\{"switchyardFixture":"pf-management-recovered",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 15000);
    if (!recovered.startsWith('{')) throw new Error(`OPNsense management path did not recover: ${recovered}`);
    await publish('/tmp/pf-management-recovered.json', JSON.parse(recovered).result);
    if (applyGateway === '1' || applyGateway === 'crash-reload' || applyGateway === 'sign-receipt') {
      const [applied] = await read(/^(?:\{"switchyardFixture":"pf-gateway-applied",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 55000);
      if (!applied.startsWith('{')) throw new Error(`OPNsense gateway application failed: ${applied}`);
      await publish('/tmp/pf-gateway-applied.json', JSON.parse(applied).result);
      process.stdout.write('The formal OPNsense agent installed a new PF egress and replayed the native result.\n');
    }
    if (applyGateway === 'sign-receipt') {
      const [, proof] = await read(/^SWY_PF_SIGNED_RECEIPT=(\{[^\r\n]+\})\r?\n/m, 20000);
      await publish('/tmp/pf-gateway-signed.json', JSON.parse(proof));
      process.stdout.write('The live OPNsense agent rejected a wrong key before writing and reproduced the signed readback after losing the initial reply.\n');
    }
    if (applyGateway === 'fail-reload') {
      const [restored] = await read(/^(?:\{"switchyardFixture":"pf-gateway-restored",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 55000);
      if (!restored.startsWith('{')) throw new Error(`OPNsense gateway rollback failed: ${restored}`);
      await publish('/tmp/pf-gateway-restored.json', JSON.parse(restored).result);
      process.stdout.write('The formal OPNsense agent restored only the leased gateway after native reload did not activate it.\n');
    }
    if (applyGateway === 'timeout-reload' || applyGateway === 'conflict-reload') {
      const [restored] = await read(/^(?:\{"switchyardFixture":"pf-gateway-timeout",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 65000);
      if (!restored.startsWith('{')) throw new Error(`OPNsense offline timeout recovery failed: ${restored}`);
      await publish('/tmp/pf-gateway-timeout.json', JSON.parse(restored).result);
      process.stdout.write(applyGateway === 'timeout-reload'
        ? 'The shipped OPNsense service restored the timed-out batch offline and preserved the concurrent native rule and its traffic effect.\n'
        : 'The shipped OPNsense service detected the local edit to a leased rule and preserved the native model, active PF and traffic.\n');
    }
  } finally {
    console.destroy();
    transcript.end();
  }
}

run().catch(error => {
  process.stderr.write(`${error.stack}\n`);
  process.exitCode = 1;
});
