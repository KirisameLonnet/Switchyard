const { execFile, execFileSync } = require('node:child_process');
const { createWriteStream, existsSync, readFileSync, writeFileSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');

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

async function runLuciBrowser() {
  const executable = process.env.SWITCHYARD_OPENWRT_CHROMIUM;
  if (!executable) throw new Error('OpenWrt fixture is missing its Chromium executable');
  const args = ['-Urn', '/bin/sh', '-ec', `
    ip link set lo up
    test "$(ip -o link show | wc -l)" -eq 1
    exec "$@"
  `, 'sh', 'node', join(__dirname, 'openwrt_apply_browser.cjs'), join(directory, 'luci.sock'),
  join(directory, 'browser-password'), executable, readFileSync(join(directory, 'browser-pin'), 'utf8')];
  try {
    const { stdout } = await promisify(execFile)('unshare', args, { timeout: 45000, maxBuffer: 64 << 10 });
    process.stdout.write(stdout);
  } catch (error) {
    throw new Error((error.stderr ?? '').trim() || 'isolated Chromium did not finish the native LuCI Apply');
  }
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
  async function checkPackets(phase) {
    writeFileSync(join(directory, `packets-${phase}`), '', { flag: 'wx', mode: 0o600 });
    await until(() => {
      if (existsSync(join(directory, 'packet-in-failed')) || existsSync(join(directory, 'packet-out-failed'))) {
        throw new Error(`An isolated packet peer failed during ${phase}`);
      }
      return existsSync(join(directory, `packets-${phase}-checked`));
    }, 18000, `real ${phase} packet probes`);
    send(`SWY_PACKET_CHECKED_${phase}`);
  }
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
  async function openShell() {
    await read(/(Please press Enter to activate this console)/, 55000, 'stock guest console');
    send('');
    await read(/(root@[^\s:]+:[^\r\n#]*# )/, 12000, 'stock root shell');
  }
  async function runGuestScript(script) {
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      send('\x15echo SWY_READY');
      try {
        await read(/^(SWY_READY)\r?\n/m, 1800, 'serial shell input acknowledgement');
        break;
      } catch (err) {
        if (exit || attempt === 3) throw err;
      }
    }
    send('mkdir /tmp/swy; echo SWY_DIR=$?');
    const dir = await read(/^SWY_DIR=(\d+)\r?\n/m, 6000, 'guest mount directory');
    if (dir !== '0') throw new Error(`OpenWrt mount directory failed: ${dir}`);
    send('mount -t ext4 -r /dev/vdb /tmp/swy; echo SWY_MOUNT=$?');
    const mount = await read(/^SWY_MOUNT=(\d+)\r?\n/m, 8000, 'read-only payload mount');
    if (mount !== '0') throw new Error(`OpenWrt payload mount failed: ${mount}`);
    send(`sh /tmp/swy/${script}; echo SWY_OPENWRT_EXIT=$?`);
  }
  try {
    await openShell();
    await runGuestScript('verify.sh');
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
    const boundary = /^SWY_OPENWRT_(?:RESULT|REBOOT|PACKETS|LUCI|SIGNED|ROUTE_PREP|ROUTED_SIGNED|ROUTED_REBOOT|EXIT)=(.+)\r?\n/m;
    let result = await read(boundary, 75000, 'verified native activation or recovery');
    if (result === 'before') {
      for (const phase of ['before', 'after']) {
        if (result !== phase) throw new Error(`Unexpected OpenWrt packet phase: ${result}`);
        await checkPackets(phase);
        result = await read(boundary, 30000, 'native result after real packet probes');
        if (result === 'ready' && phase === 'before') {
          await runLuciBrowser();
          send('SWY_LUCI_APPLIED');
          result = await read(boundary, 25000, 'native readback after LuCI Apply');
        }
      }
    }
    if (result === 'confirmed-reboot' || result === 'pending-reboot') {
      await openShell();
      await runGuestScript('verify-reboot.sh');
      result = await read(/^SWY_OPENWRT_(?:RESULT|EXIT)=(.+)\r?\n/m, 50000, 'native firmware boot and replay assertions');
    }
    if (result.startsWith('{') && JSON.parse(result).installation) {
      publish('/tmp/swy-openwrt-proof.json', JSON.parse(result));
      await until(() => {
        try {
          execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', '/tmp/swy-openwrt-report'], { timeout: 4000 });
          return true;
        } catch { return false; }
      }, 20000, 'rejection of tampered signed OpenWrt observations');
      send('SWY_OPENWRT_REPORT');
      const reported = await read(/^SWY_OPENWRT_(?:REPORTED|EXIT)=(.+)\r?\n/m, 26000, 'actual OpenWrt reports to both Work replicas');
      if (reported !== 'ok') throw new Error(`OpenWrt report failed: ${reported}`);
      publish('/tmp/swy-openwrt-reported', true);
      result = await read(boundary, 25000, 'native result after signed confirmation');
    }
    if (result.startsWith('{') && JSON.parse(result).candidateDefinitionsSha256) {
      publish('/tmp/swy-openwrt-routed-preparation.json', JSON.parse(result));
      await until(() => {
        try {
          execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', '/tmp/swy-openwrt-routed-published'], { timeout: 4000 });
          return true;
        } catch { return false; }
      }, 24000, 'verified route publication');
      send('SWY_OPENWRT_ROUTE_PUBLISHED');
      const next = await read(boundary, 35000, 'native routed signature or pending reboot');
      if (process.env.SWITCHYARD_OPENWRT_ROUTED_REBOOT === '1') {
        if (next !== 'pending') throw new Error(`Missing pending OpenWrt routed reboot: ${next}`);
        await openShell();
        await runGuestScript('routed-reboot.sh');
        const phase = await read(boundary, 36000, 'restored routed blocking packets');
        if (phase !== 'routed-boot-restored') throw new Error(`Missing restored route packet checkpoint: ${phase}`);
        await checkPackets(phase);
        const recovered = await read(/^SWY_OPENWRT_(?:ROUTED_RESTORED|EXIT)=(.+)\r?\n/m, 8000, 'durable routed rollback after reboot');
        publish('/tmp/swy-openwrt-routed-reboot.json', JSON.parse(recovered));
        result = await read(boundary, 8000, 'native reboot result');
      } else {
        if (!next.startsWith('{') || JSON.parse(next).installation?.schemaVersion !== 'switchyard.openwrt-routed-installation.v1') {
          throw new Error(`OpenWrt routed signature failed: ${next}`);
        }
        publish('/tmp/swy-openwrt-routed-proof.json', JSON.parse(next));
        await until(() => {
          try {
            execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', '/tmp/swy-openwrt-routed-report'], { timeout: 4000 });
            return true;
          } catch { return false; }
        }, 24000, 'routed signature checks');
        send('SWY_OPENWRT_ROUTED_REPORT');
        const reported = await read(/^SWY_OPENWRT_(?:ROUTED_REPORTED|EXIT)=(.+)\r?\n/m, 26000, 'actual routed reports to both Work replicas');
        if (reported !== 'ok') throw new Error(`OpenWrt routed report failed: ${reported}`);
        publish('/tmp/swy-openwrt-routed-reported', true);
        result = await read(boundary, 30000, 'native routed packet activation');
        for (const phase of ['routed-active', 'routed-reload', 'routed-link-down', 'routed-link-restored', 'routed-terminal', 'routed-guard']) {
          if (result !== phase) throw new Error(`Unexpected OpenWrt routed packet phase: ${result}`);
          await checkPackets(phase);
          result = await read(boundary, 30000, 'native result after routed packet probes');
        }
      }
    }
    if (!result.startsWith('{')) throw new Error(`OpenWrt application failed: ${result}`);
    const status = await read(/^SWY_OPENWRT_EXIT=(\d+)\r?\n/m, 4000, 'exiting the native assertions');
    if (status !== '0') throw new Error(`OpenWrt native assertions exited with ${status}`);
    publish('/tmp/swy-openwrt-result.json', JSON.parse(result));
    if (process.env.SWITCHYARD_OPENWRT_TEST_APPLY === 'successor') {
      send('sh /tmp/swy/successor.sh; echo SWY_OPENWRT_EXIT=$?');
      const packet = /^SWY_OPENWRT_(?:PACKETS|EXIT)=(.+)\r?\n/m;
      if (await read(packet, 35000, 'established connections before successor') !== 'preupdate') {
        throw new Error('Missing pre-update packet checkpoint');
      }
      await checkPackets('preupdate');
      for (const phase of ['update', 'rollback', 'reboot', 'remove', 'conflict']) {
        const nextBoundary = /^SWY_OPENWRT_(?:NEXT_OBSERVATION|NEXT_RESULT|EXIT)=(.+)\r?\n/m;
        const observed = await read(nextBoundary, 35000, phase + ' native observation');
        if (!observed.startsWith('{')) throw new Error('Missing successor observation during ' + phase);
        publish('/tmp/swy-openwrt-' + phase + '-observation.json', JSON.parse(observed));
        await until(() => {
          try {
            execFileSync('docker', ['exec', '--user', '10000', control, 'test', '-f', '/tmp/swy-openwrt-' + phase + '-issued'], { timeout: 4000 });
            return true;
          } catch { return false; }
        }, 23000, phase + ' formal permit');
        send('SWY_OPENWRT_NEXT_' + phase);
        if (phase === 'reboot') {
          const ready = await read(/^SWY_OPENWRT_(?:NEXT_REBOOT|EXIT)=(.+)\r?\n/m, 22000, 'unconfirmed successor before reboot');
          if (ready !== 'ready') throw new Error('Missing reboot checkpoint');
          await openShell();
          await runGuestScript('successor.sh resume');
        }
        if (phase !== 'conflict') {
          if (await read(packet, 45000, phase + ' packet checkpoint') !== phase) {
            throw new Error('Missing packet checkpoint during ' + phase);
          }
          await checkPackets(phase);
        }
        const outcome = await read(nextBoundary, 36000, phase + ' native outcome');
        const failed = ['rollback', 'reboot', 'conflict'].includes(phase);
        if (failed ? outcome !== 'true' : !outcome.startsWith('{')) {
          throw new Error('Native successor failed during ' + phase);
        }
        publish('/tmp/swy-openwrt-' + phase + '-result.json', JSON.parse(outcome));
      }
      if (await read(/^SWY_OPENWRT_EXIT=(\d+)\r?\n/m, 4000, 'successor assertions exit') !== '0') {
        throw new Error('OpenWrt successor assertions failed');
      }
    }
  } finally {
    socket.destroy();
    await new Promise(resolve => log.end(resolve));
  }
}

run().catch(err => {
  process.stderr.write(`${err.stack}\n`);
  process.exitCode = 1;
});
