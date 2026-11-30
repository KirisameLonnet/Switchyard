const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const { constants, copyFileSync, existsSync, createWriteStream, rmSync } = require('node:fs');
const { createConnection } = require('node:net');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');

const [exchange, container, applyGateway, qemuContainer] = process.argv.slice(2);
const follow = ['observe-follow', 'observe-follow-expiry', 'observe-follow-conflict'].includes(applyGateway);
const currentObservation = follow || ['observe-receipt', 'observe-readiness', 'observe-successor', 'observe-reboot', 'observe-transport', 'observe-ack-loss'].includes(applyGateway);
const docker = promisify(execFile);

async function until(read, deadline, what, interval = 100) {
  for (const stop = Date.now() + deadline; Date.now() < stop;) {
    const result = await read();
    if (result) return result;
    await delay(interval);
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

async function readControlFile(path, tolerateTimeout = false) {
  try {
    const reply = await docker('docker', ['exec', '--user', '10000', container, 'cat', path], { timeout: tolerateTimeout ? 4000 : 2000 });
    return reply.stdout;
  } catch (err) {
    if (err.code !== 1 && !(tolerateTimeout && err.killed && err.signal === 'SIGTERM')) throw err;
  }
}

async function waitControlFlag(path, seconds) {
  try {
    await docker('docker', ['exec', '--user', '10000', container, 'sh', '-ec', `
      attempt=0
      while [ "$attempt" -lt "$2" ]; do
        if [ -s "$1" ]; then exit 0; fi
        attempt=$((attempt + 1))
        sleep 1
      done
      exit 1
    `, 'sh', path, String(seconds)], { timeout: (seconds + 4) * 1000 });
  } catch (error) {
    throw new Error(`waiting for ${path} failed with code=${error.code} signal=${error.signal} killed=${error.killed}: ${error.stderr || ''}`, { cause: error });
  }
}

async function clickNativeApply(exchange, pin) {
  const chromium = process.env.SWITCHYARD_CHROMIUM;
  if (!chromium) throw new Error('native Web UI fixture requires Chromium');
  const command = spawn('timeout', ['--signal=TERM', '--kill-after=3s', '45s', 'unshare', '-Urn', 'sh', '-ec',
    'ip link set lo up; exec node "$@"', 'sh', join(__dirname, 'opnsense_apply_browser.cjs'),
    join(exchange, 'native-gui.sock'), join(exchange, 'browser-password'), chromium, pin],
  { stdio: ['ignore', 'inherit', 'inherit'] });
  const [exit] = await once(command, 'close');
  if (exit !== 0) throw new Error('the native firewall browser did not complete Apply');
}

async function run() {
  const path = join(exchange, 'console.sock');
  await until(() => existsSync(path), 8000, 'isolated KVM console socket');
  const transcript = createWriteStream(join(exchange, 'native.serial'), { mode: 0o600 });
  let buffer = '', error, serialGeneration = 0;
  const connectSerial = () => {
    const generation = ++serialGeneration;
    const connection = createConnection({ path });
    connection.pipe(transcript, { end: false });
    connection.on('data', chunk => {
      if (generation === serialGeneration) {
        buffer = (buffer + chunk.toString('utf8')).slice(-32768).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
      }
    });
    connection.on('error', failure => { if (generation === serialGeneration) error = failure; });
    connection.on('close', () => { if (generation === serialGeneration) error ??= new Error('console closed'); });
    return connection;
  };
  let console = connectSerial();
  const read = (pattern, deadline) => until(() => {
    const match = pattern.exec(buffer);
    if (match) {
      buffer = buffer.slice(match.index + match[0].length);
      return match;
    }
    const exit = /^SWY_PF_SHELL_EXIT=([1-9]\d*)\r?\n/m.exec(buffer);
    if (exit) throw new Error(`OPNsense fixture exited with status ${exit[1]}`);
    const bootError = /^SWY_PF_REBOOT_ERROR=([^\r\n]+)\r?\n/m.exec(buffer);
    if (bootError) throw new Error(`OPNsense fixture reboot hook failed: ${bootError[1]}`);
    const powerError = /^SWY_PF_POWER_ERROR=([^\r\n]+)\r?\n/m.exec(buffer);
    if (powerError) throw new Error(`OPNsense power recovery hook failed: ${powerError[1]}`);
    if (error) throw error;
  }, deadline, pattern);
  const send = value => console.write(`${value}\r`);
  const sendRequest = async request => {
    const encoded = Buffer.from(JSON.stringify(JSON.parse(request))).toString('base64');
    for (const part of encoded.match(/.{1,160}/g)) {
      send(part);
      await read(/^SWY_PF_REQUEST_PART\r?\n/m, 3000);
    }
    send('.');
  };
  try {
    await read(/ingle [Uu]ser/, 45000);
    send('2');
    await read(/Enter full pathname of shell|RETURN for \/bin\/sh/, 30000);
    send('');
    await read(/#\s*$/, 20000);
    send('mount -uw / && mount -a -t ufs && mkdir -p /mnt/probe && mount -t cd9660 -o ro /dev/vtbd1 /mnt/probe');
    await read(/\n[^\r\n]*#\s*$/, 12000);
    if (['power-cut', 'power-cut-conflict'].includes(process.env.SWITCHYARD_PF_TEST_STAGE_ACTIVATE)) {
      // Complete the vendor startup before installing or exercising the node.
      // Single-user mode skips the native filesystem and service setup.
      send('test -f /conf/config.xml || install -m 0600 /usr/local/etc/config.xml.sample /conf/config.xml');
      await read(/\n[^\r\n]*#\s*$/, 12000);
      send("php <<'SWY_NATIVE_CONFIG' && echo SWY_PF_INITIAL_NATIVE_CONFIG");
      for (const line of [
        '<?php',
        '$x=simplexml_load_file("/conf/config.xml");',
        '$x->interfaces->lan->if="vtnet0";',
        '$x->interfaces->lan->ipaddr="10.0.2.15";',
        '$x->interfaces->lan->subnet="24";$x->interfaces->lan->enable="1";',
        '$x->system->primaryconsole="serial";$x->system->serialspeed="115200";',
        'unset($x->interfaces->wan->enable,$x->interfaces->wan->ipaddr,$x->interfaces->wan->ipaddrv6);',
        'exit($x->asXML("/conf/config.xml")?0:1);',
        'SWY_NATIVE_CONFIG',
      ]) {
        send(line);
        await delay(35);
      }
      await read(/^SWY_PF_INITIAL_NATIVE_CONFIG\r?\n/m, 12000);
      await read(/#\s*$/, 12000);
      send('/bin/sh /etc/rc && echo SWY_PF_INITIAL_NATIVE_BOOT_DONE');
      await read(/^SWY_PF_INITIAL_NATIVE_BOOT_DONE\r?\n/m, 70000);
      await read(/#\s*$/, 12000);
      send(`test "$(cat /boot.config)" = "-S115200 -h" && grep -Fxq 'console="comconsole"' /boot/loader.conf && echo SWY_PF_SERIAL_BOOT_PERSISTED`);
      await read(/^SWY_PF_SERIAL_BOOT_PERSISTED\r?\n/m, 12000);
      await read(/#\s*$/, 12000);
      send('service configd onestop && pfctl -d && echo SWY_PF_INITIAL_NATIVE_READY');
      await read(/^SWY_PF_INITIAL_NATIVE_READY\r?\n/m, 12000);
      await read(/#\s*$/, 12000);
    }
    send('/bin/sh /mnt/probe/observe.sh; echo SWY_PF_SHELL_EXIT=$?');
    const [observation] = await read(/^(?:\{"switchyardFixture":"pf-scoped-release",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 100000);
    if (!observation.startsWith('{')) throw new Error(`OPNsense observation failed: ${observation}`);
    await read(/^SWY_PF_AWAIT_REQUEST\r?\n/m, 8000);
    await publish('/tmp/pf-release-observation.json', JSON.parse(observation));
    const awaitingExpiry = applyGateway === 'observe-follow-expiry';
    const request = await until(() => readControlFile('/tmp/pf-node-request.json', awaitingExpiry),
      awaitingExpiry ? 115000 : 45000, 'current scoped permit request', awaitingExpiry ? 1200 : 100);
    await sendRequest(request);
    if (applyGateway === 'stage-return') {
      const [reply] = await read(/^(?:\{"switchyardFixture":"pf-staged-return",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 42000);
      if (!reply.startsWith('{')) throw new Error(`OPNsense stage failed: ${reply}`);
      await publish('/tmp/pf-node-result.json', JSON.parse(reply).result);
      process.stdout.write('Live OPNsense persisted and reported native PrepareReturn via both official stage mTLS listeners.\n');
      const activationMode = process.env.SWITCHYARD_PF_TEST_STAGE_ACTIVATE;
      if (['1', 'follow', 'abort', 'upgrade', 'power-cut', 'power-cut-conflict'].includes(activationMode)) {
        await read(/^SWY_PF_AWAIT_ACTIVATION\r?\n/m, 8000);
        const activation = await until(() => readControlFile('/tmp/pf-stage-activate-request.json'), 15000, 'signed prerequisites for native activation');
        await sendRequest(activation);
        if (['power-cut', 'power-cut-conflict'].includes(activationMode)) {
          const [, raw] = await read(/^SWY_PF_POWER_CUT_READY=(\{[^\r\n]+\})\r?\n/m, 40000);
          const before = JSON.parse(raw);
          if (before.phase !== 'verified-unsigned' || !/^[a-f0-9]{64}$/.test(qemuContainer || '')) {
            throw new Error('power cut requires a verified unsigned batch and the exact disposable QEMU container');
          }
          await publish('/tmp/pf-power-cut-before.json', before);
          ++serialGeneration;
          console.destroy();
          await docker('docker', ['kill', '--signal', 'KILL', qemuContainer], { timeout: 8000 });
          const { stdout: stopped } = await docker('docker', ['inspect', '--format', '{{.State.Status}}|{{.State.ExitCode}}', qemuContainer]);
          if (stopped.trim() !== 'exited|137') throw new Error(`QEMU was not killed: ${stopped.trim()}`);
          const capture = process.env.SWITCHYARD_PF_POWER_CUT_DISK_COPY;
          if (capture) {
            if (!capture.startsWith('/')) throw new Error('power-cut capture path must be absolute');
            copyFileSync(join(exchange, 'power-cut.qcow2'), capture, constants.COPYFILE_EXCL);
          }
          rmSync(path, { force: true });
          error = undefined;
          buffer = '';
          await docker('docker', ['start', qemuContainer], { timeout: 8000 });
          await until(() => existsSync(path), 8000, 'new QEMU serial socket on the retained qcow2 layer');
          console = connectSerial();
          await read(/ingle [Uu]ser/, 55000);
          send('1');
          const [, recovered] = await read(/^SWY_PF_POWER_RECOVERED=(\{[^\r\n]+\})\r?\n/m, 75000);
          const result = JSON.parse(recovered);
          if (result.stepId !== before.stepId || result.bootBefore !== before.bootBefore || result.bootAfter <= before.bootBefore ||
              !/^[a-f0-9]{64}$/.test(before.checkpointSha256 || '') || result.checkpointSha256 !== before.checkpointSha256) {
            throw new Error('cold boot did not recover the same unsigned batch');
          }
          await publish('/tmp/pf-stage-activate-result.json', result);
          process.stdout.write(`Actual QEMU was killed with exit 137, restarted on its retained disposable qcow2 layer, and the native recovery service reached ${result.phase} for the unsigned PF batch with management offline.\n`);
          return;
        }
        if (process.env.SWITCHYARD_PF_TEST_ROUTE_GUARD === '1') {
          await read(/^SWY_PF_AWAIT_GUARD_EXECUTOR_INPUTS\r?\n/m, 54000);
          const inputs = await until(() => readControlFile('/tmp/pf-guard-executor-inputs.json'), 8000, 'frozen native guard executor projection');
          await sendRequest(inputs);
        }
        const [installed] = await read(/^(?:\{"switchyardFixture":"pf-staged-activation",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, process.env.SWITCHYARD_PF_TEST_ROUTE_GUARD === '1' ? 100000 : 54000);
        if (!installed.startsWith('{')) throw new Error(`OPNsense activation failed: ${installed}`);
        await publish('/tmp/pf-stage-activate-result.json', JSON.parse(installed).result);
        if (activationMode === 'upgrade') {
          for (const version of [2, 3]) {
            const prefix = `/tmp/pf-stage-upgrade-${version}`;
            const [snapshot] = await read(/^(?:\{"switchyardFixture":"pf-staged-upgrade-observation",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 16000);
            if (!snapshot.startsWith('{') || JSON.parse(snapshot).version !== version) throw new Error('missing fresh native PF successor');
            await publish(`${prefix}-observation.json`, JSON.parse(snapshot));
            const prepared = await until(() => readControlFile(`${prefix}-prepare.json`), 16000, 'new PF stage preparations');
            await sendRequest(prepared);
            const [, ready] = await read(/^SWY_PF_UPGRADE_PREPARED=(\d+)\r?\n/m, 20000);
            if (Number(ready) !== version) throw new Error('different PF preparation version');
            await publish(`${prefix}-prepared`, true);
            const next = await until(() => readControlFile(`${prefix}-activate.json`), 12000, 'new PF activation');
            await sendRequest(next);
            const [result] = await read(/^(?:\{"switchyardFixture":"pf-staged-upgrade-activation",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 30000);
            if (!result.startsWith('{') || JSON.parse(result).version !== version) throw new Error(`PF successor failed: ${result}`);
            await publish(`${prefix}-installed.json`, JSON.parse(result).result);
          }
        }
        if (activationMode === 'abort') {
          process.stdout.write('Live OPNsense restored the unsealed native PF activation while the management link was disconnected.\n');
          await read(/^SWY_PF_AWAIT_CENTRAL_RECOVERY_CHECK\r?\n/m, 8000);
          await waitControlFlag('/tmp/pf-stage-recovery-checked', 15);
          send('SWY_PF_CENTRAL_RECOVERY_CHECKED');
          await read(/^SWY_PF_AWAIT_RENEWED_ACTIVATION\r?\n/m, 22500);
          await publish('/tmp/pf-stage-renewal-ready', true);
          const renewed = await until(() => readControlFile('/tmp/pf-stage-renewed-activation.json'), 13000, 'new activation fence');
          await sendRequest(renewed);
          const [retried] = await read(/^(?:\{"switchyardFixture":"pf-staged-activation",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 29000);
          if (!retried.startsWith('{')) throw new Error(`OPNsense renewed attempt failed: ${retried}`);
          await publish('/tmp/pf-stage-renewed-result.json', JSON.parse(retried).result);
        } else {
          process.stdout.write('Live OPNsense changed the active PF gateway through its native configuration and verified the scoped TCP path.\n');
        }
      }
      return;
    }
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
    if (currentObservation || ['1', 'crash-reload', 'sign-receipt'].includes(applyGateway)) {
      const [applied] = await read(/^(?:\{"switchyardFixture":"pf-gateway-applied",[^\r\n]+|SWY_PF_SHELL_EXIT=\d+)\r?\n/m, 55000);
      if (!applied.startsWith('{')) throw new Error(`OPNsense gateway application failed: ${applied}`);
      await publish('/tmp/pf-gateway-applied.json', JSON.parse(applied).result);
      process.stdout.write('The formal OPNsense agent installed a new PF egress and verified the active native result.\n');
    }
    if (applyGateway === 'sign-receipt' || currentObservation) {
      const [, proof] = await read(/^SWY_PF_SIGNED_RECEIPT=(\{[^\r\n]+\})\r?\n/m, 20000);
      await publish('/tmp/pf-gateway-signed.json', JSON.parse(proof));
      if (follow) {
        process.stdout.write('The native follower persisted its signed result while the receipt endpoint was unreachable.\n');
      } else {
        process.stdout.write(currentObservation
          ? 'The live OPNsense agent rejected a wrong key and signed the native installation.\n'
          : 'The live OPNsense agent rejected a wrong key before writing and reproduced the signed readback after losing the initial reply.\n');
      }
    }
    if (currentObservation) {
      if (follow) {
        await until(() => readControlFile('/tmp/pf-follow-resume'), 12000, 'confirmed absence of upstream receipt');
        send('SWY_PF_FOLLOW_RESUME');
        await read(/^SWY_PF_FOLLOW_READY\r?\n/m, 30000);
        await publish('/tmp/pf-follow-ready', true);
        if (applyGateway === 'observe-follow-conflict') {
          await waitControlFlag('/tmp/pf-follow-edit', 32);
          send('SWY_PF_FOLLOW_EDIT');
          await read(/^SWY_PF_FOLLOW_CONFLICTED\r?\n/m, 30000);
          await publish('/tmp/pf-follow-conflicted', true);
          await waitControlFlag('/tmp/pf-follow-restore', 15);
          send('SWY_PF_FOLLOW_RESTORE');
          await read(/^SWY_PF_FOLLOW_RESTORED\r?\n/m, 30000);
          await publish('/tmp/pf-follow-restored', true);
        }
        await until(() => readControlFile('/tmp/pf-follow-finish'), 27000, 'observed automatic renewal of native readiness');
        send('SWY_PF_FOLLOW_FINISH');
        await read(/^SWY_PF_FOLLOW_FINISHED\r?\n/m, 8000);
        await publish('/tmp/pf-follow-finished', true);
        return;
      }
      if (['observe-transport', 'observe-ack-loss'].includes(applyGateway)) {
        await until(() => readControlFile('/tmp/pf-report-start'), 12000, 'native receipt transport instructions');
        send('SWY_PF_REPORT_START');
        if (applyGateway === 'observe-ack-loss') {
          const [, lost] = await read(/^SWY_PF_ACK_LOST=(\{[^\r\n]+\})\r?\n/m, 45000);
          await publish('/tmp/pf-ack-lost.json', JSON.parse(lost));
          await until(() => readControlFile('/tmp/pf-ack-retry'), 12000, 'both Work replicas confirmed before node ACK retry');
          send('SWY_PF_ACK_RETRY');
        }
        const [, reported] = await read(/^SWY_PF_TRANSPORT_READY=(\{[^\r\n]+\})\r?\n/m, 39000);
        await publish('/tmp/pf-reported-readiness.json', JSON.parse(reported));
        return;
      }
      await until(() => readControlFile('/tmp/pf-gateway-receipt-recorded'), 12000, 'durable scoped receipt');
      send('SWY_PF_RECEIPT_RECORDED');
      if (applyGateway === 'observe-readiness') {
        const [, readiness] = await read(/^SWY_PF_SIGNED_READINESS=(\{[^\r\n]+\})\r?\n/m, 24000);
        await publish('/tmp/pf-gateway-signed-readiness.json', JSON.parse(readiness));
        return;
      }
      if (applyGateway === 'observe-reboot') {
        await read(/^SWY_PF_REBOOT_REQUESTED\r?\n/m, 24000);
        await read(/ingle [Uu]ser/, 55000);
        send('1');
        const [, rebooted] = await read(/^SWY_PF_REBOOT_OBSERVED=(\{[^\r\n]+\})\r?\n/m, 72000);
        await publish('/tmp/pf-reboot-observation.json', JSON.parse(rebooted));
        process.stdout.write('The real OPNsense guest rebooted into native configuration and proved the confirmed egress, independent ACL and automatic recovery service.\n');
        return;
      }
      if (applyGateway === 'observe-successor') {
        const [observed] = await read(/^\{"switchyardFixture":"pf-scoped-release",[^\r\n]+\}\r?\n/m, 16000);
        await publish('/tmp/pf-successor-observation.json', JSON.parse(observed));
        const request = await until(() => readControlFile('/tmp/pf-successor-request.json'), 40000, 'second published permit');
        await sendRequest(request);
        const [, signed] = await read(/^SWY_PF_SUCCESSOR_SIGNED=(\{[^\r\n]+\})\r?\n/m, 55000);
        await publish('/tmp/pf-successor-signed.json', JSON.parse(signed));
        await until(() => readControlFile('/tmp/pf-successor-recorded'), 18000, 'durable second receipt');
        send('SWY_PF_SUCCESSOR_RECORDED');
        await read(/^SWY_PF_SUCCESSOR_REPLAYED\r?\n/m, 22000);
        await publish('/tmp/pf-successor-replayed', true);
        await until(() => readControlFile('/tmp/pf-successor-watermark-changed'), 10000, 'invalidated successor watermark');
        send('SWY_PF_SUCCESSOR_WATERMARK_CHANGED');
        await read(/^SWY_PF_SUCCESSOR_WATERMARK_REFUSED\r?\n/m, 10000);
        await publish('/tmp/pf-successor-watermark-refused', true);
        process.stdout.write('The same native guest installed a real second Work, switched traffic back to the first exit, preserved an independent rule and rejected an invalidated watermark.\n');
        return;
      }
      if (existsSync(join(exchange, 'browser-password'))) {
        const [, pin] = await read(/^SWY_PF_GUI_APPLY=([A-Za-z0-9+/]{43}=)\r?\n/m, 24000);
        await clickNativeApply(exchange, pin);
        send('SWY_PF_GUI_APPLIED');
      }
      await until(() => readControlFile('/tmp/pf-gateway-permit-expired'), 53000, 'expiry of the actual activation permit');
      send('SWY_PF_PERMIT_EXPIRED');
      const [, observed] = await read(/^SWY_PF_CONFIRMED_OBSERVATION=(\{[^\r\n]+\})\r?\n/m, 18000);
      await publish('/tmp/pf-gateway-current-observation.json', JSON.parse(observed));
      await until(() => readControlFile('/tmp/pf-gateway-watermark-changed'), 9000, 'invalidated confirmation watermark');
      send('SWY_PF_WATERMARK_CHANGED');
      await read(/^SWY_PF_WATERMARK_REFUSED\r?\n/m, 10000);
      await publish('/tmp/pf-gateway-watermark-refused', true);
      process.stdout.write('Current OPNsense readback verified a native independent rule and expiry, refused same-object drift and an invalid watermark, and left native and journal state unchanged.\n');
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
