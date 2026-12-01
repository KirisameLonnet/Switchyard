'use strict';

const { spawn } = require('node:child_process');
const { createWriteStream, readdirSync, readFileSync, writeFileSync } = require('node:fs');
const { once } = require('node:events');

const [nodes, parallel, seconds, repeats, warmupSeconds] = process.argv.slice(2).map(Number);
const guests = [];
const studies = {
  nodes, rolesPerNode: 50, seconds, repeats, warmupSeconds,
  nodesReady: [], samples: [], phases: [],
};

class Guest {
  constructor(index) {
    this.node = 'node-' + String(index + 1).padStart(2, '0');
    this.log = createWriteStream('/work/' + this.node + '.serial', { mode: 0o600 });
    this.proc = spawn('/toolkit/usr/bin/qemu-system-x86_64', [
      '-enable-kvm', '-cpu', 'host', '-m', '384', '-smp', '1', '-no-reboot', '-nic', 'none',
      '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
      '-kernel', '/work/boot/vmlinuz-virt', '-initrd', '/work/boot/initramfs-virt',
      '-cdrom', '/media/alpine.iso',
      '-drive', 'file=/work/fixture.iso,format=raw,if=ide,index=3,media=cdrom,readonly=on',
      '-append', 'console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660 switchyard-scale=isolated',
    ], { env: { PATH: '/usr/bin', LD_LIBRARY_PATH: '/toolkit/usr/lib' } });
    this.done = once(this.proc, 'close').catch(() => []);
    this.proc.stdout.pipe(this.log, { end: false });
    this.proc.stderr.pipe(this.log, { end: false });
    this.proc.once('close', () => this.log.end());
    this.proc.on('error', error => { this.failure = error; this.pending?.reject(error); });
    this.proc.on('close', () => {
      this.failure = new Error(this.node + ' guest exited');
      this.pending?.reject(this.failure);
    });
    this.proc.stdin.on('error', error => { this.failure = error; this.pending?.reject(error); });
    this.output = '';
    this.step = 'login';
    this.proc.stdout.on('data', chunk => this.receive(chunk));
  }

  receive(chunk) {
    this.output = (this.output + chunk.toString('utf8')).replaceAll('\r', '');
    if (this.step === 'login' && /localhost login: *$/.test(this.output)) {
      this.step = 'shell';
      this.output = '';
      this.proc.stdin.write('root\n');
    }
    if (this.step === 'shell' && /localhost:~# /.test(this.output)) {
      this.step = 'running';
      this.output = '';
      this.proc.stdin.write('mkdir /mnt/switchyard && mount -r -t iso9660 /dev/sr1 /mnt/switchyard && ' +
        'sh /mnt/switchyard/fixture.sh setup ' + this.node + '; echo SCALE_COMMAND_STATUS=$?\n');
    }
    while (this.output.includes('\n')) {
      const end = this.output.indexOf('\n');
      const line = this.output.slice(0, end);
      this.output = this.output.slice(end + 1);
      if (/^SCALE_(READY|SAMPLE)=/.test(line)) {
        try {
          this.result = JSON.parse(line.slice(line.indexOf('=') + 1));
        } catch (error) {
          this.pending?.reject(new Error(this.node + ': malformed guest result', { cause: error }));
        }
      }
      const status = /^SCALE_COMMAND_STATUS=(\d+)$/.exec(line);
      if (status && this.pending) {
        const pending = this.pending;
        this.pending = null;
        if (status[1] === '0') pending.resolve(this.result);
        else pending.reject(new Error(this.node + ': guest command exited ' + status[1] + ' (see serial log)'));
      }
    }
    if (this.output.length > 256 * 1024) this.pending?.reject(new Error(this.node + ': oversized console line'));
  }

  async expect(command, timeout) {
    if (this.failure) throw this.failure;
    this.result = undefined;
    let timer;
    try {
      return await new Promise((resolve, reject) => {
        this.pending = { resolve, reject };
        timer = setTimeout(() => reject(new Error(this.node + ': guest command timed out')), timeout);
        if (command) this.proc.stdin.write(command + '; echo SCALE_COMMAND_STATUS=$?\n');
      });
    } finally {
      clearTimeout(timer);
      this.pending = null;
    }
  }

  prepare(trial, installation) {
    return this.expect('sh /mnt/switchyard/fixture.sh prepare ' + this.node + ' ' + trial + ' ' + installation, 60_000);
  }

  measure(trial, installation) {
    return this.expect(
      'sh /mnt/switchyard/fixture.sh measure ' + this.node + ' ' + trial + ' ' + installation + ' ' + warmupSeconds + 's ' + seconds + 's',
      (warmupSeconds + seconds + 45) * 1000);
  }

  scheduling() {
    const tasks = '/proc/' + this.proc.pid + '/task/';
    try {
      for (const tid of readdirSync(tasks)) {
        const thread = tasks + tid + '/';
        if (readFileSync(thread + 'comm', 'utf8').trim() !== 'CPU 0/KVM') continue;
        const [runningNanos, waitingNanos, slices] = readFileSync(thread + 'schedstat', 'utf8').trim().split(/\s+/).map(Number);
        return { runningNanos, waitingNanos, slices };
      }
    } catch (error) {
      if (!['EACCES', 'ENOENT', 'EPERM'].includes(error.code)) throw error;
    }
    return null;
  }
}

async function runBounded(count, limit, job) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, count) }, async () => {
    while (next < count) {
      const index = next++;
      await job(index);
    }
  }));
}

function percentile(values, quantile) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * quantile) - 1];
}

function persist() {
  writeFileSync('/work/results.json', JSON.stringify(studies, null, 2) + '\n', { mode: 0o600 });
}

function summarize(sample, guest, trial, installation) {
  if (sample?.node !== guest.node || sample.trial !== trial || sample.installation !== installation ||
      sample.traffic?.durationNanos !== seconds * 1e9 || sample.traffic.warmupNanos !== warmupSeconds * 1e9 ||
      !Number.isFinite(sample.traffic.startedAtUnixMillis) ||
      sample.traffic.families?.length !== 2 || (installation === 'product') !== Boolean(sample.receipt) ||
      !sample.packetsBefore.every((before, index) => sample.packetsAfter[index] > before)) {
    throw new Error(guest.node + ': wrong trial scope or missing raw results');
  }
  let bitsPerSecond = 0;
  for (const family of sample.traffic.families) {
    if (family.originBytes.length !== 50 || !family.originBytes.every(bytes => bytes > 0) ||
        family.connectMicroseconds.length !== 50 || family.udpRttMicroseconds.length !== 200) {
      throw new Error(guest.node + ': incomplete traffic coverage');
    }
    bitsPerSecond += 1e9 * 8 * family.originBytes.reduce((a, b) => a + b, 0) / sample.traffic.durationNanos;
  }
  return bitsPerSecond;
}

async function main() {
  await runBounded(nodes, parallel, async index => {
    const guest = new Guest(index);
    guests[index] = guest;
    const ready = await guest.expect(null, 80_000);
    if (ready?.node !== guest.node || ready.roles !== 50 || ready.routes !== 100 || guests.some(other => other?.failure)) {
      throw new Error(guest.node + ': invalid isolated native topology or launch');
    }
    studies.nodesReady.push(ready);
  });
  console.log(nodes + ' simultaneous QEMU nodes ready with ' + nodes * 50 + ' dual-stack forwarding roles');
  persist();
  for (let trial = 0; trial < 2 * repeats; trial++) {
    const pair = Math.floor(trial / 2);
    const installation = (trial + pair) % 2 === 0 ? 'baseline' : 'product';
    await runBounded(nodes, parallel, index => guests[index].prepare(trial, installation));
    const samples = await Promise.all(guests.map(async guest => {
      const scheduleBefore = guest.scheduling();
      const sample = await guest.measure(trial, installation);
      const scheduleAfter = guest.scheduling();
      const bps = summarize(sample, guest, trial, installation);
      sample.qemuScheduling = { before: scheduleBefore, after: scheduleAfter };
      studies.samples.push(sample);
      persist();
      return { bps, sample };
    }));
    const udp = samples.flatMap(({ sample }) => sample.traffic.families.flatMap(family => family.udpRttMicroseconds));
    const echoes = udp.filter(micros => micros >= 0);
    if (echoes.length === 0) throw new Error('no successful UDP latency samples in trial ' + trial);
    const resourceTotals = samples.map(({ sample }) => {
      const { resourceStart: start, resourceEnd: end } = sample.traffic;
      const total = end.cpuTotalTicks - start.cpuTotalTicks;
      const idle = end.cpuIdleTicks - start.cpuIdleTicks;
      const steal = end.cpuStealTicks - start.cpuStealTicks;
      if (total <= 0 || idle < 0 || steal < 0 || idle + steal > total) {
        throw new Error(sample.node + ': invalid CPU counters for the measurement window');
      }
      return {
        busyPercent: 100 * (1 - (idle + steal) / total),
        stealPercent: 100 * steal / total,
        memoryUsedKiB: end.memoryTotalKiB - end.memoryAvailableKiB,
      };
    });
    const starts = samples.map(({ sample }) => sample.traffic.startedAtUnixMillis);
    const phase = { trial, pair: pair + 1, installation,
      bitsPerSecond: samples.reduce((total, row) => total + row.bps, 0),
      guestStartSpanMillis: Math.max(...starts) - Math.min(...starts),
      udpRttMicroseconds: { p50: percentile(echoes, 0.5), p95: percentile(echoes, 0.95), p99: percentile(echoes, 0.99) },
      udpSent: udp.length, udpTimeouts: udp.length - echoes.length,
      medianGuestCpuBusyPercent: percentile(resourceTotals.map(sample => sample.busyPercent), 0.5),
      medianGuestCpuStealPercent: percentile(resourceTotals.map(sample => sample.stealPercent), 0.5),
      medianGuestMemoryUsedKiB: percentile(resourceTotals.map(sample => sample.memoryUsedKiB), 0.5) };
    studies.phases.push(phase);
    persist();
    console.log(JSON.stringify(phase));
  }
  const modeMedian = mode => {
    const rates = studies.phases.filter(phase => phase.installation === mode).map(phase => phase.bitsPerSecond).sort((a, b) => a - b);
    return (rates[Math.floor((rates.length - 1) / 2)] + rates[Math.floor(rates.length / 2)]) / 2;
  };
  studies.relativeThroughput = modeMedian('product') / modeMedian('baseline');
  studies.acceptanceEligible = nodes === 20 && repeats >= 3;
  studies.thresholdMet = studies.acceptanceEligible ? studies.relativeThroughput >= 0.95 : null;
  persist();
  console.log(JSON.stringify({ relativeThroughput: studies.relativeThroughput, thresholdMet: studies.thresholdMet }));
  if (studies.thresholdMet === false) process.exitCode = 1;
}

main().catch(error => {
  studies.failure = error.message;
  persist();
  console.error(error);
  process.exitCode = 1;
}).finally(async () => {
  const live = guests.filter(Boolean);
  for (const guest of live) guest.proc.kill('SIGTERM');
  await Promise.all(live.map(guest => guest.done));
});
