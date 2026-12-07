import fs from 'node:fs';
import os from 'node:os';
import type { DiskPartition, NetworkInterface, VpsHost } from './types';

export interface LiveMetrics {
  cpuPercent: number;
  load1: number;
  load5: number;
  load15: number;
  ramTotalGb: number;
  ramUsedGb: number;
  swapTotalGb: number;
  swapUsedGb: number;
  diskTotalGb: number;
  diskUsedGb: number;
  diskReadMBps: number;
  diskWriteMBps: number;
  netInMbps: number;
  netOutMbps: number;
  uptimeSeconds: number;
  processCount: number;
  hostname: string;
  publicIp: string;
  os: string;
  kernelVersion: string;
  architecture: string;
  cpuModel: string;
  cpuCores: number;
  partitions: DiskPartition[];
  interfaces: NetworkInterface[];
  collectedAt: Date;
}

interface CpuStat {
  idle: number;
  total: number;
}

let prevCpu: CpuStat | null = null;
let prevNetBytes: { rx: number; tx: number } | null = null;
let prevDiskSectors: { readBytes: number; writeBytes: number } | null = null;
let prevIoTime = 0;

function r1(v: number): number {
  return Math.round(v * 10) / 10;
}

function r2(v: number): number {
  return Math.round(v * 100) / 100;
}

function bToGB(b: number): number {
  return r2(b / (1024 * 1024 * 1024));
}

function readCpuStat(): CpuStat | null {
  try {
    const line = fs.readFileSync('/proc/stat', 'utf-8').split('\n')[0];
    if (!line || !line.startsWith('cpu ')) return null;
    const nums = line.trim().split(/\s+/).slice(1).map(Number);
    const idle = (nums[3] ?? 0) + (nums[4] ?? 0);
    const total = nums.reduce((acc, n) => acc + (Number.isFinite(n) ? n : 0), 0);
    return { idle, total };
  } catch {
    const cpus = os.cpus();
    let idle = 0;
    let total = 0;
    for (const c of cpus) {
      idle += c.times.idle;
      total += c.times.user + c.times.nice + c.times.sys + c.times.idle + c.times.irq;
    }
    return { idle, total };
  }
}

function readOsPrettyName(): string {
  try {
    const content = fs.readFileSync('/etc/os-release', 'utf-8');
    const prettyMatch = /^PRETTY_NAME="?([^"\n]+)"?/m.exec(content);
    if (prettyMatch?.[1]) return prettyMatch[1];
    const nameMatch = /^NAME="?([^"\n]+)"?/m.exec(content);
    const verMatch = /^VERSION_ID="?([^"\n]+)"?/m.exec(content);
    if (nameMatch?.[1] && verMatch?.[1]) return `${nameMatch[1]} ${verMatch[1]}`;
    if (nameMatch?.[1]) return nameMatch[1];
  } catch {
    // fallback
  }
  const p = os.platform();
  return p === 'linux' ? 'Linux' : p;
}

function readMemoryStats() {
  let ramTotalGb = bToGB(os.totalmem());
  let ramUsedGb = bToGB(Math.max(0, os.totalmem() - os.freemem()));
  let swapTotalGb = 0;
  let swapUsedGb = 0;

  try {
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf-8');
    const vals: Record<string, number> = {};
    for (const line of meminfo.split('\n')) {
      const m = /^(\w+):\s+(\d+)\s+kB/.exec(line);
      if (m) vals[m[1]] = Number(m[2]) * 1024;
    }
    if (vals.MemTotal) {
      const avail = vals.MemAvailable ?? vals.MemFree ?? 0;
      ramTotalGb = bToGB(vals.MemTotal);
      ramUsedGb = bToGB(Math.max(0, vals.MemTotal - avail));
    }
    if (vals.SwapTotal !== undefined) {
      const swapFree = vals.SwapFree ?? 0;
      swapTotalGb = bToGB(vals.SwapTotal);
      swapUsedGb = bToGB(Math.max(0, vals.SwapTotal - swapFree));
    }
  } catch {
    // fallback to os.totalmem/freemem
  }

  return { ramTotalGb, ramUsedGb, swapTotalGb, swapUsedGb };
}

function readProcessCount(): number {
  try {
    const entries = fs.readdirSync('/proc');
    let count = 0;
    for (const e of entries) {
      if (/^\d+$/.test(e)) count++;
    }
    return count;
  } catch {
    return 0;
  }
}

function readDiskUsage(): { diskTotalGb: number; diskUsedGb: number; partitions: DiskPartition[] } {
  let diskTotalGb = 0;
  let diskUsedGb = 0;
  const partitions: DiskPartition[] = [];

  try {
    const s = fs.statfsSync('/');
    const total = s.blocks * s.bsize;
    const free = s.bfree * s.bsize;
    const used = Math.max(0, total - free);
    diskTotalGb = bToGB(total);
    diskUsedGb = bToGB(used);
    partitions.push({
      mountPoint: '/',
      filesystem: 'overlay',
      usedGb: diskUsedGb,
      totalGb: diskTotalGb,
      ioReadMbps: 0,
      ioWriteMbps: 0,
    });
  } catch {
    // ignore
  }

  try {
    const mounts = fs.readFileSync('/proc/mounts', 'utf-8').split('\n');
    const seen = new Set<string>(['/']);
    for (const line of mounts) {
      if (partitions.length >= 4) break;
      const parts = line.trim().split(/\s+/);
      if (parts.length < 3) continue;
      const [dev, mountPoint, fsType] = parts;
      if (!dev.startsWith('/dev/') || seen.has(mountPoint)) continue;
      seen.add(mountPoint);
      try {
        const st = fs.statfsSync(mountPoint);
        const total = st.blocks * st.bsize;
        if (total <= 0) continue;
        const used = Math.max(0, total - st.bfree * st.bsize);
        if (mountPoint === '/' && partitions.length > 0) {
          partitions[0].filesystem = fsType;
        } else {
          partitions.push({
            mountPoint,
            filesystem: fsType,
            usedGb: bToGB(used),
            totalGb: bToGB(total),
            ioReadMbps: 0,
            ioWriteMbps: 0,
          });
        }
      } catch {
        // ignore unstatable mounts
      }
    }
  } catch {
    // ignore
  }

  return { diskTotalGb, diskUsedGb, partitions };
}

function readNetIoBytes(): { rx: number; tx: number } | null {
  try {
    const lines = fs.readFileSync('/proc/net/dev', 'utf-8').split('\n').slice(2);
    let rx = 0;
    let tx = 0;
    for (const line of lines) {
      const colonIdx = line.indexOf(':');
      if (colonIdx < 0) continue;
      const iface = line.slice(0, colonIdx).trim();
      if (!iface || iface === 'lo') continue;
      const cols = line.slice(colonIdx + 1).trim().split(/\s+/).map(Number);
      rx += cols[0] ?? 0;
      tx += cols[8] ?? 0;
    }
    return { rx, tx };
  } catch {
    return null;
  }
}

function readDiskIoBytes(): { readBytes: number; writeBytes: number } | null {
  try {
    const lines = fs.readFileSync('/proc/diskstats', 'utf-8').split('\n');
    let readBytes = 0;
    let writeBytes = 0;
    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 10) continue;
      const dev = cols[2];
      if (!dev || dev.startsWith('loop') || dev.startsWith('ram')) continue;
      readBytes += (Number(cols[5]) || 0) * 512;
      writeBytes += (Number(cols[9]) || 0) * 512;
    }
    return { readBytes, writeBytes };
  } catch {
    return null;
  }
}

function collectInterfaces(): { interfaces: NetworkInterface[]; publicIp: string } {
  const ifaces = os.networkInterfaces();
  const result: NetworkInterface[] = [];
  let publicIp = '';

  for (const [name, addrs] of Object.entries(ifaces)) {
    const lower = name.toLowerCase();
    if (lower === 'lo' || lower.startsWith('docker') || lower.startsWith('br-')) continue;
    let ipv4 = '';
    for (const addr of addrs ?? []) {
      if (addr.family === 'IPv4' && !addr.internal && addr.address !== '127.0.0.1') {
        ipv4 = addr.address;
        break;
      }
    }
    if (!ipv4) continue;
    if (!publicIp) publicIp = ipv4;
    result.push({
      name,
      ipv4,
      rxMbps: 0,
      txMbps: 0,
      packetsPerSec: 0,
    });
    if (result.length >= 4) break;
  }

  return { interfaces: result, publicIp: publicIp || '127.0.0.1' };
}

function collectMetrics(): LiveMetrics {
  const nowMs = Date.now();
  const elapsedSec = prevIoTime > 0 ? Math.max(0.1, (nowMs - prevIoTime) / 1000) : 0;

  let cpuPercent = 0;
  const curCpu = readCpuStat();
  if (curCpu && prevCpu) {
    const totalDelta = curCpu.total - prevCpu.total;
    const idleDelta = curCpu.idle - prevCpu.idle;
    if (totalDelta > 0) {
      cpuPercent = r1(Math.max(0, Math.min(100, ((totalDelta - idleDelta) / totalDelta) * 100)));
    }
  }
  prevCpu = curCpu;

  const [load1, load5, load15] = os.loadavg().map(r2);
  const { ramTotalGb, ramUsedGb, swapTotalGb, swapUsedGb } = readMemoryStats();
  const { diskTotalGb, diskUsedGb, partitions } = readDiskUsage();

  let diskReadMBps = 0;
  let diskWriteMBps = 0;
  const curDisk = readDiskIoBytes();
  if (curDisk && prevDiskSectors && elapsedSec > 0) {
    diskReadMBps = r1(Math.max(0, curDisk.readBytes - prevDiskSectors.readBytes) / elapsedSec / (1024 * 1024));
    diskWriteMBps = r1(Math.max(0, curDisk.writeBytes - prevDiskSectors.writeBytes) / elapsedSec / (1024 * 1024));
  }
  prevDiskSectors = curDisk;

  let netInMbps = 0;
  let netOutMbps = 0;
  const curNet = readNetIoBytes();
  if (curNet && prevNetBytes && elapsedSec > 0) {
    netInMbps = r1((Math.max(0, curNet.rx - prevNetBytes.rx) * 8) / elapsedSec / 1_000_000);
    netOutMbps = r1((Math.max(0, curNet.tx - prevNetBytes.tx) * 8) / elapsedSec / 1_000_000);
  }
  prevNetBytes = curNet;
  prevIoTime = nowMs;

  const cpus = os.cpus();
  const cpuCores = cpus.length || 1;
  const cpuModel = cpus[0]?.model?.trim() || `${cpuCores} vCPU`;
  const { interfaces, publicIp } = collectInterfaces();

  return {
    cpuPercent,
    load1: load1 ?? 0,
    load5: load5 ?? 0,
    load15: load15 ?? 0,
    ramTotalGb,
    ramUsedGb,
    swapTotalGb,
    swapUsedGb,
    diskTotalGb,
    diskUsedGb,
    diskReadMBps,
    diskWriteMBps,
    netInMbps,
    netOutMbps,
    uptimeSeconds: Math.floor(os.uptime()),
    processCount: readProcessCount(),
    hostname: os.hostname() || 'nexus-panel',
    publicIp,
    os: readOsPrettyName(),
    kernelVersion: os.release(),
    architecture: os.arch(),
    cpuModel,
    cpuCores,
    partitions,
    interfaces,
    collectedAt: new Date(nowMs),
  };
}

let cachedMetrics: LiveMetrics = collectMetrics();

const refreshTimer = setInterval(() => {
  cachedMetrics = collectMetrics();
}, 5000);
refreshTimer.unref?.();

export function getCachedMetrics(): LiveMetrics {
  return cachedMetrics;
}

export function buildLiveVpsHost(): VpsHost {
  const m = getCachedMetrics();
  return {
    hostname: m.hostname,
    ipAddress: m.publicIp,
    publicIp: m.publicIp,
    os: m.os,
    kernelVersion: m.kernelVersion,
    architecture: m.architecture,
    cpuModel: m.cpuModel,
    cpuCores: m.cpuCores,
    ramTotalGb: m.ramTotalGb,
    ramUsedGb: m.ramUsedGb,
    swapTotalGb: m.swapTotalGb,
    swapUsedGb: m.swapUsedGb,
    diskTotalGb: m.diskTotalGb,
    diskUsedGb: m.diskUsedGb,
    cpuUsage: m.cpuPercent,
    loadAverage: [m.load1, m.load5, m.load15],
    networkInMbps: m.netInMbps,
    networkOutMbps: m.netOutMbps,
    uptimeSeconds: m.uptimeSeconds,
    processCount: m.processCount,
    status: 'online',
    partitions: m.partitions,
    interfaces: m.interfaces,
  };
}
