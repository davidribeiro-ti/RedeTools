import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { Resolver, lookup } from 'node:dns/promises';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { Socket, isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import type {
  DnsQueryResult,
  DnsRecordType,
  MacLookupResponse,
  PingSample,
  PingSummary,
  PortScanResponse,
  PortScanResultItem,
  SubnetInfo,
  TracerouteHop,
  VlsmAllocation,
  VlsmResponse,
  WhoisResponse,
  WolResponse,
} from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';

const IS_WIN = process.platform === 'win32';

// ============================================================================
// PORTAS CONHECIDAS & BANNER GRABBING
// ============================================================================

export const WELL_KNOWN_PORTS: Record<number, string> = {
  20: 'FTP-Data',
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  67: 'DHCP-Server',
  68: 'DHCP-Client',
  69: 'TFTP',
  80: 'HTTP',
  110: 'POP3',
  123: 'NTP',
  135: 'MSRPC',
  137: 'NetBIOS-NS',
  139: 'NetBIOS-SSN',
  143: 'IMAP',
  161: 'SNMP',
  162: 'SNMP-Trap',
  179: 'BGP',
  389: 'LDAP',
  443: 'HTTPS',
  445: 'SMB',
  465: 'SMTPS',
  500: 'IKE/IPsec',
  514: 'Syslog',
  587: 'SMTP-Submission',
  636: 'LDAPS',
  873: 'Rsync',
  993: 'IMAPS',
  995: 'POP3S',
  1194: 'OpenVPN',
  1433: 'MSSQL',
  1521: 'Oracle',
  1723: 'PPTP',
  1812: 'RADIUS-Auth',
  1813: 'RADIUS-Acct',
  2000: 'MikroTik-BTest',
  2049: 'NFS',
  2222: 'SSH-Alt',
  3000: 'Grafana/App',
  3306: 'MySQL/MariaDB',
  3389: 'RDP',
  4500: 'IPsec-NAT-T',
  4569: 'IAX2',
  5038: 'Asterisk-AMI',
  5060: 'SIP',
  5061: 'SIP-TLS',
  5080: 'SIP-Alt',
  5222: 'XMPP',
  5432: 'PostgreSQL',
  5672: 'RabbitMQ',
  5900: 'VNC',
  5985: 'WinRM-HTTP',
  5986: 'WinRM-HTTPS',
  6379: 'Redis',
  8000: 'HTTP-Alt',
  8006: 'Proxmox',
  8080: 'HTTP-Proxy',
  8088: 'Asterisk-ARI/HTTP',
  8089: 'Asterisk-WSS',
  8291: 'MikroTik-WinBox',
  8443: 'HTTPS-Alt',
  8728: 'MikroTik-API',
  8729: 'MikroTik-API-SSL',
  9090: 'Prometheus/Cockpit',
  9100: 'Node-Exporter/JetDirect',
  9200: 'Elasticsearch',
  10050: 'Zabbix-Agent',
  10051: 'Zabbix-Server',
  27017: 'MongoDB',
};

// ============================================================================
// PING (ICMP STREAMING & TCP PING)
// ============================================================================

export function computePingSummary(
  host: string,
  mode: 'icmp' | 'tcp',
  samples: PingSample[],
  port?: number,
): PingSummary {
  const transmitted = samples.length;
  const okTimes = samples
    .filter((s): s is PingSample & { timeMs: number } => s.status === 'ok' && s.timeMs !== null)
    .map((s) => s.timeMs);
  const received = okTimes.length;
  const lost = transmitted - received;
  const lossPercent = transmitted > 0 ? Number(((lost / transmitted) * 100).toFixed(1)) : 0;

  let minMs: number | null = null;
  let avgMs: number | null = null;
  let maxMs: number | null = null;
  let jitterMs: number | null = null;

  if (okTimes.length > 0) {
    minMs = Number(Math.min(...okTimes).toFixed(2));
    maxMs = Number(Math.max(...okTimes).toFixed(2));
    avgMs = Number((okTimes.reduce((a, b) => a + b, 0) / okTimes.length).toFixed(2));
    if (okTimes.length > 1) {
      let diffs = 0;
      for (let i = 1; i < okTimes.length; i++) {
        diffs += Math.abs(okTimes[i]! - okTimes[i - 1]!);
      }
      jitterMs = Number((diffs / (okTimes.length - 1)).toFixed(2));
    } else {
      jitterMs = 0;
    }
  }

  return {
    host,
    mode,
    port,
    transmitted,
    received,
    lost,
    lossPercent,
    minMs,
    avgMs,
    maxMs,
    jitterMs,
  };
}

function parsePingLine(line: string, seq: number, host: string): PingSample | null {
  const trimmed = line.trim();
  if (!trimmed) return null;

  // Resposta bem-sucedida Windows (PT-BR / EN) ou Linux/macOS
  // Ex Windows PT: Resposta de 8.8.8.8: bytes=32 tempo=14ms TTL=117
  // Ex Windows EN: Reply from 8.8.8.8: bytes=32 time<1ms TTL=128
  // Ex Linux: 64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms
  const timeMatch = trimmed.match(/(?:time|tempo)\s*([<=])\s*([\d.,]+)\s*ms/i);
  if (timeMatch) {
    const rawNum = timeMatch[2]!.replace(',', '.');
    const parsedTime = Number.parseFloat(rawNum);
    const timeMs = timeMatch[1] === '<' ? Math.max(0.5, parsedTime * 0.5) : parsedTime;
    const ipMatch = trimmed.match(/(?:from|de)\s+([0-9a-fA-F:.]+)/i);
    const bytesMatch = trimmed.match(/(\d+)\s*bytes|bytes=(\d+)/i);
    const ttlMatch = trimmed.match(/ttl=(\d+)/i);
    return {
      seq,
      host,
      ip: ipMatch?.[1],
      bytes: bytesMatch ? Number.parseInt(bytesMatch[1] ?? bytesMatch[2] ?? '0', 10) : undefined,
      ttl: ttlMatch ? Number.parseInt(ttlMatch[1]!, 10) : undefined,
      timeMs: Number(timeMs.toFixed(2)),
      status: 'ok',
      raw: trimmed,
    };
  }

  // Timeout ou host inalcancavel
  if (
    /esgotado|timed out|unreachable|inacess|falha geral|general failure|transmit failed|100% packet loss/i.test(
      trimmed,
    )
  ) {
    return {
      seq,
      host,
      timeMs: null,
      status: 'timeout',
      raw: trimmed,
    };
  }

  return null;
}

export function streamIcmpPing(
  rawHost: string,
  count: number,
  size: number,
  timeoutMs: number,
  callbacks: {
    onLine: (line: string) => void;
    onSample: (sample: PingSample) => void;
    onDone: (summary: PingSummary) => void;
    onError: (message: string) => void;
  },
): () => void {
  const host = validateHost(rawHost);
  const safeCount = clampInt(count, 4, 1, 50);
  const safeSize = clampInt(size, 32, 8, 1472);
  const safeTimeout = clampInt(timeoutMs, 2000, 500, 10000);

  const args = IS_WIN
    ? ['-n', String(safeCount), '-l', String(safeSize), '-w', String(safeTimeout), host]
    : ['-c', String(safeCount), '-s', String(safeSize), '-W', String(Math.max(1, Math.ceil(safeTimeout / 1000))), host];

  const child = spawn('ping', args, { shell: false, windowsHide: true });
  const samples: PingSample[] = [];
  let buffer = '';
  let seq = 0;
  let killed = false;

  const handleChunk = (chunk: Buffer) => {
    buffer += chunk.toString(IS_WIN ? 'latin1' : 'utf8');
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? '';
    for (const line of lines) {
      const clean = line.trim();
      if (!clean) continue;
      callbacks.onLine(clean);
      const parsed = parsePingLine(clean, seq + 1, host);
      if (parsed) {
        seq++;
        parsed.seq = seq;
        samples.push(parsed);
        callbacks.onSample(parsed);
      }
    }
  };

  child.stdout.on('data', handleChunk);
  child.stderr.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf8').trim();
    if (text) callbacks.onLine(`[stderr] ${text}`);
  });

  child.on('error', (err) => {
    callbacks.onError(`Erro ao executar ping: ${err.message}`);
  });

  child.on('close', () => {
    if (buffer.trim()) {
      const clean = buffer.trim();
      callbacks.onLine(clean);
      const parsed = parsePingLine(clean, seq + 1, host);
      if (parsed) {
        seq++;
        parsed.seq = seq;
        samples.push(parsed);
        callbacks.onSample(parsed);
      }
    }
    if (!killed) {
      callbacks.onDone(computePingSummary(host, 'icmp', samples));
    }
  });

  return () => {
    killed = true;
    if (!child.killed) {
      child.kill();
    }
  };
}

export async function tcpPingOnce(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<{ open: boolean; rttMs: number; ip?: string; error?: string }> {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = new Socket();
    let settled = false;

    const finish = (result: { open: boolean; rttMs: number; ip?: string; error?: string }) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      const rttMs = Number((performance.now() - start).toFixed(2));
      finish({ open: true, rttMs, ip: socket.remoteAddress });
    });

    socket.once('timeout', () => {
      const rttMs = Number((performance.now() - start).toFixed(2));
      finish({ open: false, rttMs, error: 'Timeout' });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      const rttMs = Number((performance.now() - start).toFixed(2));
      // ECONNREFUSED indica host acessivel mas porta fechada
      finish({ open: false, rttMs, error: err.code ?? err.message });
    });

    socket.connect(port, host);
  });
}

export function streamTcpPing(
  rawHost: string,
  rawPort: number,
  count: number,
  timeoutMs: number,
  intervalMs: number,
  callbacks: {
    onSample: (sample: PingSample) => void;
    onDone: (summary: PingSummary) => void;
    onError: (message: string) => void;
  },
): () => void {
  const host = validateHost(rawHost);
  const port = validatePort(rawPort, 80);
  const safeCount = clampInt(count, 4, 1, 50);
  const safeTimeout = clampInt(timeoutMs, 2500, 300, 10000);
  const safeInterval = clampInt(intervalMs, 700, 150, 5000);

  let cancelled = false;
  const samples: PingSample[] = [];

  (async () => {
    try {
      for (let seq = 1; seq <= safeCount; seq++) {
        if (cancelled) return;
        const res = await tcpPingOnce(host, port, safeTimeout);
        if (cancelled) return;
        const sample: PingSample = {
          seq,
          host,
          ip: res.ip,
          timeMs: res.open ? res.rttMs : null,
          status: res.open ? 'ok' : res.error === 'Timeout' ? 'timeout' : 'error',
          raw: res.open
            ? `TCP ${host}:${port} (${res.ip ?? host}) conectado em ${res.rttMs} ms`
            : `TCP ${host}:${port} falhou (${res.error ?? 'erro'}) apos ${res.rttMs} ms`,
        };
        samples.push(sample);
        callbacks.onSample(sample);

        if (seq < safeCount) {
          await new Promise((r) => setTimeout(r, safeInterval));
        }
      }
      if (!cancelled) {
        callbacks.onDone(computePingSummary(host, 'tcp', samples, port));
      }
    } catch (err) {
      if (!cancelled) {
        callbacks.onError(err instanceof Error ? err.message : String(err));
      }
    }
  })();

  return () => {
    cancelled = true;
  };
}

// ============================================================================
// TRACEROUTE (STREAMING)
// ============================================================================

function parseTracerouteLine(line: string): TracerouteHop | null {
  const trimmed = line.trim();
  const hopMatch = trimmed.match(/^(\d{1,2})\s+(.+)$/);
  if (!hopMatch) return null;

  const hop = Number.parseInt(hopMatch[1]!, 10);
  const rest = hopMatch[2]!;

  if (/^\*\s+\*\s+\*/.test(rest)) {
    return {
      hop,
      host: '*',
      ip: null,
      rttsMs: [null, null, null],
      avgMs: null,
      timeout: true,
      raw: trimmed,
    };
  }

  // Extrai tempos (ex: "<1 ms", "12 ms", "14.23 ms", "*")
  const rtts: (number | null)[] = [];
  const rttRegex = /(?:(<\s*1|[\d.,]+)\s*ms)|(?<=^|\s)(\*)(?=\s|$)/gi;
  let match: RegExpExecArray | null;
  while ((match = rttRegex.exec(rest)) !== null) {
    if (match[2] === '*') {
      rtts.push(null);
    } else if (match[1]) {
      if (match[1].includes('<')) {
        rtts.push(0.5);
      } else {
        rtts.push(Number.parseFloat(match[1].replace(',', '.')));
      }
    }
  }

  // Extrai IP entre colchetes/parenteses ou solto
  const bracketIp = rest.match(/[\[(]([0-9a-fA-F:.]+)[\])]/);
  const plainIp = rest.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  const ip = bracketIp?.[1] ?? plainIp?.[1] ?? null;

  // Tenta extrair hostname
  let hostLabel = ip ?? '*';
  const hostBeforeBracket = rest.match(/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s*[\[(]/);
  if (hostBeforeBracket?.[1]) {
    hostLabel = hostBeforeBracket[1];
  }

  const validRtts = rtts.filter((v): v is number => v !== null);
  const avgMs =
    validRtts.length > 0
      ? Number((validRtts.reduce((a, b) => a + b, 0) / validRtts.length).toFixed(2))
      : null;

  return {
    hop,
    host: hostLabel,
    ip,
    rttsMs: rtts,
    avgMs,
    timeout: validRtts.length === 0 && !ip,
    raw: trimmed,
  };
}

export function streamTraceroute(
  rawHost: string,
  maxHops: number,
  resolveNames: boolean,
  callbacks: {
    onLine: (line: string) => void;
    onHop: (hop: TracerouteHop) => void;
    onDone: (totalHops: number) => void;
    onError: (message: string) => void;
  },
): () => void {
  const host = validateHost(rawHost);
  const safeMaxHops = clampInt(maxHops, 20, 1, 40);

  const cmd = IS_WIN ? 'tracert' : 'traceroute';
  const args = IS_WIN
    ? [...(resolveNames ? [] : ['-d']), '-h', String(safeMaxHops), '-w', '2000', host]
    : [...(resolveNames ? [] : ['-n']), '-m', String(safeMaxHops), '-w', '2', host];

  const child = spawn(cmd, args, { shell: false, windowsHide: true });
  let buffer = '';
  let hopsCount = 0;
  let killed = false;

  child.stdout.on('data', (chunk: Buffer) => {
    buffer += chunk.toString(IS_WIN ? 'latin1' : 'utf8');
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? '';
    for (const line of lines) {
      const clean = line.trim();
      if (!clean) continue;
      callbacks.onLine(clean);
      const hop = parseTracerouteLine(clean);
      if (hop) {
        hopsCount++;
        callbacks.onHop(hop);
      }
    }
  });

  child.stderr.on('data', (chunk: Buffer) => {
    const clean = chunk.toString('utf8').trim();
    if (clean) callbacks.onLine(`[stderr] ${clean}`);
  });

  child.on('error', (err) => {
    callbacks.onError(`Erro ao executar ${cmd}: ${err.message}`);
  });

  child.on('close', () => {
    if (buffer.trim()) {
      const clean = buffer.trim();
      callbacks.onLine(clean);
      const hop = parseTracerouteLine(clean);
      if (hop) {
        hopsCount++;
        callbacks.onHop(hop);
      }
    }
    if (!killed) {
      callbacks.onDone(hopsCount);
    }
  });

  return () => {
    killed = true;
    if (!child.killed) child.kill();
  };
}

// ============================================================================
// DNS LOOKUP & COMPARACAO MULTI-RESOLVERS
// ============================================================================

const VALID_DNS_TYPES = new Set<DnsRecordType>([
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'TXT',
  'NS',
  'SOA',
  'SRV',
  'PTR',
  'CAA',
  'NAPTR',
  'ANY',
]);

export async function runDnsLookup(
  rawHost: string,
  rawType: string,
  customServer?: string,
): Promise<DnsQueryResult> {
  const host = validateHost(rawHost);
  const type = (rawType || 'A').toUpperCase() as DnsRecordType;
  if (!VALID_DNS_TYPES.has(type)) {
    throw new Error(`Tipo de registro DNS nao suportado: ${rawType}`);
  }

  const resolver = new Resolver({ timeout: 4000, tries: 2 });
  let serverLabel = 'Sistema (padrao)';
  if (customServer && customServer.trim() && customServer.trim() !== 'system') {
    const srv = customServer.trim();
    if (isIP(srv) === 0) {
      throw new Error(`Servidor DNS invalido (informe um IP): ${srv}`);
    }
    resolver.setServers([srv]);
    serverLabel = srv;
  } else {
    const sysServers = resolver.getServers();
    if (sysServers.length > 0) {
      serverLabel = `Sistema (${sysServers.slice(0, 2).join(', ')})`;
    }
  }

  const start = performance.now();
  try {
    let records: unknown[] = [];
    if (type === 'PTR') {
      if (isIP(host) !== 0) {
        records = await resolver.reverse(host);
      } else {
        records = await resolver.resolvePtr(host);
      }
    } else if (type === 'SOA') {
      records = [await resolver.resolveSoa(host)];
    } else {
      const res = await resolver.resolve(host, type);
      records = Array.isArray(res) ? res : [res];
    }

    return {
      host,
      type,
      server: serverLabel,
      durationMs: Number((performance.now() - start).toFixed(2)),
      records,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      host,
      type,
      server: serverLabel,
      durationMs: Number((performance.now() - start).toFixed(2)),
      records: [],
      error: message,
    };
  }
}

export async function runDnsCompare(
  rawHost: string,
  rawType: string,
  servers: string[],
): Promise<DnsQueryResult[]> {
  const safeServers = servers.slice(0, 8);
  return Promise.all(safeServers.map((srv) => runDnsLookup(rawHost, rawType, srv)));
}

// ============================================================================
// SCANNER DE PORTAS TCP & BANNER GRABBING
// ============================================================================

export function parsePortSpec(spec: string): number[] {
  const ports = new Set<number>();
  const parts = spec
    .split(/[,\s;]+/)
    .map((p) => p.trim())
    .filter(Boolean);

  for (const part of parts) {
    if (part.includes('-')) {
      const [startStr, endStr] = part.split('-');
      const start = validatePort(startStr);
      const end = validatePort(endStr);
      if (end < start) {
        throw new Error(`Faixa de portas invalida: ${part}`);
      }
      if (end - start > 500) {
        throw new Error(`Faixa "${part}" muito grande (maximo 500 portas por faixa).`);
      }
      for (let p = start; p <= end; p++) {
        ports.add(p);
      }
    } else {
      ports.add(validatePort(part));
    }
    if (ports.size > 512) {
      throw new Error('Limite maximo de 512 portas por varredura.');
    }
  }

  if (ports.size === 0) {
    throw new Error('Informe ao menos uma porta para escanear.');
  }
  return Array.from(ports).sort((a, b) => a - b);
}

async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs: number,
  grabBanner: boolean,
): Promise<PortScanResultItem> {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = new Socket();
    let settled = false;
    let connected = false;
    let rttMs = 0;
    let bannerTimer: NodeJS.Timeout | undefined;

    const service = WELL_KNOWN_PORTS[port] ?? 'Desconhecido';

    const finish = (item: PortScanResultItem) => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      socket.destroy();
      resolve(item);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      connected = true;
      rttMs = Number((performance.now() - start).toFixed(2));
      if (!grabBanner) {
        finish({ port, service, open: true, rttMs });
        return;
      }

      // Envia probe leve para portas HTTP se necessario
      if (port === 80 || port === 8080 || port === 8000 || port === 3000) {
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${host}\r\n\r\n`);
      }

      bannerTimer = setTimeout(() => {
        finish({ port, service, open: true, rttMs });
      }, Math.min(800, timeoutMs));
    });

    socket.once('data', (chunk: Buffer) => {
      const clean = chunk
        .toString('utf8')
        .replace(/[^\x20-\x7E\r\n]/g, '.')
        .trim()
        .slice(0, 220);
      finish({ port, service, open: true, rttMs, banner: clean });
    });

    socket.once('timeout', () => {
      const elapsed = Number((performance.now() - start).toFixed(2));
      if (connected) {
        finish({ port, service, open: true, rttMs });
      } else {
        finish({ port, service, open: false, rttMs: elapsed, error: 'Timeout/Filtrada' });
      }
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      const elapsed = Number((performance.now() - start).toFixed(2));
      if (connected) {
        finish({ port, service, open: true, rttMs });
      } else {
        finish({ port, service, open: false, rttMs: elapsed, error: err.code ?? err.message });
      }
    });

    socket.connect(port, host);
  });
}

export async function runPortScan(
  rawHost: string,
  portsSpec: string,
  timeoutMs = 1200,
  grabBanner = true,
  concurrency = 32,
): Promise<PortScanResponse> {
  const host = validateHost(rawHost);
  const ports = parsePortSpec(portsSpec);
  const safeTimeout = clampInt(timeoutMs, 1200, 200, 5000);
  const safeConc = clampInt(concurrency, 32, 1, 64);

  const start = performance.now();
  let resolvedIp: string | undefined;
  try {
    if (isIP(host) !== 0) {
      resolvedIp = host;
    } else {
      const res = await lookup(host);
      resolvedIp = res.address;
    }
  } catch {
    // Segue com o hostname original caso DNS falhe aqui
  }

  const target = resolvedIp ?? host;
  const results: PortScanResultItem[] = new Array(ports.length);
  let cursor = 0;

  async function worker() {
    while (cursor < ports.length) {
      const idx = cursor++;
      const port = ports[idx]!;
      results[idx] = await probeTcpPort(target, port, safeTimeout, grabBanner);
    }
  }

  const workers = Array.from({ length: Math.min(safeConc, ports.length) }, () => worker());
  await Promise.all(workers);

  const openCount = results.filter((r) => r.open).length;

  return {
    host,
    resolvedIp,
    scannedCount: ports.length,
    openCount,
    durationMs: Number((performance.now() - start).toFixed(2)),
    results,
  };
}

// ============================================================================
// CALCULADORA IPV4 / CIDR / VLSM
// ============================================================================

function ipToUint32(ip: string): number {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) throw new Error(`IPv4 invalido: ${ip}`);
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) throw new Error(`IPv4 invalido: ${ip}`);
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) throw new Error(`Octeto fora de 0-255 em: ${ip}`);
    num = (num * 256 + octet) >>> 0;
  }
  return num >>> 0;
}

function uint32ToIp(num: number): string {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

function uint32ToBinaryDotted(num: number): string {
  return [
    ((num >>> 24) & 255).toString(2).padStart(8, '0'),
    ((num >>> 16) & 255).toString(2).padStart(8, '0'),
    ((num >>> 8) & 255).toString(2).padStart(8, '0'),
    (num & 255).toString(2).padStart(8, '0'),
  ].join('.');
}

function classifyIpv4(ipUint: number): { ipClass: string; scope: string } {
  const first = (ipUint >>> 24) & 255;
  const second = (ipUint >>> 16) & 255;

  let ipClass = 'Classe E (Reservado)';
  if (first < 128) ipClass = 'Classe A';
  else if (first < 192) ipClass = 'Classe B';
  else if (first < 224) ipClass = 'Classe C';
  else if (first < 240) ipClass = 'Classe D (Multicast)';

  let scope = 'Publico (Roteavel na Internet)';
  if (first === 10) scope = 'Privado (RFC 1918 — 10.0.0.0/8)';
  else if (first === 172 && second >= 16 && second <= 31) scope = 'Privado (RFC 1918 — 172.16.0.0/12)';
  else if (first === 192 && second === 168) scope = 'Privado (RFC 1918 — 192.168.0.0/16)';
  else if (first === 100 && second >= 64 && second <= 127) scope = 'CGNAT / Shared Address Space (RFC 6598 — 100.64.0.0/10)';
  else if (first === 127) scope = 'Loopback (127.0.0.0/8)';
  else if (first === 169 && second === 254) scope = 'Link-Local / APIPA (169.254.0.0/16)';
  else if (first >= 224 && first <= 239) scope = 'Multicast (224.0.0.0/4)';
  else if (first === 0) scope = 'Rede atual (0.0.0.0/8)';
  else if (first >= 240) scope = 'Reservado (240.0.0.0/4)';

  return { ipClass, scope };
}

export function calculateSubnet(input: string): SubnetInfo {
  const trimmed = input.trim();
  const [ipPart, cidrPart] = trimmed.split('/');
  if (!ipPart) throw new Error('Informe um IP ou CIDR, ex: 192.168.10.1/24');

  const ipUint = ipToUint32(ipPart);
  const cidr = cidrPart !== undefined ? Number.parseInt(cidrPart, 10) : 24;
  if (!Number.isInteger(cidr) || cidr < 0 || cidr > 32) {
    throw new Error(`Prefixo CIDR invalido (0-32): ${cidrPart}`);
  }

  const maskUint = cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0;
  const wildcardUint = (~maskUint) >>> 0;
  const networkUint = (ipUint & maskUint) >>> 0;
  const broadcastUint = (networkUint | wildcardUint) >>> 0;

  const totalAddresses = Math.pow(2, 32 - cidr);
  let usableHosts: number;
  let firstHostUint: number;
  let lastHostUint: number;

  if (cidr === 32) {
    usableHosts = 1;
    firstHostUint = networkUint;
    lastHostUint = networkUint;
  } else if (cidr === 31) {
    // RFC 3021 ponto-a-ponto
    usableHosts = 2;
    firstHostUint = networkUint;
    lastHostUint = broadcastUint;
  } else {
    usableHosts = Math.max(0, totalAddresses - 2);
    firstHostUint = (networkUint + 1) >>> 0;
    lastHostUint = (broadcastUint - 1) >>> 0;
  }

  const { ipClass, scope } = classifyIpv4(ipUint);

  return {
    input: `${uint32ToIp(ipUint)}/${cidr}`,
    ip: uint32ToIp(ipUint),
    cidr,
    netmask: uint32ToIp(maskUint),
    wildcardMask: uint32ToIp(wildcardUint),
    networkAddress: uint32ToIp(networkUint),
    broadcastAddress: uint32ToIp(broadcastUint),
    firstHost: uint32ToIp(firstHostUint),
    lastHost: uint32ToIp(lastHostUint),
    totalAddresses,
    usableHosts,
    ipClass,
    scope,
    binaryIp: uint32ToBinaryDotted(ipUint),
    binaryMask: uint32ToBinaryDotted(maskUint),
    binaryNetwork: uint32ToBinaryDotted(networkUint),
    hexIp: '0x' + ipUint.toString(16).toUpperCase().padStart(8, '0'),
  };
}

export function calculateVlsm(
  baseCidrInput: string,
  demands: Array<{ name: string; hosts: number }>,
): VlsmResponse {
  const base = calculateSubnet(baseCidrInput);
  const baseStart = ipToUint32(base.networkAddress);
  const baseEnd = ipToUint32(base.broadcastAddress);

  const sorted = [...demands]
    .filter((d) => Number.isFinite(d.hosts) && d.hosts > 0)
    .sort((a, b) => b.hosts - a.hosts);

  if (sorted.length === 0) {
    throw new Error('Informe ao menos uma sub-rede com quantidade de hosts > 0.');
  }

  let cursor = baseStart;
  const allocations: VlsmAllocation[] = [];

  for (const item of sorted) {
    const neededTotal = item.hosts === 1 ? 1 : item.hosts === 2 ? 4 : item.hosts + 2;
    const hostBits = item.hosts === 1 ? 0 : Math.ceil(Math.log2(neededTotal));
    const cidr = 32 - hostBits;
    const blockSize = Math.pow(2, hostBits);

    // Alinha o cursor ao tamanho do bloco
    if (cursor % blockSize !== 0) {
      cursor = Math.ceil(cursor / blockSize) * blockSize;
    }

    const network = cursor >>> 0;
    const broadcast = (cursor + blockSize - 1) >>> 0;

    if (broadcast > baseEnd || cursor + blockSize - 1 > 0xffffffff) {
      return {
        baseNetwork: `${base.networkAddress}/${base.cidr}`,
        totalCapacity: base.totalAddresses,
        usedAddresses: allocations.reduce((acc, a) => acc + Math.pow(2, 32 - a.cidr), 0),
        allocations,
        error: `Espaco insuficiente no bloco ${base.networkAddress}/${base.cidr} para alocar "${item.name}" (${item.hosts} hosts).`,
      };
    }

    const maskUint = cidr === 0 ? 0 : (0xffffffff << (32 - cidr)) >>> 0;
    const allocatedHosts = cidr === 32 ? 1 : cidr === 31 ? 2 : Math.max(0, blockSize - 2);
    const firstHost = cidr >= 31 ? network : (network + 1) >>> 0;
    const lastHost = cidr >= 31 ? broadcast : (broadcast - 1) >>> 0;

    allocations.push({
      name: item.name || `Sub-rede ${allocations.length + 1}`,
      requestedHosts: item.hosts,
      allocatedHosts,
      cidr,
      netmask: uint32ToIp(maskUint),
      network: `${uint32ToIp(network)}/${cidr}`,
      firstHost: uint32ToIp(firstHost),
      lastHost: uint32ToIp(lastHost),
      broadcast: uint32ToIp(broadcast),
      waste: Math.max(0, allocatedHosts - item.hosts),
    });

    cursor += blockSize;
  }

  return {
    baseNetwork: `${base.networkAddress}/${base.cidr}`,
    totalCapacity: base.totalAddresses,
    usedAddresses: allocations.reduce((acc, a) => acc + Math.pow(2, 32 - a.cidr), 0),
    allocations,
  };
}

// ============================================================================
// WHOIS (TCP PORTA 43 COM REFERRAL AUTOMATICO)
// ============================================================================

function whoisTcpQuery(server: string, query: string, timeoutMs = 6000): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = new Socket();
    const chunks: Buffer[] = [];
    let settled = false;

    const done = (err: Error | null, data?: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve(data ?? '');
    };

    socket.setTimeout(timeoutMs);
    socket.on('data', (chunk: Buffer) => chunks.push(chunk));
    socket.on('end', () => done(null, Buffer.concat(chunks).toString('utf8')));
    socket.on('timeout', () => done(new Error(`Timeout na consulta WHOIS em ${server}`)));
    socket.on('error', (err) => done(err));

    socket.connect(43, server, () => {
      socket.write(`${query}\r\n`);
    });
  });
}

function parseWhoisFields(raw: string): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('%') || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([a-zA-Z0-9\s/_-]{2,32}):\s*(.+)$/);
    if (!match) continue;
    const key = match[1]!.trim();
    const value = match[2]!.trim();
    if (!result[key]) result[key] = [];
    if (!result[key]!.includes(value)) {
      result[key]!.push(value);
    }
  }
  return result;
}

export async function runWhois(rawQuery: string): Promise<WhoisResponse> {
  const query = rawQuery.trim();
  if (!query || query.length > 180 || /[\r\n]/.test(query)) {
    throw new Error('Consulta WHOIS invalida (informe dominio, IP ou ASN como AS15169).');
  }

  const start = performance.now();
  const referrals: string[] = [];

  // Escolhe servidor inicial inteligente
  let server = 'whois.iana.org';
  if (/\.br$/i.test(query)) {
    server = 'whois.registro.br';
  }

  let raw = await whoisTcpQuery(server, query);
  referrals.push(server);

  // Segue ate 2 referrals (ex: whois.iana.org -> whois.lacnic.net / whois.verisign-grs.com)
  for (let hop = 0; hop < 2; hop++) {
    const referMatch = raw.match(/^(?:refer|whois|Registrar WHOIS Server):\s*([a-zA-Z0-9.-]+)/im);
    const nextServer = referMatch?.[1]?.trim().toLowerCase();
    if (!nextServer || referrals.includes(nextServer)) break;
    try {
      const nextRaw = await whoisTcpQuery(nextServer, query);
      if (nextRaw.trim()) {
        referrals.push(nextServer);
        server = nextServer;
        raw = nextRaw;
      }
    } catch {
      break;
    }
  }

  return {
    query,
    server,
    referrals,
    durationMs: Number((performance.now() - start).toFixed(2)),
    raw,
    parsed: parseWhoisFields(raw),
  };
}

// ============================================================================
// MAC ADDRESS FORMATADOR & OUI LOOKUP (FABRICANTES COMUNS DE REDES / VOIP)
// ============================================================================

const COMMON_OUI: Record<string, string> = {
  '00:0C:29': 'VMware, Inc.',
  '00:50:56': 'VMware, Inc.',
  '00:15:5D': 'Microsoft Hyper-V',
  '08:00:27': 'Oracle VirtualBox',
  '52:54:00': 'QEMU / KVM Virtual NIC',
  'BC:24:11': 'Proxmox Server Solutions',
  'D4:CA:6D': 'MikroTik (RouterBOARD)',
  '4C:5E:0C': 'MikroTik (RouterBOARD)',
  'E4:8D:8C': 'MikroTik (RouterBOARD)',
  '64:D1:54': 'MikroTik (RouterBOARD)',
  'CC:2D:E0': 'MikroTik (RouterBOARD)',
  '74:4D:28': 'MikroTik (RouterBOARD)',
  'B8:69:F4': 'MikroTik (RouterBOARD)',
  'DC:2C:6E': 'MikroTik (RouterBOARD)',
  '48:A9:8A': 'MikroTik (RouterBOARD)',
  '00:1B:21': 'Intel Corporate',
  '00:1E:67': 'Intel Corporate',
  '3C:FD:FE': 'Intel Corporate',
  '00:0B:82': 'Grandstream Networks (VoIP)',
  'C0:74:AD': 'Grandstream Networks (VoIP)',
  'EC:74:D7': 'Grandstream Networks (VoIP)',
  '00:15:65': 'Yealink Network Technology (VoIP)',
  '80:5E:C0': 'Yealink Network Technology (VoIP)',
  '80:5E:0C': 'Yealink Network Technology (VoIP)',
  '24:9A:D8': 'Yealink Network Technology (VoIP)',
  '00:04:F2': 'Polycom / Poly (VoIP)',
  '64:16:7F': 'Polycom / Poly (VoIP)',
  '00:04:13': 'Snom Technology (VoIP)',
  '00:08:5D': 'Mitel / Aastra (VoIP)',
  '00:1D:71': 'Cisco Systems',
  '00:1A:A1': 'Cisco Systems',
  '00:24:97': 'Cisco Systems',
  'F4:CF:E2': 'Cisco Systems',
  '00:27:22': 'Ubiquiti Inc.',
  '24:A4:3C': 'Ubiquiti Inc.',
  '78:8A:20': 'Ubiquiti Inc.',
  'FC:EC:DA': 'Ubiquiti Inc.',
  'F0:9F:C2': 'Ubiquiti Inc.',
  '80:2A:A8': 'Ubiquiti Inc.',
  '00:1E:10': 'Huawei Technologies',
  '00:25:9E': 'Huawei Technologies',
  '48:46:FB': 'Huawei Technologies',
  'C8:D1:5E': 'Huawei Technologies',
  '70:4F:57': 'TP-Link Technologies',
  '50:C7:BF': 'TP-Link Technologies',
  'B0:BE:76': 'TP-Link Technologies',
  '14:CC:20': 'TP-Link Technologies',
  '00:1A:3F': 'Intelbras S/A',
  '38:3B:26': 'Intelbras S/A',
  '78:32:1B': 'Intelbras S/A',
  'D8:0D:17': 'TP-Link Technologies',
  '00:14:22': 'Dell Inc.',
  '18:03:73': 'Dell Inc.',
  'F8:B1:56': 'Dell Inc.',
  '3C:D9:2B': 'Hewlett Packard Enterprise',
  '94:57:A5': 'Hewlett Packard Enterprise',
  '00:1B:78': 'Hewlett Packard Enterprise',
  '00:10:DB': 'Juniper Networks',
  '28:C0:DA': 'Juniper Networks',
  '00:09:0F': 'Fortinet Inc.',
  '90:6C:AC': 'Fortinet Inc.',
  'B8:27:EB': 'Raspberry Pi Foundation',
  'DC:A6:32': 'Raspberry Pi Trading',
  'E4:5F:01': 'Raspberry Pi Trading',
  '2C:CF:67': 'Raspberry Pi Ltd',
};

export function inspectMacAddress(rawMac: string): MacLookupResponse {
  const cleaned = rawMac.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (cleaned.length !== 12) {
    throw new Error(`Endereco MAC invalido: "${rawMac}". Informe 12 digitos hexadecimais.`);
  }

  const pairs = cleaned.match(/.{2}/g)!;
  const firstOctet = Number.parseInt(pairs[0]!, 16);
  const isMulticast = (firstOctet & 1) === 1;
  const isLocallyAdministered = (firstOctet & 2) === 2;
  const oui = `${pairs[0]}:${pairs[1]}:${pairs[2]}`;
  const offlineVendor = COMMON_OUI[oui];
  const vendor =
    offlineVendor ??
    (isLocallyAdministered
      ? 'Endereco administrado localmente (LAA / MAC randomizado ou virtual)'
      : 'Fabricante nao encontrado na base OUI offline');

  const vendorSource: MacLookupResponse['vendorSource'] = offlineVendor
    ? 'offline'
    : isLocallyAdministered
      ? 'laa'
      : 'unknown';

  return {
    input: rawMac,
    valid: true,
    oui,
    vendor,
    vendorSource,
    isMulticast,
    isLocallyAdministered,
    formats: {
      colonUpper: pairs.join(':'),
      colonLower: pairs.join(':').toLowerCase(),
      hyphenUpper: pairs.join('-'),
      ciscoDot: `${cleaned.slice(0, 4)}.${cleaned.slice(4, 8)}.${cleaned.slice(8, 12)}`.toLowerCase(),
      plain: cleaned,
    },
  };
}

// Cache persistente de OUIs resolvidos via https://api.macvendors.com/
const __netDir = dirname(fileURLToPath(import.meta.url));
const OUI_CACHE_DIR = resolve(__netDir, '..', '..', '..', 'data');
const OUI_CACHE_FILE = resolve(OUI_CACHE_DIR, 'oui-cache.json');
let ouiMemoryCache: Record<string, string> | null = null;
let lastMacVendorReqAt = 0;

function getOuiCache(): Record<string, string> {
  if (ouiMemoryCache) return ouiMemoryCache;
  try {
    if (existsSync(OUI_CACHE_FILE)) {
      const parsed = JSON.parse(readFileSync(OUI_CACHE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        ouiMemoryCache = parsed as Record<string, string>;
        return ouiMemoryCache;
      }
    }
  } catch {
    // ignora erro de leitura
  }
  ouiMemoryCache = {};
  return ouiMemoryCache;
}

function saveOuiCacheEntry(oui: string, vendor: string): void {
  const cache = getOuiCache();
  cache[oui] = vendor;
  try {
    mkdirSync(OUI_CACHE_DIR, { recursive: true });
    writeFileSync(OUI_CACHE_FILE, JSON.stringify(cache, null, 2), 'utf8');
  } catch {
    // ignora falha de escrita em disco
  }
}

export async function lookupOuiOnMacVendors(oui: string): Promise<string | null> {
  const cache = getOuiCache();
  if (cache[oui]) return cache[oui]!;

  // Respeita rate-limit da API gratuita (~1 req/s) quando consultado em lote
  const elapsed = Date.now() - lastMacVendorReqAt;
  if (elapsed < 750) {
    await new Promise((r) => setTimeout(r, 750 - elapsed));
  }
  lastMacVendorReqAt = Date.now();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`https://api.macvendors.com/${encodeURIComponent(oui)}`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'RedeTools/1.0' },
    });
    if (!res.ok) return null;
    const text = (await res.text()).trim();
    if (!text || /errors|not found/i.test(text)) return null;
    saveOuiCacheEntry(oui, text);
    return text;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function inspectMacAddressAsync(rawMac: string, useOnline = true): Promise<MacLookupResponse> {
  const base = inspectMacAddress(rawMac);

  // 1. Ja encontrado na base offline embutida
  if (base.vendorSource === 'offline') return base;

  // 2. Ja encontrado no cache persistente local
  const cache = getOuiCache();
  if (cache[base.oui]) {
    return { ...base, vendor: cache[base.oui]!, vendorSource: 'cache' };
  }

  // 3. Se LAA (randomizado) ou modo offline, nao precisa chamar API externa
  if (!useOnline || base.isLocallyAdministered) {
    return base;
  }

  // 4. Consulta online na API macvendors.com (e salva no cache por OUI)
  const onlineVendor = await lookupOuiOnMacVendors(base.oui);
  if (onlineVendor) {
    return { ...base, vendor: onlineVendor, vendorSource: 'macvendors' };
  }

  return base;
}

// ============================================================================
// WAKE-ON-LAN (MAGIC PACKET UDP)
// ============================================================================

export async function sendWakeOnLan(
  rawMac: string,
  broadcastAddress = '255.255.255.255',
  port = 9,
): Promise<WolResponse> {
  const macInfo = inspectMacAddress(rawMac);
  const safePort = validatePort(port, 9);
  const safeBroadcast = broadcastAddress.trim() || '255.255.255.255';
  if (isIP(safeBroadcast) !== 4) {
    throw new Error(`Endereco de broadcast IPv4 invalido: ${safeBroadcast}`);
  }

  const macBytes = Buffer.from(macInfo.formats.plain, 'hex');
  const magicPacket = Buffer.alloc(6 + 16 * 6);
  magicPacket.fill(0xff, 0, 6);
  for (let i = 0; i < 16; i++) {
    macBytes.copy(magicPacket, 6 + i * 6);
  }

  await new Promise<void>((resolve, reject) => {
    const socket = createSocket('udp4');
    socket.once('error', (err) => {
      socket.close();
      reject(err);
    });
    socket.bind(0, () => {
      socket.setBroadcast(true);
      socket.send(magicPacket, safePort, safeBroadcast, (err) => {
        socket.close();
        if (err) reject(err);
        else resolve();
      });
    });
  });

  return {
    mac: macInfo.formats.colonUpper,
    broadcastAddress: safeBroadcast,
    port: safePort,
    bytesSent: magicPacket.length,
    sentAt: new Date().toISOString(),
  };
}
