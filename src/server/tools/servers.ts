import { execFile } from 'node:child_process';
import { getServers as getDnsServers } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import type { TLSSocket } from 'node:tls';
import { promisify } from 'node:util';
import type {
  HostDiagnosticsResponse,
  HostInterfaceInfo,
  HttpInspectRequest,
  HttpInspectResponse,
  MonitorCheckResult,
  MonitorTarget,
  TlsCertificateInfo,
} from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';
import { tcpPingOnce } from './network.js';
import { sendSipOptions } from './voip.js';

const execFileAsync = promisify(execFile);
const IS_WIN = process.platform === 'win32';

// ============================================================================
// INSPECTOR HTTP / HTTPS & CERTIFICADO TLS/SSL
// ============================================================================

function normalizeCertName(obj: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!obj || typeof obj !== 'object') return out;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v;
    else if (Array.isArray(v)) out[k] = v.join(', ');
  }
  return out;
}

function extractTlsInfo(socket: TLSSocket): TlsCertificateInfo | undefined {
  const cert = socket.getPeerCertificate(false);
  if (!cert || Object.keys(cert).length === 0) return undefined;

  const validToMs = Date.parse(cert.valid_to);
  const daysRemaining = Number.isFinite(validToMs)
    ? Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24))
    : 0;

  let status: TlsCertificateInfo['status'] = 'ok';
  if (daysRemaining < 0) status = 'expired';
  else if (daysRemaining <= 7) status = 'critical';
  else if (daysRemaining <= 30) status = 'warning';

  const sans = cert.subjectaltname
    ? cert.subjectaltname
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  const cipherObj = socket.getCipher();

  return {
    protocol: socket.getProtocol() ?? null,
    cipher: cipherObj ? `${cipherObj.name} (${cipherObj.standardName ?? cipherObj.version})` : null,
    authorized: socket.authorized,
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : undefined,
    subject: normalizeCertName(cert.subject),
    issuer: normalizeCertName(cert.issuer),
    validFrom: cert.valid_from,
    validTo: cert.valid_to,
    daysRemaining,
    status,
    serialNumber: cert.serialNumber,
    fingerprint256: cert.fingerprint256,
    sans,
    bits: cert.bits,
  };
}

function singleHttpRequest(
  targetUrl: URL,
  method: HttpInspectRequest['method'],
  timeoutMs: number,
  insecureTls: boolean,
  headers: Record<string, string>,
  body?: string,
): Promise<{
  statusCode: number;
  statusMessage: string;
  headers: Record<string, string | string[] | undefined>;
  bodyPreview: string;
  bodySizeBytes: number;
  resolvedIp?: string;
  timings: HttpInspectResponse['timings'];
  tls?: TlsCertificateInfo;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = targetUrl.protocol === 'https:';
    const lib = isHttps ? https : http;

    const tStart = performance.now();
    let tDns: number | null = null;
    let tTcp: number | null = null;
    let tTls: number | null = null;
    let resolvedIp: string | undefined;
    let tlsInfo: TlsCertificateInfo | undefined;

    const reqHeaders: Record<string, string> = {
      'User-Agent': 'RedeTools/1.0 (Node.js HTTP/TLS Inspector)',
      Accept: '*/*',
      ...headers,
    };

    if (body && method === 'POST' && !reqHeaders['Content-Length']) {
      reqHeaders['Content-Length'] = String(Buffer.byteLength(body));
    }

    const options: https.RequestOptions = {
      protocol: targetUrl.protocol,
      hostname: targetUrl.hostname,
      port: targetUrl.port || (isHttps ? 443 : 80),
      path: `${targetUrl.pathname}${targetUrl.search}`,
      method,
      headers: reqHeaders,
      timeout: timeoutMs,
      ...(isHttps
        ? {
            rejectUnauthorized: !insecureTls,
            servername: targetUrl.hostname,
          }
        : {}),
    };

    const req = lib.request(options, (res) => {
      const tFirstByte = performance.now();

      if (isHttps && res.socket && 'getPeerCertificate' in res.socket) {
        tlsInfo = extractTlsInfo(res.socket as TLSSocket);
      }

      const chunks: Buffer[] = [];
      let totalSize = 0;
      const MAX_CAPTURE = 64 * 1024;

      res.on('data', (chunk: Buffer) => {
        totalSize += chunk.length;
        if (totalSize <= MAX_CAPTURE) {
          chunks.push(chunk);
        }
      });

      res.on('end', () => {
        const tEnd = performance.now();
        const rawBody = Buffer.concat(chunks).toString('utf8');
        resolve({
          statusCode: res.statusCode ?? 0,
          statusMessage: res.statusMessage ?? '',
          headers: res.headers,
          bodyPreview: rawBody.slice(0, 6000),
          bodySizeBytes: totalSize,
          resolvedIp,
          timings: {
            dnsMs: tDns !== null ? Number((tDns - tStart).toFixed(2)) : null,
            tcpMs: tTcp !== null ? Number((tTcp - (tDns ?? tStart)).toFixed(2)) : null,
            tlsMs: tTls !== null ? Number((tTls - (tTcp ?? tStart)).toFixed(2)) : null,
            ttfbMs: Number((tFirstByte - tStart).toFixed(2)),
            totalMs: Number((tEnd - tStart).toFixed(2)),
          },
          tls: tlsInfo,
        });
      });
    });

    req.on('socket', (socket) => {
      socket.once('lookup', (_err, address) => {
        tDns = performance.now();
        if (address) resolvedIp = address;
      });
      socket.once('connect', () => {
        tTcp = performance.now();
      });
      socket.once('secureConnect', () => {
        tTls = performance.now();
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Timeout HTTP/HTTPS apos ${timeoutMs} ms.`));
    });

    req.on('error', (err) => reject(err));

    if (body && method === 'POST') {
      req.write(body);
    }
    req.end();
  });
}

export async function inspectHttpAndTls(req: HttpInspectRequest): Promise<HttpInspectResponse> {
  const rawUrl = (req.url || '').trim();
  if (!rawUrl) throw new Error('Informe uma URL valida (ex: https://google.com).');

  const withProto = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  let currentUrl: URL;
  try {
    currentUrl = new URL(withProto);
  } catch {
    throw new Error(`URL invalida: ${rawUrl}`);
  }
  if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
    throw new Error('Apenas protocolos http:// e https:// sao suportados.');
  }

  const allowedMethods = new Set(['GET', 'HEAD', 'OPTIONS', 'POST']);
  const method = (allowedMethods.has(req.method) ? req.method : 'GET') as HttpInspectRequest['method'];
  const timeoutMs = clampInt(req.timeoutMs, 8000, 1000, 20000);
  const followRedirects = req.followRedirects !== false;
  const insecureTls = req.insecureTls === true;
  const headers = req.headers ?? {};

  const redirects: HttpInspectResponse['redirects'] = [];
  let lastResult = await singleHttpRequest(currentUrl, method, timeoutMs, insecureTls, headers, req.body);

  let hops = 0;
  while (
    followRedirects &&
    hops < 6 &&
    lastResult.statusCode >= 300 &&
    lastResult.statusCode < 400 &&
    typeof lastResult.headers.location === 'string'
  ) {
    const nextUrl = new URL(lastResult.headers.location, currentUrl);
    redirects.push({
      from: currentUrl.toString(),
      to: nextUrl.toString(),
      statusCode: lastResult.statusCode,
    });
    currentUrl = nextUrl;
    hops++;
    lastResult = await singleHttpRequest(currentUrl, method === 'POST' ? 'GET' : method, timeoutMs, insecureTls, headers);
  }

  return {
    url: withProto,
    finalUrl: currentUrl.toString(),
    method,
    statusCode: lastResult.statusCode,
    statusMessage: lastResult.statusMessage,
    resolvedIp: lastResult.resolvedIp,
    redirects,
    timings: lastResult.timings,
    headers: lastResult.headers,
    bodyPreview: lastResult.bodyPreview,
    bodySizeBytes: lastResult.bodySizeBytes,
    tls: lastResult.tls,
  };
}

// ============================================================================
// DIAGNOSTICO LOCAL DO HOST (INTERFACES, ARP, ROTAS, PORTAS LOCAIS)
// ============================================================================

async function runSafeSystemCmd(cmd: string, args: string[], timeoutMs = 4000): Promise<string> {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout: timeoutMs,
      maxBuffer: 512 * 1024,
      windowsHide: true,
    });
    const out = (stdout || stderr || '').trim();
    return out.slice(0, 16000) || '(sem saida)';
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return `Nao disponivel neste ambiente (${cmd}): ${message}`;
  }
}

export async function getHostDiagnostics(includeTables = true): Promise<HostDiagnosticsResponse> {
  const cpus = os.cpus();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;

  const interfaces: HostInterfaceInfo[] = [];
  const netIfs = os.networkInterfaces();
  for (const [name, entries] of Object.entries(netIfs)) {
    if (!entries) continue;
    for (const entry of entries) {
      interfaces.push({
        name,
        family: String(entry.family),
        address: entry.address,
        netmask: entry.netmask,
        cidr: entry.cidr ?? null,
        mac: entry.mac,
        internal: entry.internal,
      });
    }
  }

  let arpRaw = '';
  let routesRaw = '';
  let portsRaw = '';

  if (includeTables) {
    const [arp, routes, ports] = await Promise.all([
      runSafeSystemCmd('arp', ['-a']),
      IS_WIN ? runSafeSystemCmd('route', ['PRINT', '-4']) : runSafeSystemCmd('ip', ['route']),
      IS_WIN ? runSafeSystemCmd('netstat', ['-ano']) : runSafeSystemCmd('ss', ['-tulnp']),
    ]);
    arpRaw = arp;
    routesRaw = routes;
    portsRaw = ports;
  }

  return {
    hostname: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    nodeVersion: process.version,
    uptimeSeconds: Math.floor(os.uptime()),
    cpuModel: cpus[0]?.model?.trim() ?? 'Desconhecido',
    cpuCores: cpus.length,
    loadAvg: os.loadavg().map((v) => Number(v.toFixed(2))),
    memory: {
      totalBytes: totalMem,
      freeBytes: freeMem,
      usedBytes: usedMem,
      usedPercent: totalMem > 0 ? Number(((usedMem / totalMem) * 100).toFixed(1)) : 0,
    },
    dnsServers: getDnsServers(),
    interfaces,
    arpRaw,
    routesRaw,
    portsRaw,
  };
}

// ============================================================================
// MONITOR MULTI-ALVOS (WATCHDOG NOC)
// ============================================================================

async function checkSingleTarget(target: MonitorTarget): Promise<MonitorCheckResult> {
  const checkedAt = new Date().toISOString();
  const name = (target.name || target.host || target.url || 'Alvo').slice(0, 64);

  try {
    if (target.type === 'tcp') {
      const host = validateHost(target.host);
      const port = validatePort(target.port, 80);
      const res = await tcpPingOnce(host, port, 3000);
      return {
        id: target.id,
        name,
        type: 'tcp',
        target: `${host}:${port}`,
        up: res.open,
        rttMs: res.open ? res.rttMs : null,
        detail: res.open ? `Porta TCP ${port} aberta` : res.error ?? 'Indisponivel',
        checkedAt,
      };
    }

    if (target.type === 'http') {
      const url = target.url || target.host;
      const res = await inspectHttpAndTls({
        url,
        method: 'HEAD',
        timeoutMs: 4500,
        followRedirects: true,
        insecureTls: true,
      });
      const up = res.statusCode >= 200 && res.statusCode < 500;
      const tlsNote = res.tls ? ` | TLS ${res.tls.daysRemaining}d` : '';
      return {
        id: target.id,
        name,
        type: 'http',
        target: url,
        up,
        rttMs: res.timings.totalMs,
        detail: `HTTP ${res.statusCode} ${res.statusMessage}${tlsNote}`,
        checkedAt,
      };
    }

    if (target.type === 'sip') {
      const host = validateHost(target.host);
      const port = validatePort(target.port, 5060);
      const res = await sendSipOptions({ host, port, transport: 'udp', timeoutMs: 3000 });
      return {
        id: target.id,
        name,
        type: 'sip',
        target: `sip:${host}:${port}`,
        up: res.reachable,
        rttMs: res.reachable ? res.rttMs : null,
        detail: res.reachable
          ? `SIP ${res.statusCode ?? ''} ${res.reasonPhrase}`.trim()
          : res.error ?? 'Sem resposta SIP',
        checkedAt,
      };
    }

    // ICMP quick check (1 pacote)
    const host = validateHost(target.host);
    const start = performance.now();
    const args = IS_WIN ? ['-n', '1', '-w', '2000', host] : ['-c', '1', '-W', '2', host];
    try {
      const { stdout } = await execFileAsync('ping', args, { timeout: 3500, windowsHide: true });
      const match = stdout.match(/(?:time|tempo)\s*([<=])\s*([\d.,]+)\s*ms/i);
      const rtt = match
        ? Number.parseFloat(match[2]!.replace(',', '.'))
        : Number((performance.now() - start).toFixed(2));
      return {
        id: target.id,
        name,
        type: 'icmp',
        target: host,
        up: Boolean(match),
        rttMs: match ? rtt : null,
        detail: match ? 'ICMP OK' : 'Sem resposta ICMP',
        checkedAt,
      };
    } catch {
      return {
        id: target.id,
        name,
        type: 'icmp',
        target: host,
        up: false,
        rttMs: null,
        detail: 'ICMP falhou / Timeout',
        checkedAt,
      };
    }
  } catch (err) {
    return {
      id: target.id,
      name,
      type: target.type,
      target: target.url || target.host,
      up: false,
      rttMs: null,
      detail: err instanceof Error ? err.message : String(err),
      checkedAt,
    };
  }
}

export async function checkMonitorTargets(targets: MonitorTarget[]): Promise<MonitorCheckResult[]> {
  const safeTargets = targets.slice(0, 20);
  return Promise.all(safeTargets.map((t) => checkSingleTarget(t)));
}
