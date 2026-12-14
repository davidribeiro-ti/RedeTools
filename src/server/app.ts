import { timingSafeEqual } from 'node:crypto';
import { createReadStream, existsSync, statSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { dirname, extname, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { HttpInspectRequest, MonitorTarget, SipOptionsRequest } from '../shared/types.js';
import { clampInt, initSse, readJsonBody, sendError, sendJson } from './http-utils.js';
import {
  calculateSubnet,
  calculateVlsm,
  inspectMacAddressAsync,
  runDnsCompare,
  runDnsLookup,
  runPortScan,
  runWhois,
  sendWakeOnLan,
  streamIcmpPing,
  streamTcpPing,
  streamTraceroute,
} from './tools/network.js';
import { calculateIpv6, runLanScan, runMtuDiscovery } from './tools/network-extra.js';
import { runBgpAsnLookup, streamMtr } from './tools/routing.js';
import { querySnmpDeviceSummary, runSnmpQuery } from './tools/snmp.js';
import { generateWireGuardBundle } from './tools/firewall.js';
import {
  checkNtpDrift,
  deleteInventoryAsset,
  listInventory,
  runEmailAudit,
  runRblCheck,
  saveInventoryAsset,
} from './tools/infra-extra.js';
import { checkMonitorTargets, getHostDiagnostics, inspectHttpAndTls } from './tools/servers.js';
import { SIP_CODES, parseSipMessage, runVoipDnsLookup, sendSipOptions } from './tools/voip.js';
import { detectStunNat } from './tools/voip-extra.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(__dirname, '..', 'public');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
};

function serveStaticFile(reqPath: string, res: ServerResponse): boolean {
  const cleanPath = reqPath === '/' ? '/index.html' : reqPath;
  const safePath = normalize(cleanPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = resolve(PUBLIC_DIR, `.${safePath}`);

  if (!fullPath.startsWith(PUBLIC_DIR)) {
    sendError(res, 403, 'Acesso negado.');
    return true;
  }

  if (!existsSync(fullPath) || !statSync(fullPath).isFile()) {
    return false;
  }

  const ext = extname(fullPath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': 'no-cache, no-store, must-revalidate',
    Pragma: 'no-cache',
    Expires: '0',
  });
  createReadStream(fullPath).pipe(res);
  return true;
}

async function handleApiRoute(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const { pathname, searchParams } = url;
  const method = (req.method ?? 'GET').toUpperCase();

  try {
    // Health check
    if (method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, {
        status: 'ok',
        name: 'RedeTools',
        version: '1.0.0',
        node: process.version,
        platform: process.platform,
        uptimeSeconds: Math.floor(process.uptime()),
      });
      return;
    }

    // ==================== REDES EM GERAL ====================

    // SSE Ping (ICMP ou TCP)
    if (method === 'GET' && pathname === '/api/network/ping/stream') {
      const host = searchParams.get('host') ?? '';
      const mode = searchParams.get('mode') === 'tcp' ? 'tcp' : 'icmp';
      const count = clampInt(searchParams.get('count'), 6, 1, 50);
      const size = clampInt(searchParams.get('size'), 32, 8, 1472);
      const timeoutMs = clampInt(searchParams.get('timeoutMs'), 2000, 300, 10000);
      const port = clampInt(searchParams.get('port'), 80, 1, 65535);
      const intervalMs = clampInt(searchParams.get('intervalMs'), 700, 150, 5000);

      let stopFn: (() => void) | null = null;
      const sse = initSse(req, res, () => {
        stopFn?.();
      });

      try {
        if (mode === 'tcp') {
          stopFn = streamTcpPing(host, port, count, timeoutMs, intervalMs, {
            onSample: (sample) => sse.send('sample', sample),
            onDone: (summary) => {
              sse.send('done', summary);
              sse.close();
            },
            onError: (message) => {
              sse.send('error', { message });
              sse.close();
            },
          });
        } else {
          stopFn = streamIcmpPing(host, count, size, timeoutMs, {
            onLine: (line) => sse.send('line', { line }),
            onSample: (sample) => sse.send('sample', sample),
            onDone: (summary) => {
              sse.send('done', summary);
              sse.close();
            },
            onError: (message) => {
              sse.send('error', { message });
              sse.close();
            },
          });
        }
      } catch (err) {
        sse.send('error', { message: err instanceof Error ? err.message : String(err) });
        sse.close();
      }
      return;
    }

    // SSE Traceroute
    if (method === 'GET' && pathname === '/api/network/traceroute/stream') {
      const host = searchParams.get('host') ?? '';
      const maxHops = clampInt(searchParams.get('maxHops'), 20, 1, 40);
      const resolveNames = searchParams.get('resolve') === 'true';

      let stopFn: (() => void) | null = null;
      const sse = initSse(req, res, () => {
        stopFn?.();
      });

      try {
        stopFn = streamTraceroute(host, maxHops, resolveNames, {
          onLine: (line) => sse.send('line', { line }),
          onHop: (hop) => sse.send('hop', hop),
          onDone: (totalHops) => {
            sse.send('done', { totalHops });
            sse.close();
          },
          onError: (message) => {
            sse.send('error', { message });
            sse.close();
          },
        });
      } catch (err) {
        sse.send('error', { message: err instanceof Error ? err.message : String(err) });
        sse.close();
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/network/dns') {
      const body = await readJsonBody<{ host: string; type: string; server?: string; compare?: boolean; servers?: string[] }>(req);
      if (body.compare) {
        const list =
          Array.isArray(body.servers) && body.servers.length > 0
            ? body.servers
            : ['system', '1.1.1.1', '8.8.8.8', '9.9.9.9', '208.67.222.222'];
        const results = await runDnsCompare(body.host, body.type, list);
        sendJson(res, 200, { compare: true, results });
      } else {
        const result = await runDnsLookup(body.host, body.type, body.server);
        sendJson(res, 200, result);
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/network/portscan') {
      const body = await readJsonBody<{
        host: string;
        ports: string;
        timeoutMs?: number;
        grabBanner?: boolean;
      }>(req);
      const result = await runPortScan(body.host, body.ports, body.timeoutMs, body.grabBanner !== false);
      sendJson(res, 200, result);
      return;
    }

    if (method === 'POST' && pathname === '/api/network/subnet') {
      const body = await readJsonBody<{ cidr: string }>(req);
      sendJson(res, 200, calculateSubnet(body.cidr));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/vlsm') {
      const body = await readJsonBody<{
        baseCidr: string;
        demands: Array<{ name: string; hosts: number }>;
      }>(req);
      sendJson(res, 200, calculateVlsm(body.baseCidr, body.demands ?? []));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/whois') {
      const body = await readJsonBody<{ query: string }>(req);
      sendJson(res, 200, await runWhois(body.query));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/mac') {
      const body = await readJsonBody<{ mac: string; online?: boolean }>(req);
      sendJson(res, 200, await inspectMacAddressAsync(body.mac, body.online !== false));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/wol') {
      const body = await readJsonBody<{ mac: string; broadcastAddress?: string; port?: number }>(req);
      sendJson(res, 200, await sendWakeOnLan(body.mac, body.broadcastAddress, body.port));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/lan-scan') {
      const body = await readJsonBody<{ cidr: string; timeoutMs?: number; tcpFallback?: boolean }>(req);
      sendJson(res, 200, await runLanScan(body.cidr, body.timeoutMs, body.tcpFallback !== false));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/mtu') {
      const body = await readJsonBody<{ host: string; minMtu?: number; maxMtu?: number }>(req);
      sendJson(res, 200, await runMtuDiscovery(body.host, body.minMtu, body.maxMtu));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/ipv6') {
      const body = await readJsonBody<{ ipv6: string }>(req);
      sendJson(res, 200, calculateIpv6(body.ipv6));
      return;
    }

    // SSE MTR Integrado (Traceroute + Ping contínuo por salto)
    if (method === 'GET' && pathname === '/api/network/mtr/stream') {
      const host = searchParams.get('host') ?? '';
      const cycles = clampInt(searchParams.get('cycles'), 10, 2, 50);
      const maxHops = clampInt(searchParams.get('maxHops'), 20, 2, 35);

      let stopFn: (() => void) | null = null;
      const sse = initSse(req, res, () => {
        stopFn?.();
      });

      try {
        stopFn = streamMtr(host, cycles, maxHops, {
          onUpdate: (ev) => sse.send('update', ev),
          onDone: (ev) => {
            sse.send('done', ev);
            sse.close();
          },
          onError: (message) => {
            sse.send('error', { message });
            sse.close();
          },
        });
      } catch (err) {
        sse.send('error', { message: err instanceof Error ? err.message : String(err) });
        sse.close();
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/network/bgp') {
      const body = await readJsonBody<{ query: string }>(req);
      sendJson(res, 200, await runBgpAsnLookup(body.query));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/snmp/summary') {
      const body = await readJsonBody<{
        host: string;
        port?: number;
        community?: string;
        version?: '1' | '2c';
        timeoutMs?: number;
        maxInterfaces?: number;
      }>(req);
      sendJson(res, 200, await querySnmpDeviceSummary(body));
      return;
    }

    if (method === 'POST' && pathname === '/api/network/snmp/query') {
      const body = await readJsonBody<{
        host: string;
        port?: number;
        community?: string;
        version?: '1' | '2c';
        mode: 'get' | 'walk';
        oid: string;
        timeoutMs?: number;
        maxItems?: number;
      }>(req);
      sendJson(res, 200, await runSnmpQuery(body));
      return;
    }

    // ==================== VOIP & TELEFONIA ====================

    if (method === 'POST' && pathname === '/api/voip/sip-options') {
      const body = await readJsonBody<SipOptionsRequest>(req);
      sendJson(res, 200, await sendSipOptions(body));
      return;
    }

    if (method === 'POST' && pathname === '/api/voip/dns') {
      const body = await readJsonBody<{ domain: string; server?: string }>(req);
      sendJson(res, 200, await runVoipDnsLookup(body.domain, body.server));
      return;
    }

    if (method === 'POST' && pathname === '/api/voip/parse-sip') {
      const body = await readJsonBody<{ raw: string }>(req);
      if (!body.raw || !body.raw.trim()) {
        sendError(res, 400, 'Cole um pacote SIP ou SDP para analisar.');
        return;
      }
      sendJson(res, 200, parseSipMessage(body.raw));
      return;
    }

    if (method === 'GET' && pathname === '/api/voip/sip-codes') {
      sendJson(res, 200, { codes: SIP_CODES });
      return;
    }

    if (method === 'POST' && pathname === '/api/voip/stun') {
      const body = await readJsonBody<{
        primaryServer?: string;
        primaryPort?: number;
        secondaryServer?: string;
        secondaryPort?: number;
        timeoutMs?: number;
      }>(req);
      sendJson(
        res,
        200,
        await detectStunNat(
          body.primaryServer,
          body.primaryPort,
          body.secondaryServer,
          body.secondaryPort,
          body.timeoutMs,
        ),
      );
      return;
    }

    // ==================== SERVIDORES & INFRA ====================

    if (method === 'POST' && pathname === '/api/servers/http-inspect') {
      const body = await readJsonBody<HttpInspectRequest>(req);
      sendJson(res, 200, await inspectHttpAndTls(body));
      return;
    }

    if (method === 'GET' && pathname === '/api/servers/host-info') {
      const tables = searchParams.get('tables') !== 'false';
      sendJson(res, 200, await getHostDiagnostics(tables));
      return;
    }

    if (method === 'POST' && pathname === '/api/servers/monitor') {
      const body = await readJsonBody<{ targets: MonitorTarget[] }>(req);
      const results = await checkMonitorTargets(Array.isArray(body.targets) ? body.targets : []);
      sendJson(res, 200, { results });
      return;
    }

    if (method === 'POST' && pathname === '/api/servers/email-audit') {
      const body = await readJsonBody<{
        domain: string;
        dkimSelector?: string;
        testSmtp?: boolean;
        smtpPort?: number;
      }>(req);
      sendJson(res, 200, await runEmailAudit(body.domain, body.dkimSelector, body.testSmtp !== false, body.smtpPort));
      return;
    }

    if (method === 'POST' && pathname === '/api/servers/rbl-check') {
      const body = await readJsonBody<{ target: string }>(req);
      sendJson(res, 200, await runRblCheck(body.target));
      return;
    }

    if (method === 'POST' && pathname === '/api/servers/ntp') {
      const body = await readJsonBody<{ server?: string; port?: number; timeoutMs?: number }>(req);
      sendJson(res, 200, await checkNtpDrift(body.server, body.port, body.timeoutMs));
      return;
    }

    if (method === 'POST' && pathname === '/api/firewall/wireguard-keys') {
      sendJson(res, 200, generateWireGuardBundle());
      return;
    }

    // ==================== INVENTARIO DE ATIVOS ====================

    if (method === 'GET' && pathname === '/api/inventory') {
      sendJson(res, 200, { items: listInventory() });
      return;
    }

    if (method === 'POST' && pathname === '/api/inventory') {
      const body = await readJsonBody<{
        id?: string;
        name: string;
        host: string;
        port?: number;
        category?: 'rede' | 'voip' | 'servidor' | 'outro';
        notes?: string;
      }>(req);
      const saved = saveInventoryAsset(body);
      sendJson(res, 200, { item: saved, items: listInventory() });
      return;
    }

    if (method === 'DELETE' && pathname === '/api/inventory') {
      const id = searchParams.get('id') ?? '';
      if (!id) {
        sendError(res, 400, 'Informe o id do ativo.');
        return;
      }
      deleteInventoryAsset(id);
      sendJson(res, 200, { ok: true, items: listInventory() });
      return;
    }

    sendError(res, 404, `Rota API nao encontrada: ${method} ${pathname}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    sendError(res, 400, message);
  }
}

function safeTokenEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function extractCookie(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function renderTokenLoginHtml(errorMsg = ''): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RedeTools — Acesso Protegido</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#363636;color:#f3f3f3;font-family:'Segoe UI',Arial,sans-serif}
    .box{width:100%;max-width:380px;background:#424242;border:1px solid #555;padding:28px}
    h1{margin:0 0 6px;font-size:15px;letter-spacing:.14em;text-transform:uppercase;font-weight:500}
    p{margin:0 0 18px;font-size:12.5px;color:#bdbdbd}
    input{width:100%;box-sizing:border-box;background:#313131;border:1px solid #555;color:#fff;padding:10px 12px;font-family:monospace;font-size:13px;outline:none}
    input:focus{border-color:#66a182}
    button{margin-top:14px;width:100%;background:#66a182;border:1px solid rgba(255,255,255,.25);color:#fff;padding:11px;font-size:12px;letter-spacing:.14em;text-transform:uppercase;cursor:pointer}
    button:hover{background:#75ad8f;border-color:rgba(255,255,255,.55)}
    .err{margin-bottom:14px;padding:10px 12px;background:rgba(255,103,102,.2);border-left:4px solid #ff6766;font-size:12.5px;color:#ffe3e3}
  </style>
</head>
<body>
  <form class="box" method="GET" action="/">
    <h1>RedeTools</h1>
    <p>Instância protegida por token. Informe o token configurado no terminal.</p>
    ${errorMsg ? `<div class="err">${errorMsg}</div>` : ''}
    <input type="password" name="token" placeholder="Token de acesso" autofocus required />
    <button type="submit">Entrar</button>
  </form>
</body>
</html>`;
}

export interface RedeToolsServerOptions {
  token?: string;
}

export function createRedeToolsServer(options: RedeToolsServerOptions = {}): http.Server {
  const requiredToken = options.token?.trim() || undefined;

  return http.createServer(async (req, res) => {
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, `http://${req.headers.host ?? 'localhost'}`);

    // Seguranca basica para evitar acesso indevido cross-origin
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    if (url.pathname === '/favicon.ico') {
      if (serveStaticFile('/favicon.svg', res)) return;
    }

    // Autenticacao opcional via --token (ideal para modo --lan)
    if (requiredToken && url.pathname !== '/favicon.svg') {
      const queryToken = url.searchParams.get('token');
      if (queryToken !== null) {
        if (safeTokenEqual(queryToken, requiredToken)) {
          res.writeHead(302, {
            Location: url.pathname || '/',
            'Set-Cookie': `rt_token=${encodeURIComponent(requiredToken)}; Path=/; HttpOnly; SameSite=Strict`,
          });
          res.end();
          return;
        }
        if (url.pathname.startsWith('/api/')) {
          sendError(res, 401, 'Token inválido.');
          return;
        }
        res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(renderTokenLoginHtml('Token inválido. Verifique o valor exibido no terminal.'));
        return;
      }

      const authHeader = req.headers.authorization;
      const bearer = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
      const headerToken = typeof req.headers['x-redetools-token'] === 'string' ? req.headers['x-redetools-token'].trim() : null;
      const cookieToken = extractCookie(req.headers.cookie, 'rt_token');
      const provided = bearer ?? headerToken ?? cookieToken;

      if (!provided || !safeTokenEqual(provided, requiredToken)) {
        if (url.pathname.startsWith('/api/')) {
          sendError(res, 401, 'Acesso não autorizado. Informe o token via header X-RedeTools-Token ou Authorization: Bearer.');
          return;
        }
        res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(renderTokenLoginHtml());
        return;
      }
    }

    if (url.pathname.startsWith('/api/')) {
      await handleApiRoute(req, res, url);
      return;
    }

    if (serveStaticFile(url.pathname, res)) {
      return;
    }

    // SPA fallback
    if (!serveStaticFile('/index.html', res)) {
      sendError(res, 500, 'Arquivos do frontend nao encontrados. Execute "npm run build" primeiro.');
    }
  });
}
