import { randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { Resolver, lookup } from 'node:dns/promises';
import { Socket, isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import type {
  ParsedSipMessage,
  SipCodeInfo,
  SipOptionsRequest,
  SipOptionsResponse,
  VoipDnsResponse,
} from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';

// ============================================================================
// BASE DE CODIGOS DE RESPOSTA SIP (RFC 3261 + TELEFONIA PRATICA)
// ============================================================================

export const SIP_CODES: SipCodeInfo[] = [
  { code: 100, category: '1xx Provisorio', name: 'Trying', description: 'Servidor recebeu a requisicao e esta processando.', troubleshooting: 'Se travar em 100 Trying sem 180/183, verifique rota de saida ou tronco destino.' },
  { code: 180, category: '1xx Provisorio', name: 'Ringing', description: 'Destino localizado e tocando (ringback local).', troubleshooting: 'Normal em chamadas de entrada/saida.' },
  { code: 183, category: '1xx Provisorio', name: 'Session Progress', description: 'Progresso da sessao com midia antecipada (early media / SDP).', troubleshooting: 'Verifique audio antecipado (URA/operadora) e portas RTP se ficar mudo.' },
  { code: 200, category: '2xx Sucesso', name: 'OK', description: 'Requisicao atendida com sucesso.', troubleshooting: 'Se a chamada cair em ~30s apos 200 OK, o ACK nao chegou ao destino (problema de Contact/NAT).' },
  { code: 302, category: '3xx Redirecionamento', name: 'Moved Temporarily', description: 'Destino redirecionou a chamada para outro URI (header Contact).', troubleshooting: 'Confira se o PBX esta autorizado a seguir desvios (redirect).' },
  { code: 400, category: '4xx Erro Cliente', name: 'Bad Request', description: 'Requisicao SIP malformada ou cabecalho invalido.', troubleshooting: 'Cheque SIP ALG no roteador (desative!) ou caracteres invalidos no CallerID/URI.' },
  { code: 401, category: '4xx Erro Cliente', name: 'Unauthorized', description: 'Servidor exige autenticacao Digest (WWW-Authenticate).', troubleshooting: 'Normal na 1a tentativa; se persistir, valide usuario, senha (secret) e realm.' },
  { code: 403, category: '4xx Erro Cliente', name: 'Forbidden', description: 'Acesso negado pelo servidor/operadora.', troubleshooting: 'Credenciais incorretas, IP nao liberado na ACL do tronco, ou saldo/rota bloqueada.' },
  { code: 404, category: '4xx Erro Cliente', name: 'Not Found', description: 'Usuario/ramal ou numero discado nao encontrado.', troubleshooting: 'Verifique plano de discagem, prefixo (55/0), ou se o ramal existe no dominio.' },
  { code: 407, category: '4xx Erro Cliente', name: 'Proxy Authentication Required', description: 'Proxy/SBC exige autenticacao (Proxy-Authenticate).', troubleshooting: 'Configure authuser/fromuser/fromdomain conforme exigido pela operadora.' },
  { code: 408, category: '4xx Erro Cliente', name: 'Request Timeout', description: 'Nenhuma resposta recebida dentro do tempo limite.', troubleshooting: 'Firewall bloqueando UDP/TCP 5060, NAT expirado, SIP ALG ativo ou destino offline.' },
  { code: 415, category: '4xx Erro Cliente', name: 'Unsupported Media Type', description: 'Tipo de conteudo (Content-Type) nao suportado.', troubleshooting: 'Verifique se o SDP ou payload enviado e aceito pelo servidor.' },
  { code: 423, category: '4xx Erro Cliente', name: 'Interval Too Brief', description: 'Tempo de Expires muito curto no REGISTER.', troubleshooting: 'Aumente o valor de Expires conforme cabecalho Min-Expires retornado.' },
  { code: 480, category: '4xx Erro Cliente', name: 'Temporarily Unavailable', description: 'Ramal nao registrado, DND ativo ou destino indisponivel.', troubleshooting: 'Verifique registro do ramal (pjsip show endpoints) ou disponibilidade na operadora.' },
  { code: 481, category: '4xx Erro Cliente', name: 'Call/Transaction Does Not Exist', description: 'Dialogo ou transacao nao existe mais no servidor.', troubleshooting: 'Comum em re-INVITE/BYE apos queda de rede ou reinicio do PBX.' },
  { code: 482, category: '4xx Erro Cliente', name: 'Loop Detected', description: 'Loop de roteamento SIP detectado.', troubleshooting: 'Revise rotas de entrada/saida e cabecalhos Via duplicados.' },
  { code: 483, category: '4xx Erro Cliente', name: 'Too Many Hops', description: 'Cabecalho Max-Forwards chegou a zero.', troubleshooting: 'Ha um loop de encaminhamento entre PBXs ou proxies.' },
  { code: 484, category: '4xx Erro Cliente', name: 'Address Incomplete', description: 'Numero discado incompleto.', troubleshooting: 'Confira quantidade de digitos enviados na rota de saida.' },
  { code: 486, category: '4xx Erro Cliente', name: 'Busy Here', description: 'Destino ocupado ou recusou a chamada.', troubleshooting: 'Ramal em chamada sem call-waiting, DND ou limite de canais atingido.' },
  { code: 487, category: '4xx Erro Cliente', name: 'Request Terminated', description: 'Chamada cancelada antes do atendimento (CANCEL).', troubleshooting: 'Origem desligou antes de atender ou timeout de toque expirou.' },
  { code: 488, category: '4xx Erro Cliente', name: 'Not Acceptable Here', description: 'Falha na negociacao de midia/SDP (codecs ou SRTP/ICE).', troubleshooting: 'Compare os codecs (G.711 alaw/ulaw, G.729) e se um lado exige SRTP/TLS.' },
  { code: 491, category: '4xx Erro Cliente', name: 'Request Pending', description: 'Dois re-INVITE simultaneos no mesmo dialogo (glare).', troubleshooting: 'Normalmente resolvido por retentativa automatica.' },
  { code: 500, category: '5xx Erro Servidor', name: 'Server Internal Error', description: 'Erro interno no servidor SIP destino.', troubleshooting: 'Verifique logs do PBX/SBC remoto ou falha na operadora.' },
  { code: 502, category: '5xx Erro Servidor', name: 'Bad Gateway', description: 'Gateway SIP recebeu resposta invalida do upstream.', troubleshooting: 'Problema de comunicacao entre SBC e central/operadora.' },
  { code: 503, category: '5xx Erro Servidor', name: 'Service Unavailable', description: 'Servico indisponivel ou limite de canais/tronco esgotado.', troubleshooting: 'Tronco lotado, manutencao na operadora ou bloqueio por rate-limit.' },
  { code: 504, category: '5xx Erro Servidor', name: 'Server Time-out', description: 'Timeout no servidor remoto ao contatar outro no.', troubleshooting: 'Verifique conectividade do gateway/upstream.' },
  { code: 603, category: '6xx Falha Global', name: 'Decline', description: 'Chamada explicitamente recusada pelo destino ou operadora.', troubleshooting: 'Pode indicar bloqueio anti-spam/STIR-SHAKEN ou recusa manual do usuario.' },
  { code: 604, category: '6xx Falha Global', name: 'Does Not Exist Anywhere', description: 'Numero ou usuario nao existe em nenhum destino.', troubleshooting: 'Numero inexistente ou invalido na rede PSTN.' },
];

// ============================================================================
// SIP OPTIONS PING REAL (UDP & TCP — RFC 3261)
// ============================================================================

function parseSipHeadersMap(rawMessage: string): {
  statusCode: number | null;
  reasonPhrase: string;
  headers: Record<string, string[]>;
} {
  const headerPart = rawMessage.split(/\r?\n\r?\n/)[0] ?? '';
  const lines = headerPart.split(/\r?\n/);
  const startLine = lines[0]?.trim() ?? '';

  let statusCode: number | null = null;
  let reasonPhrase = '';
  const statusMatch = startLine.match(/^SIP\/2\.0\s+(\d{3})\s*(.*)$/i);
  if (statusMatch) {
    statusCode = Number.parseInt(statusMatch[1]!, 10);
    reasonPhrase = statusMatch[2]?.trim() ?? '';
  }

  const headers: Record<string, string[]> = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim();
    const val = line.slice(colonIdx + 1).trim();
    const lowerKey = key.toLowerCase();
    if (!headers[lowerKey]) headers[lowerKey] = [];
    headers[lowerKey]!.push(val);
  }

  return { statusCode, reasonPhrase, headers };
}

function buildSipOptionsPacket(params: {
  domain: string;
  port: number;
  transport: 'udp' | 'tcp';
  localIp: string;
  localPort: number;
  fromUser: string;
  toUser: string;
}): string {
  const branch = `z9hG4bK-${randomBytes(8).toString('hex')}`;
  const tag = randomBytes(6).toString('hex');
  const callId = `${randomBytes(8).toString('hex')}@redetools.local`;
  const transportUpper = params.transport.toUpperCase();
  const hostPort = params.port === 5060 ? params.domain : `${params.domain}:${params.port}`;

  return [
    `OPTIONS sip:${params.toUser}@${hostPort} SIP/2.0`,
    `Via: SIP/2.0/${transportUpper} ${params.localIp}:${params.localPort};branch=${branch};rport`,
    `Max-Forwards: 70`,
    `From: "RedeTools" <sip:${params.fromUser}@${params.localIp}>;tag=${tag}`,
    `To: <sip:${params.toUser}@${hostPort}>`,
    `Call-ID: ${callId}`,
    `CSeq: 1 OPTIONS`,
    `Contact: <sip:${params.fromUser}@${params.localIp}:${params.localPort};transport=${params.transport}>`,
    `User-Agent: RedeTools/1.0 (Node.js VoIP Diagnostics)`,
    `Accept: application/sdp`,
    `Content-Length: 0`,
    ``,
    ``,
  ].join('\r\n');
}

export async function sendSipOptions(req: SipOptionsRequest): Promise<SipOptionsResponse> {
  const host = validateHost(req.host);
  const port = validatePort(req.port, 5060);
  const transport: 'udp' | 'tcp' = req.transport === 'tcp' ? 'tcp' : 'udp';
  const timeoutMs = clampInt(req.timeoutMs, 4000, 500, 12000);
  const fromUser = (req.fromUser || 'redetools').replace(/[^a-zA-Z0-9._-]/g, '') || 'redetools';
  const toUser = (req.toUser || 'ping').replace(/[^a-zA-Z0-9._-]/g, '') || 'ping';
  const domain = req.domain?.trim() ? validateHost(req.domain) : host;

  let resolvedIp = host;
  if (isIP(host) === 0) {
    const looked = await lookup(host, { family: 4 });
    resolvedIp = looked.address;
  }

  const start = performance.now();

  if (transport === 'udp') {
    return new Promise<SipOptionsResponse>((resolve) => {
      const socket = createSocket('udp4');
      let settled = false;
      let rawRequest = '';

      const finish = (response: SipOptionsResponse) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          socket.close();
        } catch {
          // ignore
        }
        resolve(response);
      };

      const timer = setTimeout(() => {
        finish({
          host,
          resolvedIp,
          port,
          transport,
          reachable: false,
          rttMs: Number((performance.now() - start).toFixed(2)),
          statusCode: null,
          reasonPhrase: 'Timeout (sem resposta UDP)',
          headers: {},
          rawRequest,
          rawResponse: '',
          error: `Sem resposta SIP UDP em ${timeoutMs} ms. Verifique firewall, porta 5060 ou SIP ALG.`,
        });
      }, timeoutMs);

      socket.once('error', (err) => {
        finish({
          host,
          resolvedIp,
          port,
          transport,
          reachable: false,
          rttMs: Number((performance.now() - start).toFixed(2)),
          statusCode: null,
          reasonPhrase: 'Erro de socket',
          headers: {},
          rawRequest,
          rawResponse: '',
          error: err.message,
        });
      });

      socket.once('message', (msg) => {
        const rttMs = Number((performance.now() - start).toFixed(2));
        const rawResponse = msg.toString('utf8');
        const parsed = parseSipHeadersMap(rawResponse);
        finish({
          host,
          resolvedIp,
          port,
          transport,
          reachable: true,
          rttMs,
          statusCode: parsed.statusCode,
          reasonPhrase: parsed.reasonPhrase,
          serverHeader: parsed.headers['server']?.[0],
          userAgentHeader: parsed.headers['user-agent']?.[0],
          allowHeader: parsed.headers['allow']?.join(', '),
          supportedHeader: parsed.headers['supported']?.join(', '),
          contactHeader: parsed.headers['contact']?.[0],
          headers: parsed.headers,
          rawRequest,
          rawResponse,
        });
      });

      socket.bind(0, () => {
        const addr = socket.address();
        const localPort = typeof addr === 'string' ? 5060 : addr.port;
        rawRequest = buildSipOptionsPacket({
          domain,
          port,
          transport,
          localIp: '127.0.0.1',
          localPort,
          fromUser,
          toUser,
        });
        socket.send(Buffer.from(rawRequest, 'utf8'), port, resolvedIp, (err) => {
          if (err) {
            finish({
              host,
              resolvedIp,
              port,
              transport,
              reachable: false,
              rttMs: Number((performance.now() - start).toFixed(2)),
              statusCode: null,
              reasonPhrase: 'Erro de envio',
              headers: {},
              rawRequest,
              rawResponse: '',
              error: err.message,
            });
          }
        });
      });
    });
  }

  // TCP SIP OPTIONS
  return new Promise<SipOptionsResponse>((resolve) => {
    const socket = new Socket();
    let settled = false;
    let rawRequest = '';
    let buffer = '';

    const finish = (response: SipOptionsResponse) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(response);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      rawRequest = buildSipOptionsPacket({
        domain,
        port,
        transport,
        localIp: socket.localAddress || '127.0.0.1',
        localPort: socket.localPort || 5060,
        fromUser,
        toUser,
      });
      socket.write(rawRequest);
    });

    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      if (buffer.includes('\r\n\r\n') || buffer.includes('\n\n')) {
        const rttMs = Number((performance.now() - start).toFixed(2));
        const parsed = parseSipHeadersMap(buffer);
        finish({
          host,
          resolvedIp,
          port,
          transport,
          reachable: true,
          rttMs,
          statusCode: parsed.statusCode,
          reasonPhrase: parsed.reasonPhrase,
          serverHeader: parsed.headers['server']?.[0],
          userAgentHeader: parsed.headers['user-agent']?.[0],
          allowHeader: parsed.headers['allow']?.join(', '),
          supportedHeader: parsed.headers['supported']?.join(', '),
          contactHeader: parsed.headers['contact']?.[0],
          headers: parsed.headers,
          rawRequest,
          rawResponse: buffer,
        });
      }
    });

    socket.once('timeout', () => {
      finish({
        host,
        resolvedIp,
        port,
        transport,
        reachable: false,
        rttMs: Number((performance.now() - start).toFixed(2)),
        statusCode: null,
        reasonPhrase: 'Timeout TCP',
        headers: {},
        rawRequest,
        rawResponse: buffer,
        error: `Timeout SIP TCP em ${timeoutMs} ms.`,
      });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      finish({
        host,
        resolvedIp,
        port,
        transport,
        reachable: false,
        rttMs: Number((performance.now() - start).toFixed(2)),
        statusCode: null,
        reasonPhrase: err.code ?? 'Erro TCP',
        headers: {},
        rawRequest,
        rawResponse: buffer,
        error: err.message,
      });
    });

    socket.connect(port, resolvedIp);
  });
}

// ============================================================================
// CONSULTA DNS VOIP (RFC 3263: NAPTR -> SRV -> A/AAAA)
// ============================================================================

export async function runVoipDnsLookup(rawDomain: string, customDns?: string): Promise<VoipDnsResponse> {
  const domain = validateHost(rawDomain).replace(/\.$/, '');
  const resolver = new Resolver({ timeout: 4000, tries: 2 });
  if (customDns && customDns.trim() && customDns.trim() !== 'system' && isIP(customDns.trim()) !== 0) {
    resolver.setServers([customDns.trim()]);
  }

  const start = performance.now();

  const safeResolve = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const resolveSrvWithIps = async (srvHost: string) => {
    const records = await safeResolve(() => resolver.resolveSrv(srvHost), []);
    const sorted = [...records].sort((a, b) => a.priority - b.priority || b.weight - a.weight);
    return Promise.all(
      sorted.map(async (rec) => {
        const ips = await safeResolve(() => resolver.resolve4(rec.name), []);
        return {
          name: rec.name,
          priority: rec.priority,
          weight: rec.weight,
          port: rec.port,
          ips,
        };
      }),
    );
  };

  const [naptr, udpSrv, tcpSrv, tlsSrv, aRecords, aaaaRecords] = await Promise.all([
    safeResolve(() => resolver.resolveNaptr(domain), []),
    resolveSrvWithIps(`_sip._udp.${domain}`),
    resolveSrvWithIps(`_sip._tcp.${domain}`),
    resolveSrvWithIps(`_sips._tcp.${domain}`),
    safeResolve(() => resolver.resolve4(domain), []),
    safeResolve(() => resolver.resolve6(domain), []),
  ]);

  return {
    domain,
    durationMs: Number((performance.now() - start).toFixed(2)),
    naptr,
    srv: {
      udp: udpSrv,
      tcp: tcpSrv,
      tls: tlsSrv,
    },
    aRecords,
    aaaaRecords,
  };
}

// ============================================================================
// ANALISADOR DE MENSAGENS SIP & SDP (SNGREP / ASTERISK / WIRESHARK)
// ============================================================================

const STATIC_RTP_PAYLOADS: Record<string, { name: string; clockRate: string }> = {
  '0': { name: 'PCMU (G.711 ulaw)', clockRate: '8000' },
  '3': { name: 'GSM', clockRate: '8000' },
  '4': { name: 'G.723', clockRate: '8000' },
  '8': { name: 'PCMA (G.711 alaw)', clockRate: '8000' },
  '9': { name: 'G.722', clockRate: '8000' },
  '13': { name: 'CN (Comfort Noise)', clockRate: '8000' },
  '18': { name: 'G.729', clockRate: '8000' },
};

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n))) return false;
  const [a, b] = parts as [number, number, number, number];
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 127
  );
}

export function parseSipMessage(rawText: string): ParsedSipMessage {
  const normalized = rawText.replace(/\r\n/g, '\n').trim();
  const [headSection = '', ...bodyParts] = normalized.split('\n\n');
  const body = bodyParts.join('\n\n').trim();
  const lines = headSection.split('\n').map((l) => l.trimEnd());
  const startLine = lines[0]?.trim() ?? '';

  let kind: ParsedSipMessage['kind'] = 'unknown';
  let method: string | undefined;
  let requestUri: string | undefined;
  let statusCode: number | undefined;
  let reasonPhrase: string | undefined;
  let sipVersion: string | undefined;

  const resMatch = startLine.match(/^(SIP\/2\.0)\s+(\d{3})\s*(.*)$/i);
  const reqMatch = startLine.match(/^([A-Z]+)\s+(\S+)\s+(SIP\/2\.0)$/i);

  if (resMatch) {
    kind = 'response';
    sipVersion = resMatch[1];
    statusCode = Number.parseInt(resMatch[2]!, 10);
    reasonPhrase = resMatch[3]?.trim() ?? '';
  } else if (reqMatch) {
    kind = 'request';
    method = reqMatch[1];
    requestUri = reqMatch[2];
    sipVersion = reqMatch[3];
  }

  const headers: Array<{ name: string; value: string }> = [];
  const via: string[] = [];
  const summary: ParsedSipMessage['summary'] = { via };

  // Trata compact headers (RFC 3261) tambem
  const compactMap: Record<string, string> = {
    v: 'Via',
    f: 'From',
    t: 'To',
    i: 'Call-ID',
    m: 'Contact',
    c: 'Content-Type',
    l: 'Content-Length',
  };

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const rawName = line.slice(0, idx).trim();
    const name = compactMap[rawName.toLowerCase()] ?? rawName;
    const value = line.slice(idx + 1).trim();
    headers.push({ name, value });

    const lower = name.toLowerCase();
    if (lower === 'via') via.push(value);
    else if (lower === 'call-id') summary.callId = value;
    else if (lower === 'cseq') summary.cseq = value;
    else if (lower === 'from') summary.from = value;
    else if (lower === 'to') summary.to = value;
    else if (lower === 'contact') summary.contact = value;
    else if (lower === 'user-agent' || lower === 'server') summary.userAgent = summary.userAgent ?? value;
    else if (lower === 'content-type') summary.contentType = value;
    else if (lower === 'content-length') summary.contentLength = Number.parseInt(value, 10);
  }

  const diagnostics: ParsedSipMessage['diagnostics'] = [];

  if (statusCode !== undefined && statusCode >= 400) {
    const known = SIP_CODES.find((c) => c.code === statusCode);
    diagnostics.push({
      level: statusCode >= 500 ? 'error' : 'warn',
      message: known
        ? `Status ${statusCode} (${known.name}): ${known.troubleshooting}`
        : `Resposta de erro SIP ${statusCode} ${reasonPhrase ?? ''}.`,
    });
  }

  if (via.length > 0 && !via.some((v) => /rport/i.test(v))) {
    diagnostics.push({
      level: 'info',
      message: 'Nenhum parametro "rport" encontrado no header Via (pode afetar travessia de NAT simetrico).',
    });
  }

  if (summary.contact) {
    const contactIpMatch = summary.contact.match(/@(\d{1,3}(?:\.\d{1,3}){3})/);
    if (contactIpMatch?.[1] && isPrivateIpv4(contactIpMatch[1])) {
      diagnostics.push({
        level: 'warn',
        message: `Header Contact contem IP privado (${contactIpMatch[1]}). Se atravessar Internet/NAT, o ACK/BYE pode falhar (chamada cai apos ~30s).`,
      });
    }
  }

  // Parse SDP se existir no corpo ou se o usuario colou SDP direto
  let sdp: ParsedSipMessage['sdp'] | undefined;
  const sdpSource = body.includes('v=0') ? body : normalized.includes('v=0') ? normalized : '';

  if (sdpSource) {
    const sdpLines = sdpSource.split('\n').map((l) => l.trim()).filter(Boolean);
    let origin: string | undefined;
    let sessionName: string | undefined;
    let sessionConnIp: string | undefined;
    let sessionDirection = 'sendrecv';

    const mediaList: NonNullable<ParsedSipMessage['sdp']>['media'] = [];
    let currentMedia: {
      type: string;
      port: number;
      protocol: string;
      direction: string;
      payloadIds: string[];
      rtpmap: Record<string, { name: string; clockRate?: string }>;
      fmtp: Record<string, string>;
    } | null = null;

    const flushMedia = () => {
      if (!currentMedia) return;
      const codecs = currentMedia.payloadIds.map((pt) => {
        const dynamic = currentMedia!.rtpmap[pt];
        const stat = STATIC_RTP_PAYLOADS[pt];
        return {
          payloadType: pt,
          name: dynamic?.name ?? stat?.name ?? `Payload ${pt}`,
          clockRate: dynamic?.clockRate ?? stat?.clockRate,
          fmtp: currentMedia!.fmtp[pt],
        };
      });
      mediaList.push({
        type: currentMedia.type,
        port: currentMedia.port,
        protocol: currentMedia.protocol,
        direction: currentMedia.direction,
        codecs,
      });
    };

    for (const line of sdpLines) {
      if (line.startsWith('o=')) origin = line.slice(2);
      else if (line.startsWith('s=')) sessionName = line.slice(2);
      else if (line.startsWith('c=IN IP4 ')) {
        const ip = line.slice(9).split('/')[0]?.trim();
        if (ip && !sessionConnIp) sessionConnIp = ip;
      } else if (line.startsWith('m=')) {
        flushMedia();
        const parts = line.slice(2).split(/\s+/);
        currentMedia = {
          type: parts[0] ?? 'audio',
          port: Number.parseInt(parts[1] ?? '0', 10),
          protocol: parts[2] ?? 'RTP/AVP',
          direction: sessionDirection,
          payloadIds: parts.slice(3),
          rtpmap: {},
          fmtp: {},
        };
      } else if (line.startsWith('a=')) {
        const attr = line.slice(2);
        if (attr === 'sendrecv' || attr === 'sendonly' || attr === 'recvonly' || attr === 'inactive') {
          if (currentMedia) currentMedia.direction = attr;
          else sessionDirection = attr;
        } else if (attr.startsWith('rtpmap:') && currentMedia) {
          const m = attr.match(/^rtpmap:(\d+)\s+([^/\s]+)(?:\/(\S+))?/i);
          if (m) {
            currentMedia.rtpmap[m[1]!] = { name: m[2]!, clockRate: m[3] };
          }
        } else if (attr.startsWith('fmtp:') && currentMedia) {
          const m = attr.match(/^fmtp:(\d+)\s+(.+)$/i);
          if (m) {
            currentMedia.fmtp[m[1]!] = m[2]!;
          }
        }
      }
    }
    flushMedia();

    const isPriv = sessionConnIp ? isPrivateIpv4(sessionConnIp) : false;
    sdp = {
      origin,
      sessionName,
      connectionIp: sessionConnIp,
      isPrivateConnectionIp: isPriv,
      media: mediaList,
    };

    if (sessionConnIp && isPriv) {
      diagnostics.push({
        level: 'warn',
        message: `SDP c=IN IP4 aponta para IP privado (${sessionConnIp}). Em chamadas externas (NAT), isso costuma causar audio mudo ou unilateral (one-way audio).`,
      });
    }

    const audio = mediaList.find((m) => m.type === 'audio');
    if (audio) {
      if (audio.port === 0) {
        diagnostics.push({
          level: 'error',
          message: 'Midia de audio rejeitada (porta RTP = 0 no SDP).',
        });
      }
      if (audio.direction !== 'sendrecv') {
        diagnostics.push({
          level: 'warn',
          message: `Direcao de audio esta como "${audio.direction}" (chamada em espera/hold ou midia unidirecional).`,
        });
      }
      if (!audio.codecs.some((c) => /telephone-event/i.test(c.name))) {
        diagnostics.push({
          level: 'info',
          message: 'Codec "telephone-event" (DTMF RFC 2833) nao listado no SDP de audio — tons de teclado/URA podem falhar se nao usar SIP INFO ou inband.',
        });
      }
    }
  }

  if (diagnostics.length === 0) {
    diagnostics.push({
      level: 'info',
      message: 'Nenhum alerta critico detectado automaticamente na estrutura SIP/SDP analisada.',
    });
  }

  return {
    kind,
    startLine,
    method,
    requestUri,
    statusCode,
    reasonPhrase,
    sipVersion,
    summary,
    headers,
    sdp,
    diagnostics,
  };
}
