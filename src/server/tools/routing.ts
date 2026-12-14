import { execFile, spawn } from 'node:child_process';
import { lookup, reverse } from 'node:dns/promises';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import type { BgpAsnResponse, MtrHopStats, MtrUpdateEvent } from '../../shared/types.js';
import { clampInt, validateHost } from '../http-utils.js';

const execFileAsync = promisify(execFile);
const IS_WIN = process.platform === 'win32';

// ============================================================================
// 1. MTR INTEGRADO (TRACEROUTE + PING CONTINUO POR SALTO VIA SSE)
// ============================================================================

interface MutableHop {
  hop: number;
  ip: string | null;
  hostname: string | null;
  sent: number;
  received: number;
  times: number[];
  lastMs: number | null;
}

function buildHopStats(hops: MutableHop[]): { stats: MtrHopStats[]; diagnosis: string } {
  const stats: MtrHopStats[] = hops.map((h) => {
    const lossPercent = h.sent > 0 ? Number((((h.sent - h.received) / h.sent) * 100).toFixed(1)) : h.ip ? 0 : 100;
    let bestMs: number | null = null;
    let avgMs: number | null = null;
    let worstMs: number | null = null;
    let jitterMs: number | null = null;

    if (h.times.length > 0) {
      bestMs = Number(Math.min(...h.times).toFixed(2));
      worstMs = Number(Math.max(...h.times).toFixed(2));
      avgMs = Number((h.times.reduce((a, b) => a + b, 0) / h.times.length).toFixed(2));
      if (h.times.length > 1) {
        let diffSum = 0;
        for (let i = 1; i < h.times.length; i++) {
          diffSum += Math.abs(h.times[i]! - h.times[i - 1]!);
        }
        jitterMs = Number((diffSum / (h.times.length - 1)).toFixed(2));
      } else {
        jitterMs = 0;
      }
    }

    return {
      hop: h.hop,
      ip: h.ip,
      hostname: h.hostname,
      sent: h.sent,
      received: h.received,
      lossPercent,
      lastMs: h.lastMs,
      bestMs,
      avgMs,
      worstMs,
      jitterMs,
      rateLimitedSuspect: false,
    };
  });

  // Diagnostico inteligente NOC: diferencia ICMP rate-limit de perda real propagada
  const responsiveHops = stats.filter((s) => s.ip !== null && s.sent > 0);
  const lastResponsive = responsiveHops[responsiveHops.length - 1];

  let diagnosis = 'Mapeando saltos e coletando amostras de latência...';
  if (responsiveHops.length > 0 && lastResponsive) {
    // Marca saltos intermediarios com perda alta mas salto final sem perda (CoPP / ICMP rate-limit)
    for (let i = 0; i < stats.length - 1; i++) {
      const cur = stats[i]!;
      if (cur.ip && cur.lossPercent >= 15 && lastResponsive.lossPercent < 5) {
        cur.rateLimitedSuspect = true;
      }
    }

    if (lastResponsive.lossPercent === 0) {
      const rateLimited = stats.filter((s) => s.rateLimitedSuspect).map((s) => `#${s.hop}`);
      diagnosis = rateLimited.length
        ? `Destino final (${lastResponsive.ip}) com 0% de perda (média ${lastResponsive.avgMs} ms). Perda isolada em ${rateLimited.join(', ')} indica apenas ICMP rate-limit (CoPP) no roteador intermediário.`
        : `Rota saudável até ${lastResponsive.ip}: 0% de perda no destino final, média ${lastResponsive.avgMs} ms (jitter ${lastResponsive.jitterMs ?? 0} ms).`;
    } else {
      // Encontra o primeiro salto a partir do qual a perda se mantem ate o destino
      let lossOrigin: MtrHopStats | null = null;
      for (let i = responsiveHops.length - 1; i >= 0; i--) {
        const h = responsiveHops[i]!;
        if (h.lossPercent >= Math.max(5, lastResponsive.lossPercent * 0.4)) {
          lossOrigin = h;
        } else {
          break;
        }
      }
      if (lossOrigin) {
        diagnosis = `ALERTA: Perda de pacotes sustentada inicia no salto #${lossOrigin.hop} (${lossOrigin.ip}) com ${lossOrigin.lossPercent}% e propaga até o destino (${lastResponsive.lossPercent}% de perda).`;
      } else {
        diagnosis = `Destino final (${lastResponsive.ip}) apresentando ${lastResponsive.lossPercent}% de perda de pacotes.`;
      }
    }
  }

  return { stats, diagnosis };
}

async function pingSingleHop(ip: string, timeoutMs = 1200): Promise<number | null> {
  const args = IS_WIN
    ? ['-n', '1', '-w', String(timeoutMs), ip]
    : ['-c', '1', '-W', String(Math.max(1, Math.ceil(timeoutMs / 1000))), ip];
  try {
    const { stdout } = await execFileAsync('ping', args, { timeout: timeoutMs + 900, windowsHide: true });
    const match = stdout.match(/(?:time|tempo)\s*([<=])\s*([\d.,]+)\s*ms/i);
    if (!match) return null;
    const val = Number.parseFloat(match[2]!.replace(',', '.'));
    return Number((match[1] === '<' ? 0.5 : val).toFixed(2));
  } catch {
    return null;
  }
}

export function streamMtr(
  rawHost: string,
  cycles: number,
  maxHops: number,
  callbacks: {
    onUpdate: (ev: MtrUpdateEvent) => void;
    onDone: (ev: MtrUpdateEvent) => void;
    onError: (msg: string) => void;
  },
): () => void {
  const host = validateHost(rawHost);
  const safeCycles = clampInt(cycles, 10, 2, 50);
  const safeMaxHops = clampInt(maxHops, 20, 2, 35);

  let cancelled = false;
  let activeTrace: ReturnType<typeof spawn> | null = null;
  const hops: MutableHop[] = [];

  const emit = (phase: MtrUpdateEvent['phase'], cycle: number) => {
    const { stats, diagnosis } = buildHopStats(hops);
    const ev: MtrUpdateEvent = {
      host,
      phase,
      cycle,
      totalCycles: safeCycles,
      hops: stats,
      diagnosis,
    };
    if (phase === 'done') callbacks.onDone(ev);
    else callbacks.onUpdate(ev);
  };

  (async () => {
    try {
      // Fase 1: descobre os saltos via tracert/traceroute
      const cmd = IS_WIN ? 'tracert' : 'traceroute';
      const args = IS_WIN
        ? ['-d', '-h', String(safeMaxHops), '-w', '1200', host]
        : ['-n', '-m', String(safeMaxHops), '-w', '1', '-q', '1', host];

      await new Promise<void>((resolveTrace, rejectTrace) => {
        const child = spawn(cmd, args, { shell: false, windowsHide: true });
        activeTrace = child;
        let buf = '';

        const parseLine = (line: string) => {
          const clean = line.trim();
          const m = clean.match(/^(\d{1,2})\s+(.+)$/);
          if (!m) return;
          const hopNum = Number.parseInt(m[1]!, 10);
          const rest = m[2]!;
          const ipMatch = rest.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
          const ip = ipMatch?.[1] ?? null;

          // Extrai RTT inicial se houver
          const rttMatch = rest.match(/(?:(<\s*1|[\d.,]+)\s*ms)/i);
          const initRtt = rttMatch?.[1]
            ? rttMatch[1].includes('<')
              ? 0.5
              : Number.parseFloat(rttMatch[1].replace(',', '.'))
            : null;

          const entry: MutableHop = {
            hop: hopNum,
            ip,
            hostname: null,
            sent: ip ? 1 : 0,
            received: ip && initRtt !== null ? 1 : 0,
            times: initRtt !== null ? [initRtt] : [],
            lastMs: initRtt,
          };
          hops.push(entry);

          if (ip) {
            void reverse(ip)
              .then((names) => {
                if (names[0]) entry.hostname = names[0];
              })
              .catch(() => {});
          }

          if (!cancelled) emit('discovering', 0);
        };

        child.stdout.on('data', (chunk: Buffer) => {
          buf += chunk.toString(IS_WIN ? 'latin1' : 'utf8');
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() ?? '';
          for (const line of lines) parseLine(line);
        });

        child.on('error', (err) => rejectTrace(err));
        child.on('close', () => {
          if (buf.trim()) parseLine(buf);
          activeTrace = null;
          resolveTrace();
        });
      });

      if (cancelled) return;

      // Fallback caso tracert nao retorne nenhum IP (ex: destino local direto)
      if (hops.every((h) => h.ip === null)) {
        try {
          const destIp = isIP(host) !== 0 ? host : (await lookup(host, { family: 4 })).address;
          hops.length = 0;
          hops.push({ hop: 1, ip: destIp, hostname: host !== destIp ? host : null, sent: 0, received: 0, times: [], lastMs: null });
        } catch {
          // segue vazio
        }
      }

      // Fase 2: ciclos continuos de ping paralelo em todos os saltos descobertos
      for (let cycle = 1; cycle <= safeCycles; cycle++) {
        if (cancelled) return;
        await Promise.all(
          hops.map(async (h) => {
            if (!h.ip || cancelled) return;
            h.sent++;
            const rtt = await pingSingleHop(h.ip, 1200);
            if (cancelled) return;
            if (rtt !== null) {
              h.received++;
              h.times.push(rtt);
              h.lastMs = rtt;
            } else {
              h.lastMs = null;
            }
          }),
        );
        if (cancelled) return;
        emit('probing', cycle);
        if (cycle < safeCycles) {
          await new Promise((r) => setTimeout(r, 650));
        }
      }

      if (!cancelled) {
        emit('done', safeCycles);
      }
    } catch (err) {
      if (!cancelled) {
        callbacks.onError(err instanceof Error ? err.message : String(err));
      }
    }
  })();

  return () => {
    cancelled = true;
    if (activeTrace && !activeTrace.killed) {
      activeTrace.kill();
    }
  };
}

// ============================================================================
// 2. CONSULTA ASN / PREFIXOS BGP (RIPESTAT + RDAP)
// ============================================================================

async function fetchJsonWithTimeout<T>(url: string, timeoutMs = 6000): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: 'application/json', 'User-Agent': 'RedeTools/1.0' },
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function runBgpAsnLookup(rawQuery: string): Promise<BgpAsnResponse> {
  const query = rawQuery.trim();
  if (!query || query.length > 180) {
    throw new Error('Informe um ASN (ex: AS15169 ou 26599), IP ou domínio.');
  }

  const start = performance.now();
  let asn: number | null = null;
  let resolvedIp: string | undefined;
  let matchedPrefix: string | undefined;

  const asnMatch = query.match(/^(?:AS)?(\d{1,10})$/i);
  if (asnMatch?.[1]) {
    asn = Number.parseInt(asnMatch[1], 10);
  } else {
    // Trata como IP ou dominio -> resolve para IPv4 e descobre ASN anunciante no RIPEstat
    const safeHost = validateHost(query);
    if (isIP(safeHost) !== 0) {
      resolvedIp = safeHost;
    } else {
      const looked = await lookup(safeHost, { family: 4 });
      resolvedIp = looked.address;
    }

    const netInfo = await fetchJsonWithTimeout<{
      data?: { asns?: string[]; prefix?: string };
    }>(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(resolvedIp)}`);

    const firstAsn = netInfo?.data?.asns?.[0];
    if (!firstAsn) {
      throw new Error(`Não foi possível encontrar um ASN BGP anunciando o IP ${resolvedIp}.`);
    }
    asn = Number.parseInt(firstAsn, 10);
    matchedPrefix = netInfo?.data?.prefix;
  }

  if (!asn || !Number.isFinite(asn) || asn <= 0) {
    throw new Error(`ASN inválido: ${query}`);
  }

  const [overview, prefixesData, neighboursData, rdapData] = await Promise.all([
    fetchJsonWithTimeout<{
      data?: {
        holder?: string;
        announced?: boolean;
        block?: { desc?: string; name?: string };
      };
    }>(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`),
    fetchJsonWithTimeout<{
      data?: { prefixes?: Array<{ prefix: string }> };
    }>(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asn}`),
    fetchJsonWithTimeout<{
      data?: {
        neighbour_counts?: { left?: number; right?: number; uncertain?: number };
        neighbours?: Array<{ asn: number; type: string; power: number }>;
      };
    }>(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asn}`),
    fetchJsonWithTimeout<{
      name?: string;
      handle?: string;
      country?: string;
      status?: string[];
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
      }>;
    }>(`https://rdap.org/autnum/${asn}`),
  ]);

  if (!overview?.data && !prefixesData?.data && !rdapData) {
    throw new Error(`Sem resposta das APIs RIPEstat/RDAP para AS${asn}. Verifique a conexão com a Internet.`);
  }

  const allPrefixes = (prefixesData?.data?.prefixes ?? []).map((p) => p.prefix);
  const ipv4Prefixes = allPrefixes.filter((p) => !p.includes(':'));
  const ipv6Prefixes = allPrefixes.filter((p) => p.includes(':'));

  const nCounts = neighboursData?.data?.neighbour_counts;
  const nList = neighboursData?.data?.neighbours ?? [];
  const left = nCounts?.left ?? nList.filter((n) => n.type === 'left').length;
  const right = nCounts?.right ?? nList.filter((n) => n.type === 'right').length;
  const uncertain = nCounts?.uncertain ?? nList.filter((n) => n.type === 'uncertain').length;

  // Extrai e-mail de abuse do vCard RDAP se existir
  let abuseEmail: string | undefined;
  for (const ent of rdapData?.entities ?? []) {
    const vcards = ent.vcardArray?.[1] ?? [];
    for (const field of vcards) {
      if (field[0] === 'email' && typeof field[3] === 'string') {
        if (ent.roles?.includes('abuse') || !abuseEmail) {
          abuseEmail = field[3];
        }
      }
    }
  }

  const holder = overview?.data?.holder || rdapData?.name || `AS${asn}`;
  const rirDesc = overview?.data?.block?.desc;

  return {
    query,
    resolvedIp,
    matchedPrefix,
    asn,
    asnLabel: `AS${asn}`,
    holder,
    country: rdapData?.country,
    rir: rirDesc,
    announced: overview?.data?.announced ?? allPrefixes.length > 0,
    ipv4Prefixes,
    ipv6Prefixes,
    neighbours: {
      total: left + right + uncertain,
      left,
      right,
      uncertain,
      samples: [...nList].sort((a, b) => (b.power ?? 0) - (a.power ?? 0)).slice(0, 15),
    },
    rdap: rdapData
      ? {
          name: rdapData.name,
          handle: rdapData.handle,
          country: rdapData.country,
          abuseEmail,
          status: rdapData.status,
        }
      : undefined,
    durationMs: Number((performance.now() - start).toFixed(2)),
  };
}
