import { randomUUID } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { Resolver, lookup } from 'node:dns/promises';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { Socket, isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import type {
  EmailAuditResponse,
  InventoryAsset,
  NtpCheckResponse,
  RblCheckItem,
  RblCheckResponse,
} from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = resolve(__dirname, '..', '..', '..', 'data');
const INVENTORY_FILE = resolve(DATA_DIR, 'inventory.json');

// ============================================================================
// 1. AUDITORIA DE E-MAIL (MX, SPF, DMARC, DKIM + HANDSHAKE SMTP STARTTLS)
// ============================================================================

async function countSpfLookups(
  resolver: Resolver,
  record: string,
  visited = new Set<string>(),
  depth = 0,
): Promise<number> {
  if (depth > 5) return 0;
  let count = 0;
  const tokens = record.split(/\s+/);

  for (const token of tokens) {
    const clean = token.replace(/^[+\-~?]/, '').toLowerCase();
    if (clean === 'a' || clean.startsWith('a:') || clean.startsWith('a/')) count++;
    else if (clean === 'mx' || clean.startsWith('mx:') || clean.startsWith('mx/')) count++;
    else if (clean === 'ptr' || clean.startsWith('ptr:')) count++;
    else if (clean.startsWith('exists:')) count++;
    else if (clean.startsWith('include:') || clean.startsWith('redirect=')) {
      count++;
      const target = clean.includes(':') ? clean.slice(clean.indexOf(':') + 1) : clean.slice(clean.indexOf('=') + 1);
      if (target && !visited.has(target)) {
        visited.add(target);
        try {
          const txts = await resolver.resolveTxt(target);
          const nestedSpf = txts.map((c) => c.join('')).find((s) => /^v=spf1\b/i.test(s));
          if (nestedSpf) {
            count += await countSpfLookups(resolver, nestedSpf, visited, depth + 1);
          }
        } catch {
          // ignora erro de sub-dominio na contagem
        }
      }
    }
  }
  return count;
}

async function probeSmtpServer(
  host: string,
  port: number,
  timeoutMs = 5000,
): Promise<NonNullable<EmailAuditResponse['smtp']>> {
  const start = performance.now();
  return new Promise((resolvePromise) => {
    const socket = new Socket();
    let settled = false;
    let stage: 'banner' | 'ehlo' | 'done' = 'banner';
    let banner = '';
    let ehloBuf = '';

    const finish = (res: NonNullable<EmailAuditResponse['smtp']>) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolvePromise(res);
    };

    socket.setTimeout(timeoutMs);

    socket.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      if (stage === 'banner') {
        banner += text;
        if (/^220\s/m.test(banner)) {
          stage = 'ehlo';
          socket.write('EHLO redetools.local\r\n');
        }
      } else if (stage === 'ehlo') {
        ehloBuf += text;
        if (/^250\s/m.test(ehloBuf)) {
          stage = 'done';
          const extensions = ehloBuf
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => /^250[- ]/.test(l))
            .map((l) => l.slice(4).trim());
          socket.write('QUIT\r\n');
          finish({
            host,
            port,
            connected: true,
            rttMs: Number((performance.now() - start).toFixed(2)),
            banner: banner.trim().split(/\r?\n/)[0] ?? '',
            supportsStartTls: extensions.some((e) => /^STARTTLS\b/i.test(e)),
            extensions,
          });
        }
      }
    });

    socket.once('timeout', () => {
      finish({
        host,
        port,
        connected: false,
        rttMs: Number((performance.now() - start).toFixed(2)),
        banner: banner.trim(),
        supportsStartTls: false,
        extensions: [],
        error: `Timeout SMTP na porta ${port} (${timeoutMs} ms). Operadoras residenciais/corporativas frequentemente bloqueiam porta 25 de saída.`,
      });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      finish({
        host,
        port,
        connected: false,
        rttMs: Number((performance.now() - start).toFixed(2)),
        banner: banner.trim(),
        supportsStartTls: false,
        extensions: [],
        error: err.code ? `${err.code}: ${err.message}` : err.message,
      });
    });

    socket.connect(port, host);
  });
}

export async function runEmailAudit(
  rawDomain: string,
  dkimSelector?: string,
  testSmtp = true,
  smtpPort = 25,
): Promise<EmailAuditResponse> {
  const domain = validateHost(rawDomain).replace(/\.$/, '');
  const resolver = new Resolver({ timeout: 4000, tries: 2 });
  const start = performance.now();

  const safe = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [mxRaw, rootTxts, dmarcTxts] = await Promise.all([
    safe(() => resolver.resolveMx(domain), []),
    safe(() => resolver.resolveTxt(domain), []),
    safe(() => resolver.resolveTxt(`_dmarc.${domain}`), []),
  ]);

  const mxSorted = [...mxRaw].sort((a, b) => a.priority - b.priority);
  const mx = await Promise.all(
    mxSorted.map(async (m) => ({
      exchange: m.exchange,
      priority: m.priority,
      ips: await safe(() => resolver.resolve4(m.exchange), []),
    })),
  );

  // SPF
  const spfRecords = rootTxts.map((c) => c.join('')).filter((t) => /^v=spf1\b/i.test(t));
  const spfRecord = spfRecords[0] ?? null;
  const spfIssues: string[] = [];
  let lookupCount = 0;
  let qualifier = 'Ausente';

  if (!spfRecord) {
    spfIssues.push('Nenhum registro SPF (v=spf1) encontrado na zona DNS.');
  } else {
    if (spfRecords.length > 1) {
      spfIssues.push(`Múltiplos registros SPF encontrados (${spfRecords.length}) — RFC 7208 exige exatamente 1.`);
    }
    lookupCount = await countSpfLookups(resolver, spfRecord);
    if (lookupCount > 10) {
      spfIssues.push(`Excede o limite RFC 7208 de 10 DNS lookups (${lookupCount} detectados) — causará PermError.`);
    }
    if (/\s-all\b/i.test(spfRecord)) qualifier = '-all (HardFail — Restrito)';
    else if (/\s~all\b/i.test(spfRecord)) qualifier = '~all (SoftFail)';
    else if (/\s\?all\b/i.test(spfRecord)) {
      qualifier = '?all (Neutral)';
      spfIssues.push('Política ?all é neutra e não protege contra spoofing.');
    } else if (/\s\+all\b/i.test(spfRecord)) {
      qualifier = '+all (PERIGOSO — Permite qualquer IP)';
      spfIssues.push('CRÍTICO: "+all" autoriza qualquer servidor da Internet a enviar e-mail pelo seu domínio!');
    }
  }

  // DMARC
  const dmarcRecord = dmarcTxts.map((c) => c.join('')).find((t) => /^v=DMARC1\b/i.test(t)) ?? null;
  const dmarcIssues: string[] = [];
  let policy: string | null = null;
  let rua: string | null = null;
  let pct: string | null = null;

  if (!dmarcRecord) {
    dmarcIssues.push('Registro DMARC (_dmarc) não publicado — recomendado publicar ao menos com p=none e rua=.');
  } else {
    policy = dmarcRecord.match(/\bp=([^;\s]+)/i)?.[1] ?? null;
    rua = dmarcRecord.match(/\brua=([^;\s]+)/i)?.[1] ?? null;
    pct = dmarcRecord.match(/\bpct=([^;\s]+)/i)?.[1] ?? '100';
    if (policy === 'none') {
      dmarcIssues.push('DMARC está em modo monitoramento (p=none) — considere evoluir para quarantine/reject.');
    }
    if (!rua) {
      dmarcIssues.push('Sem endereço de relatórios agregados (rua=).');
    }
  }

  // DKIM opcional
  let dkim: EmailAuditResponse['dkim'] | undefined;
  const cleanSel = dkimSelector?.trim().replace(/[^a-zA-Z0-9._-]/g, '');
  if (cleanSel) {
    const dkimTxts = await safe(() => resolver.resolveTxt(`${cleanSel}._domainkey.${domain}`), []);
    const rec = dkimTxts.map((c) => c.join('')).find((t) => /v=DKIM1|p=/i.test(t)) ?? null;
    dkim = { selector: cleanSel, found: Boolean(rec), record: rec };
  }

  // SMTP handshake opcional no MX principal
  let smtp: EmailAuditResponse['smtp'] | undefined;
  if (testSmtp && mx[0]) {
    smtp = await probeSmtpServer(mx[0].exchange, validatePort(smtpPort, 25), 4500);
  }

  return {
    domain,
    durationMs: Number((performance.now() - start).toFixed(2)),
    mx,
    spf: {
      found: Boolean(spfRecord),
      record: spfRecord,
      lookupCount,
      exceedsLimit: lookupCount > 10,
      qualifier,
      issues: spfIssues,
    },
    dmarc: {
      found: Boolean(dmarcRecord),
      record: dmarcRecord,
      policy,
      rua,
      pct,
      issues: dmarcIssues,
    },
    dkim,
    smtp,
  };
}

// ============================================================================
// 2. CHECAGEM DE BLACKLIST (RBL / DNSBL)
// ============================================================================

const RBL_PROVIDERS = [
  { provider: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
  { provider: 'Barracuda Central', zone: 'b.barracudacentral.org' },
  { provider: 'SpamCop', zone: 'bl.spamcop.net' },
  { provider: 'SORBS DNSBL', zone: 'dnsbl.sorbs.net' },
  { provider: 'UCEPROTECT L1', zone: 'dnsbl-1.uceprotect.net' },
  { provider: 'Abuseat CBL', zone: 'cbl.abuseat.org' },
  { provider: 'PSBL Surriel', zone: 'psbl.surriel.com' },
  { provider: 'Mailspike BL', zone: 'bl.mailspike.net' },
];

export async function runRblCheck(rawInput: string): Promise<RblCheckResponse> {
  const input = validateHost(rawInput);
  const start = performance.now();

  let ip = input;
  if (isIP(input) !== 4) {
    const resolved = await lookup(input, { family: 4 });
    ip = resolved.address;
  }

  const reversed = ip.split('.').reverse().join('.');
  const resolver = new Resolver({ timeout: 3000, tries: 1 });

  const results: RblCheckItem[] = await Promise.all(
    RBL_PROVIDERS.map(async ({ provider, zone }) => {
      const qStart = performance.now();
      const query = `${reversed}.${zone}`;
      try {
        const answers = await resolver.resolve4(query);
        // Spamhaus retorna 127.255.255.254/255 quando bloqueia consulta via resolver público aberto (não é listagem real)
        const realListing = answers.filter((a) => !a.startsWith('127.255.255.'));
        if (realListing.length === 0) {
          return {
            provider,
            zone,
            listed: false,
            reason: `Consulta bloqueada pelo resolver DNS (${answers[0]})`,
            durationMs: Number((performance.now() - qStart).toFixed(2)),
          };
        }
        let reason: string | undefined;
        try {
          const txt = await resolver.resolveTxt(query);
          reason = txt.map((c) => c.join('')).join(' | ');
        } catch {
          // sem TXT
        }
        return {
          provider,
          zone,
          listed: true,
          returnCode: realListing.join(', '),
          reason,
          durationMs: Number((performance.now() - qStart).toFixed(2)),
        };
      } catch {
        return {
          provider,
          zone,
          listed: false,
          durationMs: Number((performance.now() - qStart).toFixed(2)),
        };
      }
    }),
  );

  return {
    input,
    ip,
    listedCount: results.filter((r) => r.listed).length,
    totalChecked: results.length,
    durationMs: Number((performance.now() - start).toFixed(2)),
    results,
  };
}

// ============================================================================
// 3. CLIENTE NTP (RFC 5905 — CHECAGEM DE DRIFT DE RELOGIO UDP 123)
// ============================================================================

const NTP_EPOCH_OFFSET_SEC = 2208988800; // 1900-01-01 -> 1970-01-01

function readNtpTimestampMs(buf: Buffer, offset: number): number {
  const seconds = buf.readUInt32BE(offset);
  const fraction = buf.readUInt32BE(offset + 4);
  const unixSec = seconds - NTP_EPOCH_OFFSET_SEC;
  return unixSec * 1000 + (fraction / 0x100000000) * 1000;
}

export async function checkNtpDrift(
  rawServer = 'a.st1.ntp.br',
  port = 123,
  timeoutMs = 3500,
): Promise<NtpCheckResponse> {
  const server = validateHost(rawServer || 'a.st1.ntp.br');
  const safePort = validatePort(port, 123);
  const safeTimeout = clampInt(timeoutMs, 3500, 500, 8000);

  const resolvedIp = isIP(server) !== 0 ? server : (await lookup(server, { family: 4 })).address;

  const packet = Buffer.alloc(48);
  packet[0] = 0x23; // LI=0, VN=4 (NTPv4), Mode=3 (Client)

  return new Promise<NtpCheckResponse>((resolvePromise) => {
    const socket = createSocket('udp4');
    let settled = false;

    const finish = (res: NtpCheckResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // ignore
      }
      resolvePromise(res);
    };

    const t1 = Date.now();

    const timer = setTimeout(() => {
      finish({
        server,
        resolvedIp,
        port: safePort,
        reachable: false,
        stratum: 0,
        referenceId: '',
        localTimeIso: new Date().toISOString(),
        serverTimeIso: '',
        offsetMs: 0,
        delayMs: 0,
        status: 'error',
        message: `Timeout NTP UDP:${safePort} após ${safeTimeout} ms.`,
      });
    }, safeTimeout);

    socket.once('error', (err) => {
      finish({
        server,
        resolvedIp,
        port: safePort,
        reachable: false,
        stratum: 0,
        referenceId: '',
        localTimeIso: new Date().toISOString(),
        serverTimeIso: '',
        offsetMs: 0,
        delayMs: 0,
        status: 'error',
        message: `Erro UDP NTP: ${err.message}`,
      });
    });

    socket.once('message', (msg) => {
      const t4 = Date.now();
      if (msg.length < 48) {
        finish({
          server,
          resolvedIp,
          port: safePort,
          reachable: false,
          stratum: 0,
          referenceId: '',
          localTimeIso: new Date(t4).toISOString(),
          serverTimeIso: '',
          offsetMs: 0,
          delayMs: 0,
          status: 'error',
          message: 'Resposta NTP truncada/inválida.',
        });
        return;
      }

      const stratum = msg.readUInt8(1);
      const refBuf = msg.subarray(12, 16);
      const referenceId =
        stratum <= 1
          ? refBuf.toString('ascii').replace(/\0/g, '').trim()
          : `${refBuf[0]}.${refBuf[1]}.${refBuf[2]}.${refBuf[3]}`;

      const t2 = readNtpTimestampMs(msg, 32); // Receive timestamp
      const t3 = readNtpTimestampMs(msg, 40); // Transmit timestamp

      // Formulas padrao RFC 5905
      const delayMs = Number(((t4 - t1) - (t3 - t2)).toFixed(2));
      const offsetMs = Number((((t2 - t1) + (t3 - t4)) / 2).toFixed(2));
      const absOff = Math.abs(offsetMs);

      let status: NtpCheckResponse['status'] = 'ok';
      let message = `Relógio sincronizado (desvio de ${offsetMs >= 0 ? '+' : ''}${offsetMs} ms).`;
      if (absOff > 1000) {
        status = 'critical';
        message = `Desvio CRÍTICO de ${offsetMs} ms (> 1s). Pode quebrar Kerberos/AD, TOTP e logs distribuídos!`;
      } else if (absOff > 150) {
        status = 'warning';
        message = `Desvio moderado de ${offsetMs} ms. Recomenda-se verificar serviço chrony / w32time.`;
      }

      finish({
        server,
        resolvedIp,
        port: safePort,
        reachable: true,
        stratum,
        referenceId,
        localTimeIso: new Date(t4).toISOString(),
        serverTimeIso: new Date(t3 + Math.max(0, delayMs / 2)).toISOString(),
        offsetMs,
        delayMs: Math.max(0, delayMs),
        status,
        message,
      });
    });

    socket.send(packet, safePort, resolvedIp);
  });
}

// ============================================================================
// 4. INVENTARIO / FAVORITOS DE ATIVOS (PERSISTENTE EM data/inventory.json)
// ============================================================================

const DEFAULT_INVENTORY: InventoryAsset[] = [];

function loadInventoryDisk(): InventoryAsset[] {
  try {
    if (!existsSync(INVENTORY_FILE)) {
      mkdirSync(DATA_DIR, { recursive: true });
      writeFileSync(INVENTORY_FILE, JSON.stringify(DEFAULT_INVENTORY, null, 2), 'utf8');
      return [...DEFAULT_INVENTORY];
    }
    const raw = readFileSync(INVENTORY_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as InventoryAsset[]) : [...DEFAULT_INVENTORY];
  } catch {
    return [...DEFAULT_INVENTORY];
  }
}

function saveInventoryDisk(items: InventoryAsset[]): void {
  mkdirSync(DATA_DIR, { recursive: true });
  writeFileSync(INVENTORY_FILE, JSON.stringify(items, null, 2), 'utf8');
}

export function listInventory(): InventoryAsset[] {
  return loadInventoryDisk();
}

export function saveInventoryAsset(input: {
  id?: string;
  name: string;
  host: string;
  port?: number;
  category?: InventoryAsset['category'];
  notes?: string;
}): InventoryAsset {
  const name = (input.name || '').trim().slice(0, 80);
  const host = (input.host || '').trim().slice(0, 200);
  if (!name || !host) throw new Error('Informe nome e host/IP/URL do ativo.');

  const validCats = new Set(['rede', 'voip', 'servidor', 'outro']);
  const category = (validCats.has(input.category ?? '') ? input.category : 'servidor') as InventoryAsset['category'];
  const port = input.port && Number.isFinite(input.port) ? validatePort(input.port) : undefined;
  const notes = input.notes?.trim().slice(0, 240);

  const items = loadInventoryDisk();
  const existingIdx = input.id ? items.findIndex((i) => i.id === input.id) : -1;

  const asset: InventoryAsset = {
    id: existingIdx >= 0 ? items[existingIdx]!.id : randomUUID(),
    name,
    host,
    port,
    category,
    notes,
    createdAt: existingIdx >= 0 ? items[existingIdx]!.createdAt : new Date().toISOString(),
  };

  if (existingIdx >= 0) items[existingIdx] = asset;
  else items.unshift(asset);

  saveInventoryDisk(items);
  return asset;
}

export function deleteInventoryAsset(id: string): boolean {
  const items = loadInventoryDisk();
  const next = items.filter((i) => i.id !== id);
  if (next.length === items.length) return false;
  saveInventoryDisk(next);
  return true;
}
