import { randomBytes } from 'node:crypto';
import { createSocket, type Socket as DgramSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import type { StunNatResponse, StunProbeEntry } from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';

const STUN_MAGIC_COOKIE = 0x2112a442;
const STUN_BINDING_REQUEST = 0x0001;
const STUN_BINDING_RESPONSE = 0x0101;
const ATTR_MAPPED_ADDRESS = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS = 0x0020;

function buildStunBindingRequest(): { packet: Buffer; txId: Buffer } {
  const packet = Buffer.alloc(20);
  const txId = randomBytes(12);
  packet.writeUInt16BE(STUN_BINDING_REQUEST, 0);
  packet.writeUInt16BE(0, 2); // Message length = 0
  packet.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
  txId.copy(packet, 8);
  return { packet, txId };
}

function parseStunResponse(buf: Buffer, expectedTxId: Buffer): { ip: string; port: number } | null {
  if (buf.length < 20) return null;
  const msgType = buf.readUInt16BE(0);
  const msgLen = buf.readUInt16BE(2);
  const cookie = buf.readUInt32BE(4);
  if (msgType !== STUN_BINDING_RESPONSE || cookie !== STUN_MAGIC_COOKIE) return null;
  if (!buf.subarray(8, 20).equals(expectedTxId)) return null;

  let offset = 20;
  const end = Math.min(buf.length, 20 + msgLen);
  let fallbackMapped: { ip: string; port: number } | null = null;

  while (offset + 4 <= end) {
    const attrType = buf.readUInt16BE(offset);
    const attrLen = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + attrLen > end) break;

    if (attrType === ATTR_XOR_MAPPED_ADDRESS && attrLen >= 8) {
      const family = buf.readUInt8(offset + 1);
      if (family === 0x01) {
        const xPort = buf.readUInt16BE(offset + 2);
        const port = xPort ^ (STUN_MAGIC_COOKIE >>> 16);
        const xIp = buf.readUInt32BE(offset + 4);
        const ipInt = (xIp ^ STUN_MAGIC_COOKIE) >>> 0;
        const ip = [
          (ipInt >>> 24) & 255,
          (ipInt >>> 16) & 255,
          (ipInt >>> 8) & 255,
          ipInt & 255,
        ].join('.');
        return { ip, port };
      }
    } else if (attrType === ATTR_MAPPED_ADDRESS && attrLen >= 8) {
      const family = buf.readUInt8(offset + 1);
      if (family === 0x01) {
        const port = buf.readUInt16BE(offset + 2);
        const ip = `${buf[offset + 4]}.${buf[offset + 5]}.${buf[offset + 6]}.${buf[offset + 7]}`;
        fallbackMapped = { ip, port };
      }
    }

    // Atributos STUN sao alinhados em 4 bytes
    offset += Math.ceil(attrLen / 4) * 4;
  }

  return fallbackMapped;
}

async function queryStunOnSocket(
  socket: DgramSocket,
  server: string,
  port: number,
  timeoutMs: number,
): Promise<StunProbeEntry> {
  const start = performance.now();
  let resolvedIp = server;
  try {
    if (isIP(server) === 0) {
      const res = await lookup(server, { family: 4 });
      resolvedIp = res.address;
    }
  } catch (err) {
    return {
      server,
      port,
      reachable: false,
      rttMs: Number((performance.now() - start).toFixed(2)),
      error: `Falha DNS: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const { packet, txId } = buildStunBindingRequest();

  return new Promise<StunProbeEntry>((resolve) => {
    let done = false;

    const cleanup = () => {
      clearTimeout(timer);
      socket.off('message', onMsg);
    };

    const finish = (entry: StunProbeEntry) => {
      if (done) return;
      done = true;
      cleanup();
      resolve(entry);
    };

    const onMsg = (msg: Buffer) => {
      const parsed = parseStunResponse(msg, txId);
      if (!parsed) return;
      finish({
        server,
        port,
        reachable: true,
        rttMs: Number((performance.now() - start).toFixed(2)),
        publicIp: parsed.ip,
        publicPort: parsed.port,
      });
    };

    const timer = setTimeout(() => {
      finish({
        server,
        port,
        reachable: false,
        rttMs: Number((performance.now() - start).toFixed(2)),
        error: `Timeout STUN UDP (${timeoutMs} ms)`,
      });
    }, timeoutMs);

    socket.on('message', onMsg);
    socket.send(packet, port, resolvedIp, (err) => {
      if (err) {
        finish({
          server,
          port,
          reachable: false,
          rttMs: Number((performance.now() - start).toFixed(2)),
          error: err.message,
        });
      }
    });
  });
}

function getLocalIpv4s(): string[] {
  const ips: string[] = [];
  for (const list of Object.values(os.networkInterfaces())) {
    if (!list) continue;
    for (const item of list) {
      if (item.family === 'IPv4' && !item.internal) ips.push(item.address);
    }
  }
  return ips;
}

export async function detectStunNat(
  primaryServer = 'stun.l.google.com',
  primaryPort = 19302,
  secondaryServer = 'stun.cloudflare.com',
  secondaryPort = 3478,
  timeoutMs = 3000,
): Promise<StunNatResponse> {
  const s1 = validateHost(primaryServer || 'stun.l.google.com');
  const p1 = validatePort(primaryPort, 19302);
  const s2 = validateHost(secondaryServer || 'stun.cloudflare.com');
  const p2 = validatePort(secondaryPort, 3478);
  const safeTimeout = clampInt(timeoutMs, 3000, 500, 8000);

  const socket = createSocket('udp4');
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, () => resolve());
  });

  const addr = socket.address();
  const localPort = typeof addr === 'string' ? 0 : addr.port;
  const localIps = getLocalIpv4s();

  try {
    // Dispara as duas consultas a partir da MESMA porta UDP local para detectar NAT Simetrico
    const probe1 = await queryStunOnSocket(socket, s1, p1, safeTimeout);
    const probe2 = await queryStunOnSocket(socket, s2, p2, safeTimeout);
    const probes = [probe1, probe2];
    const okProbes = probes.filter((p) => p.reachable && p.publicIp);

    if (okProbes.length === 0) {
      return {
        localPort,
        localIps,
        publicIp: null,
        natType: 'blocked',
        natLabel: 'UDP Bloqueado / Sem resposta STUN',
        voipAdvice: 'Nenhuma resposta STUN UDP recebida. Firewall pode estar bloqueando saída UDP ou ambiente sem acesso externo.',
        probes,
      };
    }

    const publicIp = okProbes[0]!.publicIp!;

    if (localIps.includes(publicIp)) {
      return {
        localPort,
        localIps,
        publicIp,
        natType: 'no-nat',
        natLabel: 'IP Público Direto (Sem NAT)',
        voipAdvice: 'A interface possui IP público direto — cenário ideal para SIP/RTP sem necessidade de STUN/TURN.',
        probes,
      };
    }

    if (okProbes.length >= 2) {
      const sameIp = okProbes[0]!.publicIp === okProbes[1]!.publicIp;
      const samePort = okProbes[0]!.publicPort === okProbes[1]!.publicPort;
      if (sameIp && samePort) {
        return {
          localPort,
          localIps,
          publicIp,
          natType: 'cone-nat',
          natLabel: 'NAT Cone (Mapeamento Consistente — Amigável a VoIP)',
          voipAdvice: 'A mesma porta externa foi mantida para destinos diferentes. SIP/RTP com rport + keepalive deve operar sem áudio mudo.',
          probes,
        };
      }
      return {
        localPort,
        localIps,
        publicIp,
        natType: 'symmetric-nat',
        natLabel: 'NAT Simétrico (Atenção Crítica para VoIP / CGNAT)',
        voipAdvice: 'A porta externa mudou ao falar com servidores diferentes (típico de CGNAT ou firewall restritivo). Pode causar áudio unilateral/mudo — use SBC/rtpproxy (force_rport, comedia) ou TURN.',
        probes,
      };
    }

    return {
      localPort,
      localIps,
      publicIp,
      natType: 'indeterminate',
      natLabel: 'Atrás de NAT (apenas 1 servidor STUN respondeu)',
      voipAdvice: 'IP público descoberto, mas o segundo STUN não respondeu para confirmar se o NAT é Cone ou Simétrico.',
      probes,
    };
  } finally {
    try {
      socket.close();
    } catch {
      // ignore
    }
  }
}
