import { execFile } from 'node:child_process';
import { reverse } from 'node:dns/promises';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import type {
  Ipv6SubnetInfo,
  LanHostItem,
  LanScanResponse,
  MtuDiscoveryResponse,
  MtuProbeStep,
} from '../../shared/types.js';
import { clampInt, validateHost } from '../http-utils.js';
import { calculateSubnet, inspectMacAddress, inspectMacAddressAsync, tcpPingOnce } from './network.js';

const execFileAsync = promisify(execFile);
const IS_WIN = process.platform === 'win32';

// ============================================================================
// 1. SCANNER DE REDE LOCAL (LAN HOST DISCOVERY + ARP + OUI + PTR)
// ============================================================================

function ipToUint(ip: string): number {
  const [a, b, c, d] = ip.split('.').map((n) => Number.parseInt(n, 10));
  return ((((a! << 24) >>> 0) | (b! << 16) | (c! << 8) | d!) >>> 0);
}

function uintToIp(num: number): string {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

async function readArpTable(): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  try {
    const { stdout } = await execFileAsync('arp', ['-a'], { timeout: 3000, windowsHide: true });
    for (const line of stdout.split(/\r?\n/)) {
      const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})/);
      if (m?.[1] && m[2]) {
        const mac = m[2].replace(/-/g, ':').toUpperCase();
        if (mac !== 'FF:FF:FF:FF:FF:FF') {
          map.set(m[1], mac);
        }
      }
    }
  } catch {
    // Ambiente sem arp disponivel
  }
  return map;
}

async function quickPingHost(ip: string, timeoutMs: number): Promise<{ alive: boolean; rttMs: number | null }> {
  const start = performance.now();
  const args = IS_WIN
    ? ['-n', '1', '-w', String(timeoutMs), ip]
    : ['-c', '1', '-W', String(Math.max(1, Math.ceil(timeoutMs / 1000))), ip];
  try {
    const { stdout } = await execFileAsync('ping', args, { timeout: timeoutMs + 1000, windowsHide: true });
    const match = stdout.match(/(?:time|tempo)\s*([<=])\s*([\d.,]+)\s*ms/i);
    if (match) {
      const rawVal = Number.parseFloat(match[2]!.replace(',', '.'));
      const rttMs = match[1] === '<' ? 0.5 : rawVal;
      return { alive: true, rttMs: Number(rttMs.toFixed(2)) };
    }
    return { alive: false, rttMs: null };
  } catch {
    return { alive: false, rttMs: Number((performance.now() - start).toFixed(2)) };
  }
}

async function reverseWithTimeout(ip: string, timeoutMs = 800): Promise<string | null> {
  try {
    const res = await Promise.race<string[]>([
      reverse(ip),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
    ]);
    return res[0] ?? null;
  } catch {
    return null;
  }
}

export async function runLanScan(
  cidrInput: string,
  timeoutMs = 700,
  tcpFallback = true,
): Promise<LanScanResponse> {
  const subnet = calculateSubnet(cidrInput);
  if (subnet.cidr < 23) {
    throw new Error('Por segurança e desempenho, o scanner LAN aceita blocos entre /23 e /32 (máx. 510 hosts).');
  }

  const startIp = ipToUint(subnet.firstHost);
  const endIp = ipToUint(subnet.lastHost);
  const ips: string[] = [];
  for (let cur = startIp; cur <= endIp && ips.length < 512; cur++) {
    ips.push(uintToIp(cur >>> 0));
  }

  const safeTimeout = clampInt(timeoutMs, 700, 200, 2500);
  const start = performance.now();

  const preliminary = new Map<string, { alive: boolean; rttMs: number | null; method: string }>();
  let cursor = 0;
  const concurrency = Math.min(32, ips.length);

  async function worker() {
    while (cursor < ips.length) {
      const ip = ips[cursor++]!;
      const icmp = await quickPingHost(ip, safeTimeout);
      if (icmp.alive) {
        preliminary.set(ip, { alive: true, rttMs: icmp.rttMs, method: 'ICMP' });
        continue;
      }

      if (tcpFallback) {
        // Testa portas comuns de rede/servidores/VoIP para hosts com ICMP bloqueado
        const fallbackPorts = [80, 443, 22, 445, 3389, 5060];
        let found = false;
        for (const p of fallbackPorts) {
          const tcp = await tcpPingOnce(ip, p, Math.min(300, safeTimeout));
          if (tcp.open || tcp.error === 'ECONNREFUSED') {
            preliminary.set(ip, {
              alive: true,
              rttMs: tcp.rttMs,
              method: tcp.open ? `TCP/${p}` : 'TCP-RST',
            });
            found = true;
            break;
          }
        }
        if (found) continue;
      }

      preliminary.set(ip, { alive: false, rttMs: null, method: '' });
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));

  // Lê tabela ARP após varredura para capturar MACs descobertos
  const arpMap = await readArpTable();

  const aliveIps = ips.filter((ip) => preliminary.get(ip)?.alive || arpMap.has(ip));

  // Resolve fabricantes unicos (por prefixo OUI) via cache local + API macvendors.com
  const uniqueMacsByOui = new Map<string, string>();
  for (const ip of aliveIps) {
    const mac = arpMap.get(ip);
    if (!mac) continue;
    const oui = mac.slice(0, 8);
    if (!uniqueMacsByOui.has(oui)) uniqueMacsByOui.set(oui, mac);
  }

  const vendorByOui = new Map<string, string>();
  let onlineLookups = 0;
  for (const [oui, mac] of uniqueMacsByOui.entries()) {
    try {
      // Limita consultas externas por varredura (max 15 OUIs novos) para nao travar o scan
      const quick = inspectMacAddress(mac);
      if (quick.vendorSource === 'offline' || quick.isLocallyAdministered) {
        vendorByOui.set(oui, quick.vendor);
      } else {
        const res = await inspectMacAddressAsync(mac, onlineLookups < 15);
        if (res.vendorSource === 'macvendors') onlineLookups++;
        vendorByOui.set(oui, res.vendor);
      }
    } catch {
      // ignora
    }
  }

  const hosts: LanHostItem[] = await Promise.all(
    aliveIps.map(async (ip) => {
      const probe = preliminary.get(ip);
      const mac = arpMap.get(ip) ?? null;
      const vendor = mac ? (vendorByOui.get(mac.slice(0, 8)) ?? null) : null;
      const hostname = await reverseWithTimeout(ip);
      return {
        ip,
        alive: true,
        rttMs: probe?.rttMs ?? null,
        method: probe?.alive ? probe.method : 'ARP',
        mac,
        vendor,
        hostname,
      };
    }),
  );

  return {
    cidr: `${subnet.networkAddress}/${subnet.cidr}`,
    scannedCount: ips.length,
    aliveCount: hosts.length,
    durationMs: Number((performance.now() - start).toFixed(2)),
    hosts,
  };
}

// ============================================================================
// 2. PATH MTU DISCOVERY (BUSCA BINARIA COM FLAG DON'T FRAGMENT)
// ============================================================================

async function probeDfPayload(host: string, payloadBytes: number): Promise<MtuProbeStep> {
  const mtuBytes = payloadBytes + 28; // 20 bytes IPv4 + 8 bytes ICMP
  const args = IS_WIN
    ? ['-n', '1', '-f', '-l', String(payloadBytes), '-w', '1500', host]
    : process.platform === 'darwin'
      ? ['-c', '1', '-D', '-s', String(payloadBytes), '-W', '1500', host]
      : ['-c', '1', '-M', 'do', '-s', String(payloadBytes), '-W', '2', host];

  try {
    const { stdout, stderr } = await execFileAsync('ping', args, { timeout: 3000, windowsHide: true });
    const combined = `${stdout}\n${stderr}`;
    const fragmented = /fragment|frag|too long|message too long|DF set|precisa ser fragmentado/i.test(combined);
    const replied = !fragmented && /(?:time|tempo)\s*[<=]\s*[\d.,]+\s*ms/i.test(combined);

    return {
      payloadBytes,
      mtuBytes,
      success: replied,
      detail: replied
        ? 'OK (sem fragmentação)'
        : fragmented
          ? 'Fragmentação necessária (DF excedido)'
          : 'Sem resposta / Timeout',
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const fragmented = /fragment|frag|too long|precisa ser fragmentado/i.test(msg);
    return {
      payloadBytes,
      mtuBytes,
      success: false,
      detail: fragmented ? 'Fragmentação necessária (DF excedido)' : 'Falha / Sem resposta ICMP',
    };
  }
}

export async function runMtuDiscovery(
  rawHost: string,
  minMtu = 576,
  maxMtu = 1500,
): Promise<MtuDiscoveryResponse> {
  const host = validateHost(rawHost);
  const safeMinPayload = clampInt(minMtu - 28, 548, 64, 8972);
  const safeMaxPayload = clampInt(maxMtu - 28, 1472, safeMinPayload, 8972);

  const start = performance.now();
  const steps: MtuProbeStep[] = [];

  // Primeiro testa o mínimo para confirmar que ICMP responde
  const minProbe = await probeDfPayload(host, safeMinPayload);
  steps.push(minProbe);

  if (!minProbe.success) {
    return {
      host,
      discoveredMtu: null,
      maxPayloadBytes: null,
      recommendation: 'O destino não respondeu ao ICMP com tamanho mínimo (firewall pode bloquear ICMP ou ambiente sem permissão).',
      durationMs: Number((performance.now() - start).toFixed(2)),
      steps,
      error: 'Sem resposta ICMP no teste base.',
    };
  }

  // Testa direto o máximo (caso comum 1500 Ethernet)
  const maxProbe = await probeDfPayload(host, safeMaxPayload);
  steps.push(maxProbe);

  let bestPayload = safeMinPayload;

  if (maxProbe.success) {
    bestPayload = safeMaxPayload;
  } else {
    let low = safeMinPayload + 1;
    let high = safeMaxPayload - 1;
    while (low <= high && steps.length < 18) {
      const mid = Math.floor((low + high) / 2);
      const step = await probeDfPayload(host, mid);
      steps.push(step);
      if (step.success) {
        bestPayload = mid;
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
  }

  const mtu = bestPayload + 28;
  let recommendation = `MTU efetivo descoberto: ${mtu} bytes (MSS TCP recomendado: ${mtu - 40} bytes).`;
  if (mtu === 1500) recommendation = 'MTU padrão Ethernet (1500 bytes) operando sem fragmentação. MSS TCP ideal: 1460.';
  else if (mtu === 1492) recommendation = 'Típico de enlace PPPoE (1492 bytes). Configure Clamp TCP MSS para 1452 no roteador.';
  else if (mtu < 1492) recommendation = `MTU reduzido (${mtu} bytes — comum em túneis VPN IPsec/GRE/WireGuard). Ajuste MSS TCP para ${mtu - 40} bytes.`;

  return {
    host,
    discoveredMtu: mtu,
    maxPayloadBytes: bestPayload,
    recommendation,
    durationMs: Number((performance.now() - start).toFixed(2)),
    steps,
  };
}

// ============================================================================
// 3. CALCULADORA IPV6 (BIGINT PURO — EXPANSAO, COMPRESSAO, REVERSE, /64)
// ============================================================================

function parseIpv6ToBigInt(rawAddr: string): bigint {
  let addr = rawAddr.trim().toLowerCase();
  // Remove zone id se houver (%eth0)
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Suporta IPv4 embutido no final (ex: ::ffff:192.168.1.1)
  const ipv4Tail = addr.match(/:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (ipv4Tail?.[1]) {
    const octets = ipv4Tail[1].split('.').map((n) => Number.parseInt(n, 10));
    if (octets.some((n) => n < 0 || n > 255)) throw new Error(`IPv4 embutido inválido em IPv6: ${rawAddr}`);
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    addr = addr.slice(0, addr.length - ipv4Tail[1].length) + `${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) {
    throw new Error(`Endereço IPv6 inválido (múltiplos "::"): ${rawAddr}`);
  }

  let groups: string[] = [];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) throw new Error(`Endereço IPv6 inválido: ${rawAddr}`);
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) throw new Error(`Endereço IPv6 deve ter 8 grupos: ${rawAddr}`);
  }

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      throw new Error(`Grupo hexadecimal inválido "${g}" em: ${rawAddr}`);
    }
    value = (value << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return value;
}

function bigIntToIpv6Expanded(val: bigint): string {
  const parts: string[] = [];
  for (let i = 7; i >= 0; i--) {
    const group = Number((val >> BigInt(i * 16)) & 0xffffn);
    parts.push(group.toString(16).padStart(4, '0'));
  }
  return parts.join(':');
}

function bigIntToIpv6Compressed(val: bigint): string {
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) {
    const group = Number((val >> BigInt(i * 16)) & 0xffffn);
    groups.push(group.toString(16));
  }

  // Encontra a maior sequencia consecutiva de zeros (RFC 5952: minimo 2 grupos)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) return groups.join(':');

  const left = groups.slice(0, bestStart).join(':');
  const right = groups.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

function classifyIpv6Scope(val: bigint): string {
  if (val === 0n) return 'Endereço Não Especificado (::/128)';
  if (val === 1n) return 'Loopback (::1/128)';
  const top16 = Number((val >> 112n) & 0xffffn);
  const top32 = Number((val >> 96n) & 0xffffffffn);
  if (top32 === 0x20010db8) return 'Documentação / Testes (RFC 3849 — 2001:db8::/32)';
  if ((top16 & 0xe000) === 0x2000) return 'Global Unicast (Roteável na Internet — 2000::/3)';
  if ((top16 & 0xfe00) === 0xfc00) return 'Unique Local Address — ULA / Privado (fc00::/7)';
  if ((top16 & 0xffc0) === 0xfe80) return 'Link-Local (fe80::/10)';
  if ((top16 & 0xff00) === 0xff00) return 'Multicast (ff00::/8)';
  if ((val >> 32n) === 0xffffn) return 'IPv4-Mapped IPv6 (::ffff:0:0/96)';
  return 'Reservado / Especial IETF';
}

export function calculateIpv6(input: string): Ipv6SubnetInfo {
  const trimmed = input.trim();
  const [addrPart, prefixPart] = trimmed.split('/');
  if (!addrPart) throw new Error('Informe um endereço IPv6 (ex: 2001:db8:abcd::1/48).');

  const val = parseIpv6ToBigInt(addrPart);
  const prefix = prefixPart !== undefined ? Number.parseInt(prefixPart, 10) : 64;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
    throw new Error(`Prefixo IPv6 inválido (0-128): ${prefixPart}`);
  }

  const fullMask = (1n << 128n) - 1n;
  const hostBits = BigInt(128 - prefix);
  const netMask = prefix === 0 ? 0n : (fullMask << hostBits) & fullMask;
  const invMask = fullMask ^ netMask;

  const network = val & netMask;
  const last = network | invMask;

  const expanded = bigIntToIpv6Expanded(val);
  const hex32 = expanded.replace(/:/g, '');
  const reverseDns = `${hex32.split('').reverse().join('.')}.ip6.arpa`;

  let slash64Count = '0 (< /64)';
  const sampleSubnets64: string[] = [];
  if (prefix <= 64) {
    const count = 1n << BigInt(64 - prefix);
    slash64Count = count > 1_000_000_000n ? `2^${64 - prefix} (${count.toLocaleString('pt-BR')})` : count.toLocaleString('pt-BR');
    const step = 1n << 64n;
    const maxSamples = count < 8n ? Number(count) : 8;
    for (let i = 0; i < maxSamples; i++) {
      sampleSubnets64.push(`${bigIntToIpv6Compressed(network + step * BigInt(i))}/64`);
    }
  }

  return {
    input: `${bigIntToIpv6Compressed(val)}/${prefix}`,
    expanded,
    compressed: bigIntToIpv6Compressed(val),
    prefix,
    networkExpanded: bigIntToIpv6Expanded(network),
    networkCompressed: `${bigIntToIpv6Compressed(network)}/${prefix}`,
    lastExpanded: bigIntToIpv6Expanded(last),
    lastCompressed: bigIntToIpv6Compressed(last),
    scope: classifyIpv6Scope(val),
    reverseDns,
    slash64Count,
    sampleSubnets64,
  };
}
