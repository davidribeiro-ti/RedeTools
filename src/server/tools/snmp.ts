import { createSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import type {
  SnmpDeviceSummaryResponse,
  SnmpInterfaceRow,
  SnmpVarBind,
  SnmpWalkResponse,
} from '../../shared/types.js';
import { clampInt, validateHost, validatePort } from '../http-utils.js';

// ============================================================================
// ASN.1 BER ENCODER / DECODER PURO PARA SNMP v1 / v2c (RFC 1157 / RFC 3416)
// ============================================================================

const TAG_INTEGER = 0x02;
const TAG_OCTET_STRING = 0x04;
const TAG_NULL = 0x05;
const TAG_OID = 0x06;
const TAG_SEQUENCE = 0x30;
const TAG_IPADDRESS = 0x40;
const TAG_COUNTER32 = 0x41;
const TAG_GAUGE32 = 0x42;
const TAG_TIMETICKS = 0x43;
const TAG_OPAQUE = 0x44;
const TAG_COUNTER64 = 0x46;

const PDU_GET_REQUEST = 0xa0;
const PDU_GET_NEXT_REQUEST = 0xa1;
const PDU_GET_RESPONSE = 0xa2;

let nextRequestId = Math.floor(Math.random() * 0x7fff) + 1;

function encodeLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function wrapTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLength(value.length), value]);
}

function encodeInteger(num: number): Buffer {
  let n = Math.trunc(num);
  if (n === 0) return wrapTlv(TAG_INTEGER, Buffer.from([0]));
  const bytes: number[] = [];
  while (n !== 0 && n !== -1) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  if (num > 0 && (bytes[0]! & 0x80) !== 0) {
    bytes.unshift(0x00);
  } else if (num < 0 && (bytes[0]! & 0x80) === 0) {
    bytes.unshift(0xff);
  }
  return wrapTlv(TAG_INTEGER, Buffer.from(bytes));
}

function encodeOctetString(str: string): Buffer {
  return wrapTlv(TAG_OCTET_STRING, Buffer.from(str, 'utf8'));
}

function encodeNull(): Buffer {
  return Buffer.from([TAG_NULL, 0x00]);
}

function encodeOid(oidStr: string): Buffer {
  const clean = oidStr.trim().replace(/^\./, '');
  const arcs = clean.split('.').map((p) => {
    if (!/^\d+$/.test(p)) throw new Error(`OID inválido: ${oidStr}`);
    return Number.parseInt(p, 10);
  });
  if (arcs.length < 2) throw new Error(`OID muito curto: ${oidStr}`);

  const out: number[] = [arcs[0]! * 40 + arcs[1]!];
  for (let i = 2; i < arcs.length; i++) {
    let val = arcs[i]!;
    if (val < 128) {
      out.push(val);
    } else {
      const sub: number[] = [val & 0x7f];
      val >>>= 7;
      while (val > 0) {
        sub.unshift((val & 0x7f) | 0x80);
        val >>>= 7;
      }
      out.push(...sub);
    }
  }
  return wrapTlv(TAG_OID, Buffer.from(out));
}

function encodeSequence(items: Buffer[]): Buffer {
  return wrapTlv(TAG_SEQUENCE, Buffer.concat(items));
}

function buildSnmpPacket(params: {
  version: '1' | '2c';
  community: string;
  pduType: number;
  requestId: number;
  oids: string[];
}): Buffer {
  const versionNum = params.version === '1' ? 0 : 1;
  const varBinds = params.oids.map((oid) => encodeSequence([encodeOid(oid), encodeNull()]));
  const varBindList = encodeSequence(varBinds);
  const pduBody = Buffer.concat([
    encodeInteger(params.requestId),
    encodeInteger(0), // error-status
    encodeInteger(0), // error-index
    varBindList,
  ]);
  const pdu = wrapTlv(params.pduType, pduBody);
  return encodeSequence([encodeInteger(versionNum), encodeOctetString(params.community), pdu]);
}

interface BerTlv {
  tag: number;
  value: Buffer;
  nextOffset: number;
}

function readTlv(buf: Buffer, offset: number): BerTlv {
  if (offset >= buf.length) throw new Error('Pacote BER SNMP truncado.');
  const tag = buf[offset++]!;
  const firstLen = buf[offset++]!;
  let len = 0;
  if ((firstLen & 0x80) === 0) {
    len = firstLen;
  } else {
    const numBytes = firstLen & 0x7f;
    if (numBytes === 0 || numBytes > 4 || offset + numBytes > buf.length) {
      throw new Error('Comprimento BER SNMP inválido.');
    }
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | buf[offset++]!;
    }
  }
  if (offset + len > buf.length) throw new Error('Payload BER SNMP truncado.');
  const value = buf.subarray(offset, offset + len);
  return { tag, value, nextOffset: offset + len };
}

function decodeSignedInt(buf: Buffer): number {
  if (buf.length === 0) return 0;
  let val = (buf[0]! & 0x80) !== 0 ? -1 : 0;
  for (let i = 0; i < buf.length; i++) {
    val = (val << 8) | buf[i]!;
  }
  return val;
}

function decodeUnsignedBigInt(buf: Buffer): bigint {
  let val = 0n;
  for (let i = 0; i < buf.length; i++) {
    val = (val << 8n) | BigInt(buf[i]!);
  }
  return val;
}

function decodeOid(buf: Buffer): string {
  if (buf.length === 0) return '';
  const first = buf[0]!;
  const arcs: number[] = [Math.floor(first / 40), first % 40];
  let acc = 0;
  for (let i = 1; i < buf.length; i++) {
    const b = buf[i]!;
    acc = (acc << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(acc);
      acc = 0;
    }
  }
  return arcs.join('.');
}

function formatTimeTicks(ticks: number): string {
  const totalSec = Math.floor(ticks / 100);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return `${days}d ${hours}h ${mins}m ${secs}s`;
}

function formatOctetString(buf: Buffer, oid: string): string {
  // Se for MAC address (ifPhysAddress 1.3.6.1.2.1.2.2.1.6.*) e tiver 6 bytes
  if (buf.length === 6 && oid.startsWith('1.3.6.1.2.1.2.2.1.6.')) {
    return Array.from(buf)
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(':');
  }

  let printable = true;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i]!;
    if (b !== 9 && b !== 10 && b !== 13 && (b < 32 || b > 126)) {
      printable = false;
      break;
    }
  }

  if (printable) return buf.toString('utf8').trim();
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}

function decodeVarBindValue(tlv: BerTlv, oid: string): { type: string; value: string; rawNumber?: number } {
  switch (tlv.tag) {
    case TAG_INTEGER: {
      const n = decodeSignedInt(tlv.value);
      return { type: 'INTEGER', value: String(n), rawNumber: n };
    }
    case TAG_OCTET_STRING:
      return { type: 'OCTET STRING', value: formatOctetString(tlv.value, oid) };
    case TAG_NULL:
      return { type: 'NULL', value: '' };
    case TAG_OID:
      return { type: 'OID', value: decodeOid(tlv.value) };
    case TAG_IPADDRESS:
      return {
        type: 'IPADDRESS',
        value: tlv.value.length === 4 ? Array.from(tlv.value).join('.') : formatOctetString(tlv.value, oid),
      };
    case TAG_COUNTER32: {
      const n = Number(decodeUnsignedBigInt(tlv.value));
      return { type: 'COUNTER32', value: String(n), rawNumber: n };
    }
    case TAG_GAUGE32: {
      const n = Number(decodeUnsignedBigInt(tlv.value));
      return { type: 'GAUGE32', value: String(n), rawNumber: n };
    }
    case TAG_TIMETICKS: {
      const ticks = Number(decodeUnsignedBigInt(tlv.value));
      return { type: 'TIMETICKS', value: `${formatTimeTicks(ticks)} (${ticks})`, rawNumber: ticks };
    }
    case TAG_COUNTER64: {
      const big = decodeUnsignedBigInt(tlv.value);
      return { type: 'COUNTER64', value: big.toString(), rawNumber: Number(big) };
    }
    case TAG_OPAQUE:
      return { type: 'OPAQUE', value: formatOctetString(tlv.value, oid) };
    case 0x80:
      return { type: 'NO_SUCH_OBJECT', value: 'noSuchObject' };
    case 0x81:
      return { type: 'NO_SUCH_INSTANCE', value: 'noSuchInstance' };
    case 0x82:
      return { type: 'END_OF_MIB_VIEW', value: 'endOfMibView' };
    default:
      return { type: `TAG_0x${tlv.tag.toString(16)}`, value: formatOctetString(tlv.value, oid) };
  }
}

function parseSnmpResponse(buf: Buffer): {
  requestId: number;
  errorStatus: number;
  varBinds: SnmpVarBind[];
} {
  const outer = readTlv(buf, 0);
  if (outer.tag !== TAG_SEQUENCE) throw new Error('Resposta SNMP inválida (esperado SEQUENCE).');

  let off = 0;
  const verTlv = readTlv(outer.value, off);
  off = verTlv.nextOffset;
  const commTlv = readTlv(outer.value, off);
  off = commTlv.nextOffset;
  const pduTlv = readTlv(outer.value, off);
  if (pduTlv.tag !== PDU_GET_RESPONSE) {
    throw new Error(`PDU SNMP inesperado: 0x${pduTlv.tag.toString(16)}`);
  }

  let pOff = 0;
  const reqIdTlv = readTlv(pduTlv.value, pOff);
  pOff = reqIdTlv.nextOffset;
  const errStatusTlv = readTlv(pduTlv.value, pOff);
  pOff = errStatusTlv.nextOffset;
  const errIndexTlv = readTlv(pduTlv.value, pOff);
  pOff = errIndexTlv.nextOffset;
  const vbListTlv = readTlv(pduTlv.value, pOff);

  const varBinds: SnmpVarBind[] = [];
  let vOff = 0;
  while (vOff < vbListTlv.value.length) {
    const vbSeq = readTlv(vbListTlv.value, vOff);
    vOff = vbSeq.nextOffset;
    const oidTlv = readTlv(vbSeq.value, 0);
    const valTlv = readTlv(vbSeq.value, oidTlv.nextOffset);
    const oid = decodeOid(oidTlv.value);
    const decoded = decodeVarBindValue(valTlv, oid);
    varBinds.push({ oid, ...decoded });
  }

  return {
    requestId: decodeSignedInt(reqIdTlv.value),
    errorStatus: decodeSignedInt(errStatusTlv.value),
    varBinds,
  };
}

// ============================================================================
// TRANSPORTE UDP SNMP (GET / GETNEXT / WALK)
// ============================================================================

async function snmpUdpRoundTrip(
  resolvedIp: string,
  port: number,
  version: '1' | '2c',
  community: string,
  pduType: number,
  oids: string[],
  timeoutMs: number,
): Promise<{ varBinds: SnmpVarBind[]; errorStatus: number; rttMs: number }> {
  const reqId = (nextRequestId = (nextRequestId % 0x7fff00) + 1);
  const packet = buildSnmpPacket({ version, community, pduType, requestId: reqId, oids });
  const start = performance.now();

  return new Promise((resolvePromise, reject) => {
    const socket = createSocket('udp4');
    let settled = false;

    const finish = (err: Error | null, data?: { varBinds: SnmpVarBind[]; errorStatus: number; rttMs: number }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else resolvePromise(data!);
    };

    const timer = setTimeout(() => {
      finish(new Error(`Timeout SNMP UDP:${port} (${timeoutMs} ms). Verifique community, firewall UDP 161 ou versão SNMP.`));
    }, timeoutMs);

    socket.once('error', (err) => finish(err));

    socket.on('message', (msg) => {
      try {
        const parsed = parseSnmpResponse(msg);
        if (parsed.requestId !== reqId) return;
        finish(null, {
          varBinds: parsed.varBinds,
          errorStatus: parsed.errorStatus,
          rttMs: Number((performance.now() - start).toFixed(2)),
        });
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });

    socket.send(packet, port, resolvedIp, (err) => {
      if (err) finish(err);
    });
  });
}

async function resolveTargetIp(rawHost: string): Promise<string> {
  const host = validateHost(rawHost);
  if (isIP(host) !== 0) return host;
  const looked = await lookup(host, { family: 4 });
  return looked.address;
}

export async function runSnmpQuery(params: {
  host: string;
  port?: number;
  community?: string;
  version?: '1' | '2c';
  mode: 'get' | 'walk';
  oid: string;
  timeoutMs?: number;
  maxItems?: number;
}): Promise<SnmpWalkResponse> {
  const host = validateHost(params.host);
  const port = validatePort(params.port, 161);
  const version: '1' | '2c' = params.version === '1' ? '1' : '2c';
  const community = (params.community || 'public').slice(0, 64);
  const timeoutMs = clampInt(params.timeoutMs, 2500, 400, 8000);
  const maxItems = clampInt(params.maxItems, 64, 1, 200);
  const rootOid = params.oid.trim().replace(/^\./, '');

  const start = performance.now();
  const resolvedIp = await resolveTargetIp(host);

  try {
    if (params.mode === 'get') {
      const oids = rootOid
        .split(/[,\s]+/)
        .map((o) => o.trim().replace(/^\./, ''))
        .filter(Boolean)
        .slice(0, 20);
      const res = await snmpUdpRoundTrip(resolvedIp, port, version, community, PDU_GET_REQUEST, oids, timeoutMs);
      return {
        host,
        port,
        version,
        mode: 'get',
        rootOid,
        durationMs: Number((performance.now() - start).toFixed(2)),
        items: res.varBinds,
      };
    }

    // SNMP Walk via GetNext
    const items: SnmpVarBind[] = [];
    let currentOid = rootOid;
    const prefixWithDot = `${rootOid}.`;

    for (let i = 0; i < maxItems; i++) {
      const res = await snmpUdpRoundTrip(resolvedIp, port, version, community, PDU_GET_NEXT_REQUEST, [currentOid], timeoutMs);
      if (res.errorStatus !== 0 || res.varBinds.length === 0) break;
      const vb = res.varBinds[0]!;
      if (vb.type === 'END_OF_MIB_VIEW' || vb.oid === currentOid) break;
      if (vb.oid !== rootOid && !vb.oid.startsWith(prefixWithDot)) break;
      items.push(vb);
      currentOid = vb.oid;
    }

    return {
      host,
      port,
      version,
      mode: 'walk',
      rootOid,
      durationMs: Number((performance.now() - start).toFixed(2)),
      items,
    };
  } catch (err) {
    return {
      host,
      port,
      version,
      mode: params.mode,
      rootOid,
      durationMs: Number((performance.now() - start).toFixed(2)),
      items: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ============================================================================
// RESUMO RAPIDO DE EQUIPAMENTO (SWITCH / MIKROTIK / OLT / SERVIDOR)
// ============================================================================

const IF_STATUS_MAP: Record<number, string> = {
  1: 'UP',
  2: 'DOWN',
  3: 'TESTING',
  4: 'UNKNOWN',
  5: 'DORMANT',
  6: 'NOT_PRESENT',
  7: 'LOWER_DOWN',
};

function formatSpeed(bps: number | null): string {
  if (bps === null || bps <= 0) return '—';
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(bps % 1_000_000_000 === 0 ? 0 : 1)} Gbps`;
  if (bps >= 1_000_000) return `${Math.round(bps / 1_000_000)} Mbps`;
  if (bps >= 1_000) return `${Math.round(bps / 1_000)} Kbps`;
  return `${bps} bps`;
}

export async function querySnmpDeviceSummary(params: {
  host: string;
  port?: number;
  community?: string;
  version?: '1' | '2c';
  timeoutMs?: number;
  maxInterfaces?: number;
}): Promise<SnmpDeviceSummaryResponse> {
  const host = validateHost(params.host);
  const port = validatePort(params.port, 161);
  const version: '1' | '2c' = params.version === '1' ? '1' : '2c';
  const community = (params.community || 'public').slice(0, 64);
  const timeoutMs = clampInt(params.timeoutMs, 2500, 400, 8000);
  const maxIfs = clampInt(params.maxInterfaces, 48, 1, 128);

  const resolvedIp = await resolveTargetIp(host);
  const sysOids = [
    '1.3.6.1.2.1.1.1.0', // sysDescr
    '1.3.6.1.2.1.1.2.0', // sysObjectID
    '1.3.6.1.2.1.1.3.0', // sysUpTime
    '1.3.6.1.2.1.1.4.0', // sysContact
    '1.3.6.1.2.1.1.5.0', // sysName
    '1.3.6.1.2.1.1.6.0', // sysLocation
  ];

  try {
    const sysRes = await snmpUdpRoundTrip(resolvedIp, port, version, community, PDU_GET_REQUEST, sysOids, timeoutMs);
    const byOid = new Map(sysRes.varBinds.map((v) => [v.oid, v]));

    const valOf = (oid: string): string | null => {
      const vb = byOid.get(oid);
      if (!vb || vb.type === 'NO_SUCH_OBJECT' || vb.type === 'NO_SUCH_INSTANCE') return null;
      return vb.value || null;
    };

    // Walk nas colunas principais da ifTable em paralelo
    const walkCol = async (baseOid: string): Promise<Map<number, SnmpVarBind>> => {
      const map = new Map<number, SnmpVarBind>();
      const res = await runSnmpQuery({
        host: resolvedIp,
        port,
        community,
        version,
        mode: 'walk',
        oid: baseOid,
        timeoutMs,
        maxItems: maxIfs,
      });
      for (const item of res.items) {
        const idxStr = item.oid.slice(baseOid.length + 1);
        const idx = Number.parseInt(idxStr, 10);
        if (Number.isFinite(idx)) map.set(idx, item);
      }
      return map;
    };

    const [descrMap, adminMap, operMap, speedMap, macMap, inOctMap, outOctMap] = await Promise.all([
      walkCol('1.3.6.1.2.1.2.2.1.2'), // ifDescr
      walkCol('1.3.6.1.2.1.2.2.1.7'), // ifAdminStatus
      walkCol('1.3.6.1.2.1.2.2.1.8'), // ifOperStatus
      walkCol('1.3.6.1.2.1.2.2.1.5'), // ifSpeed
      walkCol('1.3.6.1.2.1.2.2.1.6'), // ifPhysAddress
      walkCol('1.3.6.1.2.1.2.2.1.10'), // ifInOctets
      walkCol('1.3.6.1.2.1.2.2.1.16'), // ifOutOctets
    ]);

    const indices = Array.from(descrMap.keys()).sort((a, b) => a - b);
    const interfaces: SnmpInterfaceRow[] = indices.map((idx) => {
      const adminNum = adminMap.get(idx)?.rawNumber ?? 0;
      const operNum = operMap.get(idx)?.rawNumber ?? 0;
      const speedBps = speedMap.get(idx)?.rawNumber ?? null;
      const macVal = macMap.get(idx)?.value || null;
      return {
        index: idx,
        name: descrMap.get(idx)?.value || `if#${idx}`,
        adminStatus: IF_STATUS_MAP[adminNum] ?? String(adminNum || '—'),
        operStatus: IF_STATUS_MAP[operNum] ?? String(operNum || '—'),
        speedBps,
        speedLabel: formatSpeed(speedBps),
        mac: macVal && macVal.length >= 11 ? macVal : null,
        inOctets: inOctMap.get(idx)?.value ?? null,
        outOctets: outOctMap.get(idx)?.value ?? null,
      };
    });

    return {
      host,
      port,
      version,
      reachable: true,
      rttMs: sysRes.rttMs,
      sysDescr: valOf('1.3.6.1.2.1.1.1.0'),
      sysObjectId: valOf('1.3.6.1.2.1.1.2.0'),
      sysUpTime: valOf('1.3.6.1.2.1.1.3.0'),
      sysContact: valOf('1.3.6.1.2.1.1.4.0'),
      sysName: valOf('1.3.6.1.2.1.1.5.0'),
      sysLocation: valOf('1.3.6.1.2.1.1.6.0'),
      interfaces,
    };
  } catch (err) {
    return {
      host,
      port,
      version,
      reachable: false,
      rttMs: 0,
      sysName: null,
      sysDescr: null,
      sysUpTime: null,
      sysLocation: null,
      sysContact: null,
      sysObjectId: null,
      interfaces: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
