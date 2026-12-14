import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createRedeToolsServer } from '../dist/server/app.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');

// ============================================================================
// MOCKS UDP LOCAIS (SIP, STUN, NTP, SNMPv2c BER)
// ============================================================================

function createMockSipServer() {
  const sock = createSocket('udp4');
  sock.on('message', (msg, rinfo) => {
    const text = msg.toString('utf8');
    const via = text.match(/^Via:.*$/m)?.[0] ?? 'Via: SIP/2.0/UDP 127.0.0.1';
    const from = text.match(/^From:.*$/m)?.[0] ?? 'From: <sip:test@127.0.0.1>';
    const to = text.match(/^To:.*$/m)?.[0] ?? 'To: <sip:ping@127.0.0.1>';
    const callId = text.match(/^Call-ID:.*$/m)?.[0] ?? 'Call-ID: test';
    const cseq = text.match(/^CSeq:.*$/m)?.[0] ?? 'CSeq: 1 OPTIONS';
    const reply = [
      'SIP/2.0 200 OK',
      via,
      from,
      `${to};tag=mockpbx`,
      callId,
      cseq,
      'Server: Asterisk PBX 20.5.0',
      'Allow: INVITE, ACK, CANCEL, OPTIONS, BYE',
      'Content-Length: 0',
      '',
      '',
    ].join('\r\n');
    sock.send(Buffer.from(reply, 'utf8'), rinfo.port, rinfo.address);
  });
  return sock;
}

function createMockStunServer() {
  const sock = createSocket('udp4');
  sock.on('message', (msg, rinfo) => {
    if (msg.length < 20) return;
    const txId = msg.subarray(8, 20);
    const cookie = 0x2112a442;
    const resp = Buffer.alloc(32);
    resp.writeUInt16BE(0x0101, 0);
    resp.writeUInt16BE(12, 2);
    resp.writeUInt32BE(cookie, 4);
    txId.copy(resp, 8);
    resp.writeUInt16BE(0x0020, 20);
    resp.writeUInt16BE(8, 22);
    resp.writeUInt8(0, 24);
    resp.writeUInt8(1, 25);
    resp.writeUInt16BE(rinfo.port ^ (cookie >>> 16), 26);
    const ipInt = (200 << 24) | (160 << 16) | (2 << 8) | 3;
    resp.writeUInt32BE((ipInt ^ cookie) >>> 0, 28);
    sock.send(resp, rinfo.port, rinfo.address);
  });
  return sock;
}

function createMockNtpServer() {
  const sock = createSocket('udp4');
  sock.on('message', (_msg, rinfo) => {
    const resp = Buffer.alloc(48);
    resp[0] = 0x24;
    resp[1] = 1;
    resp.write('GPS\0', 12, 'ascii');
    const nowSec = Math.floor(Date.now() / 1000) + 2208988800;
    const frac = Math.floor(((Date.now() % 1000) / 1000) * 0x100000000);
    resp.writeUInt32BE(nowSec, 32);
    resp.writeUInt32BE(frac, 36);
    resp.writeUInt32BE(nowSec, 40);
    resp.writeUInt32BE(frac, 44);
    sock.send(resp, rinfo.port, rinfo.address);
  });
  return sock;
}

function createMockSnmpServer() {
  const encLen = (l) => {
    if (l < 0x80) return Buffer.from([l]);
    const b = [];
    let n = l;
    while (n > 0) { b.unshift(n & 0xff); n >>>= 8; }
    return Buffer.from([0x80 | b.length, ...b]);
  };
  const tlv = (tag, val) => Buffer.concat([Buffer.from([tag]), encLen(val.length), val]);
  const encInt = (num, tag = 0x02) => {
    if (num === 0) return tlv(tag, Buffer.from([0]));
    const bytes = [];
    let n = num >>> 0;
    while (n > 0) { bytes.unshift(n & 0xff); n >>>= 8; }
    if (bytes[0] & 0x80) bytes.unshift(0);
    return tlv(tag, Buffer.from(bytes));
  };
  const encOid = (oid) => {
    const arcs = oid.split('.').map(Number);
    const out = [arcs[0] * 40 + arcs[1]];
    for (let i = 2; i < arcs.length; i++) {
      let v = arcs[i];
      if (v < 128) out.push(v);
      else {
        const sub = [v & 0x7f];
        v >>>= 7;
        while (v > 0) { sub.unshift((v & 0x7f) | 0x80); v >>>= 7; }
        out.push(...sub);
      }
    }
    return tlv(0x06, Buffer.from(out));
  };
  const readTlv = (buf, off) => {
    const tag = buf[off++];
    const fl = buf[off++];
    let len = fl;
    if (fl & 0x80) {
      const nb = fl & 0x7f;
      len = 0;
      for (let i = 0; i < nb; i++) len = (len << 8) | buf[off++];
    }
    return { tag, val: buf.subarray(off, off + len), next: off + len };
  };
  const decOid = (buf) => {
    const arcs = [Math.floor(buf[0] / 40), buf[0] % 40];
    let acc = 0;
    for (let i = 1; i < buf.length; i++) {
      acc = (acc << 7) | (buf[i] & 0x7f);
      if ((buf[i] & 0x80) === 0) { arcs.push(acc); acc = 0; }
    }
    return arcs.join('.');
  };
  const cmpOid = (a, b) => {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const d = (pa[i] ?? -1) - (pb[i] ?? -1);
      if (d !== 0) return d;
    }
    return 0;
  };

  const MIB = [
    ['1.3.6.1.2.1.1.1.0', () => tlv(0x04, Buffer.from('RouterOS CCR2004'))],
    ['1.3.6.1.2.1.1.3.0', () => encInt(8640000, 0x43)],
    ['1.3.6.1.2.1.1.5.0', () => tlv(0x04, Buffer.from('MK-CORE-01'))],
    ['1.3.6.1.2.1.2.2.1.2.1', () => tlv(0x04, Buffer.from('sfp1-UPLINK'))],
    ['1.3.6.1.2.1.2.2.1.5.1', () => encInt(1000000000, 0x42)],
    ['1.3.6.1.2.1.2.2.1.6.1', () => tlv(0x04, Buffer.from([0xd4, 0xca, 0x6d, 0x11, 0x22, 0x01]))],
    ['1.3.6.1.2.1.2.2.1.7.1', () => encInt(1)],
    ['1.3.6.1.2.1.2.2.1.8.1', () => encInt(1)],
  ].sort((a, b) => cmpOid(a[0], b[0]));

  const sock = createSocket('udp4');
  sock.on('message', (msg, rinfo) => {
    const seq = readTlv(msg, 0);
    const ver = readTlv(seq.val, 0);
    const comm = readTlv(seq.val, ver.next);
    const pdu = readTlv(seq.val, comm.next);
    const reqId = readTlv(pdu.val, 0);
    const errSt = readTlv(pdu.val, reqId.next);
    const errIdx = readTlv(pdu.val, errSt.next);
    const vbs = readTlv(pdu.val, errIdx.next);
    const reqOids = [];
    let vo = 0;
    while (vo < vbs.val.length) {
      const vb = readTlv(vbs.val, vo);
      vo = vb.next;
      reqOids.push(decOid(readTlv(vb.val, 0).val));
    }
    const outVbs = reqOids.map((oid) => {
      if (pdu.tag === 0xa0) {
        const hit = MIB.find((m) => m[0] === oid);
        return tlv(0x30, Buffer.concat([encOid(oid), hit ? hit[1]() : Buffer.from([0x81, 0x00])]));
      }
      const nextHit = MIB.find((m) => cmpOid(m[0], oid) > 0);
      return tlv(0x30, Buffer.concat([encOid(nextHit ? nextHit[0] : oid), nextHit ? nextHit[1]() : Buffer.from([0x82, 0x00])]));
    });
    const respPdu = tlv(0xa2, Buffer.concat([tlv(0x02, reqId.val), encInt(0), encInt(0), tlv(0x30, Buffer.concat(outVbs))]));
    sock.send(tlv(0x30, Buffer.concat([tlv(0x02, ver.val), tlv(0x04, comm.val), respPdu])), rinfo.port, rinfo.address);
  });
  return sock;
}

// ============================================================================
// SUITE PRINCIPAL
// ============================================================================

describe('RedeTools v1.0.0 — Suite Integrada', () => {
  let server;
  let baseUrl;
  let serverPort;
  let sipSock;
  let stun1;
  let stun2;
  let ntpSock;
  let snmpSock;

  before(async () => {
    server = createRedeToolsServer();
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    serverPort = server.address().port;
    baseUrl = `http://127.0.0.1:${serverPort}`;

    sipSock = createMockSipServer();
    stun1 = createMockStunServer();
    stun2 = createMockStunServer();
    ntpSock = createMockNtpServer();
    snmpSock = createMockSnmpServer();

    await Promise.all([
      new Promise((r) => sipSock.bind(0, '127.0.0.1', r)),
      new Promise((r) => stun1.bind(0, '127.0.0.1', r)),
      new Promise((r) => stun2.bind(0, '127.0.0.1', r)),
      new Promise((r) => ntpSock.bind(0, '127.0.0.1', r)),
      new Promise((r) => snmpSock.bind(0, '127.0.0.1', r)),
    ]);
  });

  after(async () => {
    await new Promise((r) => server.close(r));
    sipSock.close();
    stun1.close();
    stun2.close();
    ntpSock.close();
    snmpSock.close();
  });

  it('serve estaticos, favicon SVG e valida integridade de todos os ES Modules compilados', async () => {
    for (const p of ['/', '/styles.css', '/favicon.svg', '/favicon.ico', '/js/client/main.js']) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 200, `Falha em ${p}`);
    }

    const walk = (dir) => {
      const out = [];
      for (const e of readdirSync(dir)) {
        const f = join(dir, e);
        if (statSync(f).isDirectory()) out.push(...walk(f));
        else if (f.endsWith('.js')) out.push(f);
      }
      return out;
    };

    const files = walk(resolve(ROOT, 'dist', 'public', 'js'));
    assert.ok(files.length >= 12);
    const exportsMap = new Map();
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      exportsMap.set(
        resolve(f),
        new Set([...src.matchAll(/export\s+(?:async\s+)?(?:function|const|let|class)\s+(\w+)/g)].map((m) => m[1])),
      );
    }
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      for (const m of src.matchAll(/import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]/g)) {
        const names = m[1].split(',').map((x) => x.trim().split(/\s+as\s+/)[0]).filter(Boolean);
        const target = resolve(dirname(f), m[2].split('?')[0]);
        const ex = exportsMap.get(target);
        assert.ok(ex, `Arquivo importado ausente: ${target}`);
        for (const n of names) {
          assert.ok(ex.has(n), `Export ausente "${n}" em ${target}`);
        }
      }
    }
  });

  it('calcula IPv4 CIDR, VLSM, IPv6 e MAC OUI corretamente', async () => {
    const sub = await (await fetch(`${baseUrl}/api/network/subnet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidr: '192.168.10.50/24' }),
    })).json();
    assert.equal(sub.networkAddress, '192.168.10.0');
    assert.equal(sub.wildcardMask, '0.0.0.255');
    assert.equal(sub.usableHosts, 254);

    const vlsm = await (await fetch(`${baseUrl}/api/network/vlsm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseCidr: '192.168.10.0/24', demands: [{ name: 'Dados', hosts: 100 }, { name: 'VoIP', hosts: 50 }] }),
    })).json();
    assert.equal(vlsm.allocations[0].network, '192.168.10.0/25');
    assert.equal(vlsm.allocations[1].network, '192.168.10.128/26');

    const v6 = await (await fetch(`${baseUrl}/api/network/ipv6`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ipv6: '2001:db8:abcd::1/48' }),
    })).json();
    assert.equal(v6.expanded, '2001:0db8:abcd:0000:0000:0000:0000:0001');
    assert.equal(v6.sampleSubnets64.length, 8);

    const mac = await (await fetch(`${baseUrl}/api/network/mac`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac: '000b.82aa.bbcc', online: false }),
    })).json();
    assert.equal(mac.oui, '00:0B:82');
    assert.match(mac.vendor, /Grandstream/i);
  });

  it('executa Port Scan TCP, TCP Ping SSE e MTR SSE contra localhost', async () => {
    const scan = await (await fetch(`${baseUrl}/api/network/portscan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: '127.0.0.1', ports: `${serverPort}`, timeoutMs: 500 }),
    })).json();
    assert.equal(scan.openCount, 1);

    const pingSse = await (await fetch(`${baseUrl}/api/network/ping/stream?host=127.0.0.1&mode=tcp&port=${serverPort}&count=2&intervalMs=150`)).text();
    assert.match(pingSse, /event: sample/);
    assert.match(pingSse, /event: done/);

    const mtrSse = await (await fetch(`${baseUrl}/api/network/mtr/stream?host=127.0.0.1&cycles=2&maxHops=2`)).text();
    assert.match(mtrSse, /event: done/);
  });

  it('executa SIP OPTIONS UDP, SIP/SDP Parser e STUN RFC 5389 UDP', async () => {
    const sip = await (await fetch(`${baseUrl}/api/voip/sip-options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: '127.0.0.1', port: sipSock.address().port, transport: 'udp' }),
    })).json();
    assert.equal(sip.reachable, true);
    assert.equal(sip.statusCode, 200);
    assert.match(sip.serverHeader, /Asterisk/);

    const parsed = await (await fetch(`${baseUrl}/api/voip/parse-sip`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw: 'INVITE sip:100@10.0.0.1 SIP/2.0\r\nContact: <sip:200@192.168.1.5>\r\n\r\nv=0\r\nc=IN IP4 192.168.1.5\r\nm=audio 12000 RTP/AVP 8\r\na=sendrecv' }),
    })).json();
    assert.equal(parsed.sdp.isPrivateConnectionIp, true);

    const stun = await (await fetch(`${baseUrl}/api/voip/stun`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        primaryServer: '127.0.0.1',
        primaryPort: stun1.address().port,
        secondaryServer: '127.0.0.1',
        secondaryPort: stun2.address().port,
      }),
    })).json();
    assert.equal(stun.publicIp, '200.160.2.3');
    assert.equal(stun.natType, 'cone-nat');
  });

  it('executa SNMPv2c ASN.1 BER (Summary + Walk) e NTP RFC 5905 UDP', async () => {
    const sum = await (await fetch(`${baseUrl}/api/network/snmp/summary`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: '127.0.0.1', port: snmpSock.address().port, community: 'public', version: '2c' }),
    })).json();
    assert.equal(sum.reachable, true);
    assert.equal(sum.sysName, 'MK-CORE-01');
    assert.equal(sum.interfaces[0].name, 'sfp1-UPLINK');
    assert.equal(sum.interfaces[0].mac, 'D4:CA:6D:11:22:01');

    const walk = await (await fetch(`${baseUrl}/api/network/snmp/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: '127.0.0.1', port: snmpSock.address().port, mode: 'walk', oid: '1.3.6.1.2.1.1' }),
    })).json();
    assert.equal(walk.items.length, 3);

    const ntp = await (await fetch(`${baseUrl}/api/servers/ntp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server: '127.0.0.1', port: ntpSock.address().port }),
    })).json();
    assert.equal(ntp.reachable, true);
    assert.equal(ntp.stratum, 1);
  });

  it('gera chaves WireGuard X25519 criptograficamente validas, inspeciona HTTP, Monitor e Inventario', async () => {
    const keys = await (await fetch(`${baseUrl}/api/firewall/wireguard-keys`, { method: 'POST' })).json();
    const pkcs8Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
    const privKeyObj = createPrivateKey({
      key: Buffer.concat([pkcs8Prefix, Buffer.from(keys.serverPrivateKey, 'base64')]),
      format: 'der',
      type: 'pkcs8',
    });
    const derivedPub = createPublicKey(privKeyObj).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
    assert.equal(derivedPub, keys.serverPublicKey);

    const httpRes = await (await fetch(`${baseUrl}/api/servers/http-inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: `${baseUrl}/api/health`, method: 'GET' }),
    })).json();
    assert.equal(httpRes.statusCode, 200);

    const added = await (await fetch(`${baseUrl}/api/inventory`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Teste Unitario', host: '127.0.0.1', category: 'servidor' }),
    })).json();
    assert.ok(added.item.id);
    const del = await (await fetch(`${baseUrl}/api/inventory?id=${encodeURIComponent(added.item.id)}`, { method: 'DELETE' })).json();
    assert.equal(del.ok, true);
  });

  it('protege rotas com --token quando habilitado', async () => {
    const protectedSrv = createRedeToolsServer({ token: 'segredo-noc-123' });
    await new Promise((r) => protectedSrv.listen(0, '127.0.0.1', r));
    const pBase = `http://127.0.0.1:${protectedSrv.address().port}`;
    try {
      const rDenied = await fetch(`${pBase}/api/health`);
      assert.equal(rDenied.status, 401);

      const rPageDenied = await fetch(`${pBase}/`);
      assert.equal(rPageDenied.status, 401);

      const rAllowed = await fetch(`${pBase}/api/health`, {
        headers: { 'X-RedeTools-Token': 'segredo-noc-123' },
      });
      assert.equal(rAllowed.status, 200);

      const rBearer = await fetch(`${pBase}/api/health`, {
        headers: { Authorization: 'Bearer segredo-noc-123' },
      });
      assert.equal(rBearer.status, 200);
    } finally {
      await new Promise((r) => protectedSrv.close(r));
    }
  });
});
