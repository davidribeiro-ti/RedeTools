// Tipos compartilhados entre o servidor Node.js e o frontend web (TypeScript puro)

export interface ApiError {
  error: string;
  details?: string;
}

// ============================================================================
// REDES EM GERAL
// ============================================================================

export interface PingSample {
  seq: number;
  host: string;
  ip?: string;
  bytes?: number;
  ttl?: number;
  timeMs: number | null;
  status: 'ok' | 'timeout' | 'error';
  raw: string;
}

export interface PingSummary {
  host: string;
  mode: 'icmp' | 'tcp';
  port?: number;
  transmitted: number;
  received: number;
  lost: number;
  lossPercent: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  jitterMs: number | null;
}

export interface TracerouteHop {
  hop: number;
  host: string;
  ip: string | null;
  rttsMs: (number | null)[];
  avgMs: number | null;
  timeout: boolean;
  raw: string;
}

export type DnsRecordType =
  | 'A'
  | 'AAAA'
  | 'CNAME'
  | 'MX'
  | 'TXT'
  | 'NS'
  | 'SOA'
  | 'SRV'
  | 'PTR'
  | 'CAA'
  | 'NAPTR'
  | 'ANY';

export interface DnsQueryResult {
  host: string;
  type: DnsRecordType;
  server: string;
  durationMs: number;
  records: unknown[];
  error?: string;
}

export interface PortScanResultItem {
  port: number;
  service: string;
  open: boolean;
  rttMs: number;
  banner?: string;
  error?: string;
}

export interface PortScanResponse {
  host: string;
  resolvedIp?: string;
  scannedCount: number;
  openCount: number;
  durationMs: number;
  results: PortScanResultItem[];
}

export interface SubnetInfo {
  input: string;
  ip: string;
  cidr: number;
  netmask: string;
  wildcardMask: string;
  networkAddress: string;
  broadcastAddress: string;
  firstHost: string;
  lastHost: string;
  totalAddresses: number;
  usableHosts: number;
  ipClass: string;
  scope: string;
  binaryIp: string;
  binaryMask: string;
  binaryNetwork: string;
  hexIp: string;
}

export interface VlsmAllocation {
  name: string;
  requestedHosts: number;
  allocatedHosts: number;
  cidr: number;
  netmask: string;
  network: string;
  firstHost: string;
  lastHost: string;
  broadcast: string;
  waste: number;
}

export interface VlsmResponse {
  baseNetwork: string;
  totalCapacity: number;
  usedAddresses: number;
  allocations: VlsmAllocation[];
  error?: string;
}

export interface WhoisResponse {
  query: string;
  server: string;
  referrals: string[];
  durationMs: number;
  raw: string;
  parsed: Record<string, string[]>;
}

export interface MacLookupResponse {
  input: string;
  valid: boolean;
  oui: string;
  vendor: string;
  vendorSource?: 'offline' | 'cache' | 'macvendors' | 'laa' | 'unknown';
  isMulticast: boolean;
  isLocallyAdministered: boolean;
  formats: {
    colonUpper: string;
    colonLower: string;
    hyphenUpper: string;
    ciscoDot: string;
    plain: string;
  };
}

export interface WolResponse {
  mac: string;
  broadcastAddress: string;
  port: number;
  bytesSent: number;
  sentAt: string;
}

export interface LanHostItem {
  ip: string;
  alive: boolean;
  rttMs: number | null;
  method: string;
  mac: string | null;
  vendor: string | null;
  hostname: string | null;
}

export interface LanScanResponse {
  cidr: string;
  scannedCount: number;
  aliveCount: number;
  durationMs: number;
  hosts: LanHostItem[];
}

export interface MtuProbeStep {
  payloadBytes: number;
  mtuBytes: number;
  success: boolean;
  detail: string;
}

export interface MtuDiscoveryResponse {
  host: string;
  discoveredMtu: number | null;
  maxPayloadBytes: number | null;
  recommendation: string;
  durationMs: number;
  steps: MtuProbeStep[];
  error?: string;
}

export interface Ipv6SubnetInfo {
  input: string;
  expanded: string;
  compressed: string;
  prefix: number;
  networkExpanded: string;
  networkCompressed: string;
  lastExpanded: string;
  lastCompressed: string;
  scope: string;
  reverseDns: string;
  slash64Count: string;
  sampleSubnets64: string[];
}

export interface MtrHopStats {
  hop: number;
  ip: string | null;
  hostname: string | null;
  sent: number;
  received: number;
  lossPercent: number;
  lastMs: number | null;
  bestMs: number | null;
  avgMs: number | null;
  worstMs: number | null;
  jitterMs: number | null;
  rateLimitedSuspect?: boolean;
}

export interface MtrUpdateEvent {
  host: string;
  phase: 'discovering' | 'probing' | 'done';
  cycle: number;
  totalCycles: number;
  hops: MtrHopStats[];
  diagnosis: string;
}

export interface SnmpVarBind {
  oid: string;
  type: string;
  value: string;
  rawNumber?: number;
}

export interface SnmpInterfaceRow {
  index: number;
  name: string;
  adminStatus: string;
  operStatus: string;
  speedBps: number | null;
  speedLabel: string;
  mac: string | null;
  inOctets: string | null;
  outOctets: string | null;
}

export interface SnmpDeviceSummaryResponse {
  host: string;
  port: number;
  version: '1' | '2c';
  reachable: boolean;
  rttMs: number;
  sysName: string | null;
  sysDescr: string | null;
  sysUpTime: string | null;
  sysLocation: string | null;
  sysContact: string | null;
  sysObjectId: string | null;
  interfaces: SnmpInterfaceRow[];
  error?: string;
}

export interface SnmpWalkResponse {
  host: string;
  port: number;
  version: '1' | '2c';
  mode: 'get' | 'walk';
  rootOid: string;
  durationMs: number;
  items: SnmpVarBind[];
  error?: string;
}

export interface BgpAsnResponse {
  query: string;
  resolvedIp?: string;
  matchedPrefix?: string;
  asn: number;
  asnLabel: string;
  holder: string;
  country?: string;
  rir?: string;
  announced: boolean;
  ipv4Prefixes: string[];
  ipv6Prefixes: string[];
  neighbours: {
    total: number;
    left: number;
    right: number;
    uncertain: number;
    samples: Array<{ asn: number; type: string; power: number }>;
  };
  rdap?: {
    name?: string;
    handle?: string;
    country?: string;
    abuseEmail?: string;
    status?: string[];
  };
  durationMs: number;
}

// ============================================================================
// VOIP & TELEFONIA IP
// ============================================================================

export interface SipOptionsRequest {
  host: string;
  port: number;
  transport: 'udp' | 'tcp';
  fromUser?: string;
  toUser?: string;
  domain?: string;
  timeoutMs?: number;
}

export interface SipOptionsResponse {
  host: string;
  resolvedIp: string;
  port: number;
  transport: 'udp' | 'tcp';
  reachable: boolean;
  rttMs: number;
  statusCode: number | null;
  reasonPhrase: string;
  serverHeader?: string;
  userAgentHeader?: string;
  allowHeader?: string;
  supportedHeader?: string;
  contactHeader?: string;
  headers: Record<string, string[]>;
  rawRequest: string;
  rawResponse: string;
  error?: string;
}

export interface VoipDnsResponse {
  domain: string;
  durationMs: number;
  naptr: Array<{
    order: number;
    preference: number;
    flags: string;
    service: string;
    regexp: string;
    replacement: string;
  }>;
  srv: {
    udp: Array<{ name: string; priority: number; weight: number; port: number; ips: string[] }>;
    tcp: Array<{ name: string; priority: number; weight: number; port: number; ips: string[] }>;
    tls: Array<{ name: string; priority: number; weight: number; port: number; ips: string[] }>;
  };
  aRecords: string[];
  aaaaRecords: string[];
}

export interface ParsedSipMessage {
  kind: 'request' | 'response' | 'unknown';
  startLine: string;
  method?: string;
  requestUri?: string;
  statusCode?: number;
  reasonPhrase?: string;
  sipVersion?: string;
  summary: {
    callId?: string;
    cseq?: string;
    from?: string;
    to?: string;
    via: string[];
    contact?: string;
    userAgent?: string;
    contentType?: string;
    contentLength?: number;
  };
  headers: Array<{ name: string; value: string }>;
  sdp?: {
    origin?: string;
    sessionName?: string;
    connectionIp?: string;
    isPrivateConnectionIp: boolean;
    media: Array<{
      type: string;
      port: number;
      protocol: string;
      direction: string;
      codecs: Array<{ payloadType: string; name: string; clockRate?: string; fmtp?: string }>;
    }>;
  };
  diagnostics: Array<{ level: 'info' | 'warn' | 'error'; message: string }>;
}

export interface SipCodeInfo {
  code: number;
  category: string;
  name: string;
  description: string;
  troubleshooting: string;
}

export interface StunProbeEntry {
  server: string;
  port: number;
  reachable: boolean;
  rttMs: number;
  publicIp?: string;
  publicPort?: number;
  error?: string;
}

export interface StunNatResponse {
  localPort: number;
  localIps: string[];
  publicIp: string | null;
  natType: 'no-nat' | 'cone-nat' | 'symmetric-nat' | 'blocked' | 'indeterminate';
  natLabel: string;
  voipAdvice: string;
  probes: StunProbeEntry[];
}

// ============================================================================
// SERVIDORES & INFRAESTRUTURA
// ============================================================================

export interface HttpInspectRequest {
  url: string;
  method: 'GET' | 'HEAD' | 'OPTIONS' | 'POST';
  timeoutMs?: number;
  followRedirects?: boolean;
  insecureTls?: boolean;
  headers?: Record<string, string>;
  body?: string;
}

export interface TlsCertificateInfo {
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError?: string;
  subject: Record<string, string>;
  issuer: Record<string, string>;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  status: 'ok' | 'warning' | 'critical' | 'expired';
  serialNumber: string;
  fingerprint256: string;
  sans: string[];
  bits?: number;
}

export interface HttpInspectResponse {
  url: string;
  finalUrl: string;
  method: string;
  statusCode: number;
  statusMessage: string;
  resolvedIp?: string;
  redirects: Array<{ from: string; to: string; statusCode: number }>;
  timings: {
    dnsMs: number | null;
    tcpMs: number | null;
    tlsMs: number | null;
    ttfbMs: number;
    totalMs: number;
  };
  headers: Record<string, string | string[] | undefined>;
  bodyPreview: string;
  bodySizeBytes: number;
  tls?: TlsCertificateInfo;
}

export interface HostInterfaceInfo {
  name: string;
  family: string;
  address: string;
  netmask: string;
  cidr: string | null;
  mac: string;
  internal: boolean;
}

export interface HostDiagnosticsResponse {
  hostname: string;
  platform: string;
  release: string;
  arch: string;
  nodeVersion: string;
  uptimeSeconds: number;
  cpuModel: string;
  cpuCores: number;
  loadAvg: number[];
  memory: {
    totalBytes: number;
    freeBytes: number;
    usedBytes: number;
    usedPercent: number;
  };
  dnsServers: string[];
  interfaces: HostInterfaceInfo[];
  arpRaw: string;
  routesRaw: string;
  portsRaw: string;
}

export interface MonitorTarget {
  id: string;
  name: string;
  type: 'tcp' | 'http' | 'sip' | 'icmp';
  host: string;
  port?: number;
  url?: string;
}

export interface MonitorCheckResult {
  id: string;
  name: string;
  type: MonitorTarget['type'];
  target: string;
  up: boolean;
  rttMs: number | null;
  detail: string;
  checkedAt: string;
}

export interface EmailAuditResponse {
  domain: string;
  durationMs: number;
  mx: Array<{ exchange: string; priority: number; ips: string[] }>;
  spf: {
    found: boolean;
    record: string | null;
    lookupCount: number;
    exceedsLimit: boolean;
    qualifier: string;
    issues: string[];
  };
  dmarc: {
    found: boolean;
    record: string | null;
    policy: string | null;
    rua: string | null;
    pct: string | null;
    issues: string[];
  };
  dkim?: {
    selector: string;
    found: boolean;
    record: string | null;
  };
  smtp?: {
    host: string;
    port: number;
    connected: boolean;
    rttMs: number;
    banner: string;
    supportsStartTls: boolean;
    extensions: string[];
    error?: string;
  };
}

export interface RblCheckItem {
  provider: string;
  zone: string;
  listed: boolean;
  returnCode?: string;
  reason?: string;
  durationMs: number;
}

export interface RblCheckResponse {
  input: string;
  ip: string;
  listedCount: number;
  totalChecked: number;
  durationMs: number;
  results: RblCheckItem[];
}

export interface NtpCheckResponse {
  server: string;
  resolvedIp: string;
  port: number;
  reachable: boolean;
  stratum: number;
  referenceId: string;
  localTimeIso: string;
  serverTimeIso: string;
  offsetMs: number;
  delayMs: number;
  status: 'ok' | 'warning' | 'critical' | 'error';
  message: string;
}

export interface InventoryAsset {
  id: string;
  name: string;
  host: string;
  port?: number;
  category: 'rede' | 'voip' | 'servidor' | 'outro';
  notes?: string;
  createdAt: string;
}

export interface WireGuardKeyBundle {
  serverPrivateKey: string;
  serverPublicKey: string;
  clientPrivateKey: string;
  clientPublicKey: string;
  presharedKey: string;
}
