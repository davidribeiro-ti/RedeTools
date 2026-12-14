import type {
  ParsedSipMessage,
  SipCodeInfo,
  SipOptionsResponse,
  VoipDnsResponse,
} from '../../shared/types.js';
import { apiGet, apiPost } from '../api.js';
import { buildEvidenceReport, copyToClipboard, esc } from '../utils.js';

// ============================================================================
// 1. SIP OPTIONS PING (UDP & TCP REAL)
// ============================================================================

export function renderSipOptionsView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Teste SIP OPTIONS (RFC 3261)</h3>
          <p class="card-desc">Envia um pacote SIP OPTIONS real (UDP ou TCP) para verificar conectividade, latência, NAT/firewall e identificação do PBX/SBC.</p>
        </div>
      </div>
      <form id="sipOptForm" class="form-row">
        <div class="field lg">
          <label for="sipHost">Servidor SIP / PBX / SBC</label>
          <input type="text" id="sipHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 192.168.1.10 ou sip.operadora.com.br" required />
        </div>
        <div class="field sm">
          <label for="sipPort">Porta</label>
          <input type="number" id="sipPort" value="5060" min="1" max="65535" />
        </div>
        <div class="field sm">
          <label for="sipTransport">Transporte</label>
          <select id="sipTransport">
            <option value="udp">UDP</option>
            <option value="tcp">TCP</option>
          </select>
        </div>
        <div class="field md">
          <label for="sipDomain">Domínio SIP (opcional)</label>
          <input type="text" id="sipDomain" class="mono" placeholder="Mesmo que o host" />
        </div>
        <div class="field sm">
          <label for="sipTimeout">Timeout (ms)</label>
          <input type="number" id="sipTimeout" value="4000" min="500" max="12000" />
        </div>
        <button type="submit" class="btn btn-voip" id="sipSendBtn">Enviar OPTIONS</button>
      </form>
    </div>

    <div id="sipOptResult" class="mt-3"></div>
  `;

  const form = container.querySelector<HTMLFormElement>('#sipOptForm')!;
  const btn = container.querySelector<HTMLButtonElement>('#sipSendBtn')!;
  const out = container.querySelector<HTMLElement>('#sipOptResult')!;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Enviando SIP OPTIONS...</div>`;

    try {
      const res = await apiPost<SipOptionsResponse>('/api/voip/sip-options', {
        host: container.querySelector<HTMLInputElement>('#sipHost')!.value.trim(),
        port: Number.parseInt(container.querySelector<HTMLInputElement>('#sipPort')!.value, 10),
        transport: container.querySelector<HTMLSelectElement>('#sipTransport')!.value as 'udp' | 'tcp',
        domain: container.querySelector<HTMLInputElement>('#sipDomain')!.value.trim() || undefined,
        timeoutMs: Number.parseInt(container.querySelector<HTMLInputElement>('#sipTimeout')!.value, 10),
      });

      const statusBadge = !res.reachable
        ? '<span class="badge badge-err">SEM RESPOSTA</span>'
        : res.statusCode && res.statusCode < 300
          ? `<span class="badge badge-ok">${res.statusCode} ${esc(res.reasonPhrase)}</span>`
          : `<span class="badge badge-warn">${res.statusCode ?? '?'} ${esc(res.reasonPhrase)}</span>`;

      out.innerHTML = `
        ${res.error ? `<div class="alert alert-err">${esc(res.error)}</div>` : ''}
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Destino Resolvido</div><div class="kpi-value" style="font-size:15px">${esc(res.resolvedIp)}:${res.port}</div><div class="small muted">${res.transport.toUpperCase()}</div></div>
          <div class="kpi"><div class="kpi-label">Status SIP</div><div class="kpi-value" style="font-size:15px">${statusBadge}</div></div>
          <div class="kpi"><div class="kpi-label">Latência (RTT)</div><div class="kpi-value voip">${res.rttMs} ms</div></div>
          <div class="kpi"><div class="kpi-label">PBX / Server</div><div class="kpi-value" style="font-size:13px">${esc(res.serverHeader || res.userAgentHeader || 'Não informado')}</div></div>
        </div>

        ${
          res.allowHeader || res.supportedHeader || res.contactHeader
            ? `<div class="card">
                <h3 class="card-title mb-2">Cabeçalhos Relevantes</h3>
                <div class="kv-grid">
                  ${res.serverHeader ? `<div class="kv-item"><span class="kv-key">Server</span><span class="kv-val">${esc(res.serverHeader)}</span></div>` : ''}
                  ${res.userAgentHeader ? `<div class="kv-item"><span class="kv-key">User-Agent</span><span class="kv-val">${esc(res.userAgentHeader)}</span></div>` : ''}
                  ${res.allowHeader ? `<div class="kv-item"><span class="kv-key">Métodos Permitidos (Allow)</span><span class="kv-val">${esc(res.allowHeader)}</span></div>` : ''}
                  ${res.supportedHeader ? `<div class="kv-item"><span class="kv-key">Supported</span><span class="kv-val">${esc(res.supportedHeader)}</span></div>` : ''}
                  ${res.contactHeader ? `<div class="kv-item"><span class="kv-key">Contact</span><span class="kv-val">${esc(res.contactHeader)}</span></div>` : ''}
                </div>
              </div>`
            : ''
        }

        <div class="grid grid-2 mt-3">
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Requisição Enviada</h3>
              <button class="btn btn-secondary btn-sm" id="copySipReq">Copiar</button>
            </div>
            <pre class="terminal-box">${esc(res.rawRequest)}</pre>
          </div>
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Resposta Recebida</h3>
              <div class="flex-gap">
                <button class="btn btn-secondary btn-sm" id="copySipEv">Copiar Evidência</button>
                <button class="btn btn-secondary btn-sm" id="copySipRes">Copiar</button>
              </div>
            </div>
            <pre class="terminal-box">${esc(res.rawResponse || '(nenhuma resposta recebida)')}</pre>
          </div>
        </div>
      `;

      out.querySelector('#copySipReq')?.addEventListener('click', () => void copyToClipboard(res.rawRequest));
      out.querySelector('#copySipRes')?.addEventListener('click', () => void copyToClipboard(res.rawResponse));
      out.querySelector('#copySipEv')?.addEventListener('click', () => {
        const md =
          `- **Transporte:** ${res.transport.toUpperCase()} | **Status:** ${res.reachable ? `${res.statusCode} ${res.reasonPhrase}` : 'SEM RESPOSTA'} | **RTT:** ${res.rttMs} ms\n` +
          `- **PBX/Server:** ${res.serverHeader || res.userAgentHeader || 'N/A'}\n\n` +
          '```sip\n' +
          (res.rawResponse || res.error || '(sem resposta)') +
          '\n```';
        void copyToClipboard(buildEvidenceReport('SIP OPTIONS Ping', `${res.host}:${res.port} (${res.resolvedIp})`, md), 'Evidência SIP copiada!');
      });
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 2. DNS VOIP (RFC 3263 — NAPTR, SRV _sip._udp/_tcp/_sips, A/AAAA)
// ============================================================================

export function renderVoipDnsView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Descoberta DNS VoIP / SIP (RFC 3263)</h3>
          <p class="card-desc">Resolve automaticamente NAPTR, registros SRV (_sip._udp, _sip._tcp, _sips._tcp) e os IPs finais de um domínio SIP.</p>
        </div>
      </div>
      <form id="voipDnsForm" class="form-row">
        <div class="field lg">
          <label for="voipDomain">Domínio SIP</label>
          <input type="text" id="voipDomain" class="mono" placeholder="Ex: sip2sip.info ou dominio-operadora.com.br" required />
        </div>
        <div class="field md">
          <label for="voipDnsServer">Resolver DNS</label>
          <select id="voipDnsServer">
            <option value="system">Sistema (Padrão)</option>
            <option value="1.1.1.1">1.1.1.1 (Cloudflare)</option>
            <option value="8.8.8.8">8.8.8.8 (Google)</option>
            <option value="9.9.9.9">9.9.9.9 (Quad9)</option>
          </select>
        </div>
        <button type="submit" class="btn btn-voip" id="voipDnsBtn">Resolver Cadeia SIP</button>
      </form>
    </div>

    <div id="voipDnsOut" class="mt-3"></div>
  `;

  const domInput = container.querySelector<HTMLInputElement>('#voipDomain')!;
  const out = container.querySelector<HTMLElement>('#voipDnsOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-vdom]').forEach((b) => {
    b.addEventListener('click', () => {
      domInput.value = b.getAttribute('data-vdom') ?? '';
    });
  });

  const renderSrvTable = (
    title: string,
    items: Array<{ name: string; priority: number; weight: number; port: number; ips: string[] }>,
  ) => `
    <div class="card">
      <div class="card-header">
        <h3 class="card-title mono">${esc(title)}</h3>
        <span class="badge ${items.length ? 'badge-ok' : 'badge-neutral'}">${items.length} registro(s)</span>
      </div>
      ${
        items.length === 0
          ? '<p class="muted small" style="margin:0">Nenhum registro SRV publicado.</p>'
          : `<div class="table-wrap"><table><thead><tr><th>Prioridade</th><th>Peso</th><th>Porta</th><th>Alvo</th><th>IPs Resolvidos</th></tr></thead><tbody>${items
              .map(
                (r) => `<tr>
                  <td class="mono">${r.priority}</td>
                  <td class="mono">${r.weight}</td>
                  <td class="mono"><strong>${r.port}</strong></td>
                  <td class="mono">${esc(r.name)}</td>
                  <td class="mono">${r.ips.length ? esc(r.ips.join(', ')) : '<span class="muted">N/A</span>'}</td>
                </tr>`,
              )
              .join('')}</tbody></table></div>`
      }
    </div>
  `;

  container.querySelector('#voipDnsForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    out.innerHTML = `<div class="card muted">Consultando NAPTR, SRV e registros A/AAAA...</div>`;
    try {
      const res = await apiPost<VoipDnsResponse>('/api/voip/dns', {
        domain: domInput.value.trim(),
        server: container.querySelector<HTMLSelectElement>('#voipDnsServer')!.value,
      });

      out.innerHTML = `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Resumo DNS — <span class="mono">${esc(res.domain)}</span></h3>
            <span class="badge badge-voip">${res.durationMs} ms</span>
          </div>
          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">Registros A (Fallback)</span><span class="kv-val">${res.aRecords.length ? esc(res.aRecords.join(', ')) : 'Nenhum'}</span></div>
            <div class="kv-item"><span class="kv-key">Registros AAAA</span><span class="kv-val">${res.aaaaRecords.length ? esc(res.aaaaRecords.join(', ')) : 'Nenhum'}</span></div>
            <div class="kv-item"><span class="kv-key">Registros NAPTR</span><span class="kv-val">${res.naptr.length} encontrado(s)</span></div>
          </div>
          ${
            res.naptr.length
              ? `<div class="table-wrap mt-3"><table><thead><tr><th>Ordem</th><th>Pref</th><th>Flags</th><th>Serviço</th><th>Replacement</th></tr></thead><tbody>${res.naptr
                  .map(
                    (n) => `<tr><td class="mono">${n.order}</td><td class="mono">${n.preference}</td><td class="mono">${esc(n.flags)}</td><td class="mono">${esc(n.service)}</td><td class="mono">${esc(n.replacement)}</td></tr>`,
                  )
                  .join('')}</tbody></table></div>`
              : ''
          }
        </div>
        ${renderSrvTable(`_sip._udp.${res.domain}`, res.srv.udp)}
        ${renderSrvTable(`_sip._tcp.${res.domain}`, res.srv.tcp)}
        ${renderSrvTable(`_sips._tcp.${res.domain}`, res.srv.tls)}
      `;
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });
}

// ============================================================================
// 3. ANALISADOR SIP / SDP & CODIGOS SIP
// ============================================================================

export function renderSipAnalyzerView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-tab="parser">Analisador de Pacote SIP / SDP</button>
      <button class="tab-btn" data-tab="codes">Tabela de Códigos SIP (1xx–6xx)</button>
    </div>

    <div id="sipTabParser">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Cole um Trace SIP / SDP (sngrep, Wireshark, Asterisk pjsip logger)</h3>
            <p class="card-desc">Extrai cabeçalhos, codecs RTP, portas de mídia e detecta automaticamente problemas clássicos de NAT, Contact privado e DTMF.</p>
          </div>
          <div class="flex-gap">
            <button type="button" class="btn btn-voip btn-sm" id="analyzeSipBtn">Analisar Pacote</button>
          </div>
        </div>
        <textarea id="sipRawInput" class="mono" rows="11" placeholder="Cole aqui uma mensagem INVITE, 200 OK, REGISTER, 488 Not Acceptable Here ou bloco SDP..."></textarea>
      </div>
      <div id="sipParsedOut" class="mt-3"></div>
    </div>

    <div id="sipTabCodes" style="display:none">
      <div class="card">
        <div class="form-row mb-3">
          <div class="field lg">
            <label for="sipCodeSearch">Filtrar por código, nome ou sintoma</label>
            <input type="search" id="sipCodeSearch" placeholder="Ex: 488, 403, NAT, codec, ocupado, timeout..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Código</th><th>Nome</th><th>Descrição</th><th>Diagnóstico / Ação</th></tr>
            </thead>
            <tbody id="sipCodesBody">
              <tr><td colspan="4" class="muted">Carregando tabela de códigos SIP...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  const tabParser = container.querySelector<HTMLElement>('#sipTabParser')!;
  const tabCodes = container.querySelector<HTMLElement>('#sipTabCodes')!;
  let allCodes: SipCodeInfo[] = [];

  container.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      container.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const isParser = btn.getAttribute('data-tab') === 'parser';
      tabParser.style.display = isParser ? '' : 'none';
      tabCodes.style.display = isParser ? 'none' : '';
    });
  });

  const rawArea = container.querySelector<HTMLTextAreaElement>('#sipRawInput')!;
  const out = container.querySelector<HTMLElement>('#sipParsedOut')!;

  const analyze = async () => {
    const raw = rawArea.value.trim();
    if (!raw) return;
    try {
      const res = await apiPost<ParsedSipMessage>('/api/voip/parse-sip', { raw });
      out.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title mono">${esc(res.startLine || 'Bloco SDP')}</h3>
              <p class="card-desc">Tipo: ${res.kind === 'request' ? `Requisição (${esc(res.method)})` : res.kind === 'response' ? `Resposta (${res.statusCode} ${esc(res.reasonPhrase)})` : 'SDP / Parcial'}</p>
            </div>
          </div>

          ${res.diagnostics
            .map((d) => `<div class="alert alert-${d.level === 'error' ? 'err' : d.level === 'warn' ? 'warn' : 'info'}">${esc(d.message)}</div>`)
            .join('')}

          <div class="kv-grid mt-3">
            ${res.summary.callId ? `<div class="kv-item"><span class="kv-key">Call-ID</span><span class="kv-val">${esc(res.summary.callId)}</span></div>` : ''}
            ${res.summary.cseq ? `<div class="kv-item"><span class="kv-key">CSeq</span><span class="kv-val">${esc(res.summary.cseq)}</span></div>` : ''}
            ${res.summary.from ? `<div class="kv-item"><span class="kv-key">From</span><span class="kv-val">${esc(res.summary.from)}</span></div>` : ''}
            ${res.summary.to ? `<div class="kv-item"><span class="kv-key">To</span><span class="kv-val">${esc(res.summary.to)}</span></div>` : ''}
            ${res.summary.contact ? `<div class="kv-item"><span class="kv-key">Contact</span><span class="kv-val">${esc(res.summary.contact)}</span></div>` : ''}
            ${res.summary.userAgent ? `<div class="kv-item"><span class="kv-key">User-Agent / Server</span><span class="kv-val">${esc(res.summary.userAgent)}</span></div>` : ''}
          </div>
        </div>

        ${
          res.sdp
            ? `<div class="card">
                <div class="card-header">
                  <h3 class="card-title">Mídia SDP (RTP &amp; Codecs)</h3>
                  <span class="badge ${res.sdp.isPrivateConnectionIp ? 'badge-warn' : 'badge-ok'}">IP Mídia: ${esc(res.sdp.connectionIp ?? 'N/A')}</span>
                </div>
                ${res.sdp.media
                  .map(
                    (m) => `
                  <div class="mb-3">
                    <div class="flex-gap mb-2">
                      <span class="badge badge-voip">${esc(m.type.toUpperCase())}</span>
                      <span class="mono">Porta RTP: <strong>${m.port}</strong></span>
                      <span class="mono muted">${esc(m.protocol)}</span>
                      <span class="badge ${m.direction === 'sendrecv' ? 'badge-ok' : 'badge-warn'}">${esc(m.direction)}</span>
                    </div>
                    <div class="table-wrap">
                      <table>
                        <thead><tr><th>Payload (PT)</th><th>Codec</th><th>Clock Rate</th><th>Parâmetros (fmtp)</th></tr></thead>
                        <tbody>
                          ${m.codecs
                            .map(
                              (c) => `<tr>
                                <td class="mono">${esc(c.payloadType)}</td>
                                <td><strong>${esc(c.name)}</strong></td>
                                <td class="mono">${esc(c.clockRate ?? '—')} Hz</td>
                                <td class="mono small muted">${esc(c.fmtp ?? '—')}</td>
                              </tr>`,
                            )
                            .join('')}
                        </tbody>
                      </table>
                    </div>
                  </div>`,
                  )
                  .join('')}
              </div>`
            : ''
        }

        ${
          res.headers.length
            ? `<div class="card">
                <h3 class="card-title mb-2">Todos os Cabeçalhos SIP (${res.headers.length})</h3>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Cabeçalho</th><th>Valor</th></tr></thead>
                    <tbody>
                      ${res.headers.map((h) => `<tr><td class="mono"><strong>${esc(h.name)}</strong></td><td class="mono small">${esc(h.value)}</td></tr>`).join('')}
                    </tbody>
                  </table>
                </div>
              </div>`
            : ''
        }
      `;
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  };

  container.querySelector('#analyzeSipBtn')?.addEventListener('click', () => void analyze());

  // SIP Codes reference
  const codesBody = container.querySelector<HTMLElement>('#sipCodesBody')!;
  const searchInput = container.querySelector<HTMLInputElement>('#sipCodeSearch')!;

  const renderCodes = (query: string) => {
    const q = query.trim().toLowerCase();
    const filtered = allCodes.filter(
      (c) =>
        !q ||
        String(c.code).includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        c.troubleshooting.toLowerCase().includes(q),
    );
    codesBody.innerHTML = filtered
      .map((c) => {
        const cls =
          c.code < 200
            ? 'badge-accent'
            : c.code < 300
              ? 'badge-ok'
              : c.code < 400
                ? 'badge-voip'
                : c.code < 500
                  ? 'badge-warn'
                  : 'badge-err';
        return `<tr>
          <td><span class="badge ${cls}">${c.code}</span></td>
          <td><strong>${esc(c.name)}</strong></td>
          <td>${esc(c.description)}</td>
          <td class="small muted">${esc(c.troubleshooting)}</td>
        </tr>`;
      })
      .join('');
  };

  searchInput.addEventListener('input', () => renderCodes(searchInput.value));

  void apiGet<{ codes: SipCodeInfo[] }>('/api/voip/sip-codes').then((data) => {
    allCodes = data.codes;
    renderCodes('');
  });
}

// ============================================================================
// 4. CALCULADORA DE BANDA VOIP & ESTIMADOR MOS (E-MODEL)
// ============================================================================

interface VoipCodecSpec {
  id: string;
  name: string;
  bitrateKbps: number;
  defaultPtimeMs: number;
  ieBase: number; // Equipment impairment factor aproximado (ITU-T G.113)
  notes: string;
}

const VOIP_CODECS: VoipCodecSpec[] = [
  { id: 'g711', name: 'G.711 (PCMA / PCMU)', bitrateKbps: 64, defaultPtimeMs: 20, ieBase: 0, notes: 'Padrão PSTN/E1, sem compressão, excelente qualidade' },
  { id: 'g729', name: 'G.729A/B', bitrateKbps: 8, defaultPtimeMs: 20, ieBase: 11, notes: 'Alta compressão, muito usado em links limitados/operadoras' },
  { id: 'g722', name: 'G.722 (HD Wideband)', bitrateKbps: 64, defaultPtimeMs: 20, ieBase: 0, notes: 'Áudio HD 7 kHz entre ramais IP modernos' },
  { id: 'opus24', name: 'Opus (24 kbps VoIP)', bitrateKbps: 24, defaultPtimeMs: 20, ieBase: 4, notes: 'WebRTC / moderno, excelente resiliência a perda de pacotes' },
  { id: 'opus32', name: 'Opus (32 kbps Wideband)', bitrateKbps: 32, defaultPtimeMs: 20, ieBase: 2, notes: 'Alta fidelidade para WebRTC / softphones' },
  { id: 'gsm', name: 'GSM 06.10', bitrateKbps: 13.2, defaultPtimeMs: 20, ieBase: 20, notes: 'Baixa banda, qualidade estilo telefonia celular antiga' },
  { id: 'ilbc30', name: 'iLBC (30ms)', bitrateKbps: 13.33, defaultPtimeMs: 30, ieBase: 14, notes: 'Tolerante a perda de pacotes em links instáveis' },
  { id: 'g726', name: 'G.726-32', bitrateKbps: 32, defaultPtimeMs: 20, ieBase: 7, notes: 'ADPCM 32 kbps' },
];

const L2_OVERHEAD_BYTES: Record<string, { label: string; bytes: number }> = {
  eth: { label: 'Ethernet padrão (18 B)', bytes: 18 },
  vlan: { label: 'Ethernet + VLAN 802.1Q (22 B)', bytes: 22 },
  pppoe: { label: 'Ethernet + PPPoE (26 B)', bytes: 26 },
  vpn: { label: 'Túnel VPN IPsec / GRE (+56 B)', bytes: 74 },
};

export function renderVoipCalcView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="grid grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Dimensionamento de Banda VoIP</h3>
            <p class="card-desc">Calcula payload + IP/UDP/RTP (40 bytes) + cabeçalho de enlace e pacotes/segundo (PPS).</p>
          </div>
        </div>
        <div class="form-row">
          <div class="field lg">
            <label for="vcCodec">Codec de Áudio</label>
            <select id="vcCodec">
              ${VOIP_CODECS.map((c) => `<option value="${c.id}">${esc(c.name)} (${c.bitrateKbps} kbps)</option>`).join('')}
            </select>
          </div>
          <div class="field sm">
            <label for="vcPtime">Ptime (ms)</label>
            <select id="vcPtime">
              <option value="20" selected>20 ms (50 pps)</option>
              <option value="30">30 ms (33 pps)</option>
              <option value="40">40 ms (25 pps)</option>
            </select>
          </div>
        </div>
        <div class="form-row mt-3">
          <div class="field md">
            <label for="vcEncap">Encapsulamento / Link</label>
            <select id="vcEncap">
              ${Object.entries(L2_OVERHEAD_BYTES)
                .map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`)
                .join('')}
            </select>
          </div>
          <div class="field sm">
            <label for="vcCalls">Chamadas Simultâneas</label>
            <input type="number" id="vcCalls" value="" placeholder="Ex: 30" min="1" max="5000" />
          </div>
          <label class="checkbox-label">
            <input type="checkbox" id="vcVad" />
            VAD / Supressão silêncio (-35%)
          </label>
        </div>

        <div class="kpi-grid mt-3" id="vcKpis"></div>
        <div class="table-wrap mt-2">
          <table>
            <thead><tr><th>Codec</th><th>1 Chamada (Down/Up)</th><th>Total Chamadas</th><th>PPS Total</th></tr></thead>
            <tbody id="vcCompareBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Estimador de Qualidade MOS &amp; R-Factor</h3>
            <p class="card-desc">Modelo E-Model simplificado (ITU-T G.107) a partir de latência (RTT), jitter e perda de pacotes.</p>
          </div>
        </div>
        <div class="form-row">
          <div class="field">
            <label for="mosRtt">Latência RTT (ms): <strong id="mosRttVal">0 ms</strong></label>
            <input type="range" id="mosRtt" min="0" max="600" value="0" />
          </div>
        </div>
        <div class="form-row mt-2">
          <div class="field">
            <label for="mosJitter">Jitter (ms): <strong id="mosJitterVal">0 ms</strong></label>
            <input type="range" id="mosJitter" min="0" max="150" value="0" />
          </div>
        </div>
        <div class="form-row mt-2">
          <div class="field">
            <label for="mosLoss">Perda de Pacotes (%): <strong id="mosLossVal">0.0%</strong></label>
            <input type="range" id="mosLoss" min="0" max="15" step="0.1" value="0" />
          </div>
        </div>

        <div id="mosResult" class="mt-3"></div>
      </div>
    </div>
  `;

  const codecSel = container.querySelector<HTMLSelectElement>('#vcCodec')!;
  const ptimeSel = container.querySelector<HTMLSelectElement>('#vcPtime')!;
  const encapSel = container.querySelector<HTMLSelectElement>('#vcEncap')!;
  const callsInput = container.querySelector<HTMLInputElement>('#vcCalls')!;
  const vadCheck = container.querySelector<HTMLInputElement>('#vcVad')!;
  const kpisEl = container.querySelector<HTMLElement>('#vcKpis')!;
  const compareBody = container.querySelector<HTMLElement>('#vcCompareBody')!;

  const rttSlider = container.querySelector<HTMLInputElement>('#mosRtt')!;
  const jitterSlider = container.querySelector<HTMLInputElement>('#mosJitter')!;
  const lossSlider = container.querySelector<HTMLInputElement>('#mosLoss')!;
  const mosResult = container.querySelector<HTMLElement>('#mosResult')!;

  const calcOneCallKbps = (bitrateKbps: number, ptimeMs: number, l2Bytes: number, vad: boolean) => {
    const pps = 1000 / ptimeMs;
    const payloadBytes = (bitrateKbps * 1000 * (ptimeMs / 1000)) / 8;
    const totalPacketBytes = payloadBytes + 40 + l2Bytes; // IP(20)+UDP(8)+RTP(12)=40
    const rawKbps = (totalPacketBytes * 8 * pps) / 1000;
    return {
      pps,
      payloadBytes,
      totalPacketBytes,
      kbpsPerDirection: vad ? rawKbps * 0.65 : rawKbps,
    };
  };

  const recalc = () => {
    const codec = VOIP_CODECS.find((c) => c.id === codecSel.value) ?? VOIP_CODECS[0]!;
    const ptime = Number.parseInt(ptimeSel.value, 10) || 20;
    const l2Bytes = L2_OVERHEAD_BYTES[encapSel.value]?.bytes ?? 18;
    const vad = vadCheck.checked;
    const callsRaw = Number.parseInt(callsInput.value, 10);
    if (!Number.isFinite(callsRaw) || callsRaw <= 0) {
      kpisEl.innerHTML = '';
      compareBody.innerHTML = '<tr><td colspan="4" class="muted">Informe a quantidade de chamadas simultâneas para calcular.</td></tr>';
    } else {
      const calls = callsRaw;
      const single = calcOneCallKbps(codec.bitrateKbps, ptime, l2Bytes, vad);
      const totalKbpsDir = single.kbpsPerDirection * calls;
      const totalMbpsDir = totalKbpsDir / 1000;
      const totalPpsBidirectional = Math.round(single.pps * 2 * calls);

      kpisEl.innerHTML = `
      <div class="kpi"><div class="kpi-label">1 Chamada (por sentido)</div><div class="kpi-value voip">${single.kbpsPerDirection.toFixed(1)} kbps</div><div class="small muted">${single.totalPacketBytes.toFixed(0)} B/pkt • ${single.pps.toFixed(0)} pps</div></div>
      <div class="kpi"><div class="kpi-label">${calls} Chamadas (por sentido)</div><div class="kpi-value accent">${totalMbpsDir >= 1 ? `${totalMbpsDir.toFixed(2)} Mbps` : `${totalKbpsDir.toFixed(0)} kbps`}</div><div class="small muted">Simétrico (Down + Up)</div></div>
      <div class="kpi"><div class="kpi-label">Pacotes/s Total (Rx+Tx)</div><div class="kpi-value">${totalPpsBidirectional.toLocaleString('pt-BR')} pps</div><div class="small muted">Carga em firewall/NAT</div></div>
    `;

      compareBody.innerHTML = VOIP_CODECS.map((c) => {
        const m = calcOneCallKbps(c.bitrateKbps, ptime, l2Bytes, vad);
        const tot = m.kbpsPerDirection * calls;
        const highlight = c.id === codec.id ? 'style="background:rgba(102,161,130,0.16)"' : '';
        return `<tr ${highlight}>
        <td><strong>${esc(c.name)}</strong></td>
        <td class="mono">${m.kbpsPerDirection.toFixed(1)} kbps</td>
        <td class="mono">${tot >= 1000 ? `${(tot / 1000).toFixed(2)} Mbps` : `${tot.toFixed(0)} kbps`}</td>
        <td class="mono muted">${Math.round(m.pps * 2 * calls)} pps</td>
      </tr>`;
      }).join('');
    }

    // MOS / E-Model
    const rtt = Number.parseFloat(rttSlider.value);
    const jitter = Number.parseFloat(jitterSlider.value);
    const loss = Number.parseFloat(lossSlider.value);

    container.querySelector('#mosRttVal')!.textContent = `${rtt} ms`;
    container.querySelector('#mosJitterVal')!.textContent = `${jitter} ms`;
    container.querySelector('#mosLossVal')!.textContent = `${loss.toFixed(1)}%`;

    // Effective latency one-way = RTT/2 + Jitter*2 + 10ms codec/packetization
    const effectiveLatency = rtt / 2 + jitter * 2 + ptime;
    let r = 93.2 - codec.ieBase;
    if (effectiveLatency < 160) {
      r -= effectiveLatency / 40;
    } else {
      r -= (effectiveLatency - 120) / 10;
    }
    // Packet loss impairment
    r -= loss * 2.5;
    r = Math.max(0, Math.min(100, r));

    let mos = 1;
    if (r > 0 && r < 100) {
      mos = 1 + 0.035 * r + r * (r - 60) * (100 - r) * 7e-6;
    } else if (r >= 100) {
      mos = 4.5;
    }
    mos = Math.max(1.0, Math.min(4.5, mos));

    let qualityLabel = 'Excelente (Qualidade HD / PSTN)';
    let badgeCls = 'ok';
    if (mos < 2.6) {
      qualityLabel = 'Crítica / Inutilizável (Voz picotando ou mudando)';
      badgeCls = 'err';
    } else if (mos < 3.6) {
      qualityLabel = 'Degradada (Usuários percebem falhas e atraso)';
      badgeCls = 'warn';
    } else if (mos < 4.0) {
      qualityLabel = 'Aceitável (Pequenas imperfeições ocasionais)';
      badgeCls = 'accent';
    }

    mosResult.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">MOS Estimado (1.0 – 4.5)</div><div class="kpi-value ${badgeCls}">${mos.toFixed(2)}</div></div>
        <div class="kpi"><div class="kpi-label">R-Factor (0 – 100)</div><div class="kpi-value ${badgeCls}">${r.toFixed(1)}</div></div>
        <div class="kpi"><div class="kpi-label">Latência Efetiva (1-way)</div><div class="kpi-value">${effectiveLatency.toFixed(0)} ms</div></div>
      </div>
      <div class="alert alert-${badgeCls === 'accent' ? 'info' : badgeCls}">
        <strong>Classificação (${esc(codec.name)}):</strong> ${qualityLabel}
      </div>
      <p class="small muted">Referência NOC: mantenha RTT &lt; 150 ms, Jitter &lt; 30 ms e Perda &lt; 1% para voz estável (MOS ≥ 4.0).</p>
    `;
  };

  [codecSel, ptimeSel, encapSel, callsInput, vadCheck, rttSlider, jitterSlider, lossSlider].forEach((el) => {
    el.addEventListener('input', recalc);
    el.addEventListener('change', recalc);
  });

  recalc();
}
