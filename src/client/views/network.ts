import type {
  DnsQueryResult,
  MacLookupResponse,
  PingSample,
  PingSummary,
  PortScanResponse,
  SubnetInfo,
  TracerouteHop,
  VlsmResponse,
  WhoisResponse,
  WolResponse,
} from '../../shared/types.js';
import { apiPost } from '../api.js';
import { bindCopyButtons, buildEvidenceReport, copyToClipboard, esc, renderSparklineSvg } from '../utils.js';

// ============================================================================
// 1. PING & TCP PING (SSE TEMPO REAL + SPARKLINE)
// ============================================================================

export function renderPingView(container: HTMLElement, prefill?: string): () => void {
  let activeSource: EventSource | null = null;
  let samples: PingSample[] = [];
  let rawLines: string[] = [];

  container.innerHTML = `
    <div class="card">
      <form id="pingForm" class="form-row">
        <div class="field lg">
          <label for="pingHost">Host ou IP</label>
          <input type="text" id="pingHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 8.8.8.8 ou dominio.com" required />
        </div>
        <div class="field md">
          <label for="pingMode">Protocolo</label>
          <select id="pingMode">
            <option value="icmp">ICMP (Ping padrão)</option>
            <option value="tcp">TCP Ping (Handshake porta)</option>
          </select>
        </div>
        <div class="field sm" id="pingPortWrap" style="display:none">
          <label for="pingPort">Porta TCP</label>
          <input type="number" id="pingPort" value="443" min="1" max="65535" />
        </div>
        <div class="field sm">
          <label for="pingCount">Pacotes</label>
          <input type="number" id="pingCount" value="8" min="1" max="50" />
        </div>
        <div class="field sm" id="pingSizeWrap">
          <label for="pingSize">Bytes</label>
          <input type="number" id="pingSize" value="32" min="8" max="1472" />
        </div>
        <button type="submit" class="btn btn-primary" id="pingStartBtn">Iniciar Ping</button>
        <button type="button" class="btn btn-danger" id="pingStopBtn" disabled>Parar</button>
      </form>
    </div>

    <div id="pingErrorArea"></div>

    <div class="kpi-grid mt-3" id="pingKpis">
      <div class="kpi"><div class="kpi-label">Enviados / Recebidos</div><div class="kpi-value" id="kpiSent">0 / 0</div></div>
      <div class="kpi"><div class="kpi-label">Perda de Pacotes</div><div class="kpi-value" id="kpiLoss">0%</div></div>
      <div class="kpi"><div class="kpi-label">Mínima</div><div class="kpi-value accent" id="kpiMin">—</div></div>
      <div class="kpi"><div class="kpi-label">Média</div><div class="kpi-value ok" id="kpiAvg">—</div></div>
      <div class="kpi"><div class="kpi-label">Máxima</div><div class="kpi-value warn" id="kpiMax">—</div></div>
      <div class="kpi"><div class="kpi-label">Jitter Médio</div><div class="kpi-value voip" id="kpiJitter">—</div></div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Latência em Tempo Real (ms)</h3>
        <div class="flex-gap">
          <button type="button" class="btn btn-secondary btn-sm" id="pingCopyEvBtn">Copiar Evidência</button>
          <span class="badge badge-neutral" id="pingStateBadge">Pronto</span>
        </div>
      </div>
      <div class="sparkline-box" id="pingSparkline">${renderSparklineSvg([])}</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Status</th>
              <th>IP</th>
              <th>Latência</th>
              <th>TTL</th>
              <th>Detalhe</th>
            </tr>
          </thead>
          <tbody id="pingTableBody">
            <tr><td colspan="6" class="muted">Execute um teste para acompanhar as respostas em tempo real.</td></tr>
          </tbody>
        </table>
      </div>
      <details class="mt-3">
        <summary class="small muted" style="cursor:pointer">Saída bruta do terminal</summary>
        <pre class="terminal-box mt-2" id="pingRawLog">(vazio)</pre>
      </details>
    </div>
  `;

  const form = container.querySelector<HTMLFormElement>('#pingForm')!;
  const hostInput = container.querySelector<HTMLInputElement>('#pingHost')!;
  const modeSelect = container.querySelector<HTMLSelectElement>('#pingMode')!;
  const portWrap = container.querySelector<HTMLElement>('#pingPortWrap')!;
  const sizeWrap = container.querySelector<HTMLElement>('#pingSizeWrap')!;
  const portInput = container.querySelector<HTMLInputElement>('#pingPort')!;
  const countInput = container.querySelector<HTMLInputElement>('#pingCount')!;
  const sizeInput = container.querySelector<HTMLInputElement>('#pingSize')!;
  const startBtn = container.querySelector<HTMLButtonElement>('#pingStartBtn')!;
  const stopBtn = container.querySelector<HTMLButtonElement>('#pingStopBtn')!;
  const stateBadge = container.querySelector<HTMLElement>('#pingStateBadge')!;
  const errArea = container.querySelector<HTMLElement>('#pingErrorArea')!;
  const sparkEl = container.querySelector<HTMLElement>('#pingSparkline')!;
  const tbody = container.querySelector<HTMLElement>('#pingTableBody')!;
  const rawEl = container.querySelector<HTMLElement>('#pingRawLog')!;

  const updateModeUI = () => {
    const isTcp = modeSelect.value === 'tcp';
    portWrap.style.display = isTcp ? '' : 'none';
    sizeWrap.style.display = isTcp ? 'none' : '';
  };
  modeSelect.addEventListener('change', updateModeUI);

  container.querySelectorAll<HTMLButtonElement>('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [h, m, p] = (btn.getAttribute('data-preset') ?? '').split('|');
      hostInput.value = h ?? '';
      modeSelect.value = m === 'tcp' ? 'tcp' : 'icmp';
      if (p) portInput.value = p;
      updateModeUI();
    });
  });

  const refreshMetrics = (finalSummary?: PingSummary) => {
    const okTimes = samples.filter((s) => s.status === 'ok' && s.timeMs !== null).map((s) => s.timeMs!);
    const total = finalSummary ? finalSummary.transmitted : samples.length;
    const okCount = finalSummary ? finalSummary.received : okTimes.length;
    const loss = finalSummary
      ? finalSummary.lossPercent
      : total > 0
        ? Number((((total - okCount) / total) * 100).toFixed(1))
        : 0;

    let min: number | null = finalSummary?.minMs ?? null;
    let avg: number | null = finalSummary?.avgMs ?? null;
    let max: number | null = finalSummary?.maxMs ?? null;
    let jitter: number | null = finalSummary?.jitterMs ?? null;

    if (!finalSummary && okTimes.length > 0) {
      min = Math.min(...okTimes);
      max = Math.max(...okTimes);
      avg = okTimes.reduce((a, b) => a + b, 0) / okTimes.length;
      if (okTimes.length > 1) {
        let sumDiff = 0;
        for (let i = 1; i < okTimes.length; i++) sumDiff += Math.abs(okTimes[i]! - okTimes[i - 1]!);
        jitter = sumDiff / (okTimes.length - 1);
      } else {
        jitter = 0;
      }
    }

    container.querySelector('#kpiSent')!.textContent = `${total} / ${okCount}`;
    const lossEl = container.querySelector('#kpiLoss')!;
    lossEl.textContent = `${loss}%`;
    lossEl.className = `kpi-value ${loss === 0 ? 'ok' : loss < 25 ? 'warn' : 'err'}`;
    container.querySelector('#kpiMin')!.textContent = min !== null ? `${min.toFixed(1)} ms` : '—';
    container.querySelector('#kpiAvg')!.textContent = avg !== null ? `${avg.toFixed(1)} ms` : '—';
    container.querySelector('#kpiMax')!.textContent = max !== null ? `${max.toFixed(1)} ms` : '—';
    container.querySelector('#kpiJitter')!.textContent = jitter !== null ? `${jitter.toFixed(1)} ms` : '—';

    sparkEl.innerHTML = renderSparklineSvg(samples.map((s) => (s.status === 'ok' ? s.timeMs : null)));
  };

  const stopStream = (label = 'Interrompido') => {
    if (activeSource) {
      activeSource.close();
      activeSource = null;
    }
    startBtn.disabled = false;
    stopBtn.disabled = true;
    stateBadge.textContent = label;
    stateBadge.className = 'badge badge-neutral';
  };

  stopBtn.addEventListener('click', () => stopStream('Interrompido'));

  container.querySelector('#pingCopyEvBtn')?.addEventListener('click', () => {
    const body =
      `- **Protocolo:** ${modeSelect.value.toUpperCase()}${modeSelect.value === 'tcp' ? ` (porta ${portInput.value})` : ''}\n` +
      `- **Enviados/Recebidos:** ${container.querySelector('#kpiSent')?.textContent}\n` +
      `- **Perda:** ${container.querySelector('#kpiLoss')?.textContent} | **Mín/Méd/Máx/Jitter:** ${container.querySelector('#kpiMin')?.textContent} / ${container.querySelector('#kpiAvg')?.textContent} / ${container.querySelector('#kpiMax')?.textContent} / ${container.querySelector('#kpiJitter')?.textContent}\n\n` +
      '```text\n' +
      samples.map((s) => `#${s.seq} [${s.status.toUpperCase()}] ${s.raw}`).join('\n') +
      '\n```';
    void copyToClipboard(buildEvidenceReport('Ping / Latência', hostInput.value.trim(), body), 'Evidência Ping copiada!');
  });

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    stopStream();

    samples = [];
    rawLines = [];
    errArea.innerHTML = '';
    tbody.innerHTML = '';
    rawEl.textContent = 'Iniciando...';
    refreshMetrics();

    const params = new URLSearchParams({
      host: hostInput.value.trim(),
      mode: modeSelect.value,
      count: countInput.value,
      size: sizeInput.value,
      port: portInput.value,
    });

    startBtn.disabled = true;
    stopBtn.disabled = false;
    stateBadge.textContent = 'Executando...';
    stateBadge.className = 'badge badge-accent';

    const es = new EventSource(`/api/network/ping/stream?${params.toString()}`);
    activeSource = es;

    es.addEventListener('line', (ev) => {
      const payload = JSON.parse((ev as MessageEvent).data) as { line: string };
      rawLines.push(payload.line);
      rawEl.textContent = rawLines.join('\n');
    });

    es.addEventListener('sample', (ev) => {
      const sample = JSON.parse((ev as MessageEvent).data) as PingSample;
      samples.push(sample);
      if (modeSelect.value === 'tcp') {
        rawLines.push(sample.raw);
        rawEl.textContent = rawLines.join('\n');
      }
      const badge =
        sample.status === 'ok'
          ? '<span class="badge badge-ok">OK</span>'
          : sample.status === 'timeout'
            ? '<span class="badge badge-warn">TIMEOUT</span>'
            : '<span class="badge badge-err">ERRO</span>';

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="mono">${sample.seq}</td>
        <td>${badge}</td>
        <td class="mono">${esc(sample.ip ?? sample.host)}</td>
        <td class="mono">${sample.timeMs !== null ? `${sample.timeMs} ms` : '—'}</td>
        <td class="mono">${sample.ttl ?? '—'}</td>
        <td class="mono small muted">${esc(sample.raw)}</td>
      `;
      tbody.appendChild(tr);
      refreshMetrics();
    });

    es.addEventListener('done', (ev) => {
      const summary = JSON.parse((ev as MessageEvent).data) as PingSummary;
      refreshMetrics(summary);
      stopStream('Concluído');
      stateBadge.className = 'badge badge-ok';
    });

    es.addEventListener('error', (ev) => {
      const me = ev as MessageEvent;
      if (me.data) {
        const payload = JSON.parse(me.data) as { message: string };
        errArea.innerHTML = `<div class="alert alert-err mt-3">${esc(payload.message)}</div>`;
      }
      stopStream('Finalizado');
    });
  });

  return () => stopStream();
}

// ============================================================================
// 2. TRACEROUTE (STREAMING)
// ============================================================================

export function renderTracerouteView(container: HTMLElement, prefill?: string): () => void {
  let activeSource: EventSource | null = null;

  container.innerHTML = `
    <div class="card">
      <form id="traceForm" class="form-row">
        <div class="field lg">
          <label for="traceHost">Host ou IP de Destino</label>
          <input type="text" id="traceHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 1.1.1.1 ou dominio.com" required />
        </div>
        <div class="field sm">
          <label for="traceMaxHops">Máx. Saltos</label>
          <input type="number" id="traceMaxHops" value="20" min="1" max="40" />
        </div>
        <label class="checkbox-label">
          <input type="checkbox" id="traceResolve" />
          Resolver DNS reverso (mais lento)
        </label>
        <button type="submit" class="btn btn-primary" id="traceStartBtn">Rastrear Rota</button>
        <button type="button" class="btn btn-danger" id="traceStopBtn" disabled>Parar</button>
      </form>
    </div>

    <div id="traceError"></div>

    <div class="card mt-3">
      <div class="card-header">
        <h3 class="card-title">Saltos (Hops)</h3>
        <span class="badge badge-neutral" id="traceState">Pronto</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Salto</th>
              <th>Host / IP</th>
              <th>RTT 1</th>
              <th>RTT 2</th>
              <th>RTT 3</th>
              <th>Média</th>
            </tr>
          </thead>
          <tbody id="traceBody">
            <tr><td colspan="6" class="muted">Inicie um traceroute para mapear os roteadores até o destino.</td></tr>
          </tbody>
        </table>
      </div>
      <details class="mt-3">
        <summary class="small muted" style="cursor:pointer">Saída bruta do comando</summary>
        <pre class="terminal-box mt-2" id="traceRaw">(vazio)</pre>
      </details>
    </div>
  `;

  const form = container.querySelector<HTMLFormElement>('#traceForm')!;
  const hostInput = container.querySelector<HTMLInputElement>('#traceHost')!;
  const maxHopsInput = container.querySelector<HTMLInputElement>('#traceMaxHops')!;
  const resolveCheck = container.querySelector<HTMLInputElement>('#traceResolve')!;
  const startBtn = container.querySelector<HTMLButtonElement>('#traceStartBtn')!;
  const stopBtn = container.querySelector<HTMLButtonElement>('#traceStopBtn')!;
  const stateBadge = container.querySelector<HTMLElement>('#traceState')!;
  const tbody = container.querySelector<HTMLElement>('#traceBody')!;
  const rawEl = container.querySelector<HTMLElement>('#traceRaw')!;
  const errEl = container.querySelector<HTMLElement>('#traceError')!;

  const stop = (label = 'Parado') => {
    if (activeSource) {
      activeSource.close();
      activeSource = null;
    }
    startBtn.disabled = false;
    stopBtn.disabled = true;
    stateBadge.textContent = label;
    stateBadge.className = 'badge badge-neutral';
  };

  stopBtn.addEventListener('click', () => stop('Interrompido'));

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    stop();
    tbody.innerHTML = '';
    errEl.innerHTML = '';
    const rawLines: string[] = [];
    rawEl.textContent = 'Rastreando rota...';

    const params = new URLSearchParams({
      host: hostInput.value.trim(),
      maxHops: maxHopsInput.value,
      resolve: String(resolveCheck.checked),
    });

    startBtn.disabled = true;
    stopBtn.disabled = false;
    stateBadge.textContent = 'Rastreando...';
    stateBadge.className = 'badge badge-accent';

    const es = new EventSource(`/api/network/traceroute/stream?${params.toString()}`);
    activeSource = es;

    es.addEventListener('line', (ev) => {
      const { line } = JSON.parse((ev as MessageEvent).data) as { line: string };
      rawLines.push(line);
      rawEl.textContent = rawLines.join('\n');
    });

    es.addEventListener('hop', (ev) => {
      const hop = JSON.parse((ev as MessageEvent).data) as TracerouteHop;
      const fmtRtt = (v: number | null | undefined) => (v == null ? '<span class="muted">*</span>' : `${v} ms`);
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="mono">${hop.hop}</td>
        <td class="mono">${hop.timeout ? '<span class="badge badge-warn">* Timeout</span>' : `${esc(hop.host)}${hop.ip && hop.ip !== hop.host ? ` <span class="muted">(${esc(hop.ip)})</span>` : ''}`}</td>
        <td class="mono">${fmtRtt(hop.rttsMs[0])}</td>
        <td class="mono">${fmtRtt(hop.rttsMs[1])}</td>
        <td class="mono">${fmtRtt(hop.rttsMs[2])}</td>
        <td class="mono">${hop.avgMs !== null ? `<strong>${hop.avgMs} ms</strong>` : '—'}</td>
      `;
      tbody.appendChild(tr);
    });

    es.addEventListener('done', () => {
      stop('Concluído');
      stateBadge.className = 'badge badge-ok';
    });

    es.addEventListener('error', (ev) => {
      const me = ev as MessageEvent;
      if (me.data) {
        const { message } = JSON.parse(me.data) as { message: string };
        errEl.innerHTML = `<div class="alert alert-err mt-3">${esc(message)}</div>`;
      }
      stop('Finalizado');
    });
  });

  return () => stop();
}

// ============================================================================
// 3. DNS LOOKUP & PROPAGACAO MULTI-RESOLVERS
// ============================================================================

export function renderDnsView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <form id="dnsForm" class="form-row">
        <div class="field lg">
          <label for="dnsHost">Domínio ou IP (para PTR)</label>
          <input type="text" id="dnsHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: dominio.com, 8.8.8.8, _sip._udp.dominio.com" required />
        </div>
        <div class="field sm">
          <label for="dnsType">Registro</label>
          <select id="dnsType">
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="MX">MX</option>
            <option value="TXT">TXT</option>
            <option value="CNAME">CNAME</option>
            <option value="NS">NS</option>
            <option value="SOA">SOA</option>
            <option value="SRV">SRV</option>
            <option value="PTR">PTR (Reverso)</option>
            <option value="CAA">CAA</option>
            <option value="NAPTR">NAPTR</option>
            <option value="ANY">ANY</option>
          </select>
        </div>
        <div class="field md">
          <label for="dnsServer">Resolver DNS</label>
          <select id="dnsServer">
            <option value="system">Sistema (Padrão)</option>
            <option value="1.1.1.1">1.1.1.1 (Cloudflare)</option>
            <option value="8.8.8.8">8.8.8.8 (Google)</option>
            <option value="9.9.9.9">9.9.9.9 (Quad9)</option>
            <option value="208.67.222.222">208.67.222.222 (OpenDNS)</option>
            <option value="custom">IP Customizado...</option>
          </select>
        </div>
        <div class="field md" id="dnsCustomWrap" style="display:none">
          <label for="dnsCustomIp">IP do DNS Interno</label>
          <input type="text" id="dnsCustomIp" class="mono" placeholder="Ex: 192.168.0.1" />
        </div>
        <button type="submit" class="btn btn-primary" id="dnsRunBtn">Consultar</button>
        <button type="button" class="btn btn-secondary" id="dnsCompareBtn">Comparar 5 DNS</button>
      </form>
    </div>

    <div id="dnsOutput" class="mt-3"></div>
  `;

  const form = container.querySelector<HTMLFormElement>('#dnsForm')!;
  const hostInput = container.querySelector<HTMLInputElement>('#dnsHost')!;
  const typeSelect = container.querySelector<HTMLSelectElement>('#dnsType')!;
  const serverSelect = container.querySelector<HTMLSelectElement>('#dnsServer')!;
  const customWrap = container.querySelector<HTMLElement>('#dnsCustomWrap')!;
  const customIp = container.querySelector<HTMLInputElement>('#dnsCustomIp')!;
  const output = container.querySelector<HTMLElement>('#dnsOutput')!;

  serverSelect.addEventListener('change', () => {
    customWrap.style.display = serverSelect.value === 'custom' ? '' : 'none';
  });

  container.querySelectorAll<HTMLButtonElement>('[data-dns]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [h, t] = (btn.getAttribute('data-dns') ?? '').split('|');
      hostInput.value = h ?? '';
      typeSelect.value = t ?? 'A';
    });
  });

  const formatRecord = (rec: unknown): string => {
    if (typeof rec === 'string') return rec;
    if (Array.isArray(rec)) return rec.join('');
    if (rec && typeof rec === 'object') return JSON.stringify(rec);
    return String(rec);
  };

  const renderSingle = (res: DnsQueryResult) => {
    const textForCopy = res.records.map(formatRecord).join('\n');
    return `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title mono">${esc(res.host)} <span class="badge badge-accent">${esc(res.type)}</span></h3>
            <p class="card-desc">Resolver: ${esc(res.server)} • Tempo: ${res.durationMs} ms</p>
          </div>
          ${textForCopy ? `<button class="btn btn-secondary btn-sm" data-copy="${esc(textForCopy)}">Copiar</button>` : ''}
        </div>
        ${
          res.error
            ? `<div class="alert alert-err">${esc(res.error)}</div>`
            : res.records.length === 0
              ? `<div class="alert alert-warn">Nenhum registro encontrado.</div>`
              : `<div class="table-wrap"><table><thead><tr><th>#</th><th>Valor do Registro</th></tr></thead><tbody>${res.records
                  .map((r, i) => `<tr><td class="mono muted">${i + 1}</td><td class="mono">${esc(formatRecord(r))}</td></tr>`)
                  .join('')}</tbody></table></div>`
        }
      </div>
    `;
  };

  const execute = async (compare: boolean) => {
    output.innerHTML = `<div class="card muted">Consultando DNS...</div>`;
    try {
      const server = serverSelect.value === 'custom' ? customIp.value.trim() : serverSelect.value;
      if (compare) {
        const res = await apiPost<{ compare: true; results: DnsQueryResult[] }>('/api/network/dns', {
          host: hostInput.value.trim(),
          type: typeSelect.value,
          compare: true,
        });
        output.innerHTML = `
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Comparação de Propagação DNS — <span class="mono">${esc(hostInput.value.trim())} (${esc(typeSelect.value)})</span></h3>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr><th>Resolver</th><th>Tempo</th><th>Status</th><th>Respostas</th></tr>
                </thead>
                <tbody>
                  ${res.results
                    .map(
                      (r) => `
                    <tr>
                      <td class="mono">${esc(r.server)}</td>
                      <td class="mono">${r.durationMs} ms</td>
                      <td>${r.error ? '<span class="badge badge-err">Erro</span>' : `<span class="badge badge-ok">${r.records.length} reg.</span>`}</td>
                      <td class="mono small">${r.error ? esc(r.error) : r.records.map((x) => esc(formatRecord(x))).join('<br/>')}</td>
                    </tr>`,
                    )
                    .join('')}
                </tbody>
              </table>
            </div>
          </div>
        `;
      } else {
        const res = await apiPost<DnsQueryResult>('/api/network/dns', {
          host: hostInput.value.trim(),
          type: typeSelect.value,
          server,
        });
        output.innerHTML = renderSingle(res);
        bindCopyButtons(output);
      }
    } catch (err) {
      output.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  };

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    void execute(false);
  });

  container.querySelector('#dnsCompareBtn')?.addEventListener('click', () => {
    void execute(true);
  });
}

// ============================================================================
// 4. CALCULADORA IPV4 / CIDR & DIVISOR VLSM
// ============================================================================

export function renderSubnetView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-tab="cidr">Calculadora CIDR / Máscara</button>
      <button class="tab-btn" data-tab="vlsm">Planejador VLSM (Sub-redes)</button>
    </div>

    <div id="tabCidr">
      <div class="card">
        <form id="subnetForm" class="form-row">
          <div class="field lg">
            <label for="cidrInput">Endereço IPv4 / Prefixo CIDR</label>
            <input type="text" id="cidrInput" class="mono" value="" placeholder="Ex: 192.168.10.0/24" required />
          </div>
          <div class="field md">
            <label for="cidrSlider">Prefixo: <strong id="cidrSliderVal">/24</strong></label>
            <input type="range" id="cidrSlider" min="0" max="32" value="24" />
          </div>
          <button type="submit" class="btn btn-primary">Calcular</button>
        </form>
      </div>
      <div id="subnetResult" class="mt-3"></div>
    </div>

    <div id="tabVlsm" style="display:none">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Divisor de Sub-redes VLSM</h3>
            <p class="card-desc">Informe o bloco pai e os departamentos/VLANs com a quantidade de hosts necessários.</p>
          </div>
        </div>
        <div class="form-row">
          <div class="field md">
            <label for="vlsmBase">Bloco Base (CIDR)</label>
            <input type="text" id="vlsmBase" class="mono" value="" placeholder="Ex: 192.168.10.0/24" />
          </div>
          <button type="button" class="btn btn-secondary" id="vlsmAddRow">+ Adicionar VLAN</button>
          <button type="button" class="btn btn-primary" id="vlsmCalcBtn">Calcular Alocação VLSM</button>
        </div>

        <div id="vlsmRows" class="mt-3 grid"></div>
      </div>
      <div id="vlsmResult" class="mt-3"></div>
    </div>
  `;

  // Tabs
  const tabCidr = container.querySelector<HTMLElement>('#tabCidr')!;
  const tabVlsm = container.querySelector<HTMLElement>('#tabVlsm')!;
  container.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      container.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const isCidr = btn.getAttribute('data-tab') === 'cidr';
      tabCidr.style.display = isCidr ? '' : 'none';
      tabVlsm.style.display = isCidr ? 'none' : '';
    });
  });

  const cidrInput = container.querySelector<HTMLInputElement>('#cidrInput')!;
  const cidrSlider = container.querySelector<HTMLInputElement>('#cidrSlider')!;
  const cidrSliderVal = container.querySelector<HTMLElement>('#cidrSliderVal')!;
  const subnetResult = container.querySelector<HTMLElement>('#subnetResult')!;

  const calcCidr = async () => {
    try {
      const info = await apiPost<SubnetInfo>('/api/network/subnet', { cidr: cidrInput.value.trim() });
      cidrSlider.value = String(info.cidr);
      cidrSliderVal.textContent = `/${info.cidr}`;

      const copySummary = `Rede: ${info.networkAddress}/${info.cidr}\nMáscara: ${info.netmask}\nWildcard: ${info.wildcardMask}\nFaixa: ${info.firstHost} - ${info.lastHost}\nBroadcast: ${info.broadcastAddress}\nHosts úteis: ${info.usableHosts}`;

      subnetResult.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title mono">${esc(info.networkAddress)}/${info.cidr}</h3>
              <p class="card-desc">${esc(info.ipClass)} • ${esc(info.scope)}</p>
            </div>
            <button class="btn btn-secondary btn-sm" data-copy="${esc(copySummary)}">Copiar Resumo</button>
          </div>
          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">Endereço de Rede</span><span class="kv-val">${esc(info.networkAddress)}/${info.cidr}</span></div>
            <div class="kv-item"><span class="kv-key">Broadcast</span><span class="kv-val">${esc(info.broadcastAddress)}</span></div>
            <div class="kv-item"><span class="kv-key">Primeiro Host</span><span class="kv-val">${esc(info.firstHost)}</span></div>
            <div class="kv-item"><span class="kv-key">Último Host</span><span class="kv-val">${esc(info.lastHost)}</span></div>
            <div class="kv-item"><span class="kv-key">Máscara Decimal</span><span class="kv-val">${esc(info.netmask)}</span></div>
            <div class="kv-item"><span class="kv-key">Wildcard Mask (ACL)</span><span class="kv-val">${esc(info.wildcardMask)}</span></div>
            <div class="kv-item"><span class="kv-key">Hosts Utilizáveis</span><span class="kv-val">${info.usableHosts.toLocaleString('pt-BR')} <span class="muted small">(total: ${info.totalAddresses.toLocaleString('pt-BR')})</span></span></div>
            <div class="kv-item"><span class="kv-key">Hexadecimal</span><span class="kv-val">${esc(info.hexIp)}</span></div>
          </div>
          <div class="mt-3 terminal-box">IP:      ${esc(info.binaryIp)}
Máscara: ${esc(info.binaryMask)}
Rede:    ${esc(info.binaryNetwork)}</div>
        </div>
      `;
      bindCopyButtons(subnetResult);
    } catch (err) {
      subnetResult.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  };

  container.querySelector('#subnetForm')?.addEventListener('submit', (e) => {
    e.preventDefault();
    void calcCidr();
  });

  cidrSlider.addEventListener('input', () => {
    const ipPart = cidrInput.value.split('/')[0] || '192.168.10.0';
    cidrInput.value = `${ipPart}/${cidrSlider.value}`;
    cidrSliderVal.textContent = `/${cidrSlider.value}`;
    void calcCidr();
  });

  container.querySelectorAll<HTMLButtonElement>('[data-cidr]').forEach((btn) => {
    btn.addEventListener('click', () => {
      cidrInput.value = btn.getAttribute('data-cidr') ?? '';
      void calcCidr();
    });
  });

  // VLSM rows
  const vlsmRows = container.querySelector<HTMLElement>('#vlsmRows')!;
  const vlsmResult = container.querySelector<HTMLElement>('#vlsmResult')!;

  const addVlsmRow = (name = '', hosts = '') => {
    const row = document.createElement('div');
    row.className = 'form-row vlsm-row';
    row.innerHTML = `
      <div class="field lg">
        <input type="text" class="vlsm-name" value="${esc(name)}" placeholder="Nome da VLAN / Rede" />
      </div>
      <div class="field sm">
        <input type="number" class="vlsm-hosts" value="${esc(hosts)}" min="1" placeholder="Hosts" />
      </div>
      <button type="button" class="btn btn-secondary btn-sm vlsm-del">Remover</button>
    `;
    row.querySelector('.vlsm-del')?.addEventListener('click', () => row.remove());
    vlsmRows.appendChild(row);
  };

  addVlsmRow();

  container.querySelector('#vlsmAddRow')?.addEventListener('click', () => addVlsmRow());

  container.querySelector('#vlsmCalcBtn')?.addEventListener('click', async () => {
    const baseCidr = (container.querySelector<HTMLInputElement>('#vlsmBase')?.value ?? '').trim();
    const demands: Array<{ name: string; hosts: number }> = [];
    vlsmRows.querySelectorAll('.vlsm-row').forEach((r) => {
      const name = (r.querySelector<HTMLInputElement>('.vlsm-name')?.value ?? '').trim() || 'VLAN';
      const hosts = Number.parseInt(r.querySelector<HTMLInputElement>('.vlsm-hosts')?.value ?? '0', 10);
      if (hosts > 0) demands.push({ name, hosts });
    });

    try {
      const res = await apiPost<VlsmResponse>('/api/network/vlsm', { baseCidr, demands });
      const pct = res.totalCapacity > 0 ? Math.min(100, Math.round((res.usedAddresses / res.totalCapacity) * 100)) : 0;
      vlsmResult.innerHTML = `
        ${res.error ? `<div class="alert alert-err">${esc(res.error)}</div>` : ''}
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Plano VLSM — <span class="mono">${esc(res.baseNetwork)}</span></h3>
              <p class="card-desc">Uso do bloco: ${res.usedAddresses} / ${res.totalCapacity} IPs (${pct}%)</p>
            </div>
          </div>
          <div class="bar-track mb-3"><div class="bar-fill ${pct > 90 ? 'warn' : 'ok'}" style="width:${pct}%"></div></div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>VLAN / Nome</th><th>Pedido</th><th>Rede / CIDR</th><th>Máscara</th><th>Faixa Útil</th><th>Broadcast</th><th>Sobras</th></tr>
              </thead>
              <tbody>
                ${res.allocations
                  .map(
                    (a) => `
                  <tr>
                    <td><strong>${esc(a.name)}</strong></td>
                    <td class="mono">${a.requestedHosts}</td>
                    <td class="mono"><span class="badge badge-accent">${esc(a.network)}</span></td>
                    <td class="mono">${esc(a.netmask)}</td>
                    <td class="mono">${esc(a.firstHost)} – ${esc(a.lastHost)}</td>
                    <td class="mono">${esc(a.broadcast)}</td>
                    <td class="mono muted">+${a.waste}</td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;
    } catch (err) {
      vlsmResult.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });

  // Aguarda entrada do usuário para calcular
}

// ============================================================================
// 5. SCANNER DE PORTAS TCP & BANNER GRABBING
// ============================================================================

export function renderPortScanView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <form id="scanForm" class="form-row">
        <div class="field md">
          <label for="scanHost">Host ou IP</label>
          <input type="text" id="scanHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 192.168.1.1" required />
        </div>
        <div class="field lg">
          <label for="scanPorts">Portas (ex: 22,80,443,5060 ou 8000-8090)</label>
          <input type="text" id="scanPorts" class="mono" value="" placeholder="Ex: 22,80,443,5060 ou 8000-8090" required />
        </div>
        <div class="field sm">
          <label for="scanTimeout">Timeout (ms)</label>
          <input type="number" id="scanTimeout" value="1200" min="200" max="5000" />
        </div>
        <label class="checkbox-label">
          <input type="checkbox" id="scanBanner" checked />
          Banner Grabbing
        </label>
        <button type="submit" class="btn btn-primary" id="scanBtn">Escanear</button>
      </form>
    </div>

    <div id="scanOutput" class="mt-3"></div>
  `;

  const form = container.querySelector<HTMLFormElement>('#scanForm')!;
  const hostInput = container.querySelector<HTMLInputElement>('#scanHost')!;
  const portsInput = container.querySelector<HTMLInputElement>('#scanPorts')!;
  const timeoutInput = container.querySelector<HTMLInputElement>('#scanTimeout')!;
  const bannerCheck = container.querySelector<HTMLInputElement>('#scanBanner')!;
  const scanBtn = container.querySelector<HTMLButtonElement>('#scanBtn')!;
  const output = container.querySelector<HTMLElement>('#scanOutput')!;

  container.querySelectorAll<HTMLButtonElement>('[data-ports]').forEach((btn) => {
    btn.addEventListener('click', () => {
      portsInput.value = btn.getAttribute('data-ports') ?? '';
    });
  });

  let lastResult: PortScanResponse | null = null;
  let onlyOpen = false;

  const renderResult = () => {
    if (!lastResult) return;
    const rows = onlyOpen ? lastResult.results.filter((r) => r.open) : lastResult.results;
    output.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Alvo</div><div class="kpi-value" style="font-size:15px">${esc(lastResult.host)}</div><div class="small muted mono">${esc(lastResult.resolvedIp ?? '')}</div></div>
        <div class="kpi"><div class="kpi-label">Portas Testadas</div><div class="kpi-value">${lastResult.scannedCount}</div></div>
        <div class="kpi"><div class="kpi-label">Portas Abertas</div><div class="kpi-value ${lastResult.openCount > 0 ? 'ok' : 'warn'}">${lastResult.openCount}</div></div>
        <div class="kpi"><div class="kpi-label">Duração</div><div class="kpi-value accent">${lastResult.durationMs} ms</div></div>
      </div>
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Resultados TCP</h3>
          <div class="flex-gap">
            <button type="button" class="btn btn-secondary btn-sm" id="scanCopyEvBtn">Copiar Evidência</button>
            <label class="checkbox-label" style="padding:0">
              <input type="checkbox" id="filterOpenOnly" ${onlyOpen ? 'checked' : ''} />
              Mostrar apenas abertas (${lastResult.openCount})
            </label>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Porta</th><th>Serviço</th><th>Estado</th><th>RTT</th><th>Banner / Detalhe</th></tr>
            </thead>
            <tbody>
              ${
                rows.length === 0
                  ? '<tr><td colspan="5" class="muted">Nenhuma porta aberta encontrada neste filtro.</td></tr>'
                  : rows
                      .map(
                        (r) => `
                  <tr>
                    <td class="mono"><strong>${r.port}</strong></td>
                    <td>${esc(r.service)}</td>
                    <td>${r.open ? '<span class="badge badge-ok">ABERTA</span>' : '<span class="badge badge-neutral">FECHADA</span>'}</td>
                    <td class="mono">${r.rttMs} ms</td>
                    <td class="mono small muted">${r.banner ? esc(r.banner) : esc(r.error ?? '—')}</td>
                  </tr>`,
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `;
    output.querySelector<HTMLInputElement>('#filterOpenOnly')?.addEventListener('change', (ev) => {
      onlyOpen = (ev.target as HTMLInputElement).checked;
      renderResult();
    });
    output.querySelector('#scanCopyEvBtn')?.addEventListener('click', () => {
      if (!lastResult) return;
      const openRows = lastResult.results.filter((r) => r.open);
      const md =
        `Portas testadas: ${lastResult.scannedCount} | Abertas: ${lastResult.openCount} | Duração: ${lastResult.durationMs} ms\n\n` +
        (openRows.length
          ? openRows.map((r) => `- **TCP/${r.port}** (${r.service}) — ${r.rttMs} ms${r.banner ? ` | Banner: \`${r.banner}\`` : ''}`).join('\n')
          : 'Nenhuma porta aberta detectada.');
      void copyToClipboard(buildEvidenceReport('Scanner de Portas TCP', `${lastResult.host} (${lastResult.resolvedIp ?? ''})`, md), 'Evidência Port Scan copiada!');
    });
  };

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    scanBtn.disabled = true;
    output.innerHTML = `<div class="card muted">Escaneando portas TCP em ${esc(hostInput.value.trim())}...</div>`;
    try {
      lastResult = await apiPost<PortScanResponse>('/api/network/portscan', {
        host: hostInput.value.trim(),
        ports: portsInput.value.trim(),
        timeoutMs: Number.parseInt(timeoutInput.value, 10),
        grabBanner: bannerCheck.checked,
      });
      renderResult();
    } catch (err) {
      output.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      scanBtn.disabled = false;
    }
  });
}

// ============================================================================
// 6. WHOIS, MAC OUI & WAKE-ON-LAN
// ============================================================================

export function renderWhoisMacWolView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-tab="whois">WHOIS (Domínio / IP / ASN)</button>
      <button class="tab-btn" data-tab="mac">MAC Address &amp; Fabricante (OUI)</button>
      <button class="tab-btn" data-tab="wol">Wake-on-LAN (Ligar Host)</button>
    </div>

    <div id="panelWhois">
      <div class="card">
        <form id="whoisForm" class="form-row">
          <div class="field lg">
            <label for="whoisQuery">Domínio, IP ou ASN</label>
            <input type="text" id="whoisQuery" class="mono" value="" placeholder="Ex: dominio.com.br, 8.8.8.8, AS15169" required />
          </div>
          <button type="submit" class="btn btn-primary" id="whoisBtn">Consultar WHOIS</button>
        </form>
      </div>
      <div id="whoisOutput" class="mt-3"></div>
    </div>

    <div id="panelMac" style="display:none">
      <div class="card">
        <form id="macForm" class="form-row">
          <div class="field lg">
            <label for="macInput">Endereço MAC (qualquer formato)</label>
            <input type="text" id="macInput" class="mono" value="" placeholder="Ex: AA:BB:CC:DD:EE:FF ou aabb.ccdd.eeff" required />
          </div>
          <label class="checkbox-label">
            <input type="checkbox" id="macOnline" checked />
            Consultar API MACVendors.com (online + cache)
          </label>
          <button type="submit" class="btn btn-primary" id="macBtn">Analisar MAC</button>
        </form>
      </div>
      <div id="macOutput" class="mt-3"></div>
    </div>

    <div id="panelWol" style="display:none">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Wake-on-LAN (Magic Packet UDP)</h3>
            <p class="card-desc">Envia um pacote mágico (6x FF + 16x MAC) via broadcast UDP na LAN para ligar servidores ou estações.</p>
          </div>
        </div>
        <form id="wolForm" class="form-row">
          <div class="field lg">
            <label for="wolMac">MAC de Destino</label>
            <input type="text" id="wolMac" class="mono" placeholder="AA:BB:CC:DD:EE:FF" required />
          </div>
          <div class="field md">
            <label for="wolBroadcast">IP Broadcast</label>
            <input type="text" id="wolBroadcast" class="mono" value="255.255.255.255" />
          </div>
          <div class="field sm">
            <label for="wolPort">Porta UDP</label>
            <input type="number" id="wolPort" value="9" min="1" max="65535" />
          </div>
          <button type="submit" class="btn btn-primary">Enviar Magic Packet</button>
        </form>
      </div>
      <div id="wolOutput" class="mt-3"></div>
    </div>
  `;

  const panels: Record<string, HTMLElement> = {
    whois: container.querySelector('#panelWhois')!,
    mac: container.querySelector('#panelMac')!,
    wol: container.querySelector('#panelWol')!,
  };

  container.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      container.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.getAttribute('data-tab')!;
      for (const [k, el] of Object.entries(panels)) {
        el.style.display = k === target ? '' : 'none';
      }
    });
  });

  // WHOIS
  const whoisQuery = container.querySelector<HTMLInputElement>('#whoisQuery')!;
  const whoisOut = container.querySelector<HTMLElement>('#whoisOutput')!;
  container.querySelectorAll<HTMLButtonElement>('[data-wq]').forEach((b) => {
    b.addEventListener('click', () => {
      whoisQuery.value = b.getAttribute('data-wq') ?? '';
    });
  });

  container.querySelector('#whoisForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    whoisOut.innerHTML = `<div class="card muted">Consultando WHOIS (porta 43)...</div>`;
    try {
      const res = await apiPost<WhoisResponse>('/api/network/whois', { query: whoisQuery.value.trim() });
      const topFields = Object.entries(res.parsed).slice(0, 12);
      whoisOut.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title mono">${esc(res.query)}</h3>
              <p class="card-desc">Servidor: ${esc(res.server)} (${res.durationMs} ms) • Cadeia: ${esc(res.referrals.join(' → '))}</p>
            </div>
            <button class="btn btn-secondary btn-sm" id="copyWhoisBtn">Copiar Bruto</button>
          </div>
          ${
            topFields.length
              ? `<div class="kv-grid mb-3">${topFields
                  .map(([k, vals]) => `<div class="kv-item"><span class="kv-key">${esc(k)}</span><span class="kv-val">${esc(vals.slice(0, 3).join(' | '))}</span></div>`)
                  .join('')}</div>`
              : ''
          }
          <pre class="terminal-box">${esc(res.raw)}</pre>
        </div>
      `;
      whoisOut.querySelector('#copyWhoisBtn')?.addEventListener('click', () => void copyToClipboard(res.raw));
    } catch (err) {
      whoisOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });

  // MAC
  const macInput = container.querySelector<HTMLInputElement>('#macInput')!;
  const macOnline = container.querySelector<HTMLInputElement>('#macOnline')!;
  const macBtn = container.querySelector<HTMLButtonElement>('#macBtn')!;
  const macOut = container.querySelector<HTMLElement>('#macOutput')!;
  const runMac = async () => {
    macBtn.disabled = true;
    macOut.innerHTML = `<div class="card muted">Consultando fabricante OUI / MACVendors...</div>`;
    try {
      const res = await apiPost<MacLookupResponse>('/api/network/mac', {
        mac: macInput.value.trim(),
        online: macOnline.checked,
      });
      const sourceLabels: Record<string, string> = {
        macvendors: 'MACVendors API',
        cache: 'Cache Local (MACVendors)',
        offline: 'Base Offline',
        laa: 'MAC Local (LAA)',
        unknown: 'Não encontrado',
      };
      const srcBadge = res.vendorSource
        ? `<span class="badge ${res.vendorSource === 'unknown' ? 'badge-warn' : 'badge-ok'}">${esc(sourceLabels[res.vendorSource] ?? res.vendorSource)}</span>`
        : '';

      macOut.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${esc(res.vendor)}</h3>
              <p class="card-desc">OUI: <span class="mono">${esc(res.oui)}</span> • ${res.isMulticast ? 'Multicast' : 'Unicast'} • ${res.isLocallyAdministered ? 'Local (LAA)' : 'Universal (UAA)'}</p>
            </div>
            ${srcBadge}
          </div>
          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">Padrão (Linux / MikroTik)</span><span class="kv-val">${esc(res.formats.colonUpper)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(res.formats.colonUpper)}">Copiar</button></div>
            <div class="kv-item"><span class="kv-key">Windows (Hífen)</span><span class="kv-val">${esc(res.formats.hyphenUpper)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(res.formats.hyphenUpper)}">Copiar</button></div>
            <div class="kv-item"><span class="kv-key">Cisco / Switch</span><span class="kv-val">${esc(res.formats.ciscoDot)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(res.formats.ciscoDot)}">Copiar</button></div>
            <div class="kv-item"><span class="kv-key">Sem Separadores</span><span class="kv-val">${esc(res.formats.plain)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(res.formats.plain)}">Copiar</button></div>
          </div>
        </div>
      `;
      bindCopyButtons(macOut);
    } catch (err) {
      macOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      macBtn.disabled = false;
    }
  };
  container.querySelectorAll<HTMLButtonElement>('[data-mac]').forEach((b) => {
    b.addEventListener('click', () => {
      macInput.value = b.getAttribute('data-mac') ?? '';
      void runMac();
    });
  });
  container.querySelector('#macForm')?.addEventListener('submit', (e) => {
    e.preventDefault();
    void runMac();
  });

  // WoL
  const wolOut = container.querySelector<HTMLElement>('#wolOutput')!;
  container.querySelector('#wolForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiPost<WolResponse>('/api/network/wol', {
        mac: container.querySelector<HTMLInputElement>('#wolMac')!.value.trim(),
        broadcastAddress: container.querySelector<HTMLInputElement>('#wolBroadcast')!.value.trim(),
        port: Number.parseInt(container.querySelector<HTMLInputElement>('#wolPort')!.value, 10),
      });
      wolOut.innerHTML = `<div class="alert alert-ok">Magic Packet (${res.bytesSent} bytes) enviado para <strong class="mono">${esc(res.mac)}</strong> via <span class="mono">${esc(res.broadcastAddress)}:${res.port}</span> em ${new Date(res.sentAt).toLocaleTimeString('pt-BR')}.</div>`;
    } catch (err) {
      wolOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });
}
