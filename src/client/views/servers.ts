import type {
  HostDiagnosticsResponse,
  HttpInspectResponse,
  MonitorCheckResult,
  MonitorTarget,
} from '../../shared/types.js';
import { apiGet, apiPost } from '../api.js';
import { buildEvidenceReport, copyToClipboard, esc, formatBytes, formatUptime } from '../utils.js';

// ============================================================================
// 1. INSPECTOR HTTP / HTTPS & CERTIFICADO SSL/TLS
// ============================================================================

export function renderHttpTlsView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <form id="httpForm" class="form-row">
        <div class="field sm">
          <label for="httpMethod">Método</label>
          <select id="httpMethod">
            <option value="GET">GET</option>
            <option value="HEAD">HEAD</option>
            <option value="OPTIONS">OPTIONS</option>
            <option value="POST">POST</option>
          </select>
        </div>
        <div class="field lg">
          <label for="httpUrl">URL HTTP / HTTPS</label>
          <input type="text" id="httpUrl" class="mono" value="${esc(prefill || '')}" placeholder="https://meuservidor.com.br" required />
        </div>
        <label class="checkbox-label">
          <input type="checkbox" id="httpRedirects" checked />
          Seguir redirects
        </label>
        <label class="checkbox-label">
          <input type="checkbox" id="httpInsecure" checked />
          Inspecionar TLS mesmo inválido
        </label>
        <button type="submit" class="btn btn-primary" id="httpBtn">Inspecionar</button>
      </form>
    </div>

    <div id="httpOut" class="mt-3"></div>
  `;

  const form = container.querySelector<HTMLFormElement>('#httpForm')!;
  const urlInput = container.querySelector<HTMLInputElement>('#httpUrl')!;
  const btn = container.querySelector<HTMLButtonElement>('#httpBtn')!;
  const out = container.querySelector<HTMLElement>('#httpOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-url]').forEach((b) => {
    b.addEventListener('click', () => {
      urlInput.value = b.getAttribute('data-url') ?? '';
    });
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Conectando e inspecionando HTTP/TLS...</div>`;

    try {
      const res = await apiPost<HttpInspectResponse>('/api/servers/http-inspect', {
        url: urlInput.value.trim(),
        method: container.querySelector<HTMLSelectElement>('#httpMethod')!.value,
        followRedirects: container.querySelector<HTMLInputElement>('#httpRedirects')!.checked,
        insecureTls: container.querySelector<HTMLInputElement>('#httpInsecure')!.checked,
      });

      const statusCls = res.statusCode < 300 ? 'ok' : res.statusCode < 400 ? 'accent' : res.statusCode < 500 ? 'warn' : 'err';

      const tlsCard = res.tls
        ? (() => {
            const tlsBadge =
              res.tls.status === 'ok'
                ? `<span class="badge badge-ok">Válido (${res.tls.daysRemaining} dias)</span>`
                : res.tls.status === 'warning'
                  ? `<span class="badge badge-warn">Expira em ${res.tls.daysRemaining} dias</span>`
                  : res.tls.status === 'critical'
                    ? `<span class="badge badge-err">CRÍTICO: ${res.tls.daysRemaining} dias</span>`
                    : `<span class="badge badge-err">EXPIRADO (${res.tls.daysRemaining}d)</span>`;

            return `
              <div class="card">
                <div class="card-header">
                  <div>
                    <h3 class="card-title">Certificado SSL / TLS</h3>
                    <p class="card-desc">Protocolo: <span class="mono">${esc(res.tls.protocol ?? 'N/A')}</span> • Cipher: <span class="mono">${esc(res.tls.cipher ?? 'N/A')}</span></p>
                  </div>
                  <div class="flex-gap">
                    ${tlsBadge}
                    ${res.tls.authorized ? '<span class="badge badge-ok">Cadeia Confiável</span>' : `<span class="badge badge-err">Não Confiável: ${esc(res.tls.authorizationError ?? 'Erro')}</span>`}
                  </div>
                </div>
                <div class="kv-grid">
                  <div class="kv-item"><span class="kv-key">Subject (CN)</span><span class="kv-val">${esc(res.tls.subject.CN ?? JSON.stringify(res.tls.subject))}</span></div>
                  <div class="kv-item"><span class="kv-key">Emissor (Issuer)</span><span class="kv-val">${esc(res.tls.issuer.O ?? res.tls.issuer.CN ?? JSON.stringify(res.tls.issuer))}</span></div>
                  <div class="kv-item"><span class="kv-key">Válido Desde</span><span class="kv-val">${esc(res.tls.validFrom)}</span></div>
                  <div class="kv-item"><span class="kv-key">Expira Em</span><span class="kv-val">${esc(res.tls.validTo)}</span></div>
                  <div class="kv-item"><span class="kv-key">Serial / Chave</span><span class="kv-val">${esc(res.tls.serialNumber)} ${res.tls.bits ? `(${res.tls.bits} bits)` : ''}</span></div>
                  <div class="kv-item"><span class="kv-key">Fingerprint SHA-256</span><span class="kv-val small">${esc(res.tls.fingerprint256)}</span></div>
                </div>
                ${
                  res.tls.sans.length
                    ? `<div class="mt-3"><div class="small muted mb-2">SANs (Subject Alternative Names — ${res.tls.sans.length}):</div><div class="terminal-box" style="max-height:110px">${esc(res.tls.sans.join(', '))}</div></div>`
                    : ''
                }
              </div>
            `;
          })()
        : '';

      out.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Status HTTP</div><div class="kpi-value ${statusCls}">${res.statusCode}</div><div class="small muted">${esc(res.statusMessage)}</div></div>
          <div class="kpi"><div class="kpi-label">IP Resolvido</div><div class="kpi-value" style="font-size:15px">${esc(res.resolvedIp ?? 'N/A')}</div><div class="small muted">${res.redirects.length} redirect(s)</div></div>
          <div class="kpi"><div class="kpi-label">DNS / TCP / TLS</div><div class="kpi-value accent" style="font-size:14px">${res.timings.dnsMs ?? '—'} / ${res.timings.tcpMs ?? '—'} / ${res.timings.tlsMs ?? '—'} ms</div></div>
          <div class="kpi"><div class="kpi-label">TTFB / Total</div><div class="kpi-value ok" style="font-size:15px">${res.timings.ttfbMs} / ${res.timings.totalMs} ms</div><div class="small muted">${formatBytes(res.bodySizeBytes)}</div></div>
        </div>

        ${
          res.redirects.length
            ? `<div class="card">
                <h3 class="card-title mb-2">Cadeia de Redirecionamento</h3>
                ${res.redirects.map((r) => `<div class="mono small">[${r.statusCode}] ${esc(r.from)} → ${esc(r.to)}</div>`).join('')}
              </div>`
            : ''
        }

        ${tlsCard}

        <div class="grid grid-2 mt-3">
          <div class="card">
            <h3 class="card-title mb-2">Cabeçalhos de Resposta</h3>
            <div class="table-wrap" style="max-height:360px;overflow:auto">
              <table>
                <thead><tr><th>Header</th><th>Valor</th></tr></thead>
                <tbody>
                  ${Object.entries(res.headers)
                    .map(([k, v]) => `<tr><td class="mono"><strong>${esc(k)}</strong></td><td class="mono small">${esc(Array.isArray(v) ? v.join(', ') : v)}</td></tr>`)
                    .join('')}
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Preview do Corpo (${formatBytes(res.bodySizeBytes)})</h3>
              <div class="flex-gap">
                <button class="btn btn-secondary btn-sm" id="copyHttpEvBtn">Copiar Evidência</button>
                <button class="btn btn-secondary btn-sm" id="copyBodyBtn">Copiar</button>
              </div>
            </div>
            <pre class="terminal-box">${esc(res.bodyPreview || '(corpo vazio)')}</pre>
          </div>
        </div>
      `;

      out.querySelector('#copyBodyBtn')?.addEventListener('click', () => void copyToClipboard(res.bodyPreview));
      out.querySelector('#copyHttpEvBtn')?.addEventListener('click', () => {
        const md =
          `- **Status:** HTTP ${res.statusCode} ${res.statusMessage} | **IP:** ${res.resolvedIp ?? 'N/A'}\n` +
          `- **Tempos:** DNS ${res.timings.dnsMs ?? '-'}ms | TCP ${res.timings.tcpMs ?? '-'}ms | TLS ${res.timings.tlsMs ?? '-'}ms | TTFB ${res.timings.ttfbMs}ms | Total ${res.timings.totalMs}ms\n` +
          (res.tls
            ? `- **TLS:** ${res.tls.protocol} | Válido até ${res.tls.validTo} (${res.tls.daysRemaining} dias) | Emissor: ${res.tls.issuer.O ?? res.tls.issuer.CN ?? 'N/A'}`
            : '');
        void copyToClipboard(buildEvidenceReport('Inspector HTTP / TLS', res.finalUrl, md), 'Evidência HTTP/TLS copiada!');
      });
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 2. MONITOR MULTI-ALVOS (WATCHDOG NOC)
// ============================================================================

const STORAGE_KEY = 'redetools_monitor_targets_v1';

const DEFAULT_TARGETS: MonitorTarget[] = [];

export function renderMonitorView(container: HTMLElement): () => void {
  let targets: MonitorTarget[] = [];
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    targets = saved ? (JSON.parse(saved) as MonitorTarget[]) : [...DEFAULT_TARGETS];
  } catch {
    targets = [...DEFAULT_TARGETS];
  }

  const history = new Map<string, { checks: number; up: number; last?: MonitorCheckResult }>();
  let timer: number | null = null;
  let running = false;

  const saveTargets = () => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(targets));
    } catch {
      // ignore
    }
  };

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Adicionar Alvo ao Watchdog NOC</h3>
          <p class="card-desc">Monitore simultaneamente portas TCP, URLs HTTP/HTTPS, servidores SIP (UDP) e hosts ICMP.</p>
        </div>
        <div class="flex-gap">
          <select id="monInterval">
            <option value="5000">Auto: 5s</option>
            <option value="15000" selected>Auto: 15s</option>
            <option value="30000">Auto: 30s</option>
            <option value="60000">Auto: 60s</option>
          </select>
          <button type="button" class="btn btn-primary" id="monCheckNowBtn">Verificar Agora</button>
          <button type="button" class="btn btn-secondary" id="monToggleAutoBtn">Iniciar Auto</button>
        </div>
      </div>

      <form id="monAddForm" class="form-row">
        <div class="field md">
          <label for="monName">Nome</label>
          <input type="text" id="monName" placeholder="Ex: PBX Matriz" required />
        </div>
        <div class="field sm">
          <label for="monType">Tipo</label>
          <select id="monType">
            <option value="tcp">TCP Porta</option>
            <option value="http">HTTP / HTTPS</option>
            <option value="sip">SIP OPTIONS (UDP)</option>
            <option value="icmp">ICMP Ping</option>
          </select>
        </div>
        <div class="field lg">
          <label for="monHost">Host / IP ou URL</label>
          <input type="text" id="monHost" class="mono" placeholder="Ex: 192.168.1.1 ou https://app.empresa.com" required />
        </div>
        <div class="field sm" id="monPortWrap">
          <label for="monPort">Porta</label>
          <input type="number" id="monPort" value="443" min="1" max="65535" />
        </div>
        <button type="submit" class="btn btn-secondary">+ Adicionar</button>
      </form>
    </div>

    <div class="kpi-grid mt-3" id="monKpis">
      <div class="kpi"><div class="kpi-label">Total de Alvos</div><div class="kpi-value" id="monTotal">0</div></div>
      <div class="kpi"><div class="kpi-label">Online (UP)</div><div class="kpi-value ok" id="monUp">0</div></div>
      <div class="kpi"><div class="kpi-label">Offline (DOWN)</div><div class="kpi-value err" id="monDown">0</div></div>
      <div class="kpi"><div class="kpi-label">Última Varredura</div><div class="kpi-value" style="font-size:15px" id="monLastAt">—</div></div>
    </div>

    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Estado</th><th>Nome</th><th>Tipo</th><th>Alvo</th><th>Latência</th><th>Uptime</th><th>Detalhe</th><th>Ação</th></tr>
          </thead>
          <tbody id="monTableBody"></tbody>
        </table>
      </div>
    </div>
  `;

  const typeSel = container.querySelector<HTMLSelectElement>('#monType')!;
  const portWrap = container.querySelector<HTMLElement>('#monPortWrap')!;
  const portInput = container.querySelector<HTMLInputElement>('#monPort')!;
  const tbody = container.querySelector<HTMLElement>('#monTableBody')!;
  const toggleBtn = container.querySelector<HTMLButtonElement>('#monToggleAutoBtn')!;
  const intervalSel = container.querySelector<HTMLSelectElement>('#monInterval')!;

  const syncPortVisibility = () => {
    const t = typeSel.value;
    portWrap.style.display = t === 'tcp' || t === 'sip' ? '' : 'none';
    if (t === 'sip') portInput.value = '5060';
    else if (t === 'tcp') portInput.value = '443';
  };
  typeSel.addEventListener('change', syncPortVisibility);

  const renderTable = () => {
    let upCount = 0;
    let downCount = 0;

    tbody.innerHTML = targets.length
      ? targets
          .map((t) => {
            const h = history.get(t.id);
            const last = h?.last;
            if (last) {
              if (last.up) upCount++;
              else downCount++;
            }
            const pct = h && h.checks > 0 ? `${Math.round((h.up / h.checks) * 100)}%` : '—';
            const badge = !last
              ? '<span class="badge badge-neutral">AGUARD.</span>'
              : last.up
                ? '<span class="badge badge-ok">UP</span>'
                : '<span class="badge badge-err">DOWN</span>';

            return `<tr>
              <td>${badge}</td>
              <td><strong>${esc(t.name)}</strong></td>
              <td><span class="badge badge-neutral">${esc(t.type.toUpperCase())}</span></td>
              <td class="mono small">${esc(t.type === 'http' ? t.url || t.host : t.port ? `${t.host}:${t.port}` : t.host)}</td>
              <td class="mono">${last?.rttMs != null ? `${last.rttMs} ms` : '—'}</td>
              <td class="mono">${pct}</td>
              <td class="small muted">${esc(last?.detail ?? 'Clique em Verificar Agora')}</td>
              <td><button class="btn btn-secondary btn-sm" data-del="${esc(t.id)}">Remover</button></td>
            </tr>`;
          })
          .join('')
      : '<tr><td colspan="8" class="muted">Nenhum alvo cadastrado.</td></tr>';

    container.querySelector('#monTotal')!.textContent = String(targets.length);
    container.querySelector('#monUp')!.textContent = String(upCount);
    container.querySelector('#monDown')!.textContent = String(downCount);

    tbody.querySelectorAll<HTMLButtonElement>('[data-del]').forEach((b) => {
      b.addEventListener('click', () => {
        const id = b.getAttribute('data-del')!;
        targets = targets.filter((t) => t.id !== id);
        history.delete(id);
        saveTargets();
        renderTable();
      });
    });
  };

  const runCheck = async () => {
    if (running || targets.length === 0) return;
    running = true;
    try {
      const res = await apiPost<{ results: MonitorCheckResult[] }>('/api/servers/monitor', { targets });
      for (const item of res.results) {
        const prev = history.get(item.id) ?? { checks: 0, up: 0 };
        prev.checks++;
        if (item.up) prev.up++;
        prev.last = item;
        history.set(item.id, prev);
      }
      container.querySelector('#monLastAt')!.textContent = new Date().toLocaleTimeString('pt-BR');
      renderTable();
    } finally {
      running = false;
    }
  };

  const stopAuto = () => {
    if (timer !== null) {
      window.clearInterval(timer);
      timer = null;
    }
    toggleBtn.textContent = 'Iniciar Auto';
    toggleBtn.className = 'btn btn-secondary';
  };

  toggleBtn.addEventListener('click', () => {
    if (timer !== null) {
      stopAuto();
    } else {
      const ms = Number.parseInt(intervalSel.value, 10) || 15000;
      void runCheck();
      timer = window.setInterval(() => void runCheck(), ms);
      toggleBtn.textContent = 'Parar Auto';
      toggleBtn.className = 'btn btn-danger';
    }
  });

  container.querySelector('#monCheckNowBtn')?.addEventListener('click', () => void runCheck());

  container.querySelector('#monAddForm')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const type = typeSel.value as MonitorTarget['type'];
    const hostVal = container.querySelector<HTMLInputElement>('#monHost')!.value.trim();
    const target: MonitorTarget = {
      id: `t_${Date.now()}`,
      name: container.querySelector<HTMLInputElement>('#monName')!.value.trim(),
      type,
      host: hostVal,
      url: type === 'http' ? hostVal : undefined,
      port: type === 'tcp' || type === 'sip' ? Number.parseInt(portInput.value, 10) : undefined,
    };
    targets.push(target);
    saveTargets();
    container.querySelector<HTMLInputElement>('#monName')!.value = '';
    container.querySelector<HTMLInputElement>('#monHost')!.value = '';
    renderTable();
    void runCheck();
  });

  renderTable();
  void runCheck();

  return () => stopAuto();
}

// ============================================================================
// 3. DIAGNOSTICO LOCAL DO HOST (INTERFACES, ARP, ROTAS, PORTAS LOCAIS)
// ============================================================================

export function renderHostView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="flex-between mb-3">
      <div class="muted small">Coleta dados locais diretamente da máquina onde o Node.js está rodando.</div>
      <button class="btn btn-primary btn-sm" id="hostRefreshBtn">Atualizar Coleta</button>
    </div>
    <div id="hostContent"><div class="card muted">Coletando interfaces, tabela ARP, rotas e conexões...</div></div>
  `;

  const hostContent = container.querySelector<HTMLElement>('#hostContent')!;

  const load = async () => {
    hostContent.innerHTML = `<div class="card muted">Coletando dados do sistema operacional...</div>`;
    try {
      const info = await apiGet<HostDiagnosticsResponse>('/api/servers/host-info?tables=true');
      hostContent.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Hostname</div><div class="kpi-value" style="font-size:16px">${esc(info.hostname)}</div><div class="small muted">${esc(info.platform)} ${esc(info.release)} (${esc(info.arch)})</div></div>
          <div class="kpi"><div class="kpi-label">Uptime</div><div class="kpi-value accent" style="font-size:16px">${formatUptime(info.uptimeSeconds)}</div><div class="small muted">Node ${esc(info.nodeVersion)}</div></div>
          <div class="kpi"><div class="kpi-label">Memória RAM</div><div class="kpi-value ${info.memory.usedPercent > 85 ? 'err' : 'ok'}" style="font-size:16px">${info.memory.usedPercent}%</div><div class="small muted">${formatBytes(info.memory.usedBytes)} / ${formatBytes(info.memory.totalBytes)}</div></div>
          <div class="kpi"><div class="kpi-label">CPU</div><div class="kpi-value" style="font-size:16px">${info.cpuCores} cores</div><div class="small muted">${esc(info.cpuModel.slice(0, 34))}</div></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Interfaces de Rede &amp; DNS</h3>
            <span class="badge badge-neutral">DNS: ${esc(info.dnsServers.join(', ') || 'N/A')}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Interface</th><th>Família</th><th>Endereço IP</th><th>CIDR / Máscara</th><th>MAC</th><th>Tipo</th></tr></thead>
              <tbody>
                ${info.interfaces
                  .map(
                    (i) => `<tr>
                      <td><strong>${esc(i.name)}</strong></td>
                      <td class="mono">${esc(i.family)}</td>
                      <td class="mono">${esc(i.address)}</td>
                      <td class="mono small">${esc(i.cidr ?? i.netmask)}</td>
                      <td class="mono small muted">${esc(i.mac)}</td>
                      <td>${i.internal ? '<span class="badge badge-neutral">Loopback</span>' : '<span class="badge badge-ok">Externa</span>'}</td>
                    </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card mt-3">
          <div class="tabs">
            <button class="tab-btn active" data-htab="arp">Tabela ARP (arp -a)</button>
            <button class="tab-btn" data-htab="routes">Tabela de Rotas</button>
            <button class="tab-btn" data-htab="ports">Portas &amp; Conexões Locais</button>
          </div>
          <pre class="terminal-box" id="hostTablePre">${esc(info.arpRaw)}</pre>
        </div>
      `;

      const pre = hostContent.querySelector<HTMLElement>('#hostTablePre')!;
      const map: Record<string, string> = {
        arp: info.arpRaw,
        routes: info.routesRaw,
        ports: info.portsRaw,
      };
      hostContent.querySelectorAll<HTMLButtonElement>('[data-htab]').forEach((b) => {
        b.addEventListener('click', () => {
          hostContent.querySelectorAll('[data-htab]').forEach((x) => x.classList.remove('active'));
          b.classList.add('active');
          pre.textContent = map[b.getAttribute('data-htab')!] ?? '';
        });
      });
    } catch (err) {
      hostContent.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  };

  container.querySelector('#hostRefreshBtn')?.addEventListener('click', () => void load());
  void load();
}

// ============================================================================
// 4. UTILITARIOS RAPIDOS (SENHAS/SIP SECRET, BASE64, EPOCH, BANDA)
// ============================================================================

export function renderUtilitiesView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="grid grid-2">
      <div class="card">
        <h3 class="card-title mb-2">Gerador de Senhas &amp; SIP Secrets</h3>
        <p class="card-desc mb-3">Usa Web Crypto API (aleatoriedade criptográfica) para credenciais de ramais, SSH, VPN e bancos.</p>
        <div class="form-row">
          <div class="field sm">
            <label for="pwLen">Tamanho</label>
            <input type="number" id="pwLen" value="20" min="8" max="64" />
          </div>
          <label class="checkbox-label"><input type="checkbox" id="pwSymbols" checked /> Símbolos</label>
          <label class="checkbox-label"><input type="checkbox" id="pwSipSafe" /> Modo SIP/URL Safe</label>
          <button type="button" class="btn btn-primary" id="pwGenBtn">Gerar</button>
        </div>
        <div class="form-row mt-3">
          <div class="field lg">
            <input type="text" id="pwOut" class="mono" readonly />
          </div>
          <button type="button" class="btn btn-secondary" id="pwCopyBtn">Copiar</button>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Conversor de Largura de Banda &amp; Transferência</h3>
        <div class="form-row">
          <div class="field md">
            <label for="bwVal">Valor</label>
            <input type="number" id="bwVal" value="" placeholder="Ex: 100" step="any" />
          </div>
          <div class="field md">
            <label for="bwUnit">Unidade</label>
            <select id="bwUnit">
              <option value="kbps">Kbps (kilobits/s)</option>
              <option value="mbps" selected>Mbps (megabits/s)</option>
              <option value="gbps">Gbps (gigabits/s)</option>
              <option value="mbs">MB/s (megabytes/s)</option>
            </select>
          </div>
          <div class="field md">
            <label for="bwFileGb">Arquivo teste (GB)</label>
            <input type="number" id="bwFileGb" value="" placeholder="Ex: 10" step="any" />
          </div>
        </div>
        <div class="kv-grid mt-3" id="bwOut"></div>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Base64 &amp; URL Encode / Decode</h3>
        <textarea id="codecIn" class="mono" rows="4" placeholder="Digite texto, credencial user:pass (Basic Auth) ou Base64..."></textarea>
        <div class="flex-gap mt-2">
          <button type="button" class="btn btn-secondary btn-sm" id="b64Enc">Base64 Encode</button>
          <button type="button" class="btn btn-secondary btn-sm" id="b64Dec">Base64 Decode</button>
          <button type="button" class="btn btn-secondary btn-sm" id="urlEnc">URL Encode</button>
          <button type="button" class="btn btn-secondary btn-sm" id="urlDec">URL Decode</button>
          <button type="button" class="btn btn-secondary btn-sm" id="codecCopy">Copiar Saída</button>
        </div>
        <textarea id="codecOut" class="mono mt-2" rows="3" readonly placeholder="Resultado..."></textarea>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Conversor Unix Timestamp (Logs / CDR VoIP)</h3>
        <div class="form-row">
          <div class="field lg">
            <label for="epochIn">Unix Timestamp (segundos ou ms)</label>
            <input type="text" id="epochIn" class="mono" value="" placeholder="Ex: 1700000000" />
          </div>
          <button type="button" class="btn btn-secondary" id="epochNowBtn">Agora</button>
        </div>
        <div class="kv-grid mt-3" id="epochOut"></div>
      </div>
    </div>
  `;

  // Password generator
  const pwOut = container.querySelector<HTMLInputElement>('#pwOut')!;
  const genPassword = () => {
    const len = Math.max(8, Math.min(64, Number.parseInt(container.querySelector<HTMLInputElement>('#pwLen')!.value, 10) || 20));
    const useSymbols = container.querySelector<HTMLInputElement>('#pwSymbols')!.checked;
    const sipSafe = container.querySelector<HTMLInputElement>('#pwSipSafe')!.checked;
    let charset = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    if (useSymbols) charset += sipSafe ? '-_.!~*' : '!@#$%^&*()-_=+[]{}';
    const bytes = new Uint32Array(len);
    crypto.getRandomValues(bytes);
    let pass = '';
    for (let i = 0; i < len; i++) pass += charset[bytes[i]! % charset.length];
    pwOut.value = pass;
  };
  container.querySelector('#pwGenBtn')?.addEventListener('click', genPassword);
  container.querySelector('#pwCopyBtn')?.addEventListener('click', () => void copyToClipboard(pwOut.value));

  // Bandwidth converter
  const recalcBw = () => {
    const rawVal = container.querySelector<HTMLInputElement>('#bwVal')!.value.trim();
    if (!rawVal) {
      container.querySelector('#bwOut')!.innerHTML = '';
      return;
    }
    const val = Number.parseFloat(rawVal) || 0;
    const unit = container.querySelector<HTMLSelectElement>('#bwUnit')!.value;
    const fileGb = Number.parseFloat(container.querySelector<HTMLInputElement>('#bwFileGb')!.value) || 0;

    let bps = 0;
    if (unit === 'kbps') bps = val * 1_000;
    else if (unit === 'mbps') bps = val * 1_000_000;
    else if (unit === 'gbps') bps = val * 1_000_000_000;
    else if (unit === 'mbs') bps = val * 8 * 1_000_000;

    const mbs = bps / 8 / 1_000_000;
    const sec = bps > 0 ? (fileGb * 1024 * 1024 * 1024 * 8) / bps : 0;
    const mins = Math.floor(sec / 60);
    const remSec = Math.round(sec % 60);

    container.querySelector('#bwOut')!.innerHTML = `
      <div class="kv-item"><span class="kv-key">Mbps</span><span class="kv-val">${(bps / 1_000_000).toFixed(3)} Mbps</span></div>
      <div class="kv-item"><span class="kv-key">Kbps</span><span class="kv-val">${(bps / 1_000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} Kbps</span></div>
      <div class="kv-item"><span class="kv-key">Taxa Real (MB/s)</span><span class="kv-val">${mbs.toFixed(2)} MB/s</span></div>
      <div class="kv-item"><span class="kv-key">Tempo p/ ${fileGb} GB</span><span class="kv-val">${bps > 0 ? `${mins}m ${remSec}s` : '—'}</span></div>
    `;
  };
  ['#bwVal', '#bwUnit', '#bwFileGb'].forEach((sel) => {
    container.querySelector(sel)?.addEventListener('input', recalcBw);
    container.querySelector(sel)?.addEventListener('change', recalcBw);
  });
  recalcBw();

  // Base64 / URL
  const codecIn = container.querySelector<HTMLTextAreaElement>('#codecIn')!;
  const codecOut = container.querySelector<HTMLTextAreaElement>('#codecOut')!;
  container.querySelector('#b64Enc')?.addEventListener('click', () => {
    try {
      const bytes = new TextEncoder().encode(codecIn.value);
      let bin = '';
      bytes.forEach((b) => (bin += String.fromCharCode(b)));
      codecOut.value = btoa(bin);
    } catch (e) {
      codecOut.value = `Erro: ${String(e)}`;
    }
  });
  container.querySelector('#b64Dec')?.addEventListener('click', () => {
    try {
      const bin = atob(codecIn.value.trim());
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      codecOut.value = new TextDecoder().decode(bytes);
    } catch (e) {
      codecOut.value = `Erro Base64 inválido: ${String(e)}`;
    }
  });
  container.querySelector('#urlEnc')?.addEventListener('click', () => {
    codecOut.value = encodeURIComponent(codecIn.value);
  });
  container.querySelector('#urlDec')?.addEventListener('click', () => {
    try {
      codecOut.value = decodeURIComponent(codecIn.value);
    } catch (e) {
      codecOut.value = `Erro URL inválida: ${String(e)}`;
    }
  });
  container.querySelector('#codecCopy')?.addEventListener('click', () => void copyToClipboard(codecOut.value));

  // Epoch
  const epochIn = container.querySelector<HTMLInputElement>('#epochIn')!;
  const renderEpoch = () => {
    const trimmed = epochIn.value.trim();
    if (!trimmed) {
      container.querySelector('#epochOut')!.innerHTML = '';
      return;
    }
    const raw = Number(trimmed);
    if (!Number.isFinite(raw)) {
      container.querySelector('#epochOut')!.innerHTML = `<div class="alert alert-err">Timestamp inválido</div>`;
      return;
    }
    const ms = raw > 1e12 ? raw : raw * 1000;
    const d = new Date(ms);
    container.querySelector('#epochOut')!.innerHTML = `
      <div class="kv-item"><span class="kv-key">Hora Local (pt-BR)</span><span class="kv-val">${esc(d.toLocaleString('pt-BR'))}</span></div>
      <div class="kv-item"><span class="kv-key">UTC / ISO 8601</span><span class="kv-val">${esc(d.toISOString())}</span></div>
    `;
  };
  epochIn.addEventListener('input', renderEpoch);
  container.querySelector('#epochNowBtn')?.addEventListener('click', () => {
    epochIn.value = String(Math.floor(Date.now() / 1000));
    renderEpoch();
  });
  renderEpoch();
}
