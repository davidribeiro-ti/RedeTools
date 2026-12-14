import type { Ipv6SubnetInfo, LanScanResponse, MtuDiscoveryResponse } from '../../shared/types.js';
import { apiPost } from '../api.js';
import {
  bindCopyButtons,
  buildEvidenceReport,
  copyToClipboard,
  downloadTextFile,
  esc,
} from '../utils.js';

// ============================================================================
// 1. SCANNER DE REDE LOCAL (LAN HOST DISCOVERY)
// ============================================================================

export function renderLanScanView(
  container: HTMLElement,
  navigate: (toolId: string, prefill?: string) => void,
): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Scanner de Rede Local (Descoberta de Hosts)</h3>
          <p class="card-desc">Varre uma sub-rede IPv4 (/23 a /32), identifica hosts ativos (ICMP + TCP fallback) e cruza com tabela ARP, MAC, Fabricante OUI e DNS reverso.</p>
        </div>
      </div>
      <form id="lanForm" class="form-row">
        <div class="field lg">
          <label for="lanCidr">Sub-rede CIDR</label>
          <input type="text" id="lanCidr" class="mono" value="" placeholder="Ex: 192.168.1.0/24" required />
        </div>
        <div class="field sm">
          <label for="lanTimeout">Timeout (ms)</label>
          <input type="number" id="lanTimeout" value="600" min="200" max="2500" />
        </div>
        <label class="checkbox-label">
          <input type="checkbox" id="lanTcpFallback" checked />
          Fallback TCP (se ICMP bloqueado)
        </label>
        <button type="submit" class="btn btn-primary" id="lanBtn">Escanear Rede</button>
      </form>
    </div>

    <div id="lanOut" class="mt-3"></div>
  `;

  const cidrInput = container.querySelector<HTMLInputElement>('#lanCidr')!;
  const btn = container.querySelector<HTMLButtonElement>('#lanBtn')!;
  const out = container.querySelector<HTMLElement>('#lanOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-lan]').forEach((b) => {
    b.addEventListener('click', () => {
      cidrInput.value = b.getAttribute('data-lan') ?? '';
    });
  });

  container.querySelector('#lanForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Escaneando hosts na sub-rede ${esc(cidrInput.value.trim())}... isso pode levar alguns segundos.</div>`;

    try {
      const res = await apiPost<LanScanResponse>('/api/network/lan-scan', {
        cidr: cidrInput.value.trim(),
        timeoutMs: Number.parseInt(container.querySelector<HTMLInputElement>('#lanTimeout')!.value, 10),
        tcpFallback: container.querySelector<HTMLInputElement>('#lanTcpFallback')!.checked,
      });

      const evidenceMd = buildEvidenceReport(
        'Scanner de Rede Local',
        res.cidr,
        `Hosts varridos: ${res.scannedCount} | Ativos: ${res.aliveCount} | Tempo: ${res.durationMs} ms\n\n` +
          `| IP | Hostname | MAC | Fabricante | Método | RTT |\n|---|---|---|---|---|---|\n` +
          res.hosts
            .map(
              (h) =>
                `| ${h.ip} | ${h.hostname ?? '-'} | ${h.mac ?? '-'} | ${h.vendor ?? '-'} | ${h.method} | ${h.rttMs != null ? `${h.rttMs} ms` : '-'} |`,
            )
            .join('\n'),
      );

      out.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Sub-rede</div><div class="kpi-value" style="font-size:15px">${esc(res.cidr)}</div></div>
          <div class="kpi"><div class="kpi-label">IPs Testados</div><div class="kpi-value">${res.scannedCount}</div></div>
          <div class="kpi"><div class="kpi-label">Hosts Ativos</div><div class="kpi-value ok">${res.aliveCount}</div></div>
          <div class="kpi"><div class="kpi-label">Tempo Total</div><div class="kpi-value">${(res.durationMs / 1000).toFixed(1)} s</div></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Hosts Encontrados (${res.aliveCount})</h3>
            <div class="flex-gap">
              <button class="btn btn-secondary btn-sm" id="lanCopyEv">Copiar Evidência</button>
              <button class="btn btn-secondary btn-sm" id="lanDlEv">Baixar .MD</button>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>IP</th><th>Hostname</th><th>MAC Address</th><th>Fabricante (OUI)</th><th>Detecção</th><th>RTT</th><th>Ações</th></tr>
              </thead>
              <tbody>
                ${
                  res.hosts.length === 0
                    ? '<tr><td colspan="7" class="muted">Nenhum host respondeu nesta sub-rede.</td></tr>'
                    : res.hosts
                        .map(
                          (h) => `<tr>
                      <td class="mono"><strong>${esc(h.ip)}</strong></td>
                      <td class="mono small">${esc(h.hostname ?? '—')}</td>
                      <td class="mono small">${esc(h.mac ?? '—')}</td>
                      <td class="small muted">${esc(h.vendor ?? '—')}</td>
                      <td><span class="badge badge-ok">${esc(h.method)}</span></td>
                      <td class="mono">${h.rttMs != null ? `${h.rttMs} ms` : '—'}</td>
                      <td class="flex-gap">
                        <button class="btn btn-secondary btn-sm" data-lan-ping="${esc(h.ip)}">Ping</button>
                        <button class="btn btn-secondary btn-sm" data-lan-scan="${esc(h.ip)}">Portas</button>
                      </td>
                    </tr>`,
                        )
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>
      `;

      out.querySelector('#lanCopyEv')?.addEventListener('click', () => void copyToClipboard(evidenceMd, 'Evidência copiada!'));
      out.querySelector('#lanDlEv')?.addEventListener('click', () => downloadTextFile(`lan-scan-${res.cidr.replace(/[/.]/g, '-')}.md`, evidenceMd));
      out.querySelectorAll<HTMLButtonElement>('[data-lan-ping]').forEach((b) =>
        b.addEventListener('click', () => navigate('net-ping', b.getAttribute('data-lan-ping')!)),
      );
      out.querySelectorAll<HTMLButtonElement>('[data-lan-scan]').forEach((b) =>
        b.addEventListener('click', () => navigate('net-ports', b.getAttribute('data-lan-scan')!)),
      );
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 2. PATH MTU DISCOVERY
// ============================================================================

export function renderMtuView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Descoberta de MTU (Path MTU Discovery)</h3>
          <p class="card-desc">Usa busca binária com flag Don't Fragment (DF) para encontrar o maior tamanho de pacote sem fragmentação (ideal para VPN IPsec, PPPoE e MPLS).</p>
        </div>
      </div>
      <form id="mtuForm" class="form-row">
        <div class="field lg">
          <label for="mtuHost">Host ou Gateway Destino</label>
          <input type="text" id="mtuHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 1.1.1.1 ou IP do gateway" required />
        </div>
        <div class="field sm">
          <label for="mtuMin">MTU Mínimo</label>
          <input type="number" id="mtuMin" value="576" min="128" max="9000" />
        </div>
        <div class="field sm">
          <label for="mtuMax">MTU Máximo</label>
          <input type="number" id="mtuMax" value="1500" min="576" max="9000" />
        </div>
        <button type="submit" class="btn btn-primary" id="mtuBtn">Descobrir MTU</button>
      </form>
    </div>

    <div id="mtuOut" class="mt-3"></div>
  `;

  const hostInput = container.querySelector<HTMLInputElement>('#mtuHost')!;
  const maxInput = container.querySelector<HTMLInputElement>('#mtuMax')!;
  const btn = container.querySelector<HTMLButtonElement>('#mtuBtn')!;
  const out = container.querySelector<HTMLElement>('#mtuOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-mtu]').forEach((b) => {
    b.addEventListener('click', () => {
      const [h, m] = (b.getAttribute('data-mtu') ?? '').split('|');
      hostInput.value = h ?? '';
      if (m) maxInput.value = m;
    });
  });

  container.querySelector('#mtuForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Executando busca binária de MTU em ${esc(hostInput.value.trim())}...</div>`;

    try {
      const res = await apiPost<MtuDiscoveryResponse>('/api/network/mtu', {
        host: hostInput.value.trim(),
        minMtu: Number.parseInt(container.querySelector<HTMLInputElement>('#mtuMin')!.value, 10),
        maxMtu: Number.parseInt(maxInput.value, 10),
      });

      const ev = buildEvidenceReport(
        'Path MTU Discovery',
        res.host,
        `- **MTU Descoberto:** ${res.discoveredMtu ?? 'Não determinado'} bytes\n` +
          `- **Payload ICMP Máximo:** ${res.maxPayloadBytes ?? '-'} bytes\n` +
          `- **Recomendação:** ${res.recommendation}\n\n` +
          res.steps.map((s, i) => `${i + 1}. MTU ${s.mtuBytes} B (payload ${s.payloadBytes} B): ${s.success ? 'OK' : 'FALHOU'} — ${s.detail}`).join('\n'),
      );

      out.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">MTU Efetivo</div><div class="kpi-value ${res.discoveredMtu ? 'ok' : 'err'}">${res.discoveredMtu ? `${res.discoveredMtu} B` : 'Falhou'}</div></div>
          <div class="kpi"><div class="kpi-label">Payload Máx. ICMP</div><div class="kpi-value">${res.maxPayloadBytes != null ? `${res.maxPayloadBytes} B` : '—'}</div></div>
          <div class="kpi"><div class="kpi-label">MSS TCP Ideal</div><div class="kpi-value accent">${res.discoveredMtu ? `${res.discoveredMtu - 40} B` : '—'}</div></div>
          <div class="kpi"><div class="kpi-label">Sondas / Tempo</div><div class="kpi-value">${res.steps.length} / ${(res.durationMs / 1000).toFixed(1)}s</div></div>
        </div>

        <div class="alert ${res.discoveredMtu ? 'alert-ok' : 'alert-err'}">${esc(res.recommendation)}</div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Etapas da Busca Binária</h3>
            <button class="btn btn-secondary btn-sm" id="mtuCopyEv">Copiar Evidência</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>#</th><th>MTU Total (+28 B)</th><th>Payload ICMP</th><th>Resultado</th><th>Detalhe</th></tr></thead>
              <tbody>
                ${res.steps
                  .map(
                    (s, i) => `<tr>
                    <td class="mono muted">${i + 1}</td>
                    <td class="mono"><strong>${s.mtuBytes} B</strong></td>
                    <td class="mono">${s.payloadBytes} B</td>
                    <td>${s.success ? '<span class="badge badge-ok">PASSOU</span>' : '<span class="badge badge-err">FRAGMENTOU</span>'}</td>
                    <td class="small muted">${esc(s.detail)}</td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;

      out.querySelector('#mtuCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência MTU copiada!'));
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 3. CALCULADORA IPV6
// ============================================================================

export function renderIpv6View(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Calculadora IPv6 &amp; Divisor de Prefixos /64</h3>
          <p class="card-desc">Expansão completa, compressão RFC 5952, classificação de escopo, DNS reverso (ip6.arpa) e sub-redes /64.</p>
        </div>
      </div>
      <form id="v6Form" class="form-row">
        <div class="field lg">
          <label for="v6Input">Endereço IPv6 / Prefixo</label>
          <input type="text" id="v6Input" class="mono" value="" placeholder="Ex: 2001:db8:abcd::1/48" required />
        </div>
        <button type="submit" class="btn btn-primary">Calcular IPv6</button>
      </form>
    </div>

    <div id="v6Out" class="mt-3"></div>
  `;

  const input = container.querySelector<HTMLInputElement>('#v6Input')!;
  const out = container.querySelector<HTMLElement>('#v6Out')!;

  const run = async () => {
    try {
      const res = await apiPost<Ipv6SubnetInfo>('/api/network/ipv6', { ipv6: input.value.trim() });
      out.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title mono">${esc(res.networkCompressed)}</h3>
              <p class="card-desc">${esc(res.scope)}</p>
            </div>
            <button class="btn btn-secondary btn-sm" data-copy="${esc(res.expanded)}">Copiar Expandido</button>
          </div>

          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">Comprimido (RFC 5952)</span><span class="kv-val">${esc(res.compressed)}/${res.prefix}</span></div>
            <div class="kv-item"><span class="kv-key">Expandido Completo</span><span class="kv-val small">${esc(res.expanded)}</span></div>
            <div class="kv-item"><span class="kv-key">Início do Prefixo</span><span class="kv-val small">${esc(res.networkExpanded)}</span></div>
            <div class="kv-item"><span class="kv-key">Fim do Prefixo</span><span class="kv-val small">${esc(res.lastExpanded)}</span></div>
            <div class="kv-item"><span class="kv-key">Total de Sub-redes /64</span><span class="kv-val">${esc(res.slash64Count)}</span></div>
            <div class="kv-item"><span class="kv-key">DNS Reverso (PTR ip6.arpa)</span><span class="kv-val small">${esc(res.reverseDns)}</span></div>
          </div>

          ${
            res.sampleSubnets64.length
              ? `<div class="mt-3">
                  <div class="small muted mb-2">Primeiras Sub-redes /64 disponíveis neste bloco:</div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>#</th><th>Sub-rede /64</th><th>Ação</th></tr></thead>
                      <tbody>
                        ${res.sampleSubnets64
                          .map(
                            (s, i) => `<tr>
                            <td class="mono muted">${i + 1}</td>
                            <td class="mono">${esc(s)}</td>
                            <td><button class="btn btn-secondary btn-sm" data-copy="${esc(s)}">Copiar</button></td>
                          </tr>`,
                          )
                          .join('')}
                      </tbody>
                    </table>
                  </div>
                </div>`
              : ''
          }
        </div>
      `;
      bindCopyButtons(out);
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  };

  container.querySelectorAll<HTMLButtonElement>('[data-v6]').forEach((b) => {
    b.addEventListener('click', () => {
      input.value = b.getAttribute('data-v6') ?? '';
      void run();
    });
  });

  container.querySelector('#v6Form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    void run();
  });

  // Aguarda entrada do usuário
}
