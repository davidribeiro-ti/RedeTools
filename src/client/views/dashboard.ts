import type { HostDiagnosticsResponse } from '../../shared/types.js';
import { apiGet } from '../api.js';
import { esc, formatBytes, formatUptime } from '../utils.js';

export interface ToolNavEntry {
  id: string;
  label: string;
  subtitle: string;
  category: 'geral' | 'redes' | 'voip' | 'servidores' | 'firewall';
  icon: string;
}

export function renderDashboardView(
  container: HTMLElement,
  tools: ToolNavEntry[],
  navigate: (toolId: string, prefill?: string) => void,
): void {
  const networkTools = tools.filter((t) => t.category === 'redes');
  const voipTools = tools.filter((t) => t.category === 'voip');
  const serverTools = tools.filter((t) => t.category === 'servidores');
  const fwTools = tools.filter((t) => t.category === 'firewall');

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Atalho Rápido de Diagnóstico</h2>
          <p class="card-desc">Digite um IP, domínio, URL ou PBX e abra diretamente a ferramenta desejada.</p>
        </div>
      </div>
      <div class="form-row">
        <div class="field lg">
          <label for="quickTarget">Alvo (IP, Domínio, URL ou Servidor SIP)</label>
          <input type="text" id="quickTarget" class="mono" placeholder="Ex: 8.8.8.8, google.com, sip.operadora.com.br, https://exemplo.com" />
        </div>
        <button class="btn btn-primary" data-jump="net-ping">Ping</button>
        <button class="btn btn-secondary" data-jump="net-dns">DNS</button>
        <button class="btn btn-secondary" data-jump="net-ports">Port Scan</button>
        <button class="btn btn-voip" data-jump="voip-options">SIP OPTIONS</button>
        <button class="btn btn-secondary" data-jump="srv-http">HTTP / TLS</button>
      </div>
    </div>

    <div class="card" id="hostQuickCard">
      <div class="card-header">
        <div>
          <h2 class="card-title">Estação Local (Onde o RedeTools está rodando)</h2>
          <p class="card-desc">Resumo rápido das interfaces, memória e DNS do host local.</p>
        </div>
        <button class="btn btn-secondary btn-sm" id="openFullHostBtn">Ver diagnóstico completo →</button>
      </div>
      <div id="hostQuickBody" class="muted small">Carregando informações do host...</div>
    </div>

    <div class="grid grid-4 mt-4">
      <div>
        <div class="nav-group-label" style="padding-left:0">Redes em Geral</div>
        <div class="grid">
          ${networkTools
            .map(
              (t) => `
            <button class="tool-card" data-open="${t.id}">
              <div class="tool-card-top">
                <span class="tool-card-title">${esc(t.label)}</span>
                <span class="badge badge-accent">Rede</span>
              </div>
              <p class="tool-card-desc">${esc(t.subtitle)}</p>
            </button>`,
            )
            .join('')}
        </div>
      </div>

      <div>
        <div class="nav-group-label" style="padding-left:0">VoIP &amp; Telefonia IP</div>
        <div class="grid">
          ${voipTools
            .map(
              (t) => `
            <button class="tool-card" data-open="${t.id}">
              <div class="tool-card-top">
                <span class="tool-card-title">${esc(t.label)}</span>
                <span class="badge badge-voip">VoIP</span>
              </div>
              <p class="tool-card-desc">${esc(t.subtitle)}</p>
            </button>`,
            )
            .join('')}
        </div>
      </div>

      <div>
        <div class="nav-group-label" style="padding-left:0">Servidores &amp; Infra</div>
        <div class="grid">
          ${serverTools
            .map(
              (t) => `
            <button class="tool-card" data-open="${t.id}">
              <div class="tool-card-top">
                <span class="tool-card-title">${esc(t.label)}</span>
                <span class="badge badge-ok">Infra</span>
              </div>
              <p class="tool-card-desc">${esc(t.subtitle)}</p>
            </button>`,
            )
            .join('')}
        </div>
      </div>

      <div>
        <div class="nav-group-label" style="padding-left:0">Firewall &amp; VPN</div>
        <div class="grid">
          ${fwTools
            .map(
              (t) => `
            <button class="tool-card" data-open="${t.id}">
              <div class="tool-card-top">
                <span class="tool-card-title">${esc(t.label)}</span>
                <span class="badge badge-warn">FW/VPN</span>
              </div>
              <p class="tool-card-desc">${esc(t.subtitle)}</p>
            </button>`,
            )
            .join('')}
        </div>
      </div>
    </div>
  `;

  const quickInput = container.querySelector<HTMLInputElement>('#quickTarget')!;

  container.querySelectorAll<HTMLButtonElement>('[data-jump]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-jump')!;
      navigate(targetId, quickInput.value.trim() || undefined);
    });
  });

  container.querySelectorAll<HTMLButtonElement>('[data-open]').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigate(btn.getAttribute('data-open')!);
    });
  });

  container.querySelector('#openFullHostBtn')?.addEventListener('click', () => navigate('srv-host'));

  void apiGet<HostDiagnosticsResponse>('/api/servers/host-info?tables=false')
    .then((info) => {
      const hostBody = container.querySelector('#hostQuickBody');
      if (!hostBody) return;
      const ipv4s = info.interfaces
        .filter((i) => !i.internal && i.family === 'IPv4')
        .map((i) => `${i.name}: ${i.address}`);
      hostBody.innerHTML = `
        <div class="kpi-grid" style="margin-bottom:0">
          <div class="kpi">
            <div class="kpi-label">Hostname / SO</div>
            <div class="kpi-value" style="font-size:15px">${esc(info.hostname)}</div>
            <div class="small muted">${esc(info.platform)} ${esc(info.release)} (${esc(info.arch)})</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">IPs Locais (IPv4)</div>
            <div class="kpi-value accent" style="font-size:13.5px">${ipv4s.length ? esc(ipv4s.join(' | ')) : '127.0.0.1'}</div>
            <div class="small muted">Uptime: ${formatUptime(info.uptimeSeconds)}</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Memória RAM</div>
            <div class="kpi-value ${info.memory.usedPercent > 85 ? 'err' : info.memory.usedPercent > 70 ? 'warn' : 'ok'}" style="font-size:16px">${info.memory.usedPercent}%</div>
            <div class="small muted">${formatBytes(info.memory.usedBytes)} / ${formatBytes(info.memory.totalBytes)}</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">DNS do Sistema</div>
            <div class="kpi-value" style="font-size:13.5px">${info.dnsServers.length ? esc(info.dnsServers.slice(0, 3).join(', ')) : 'N/A'}</div>
            <div class="small muted">CPU: ${info.cpuCores} núcleos</div>
          </div>
        </div>
      `;
    })
    .catch((err: unknown) => {
      const hostBody = container.querySelector('#hostQuickBody');
      if (hostBody) hostBody.textContent = `Falha ao ler dados locais: ${String(err)}`;
    });
}
