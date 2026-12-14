import type { InventoryAsset } from '../shared/types.js';
import { apiGet } from './api.js';
import { esc, showToast } from './utils.js';
import { renderDashboardView, type ToolNavEntry } from './views/dashboard.js';
import {
  renderAclSimulatorView,
  renderFirewallRulesView,
  renderVpnMtuView,
  renderWireGuardView,
} from './views/firewall.js';
import {
  renderCheatsheetView,
  renderDiffView,
  renderEmailRblView,
  renderInventoryView,
  renderNtpView,
  renderSysadminView,
} from './views/infra-extra.js';
import {
  renderDnsView,
  renderPingView,
  renderPortScanView,
  renderSubnetView,
  renderTracerouteView,
  renderWhoisMacWolView,
} from './views/network.js';
import { renderIpv6View, renderLanScanView, renderMtuView } from './views/network-extra.js';
import { renderBgpView, renderMtrView, renderSnmpView } from './views/routing.js';
import {
  renderHostView,
  renderHttpTlsView,
  renderMonitorView,
  renderUtilitiesView,
} from './views/servers.js';
import {
  renderSipAnalyzerView,
  renderSipOptionsView,
  renderVoipCalcView,
  renderVoipDnsView,
} from './views/voip.js';
import { renderDialplanView, renderStunNatView } from './views/voip-extra.js';

const TOOLS: ToolNavEntry[] = [
  { id: 'dashboard', label: 'Visão Geral', subtitle: 'Atalhos rápidos e resumo da estação local', category: 'geral', icon: '' },

  // 1. Redes em Geral
  { id: 'net-ping', label: 'Ping & TCP Ping', subtitle: 'Latência em tempo real, perda de pacotes e jitter (ICMP / TCP)', category: 'redes', icon: '' },
  { id: 'net-mtr', label: 'MTR Integrado', subtitle: 'Ping + Traceroute contínuo mostrando em qual salto começa a perda', category: 'redes', icon: '' },
  { id: 'net-trace', label: 'Traceroute', subtitle: 'Rastreamento de rota salto a salto até o destino', category: 'redes', icon: '' },
  { id: 'net-dns', label: 'DNS & Propagação', subtitle: 'Consulta A, AAAA, MX, TXT, SRV, PTR e comparação entre resolvers', category: 'redes', icon: '' },
  { id: 'net-snmp', label: 'SNMP Rápido (v1/v2c)', subtitle: 'sysName, uptime, status de interfaces (Switch/OLT/MikroTik) e Walk', category: 'redes', icon: '' },
  { id: 'net-bgp', label: 'ASN & Prefixos BGP', subtitle: 'Consulta RIPEstat/RDAP de blocos IPv4/IPv6 e vizinhos BGP', category: 'redes', icon: '' },
  { id: 'net-lanscan', label: 'Scanner Rede Local', subtitle: 'Descoberta de hosts LAN com ARP, MAC, Fabricante OUI e Hostname', category: 'redes', icon: '' },
  { id: 'net-ports', label: 'Scanner de Portas', subtitle: 'Varredura TCP rápida com perfis e Banner Grabbing', category: 'redes', icon: '' },
  { id: 'net-subnet', label: 'IPv4 / CIDR & VLSM', subtitle: 'Calculadora de sub-redes, wildcard ACL e divisor VLSM', category: 'redes', icon: '' },
  { id: 'net-ipv6', label: 'Calculadora IPv6', subtitle: 'Expansão, compressão RFC 5952, escopo, ip6.arpa e divisor /64', category: 'redes', icon: '' },
  { id: 'net-whois', label: 'WHOIS / MAC / WoL', subtitle: 'WHOIS porta 43, fabricante MAC OUI e Wake-on-LAN', category: 'redes', icon: '' },

  // 2. VoIP
  { id: 'voip-options', label: 'SIP OPTIONS Ping', subtitle: 'Diagnóstico SIP real (UDP/TCP) contra PBX, SBC e operadoras', category: 'voip', icon: '' },
  { id: 'voip-stun', label: 'STUN & Tipo de NAT', subtitle: 'Descobre IP público e detecta NAT Simétrico / CGNAT (RFC 5389)', category: 'voip', icon: '' },
  { id: 'voip-dns', label: 'DNS VoIP (SRV/NAPTR)', subtitle: 'Resolução RFC 3263 (_sip._udp, _sip._tcp, _sips._tcp e NAPTR)', category: 'voip', icon: '' },
  { id: 'voip-analyzer', label: 'SIP/SDP & Códigos', subtitle: 'Analisador de trace SIP/SDP com detecção de NAT/codecs e tabela 1xx–6xx', category: 'voip', icon: '' },
  { id: 'voip-dialplan', label: 'Dialplan & PJSIP', subtitle: 'Testador de padrões Asterisk/Regex e gerador de pjsip.conf', category: 'voip', icon: '' },
  { id: 'voip-calc', label: 'Banda VoIP & MOS', subtitle: 'Dimensionamento de codecs/PPS e estimador de qualidade MOS', category: 'voip', icon: '' },

  // 3. Servidores
  { id: 'srv-http', label: 'HTTP / HTTPS & TLS', subtitle: 'Tempos DNS/TCP/TLS/TTFB, redirects e validade de certificado SSL', category: 'servidores', icon: '' },
  { id: 'srv-email', label: 'E-mail & Blacklist', subtitle: 'Auditoria MX, SPF (10 lookups), DMARC, DKIM, SMTP STARTTLS e RBL', category: 'servidores', icon: '' },
  { id: 'srv-ntp', label: 'Relógio NTP (Drift)', subtitle: 'Medição de desvio de relógio UDP 123 (Kerberos/AD, TLS e logs)', category: 'servidores', icon: '' },
  { id: 'srv-monitor', label: 'Monitor Watchdog', subtitle: 'Painel NOC multi-alvos (TCP, HTTP/S, SIP e ICMP) com auto-refresh', category: 'servidores', icon: '' },
  { id: 'srv-host', label: 'Diagnóstico Local', subtitle: 'Interfaces de rede, RAM/CPU, tabela ARP, rotas e portas locais', category: 'servidores', icon: '' },
  { id: 'srv-diff', label: 'Diff de Configs', subtitle: 'Comparação linha a linha de MikroTik, Cisco, Nginx e Asterisk', category: 'servidores', icon: '' },
  { id: 'srv-sysadmin', label: 'Cron / chmod / JWT', subtitle: 'Simulador Crontab, calculadora chmod/umask e decodificador JWT', category: 'servidores', icon: '' },
  { id: 'srv-cheatsheet', label: 'Comandos (Runbook)', subtitle: 'Gerador dinâmico de tcpdump, sngrep, openssl, ss, MikroTik e PJSIP', category: 'servidores', icon: '' },
  { id: 'srv-utils', label: 'Utilitários Rápidos', subtitle: 'SIP Secret/Senhas, Base64/URL, Unix Epoch e conversor de banda', category: 'servidores', icon: '' },
  { id: 'inv-hosts', label: 'Ativos Favoritos', subtitle: 'Inventário rápido de servidores, PBXs e gateways salvo localmente', category: 'servidores', icon: '' },

  // 4. Firewall & VPN
  { id: 'fw-wireguard', label: 'Gerador WireGuard', subtitle: 'Chaves X25519 reais + configs prontas para Linux, Cliente e MikroTik v7', category: 'firewall', icon: '' },
  { id: 'fw-rules', label: 'Regras Multi-Vendor', subtitle: 'Gera regras para MikroTik, iptables, nftables, UFW, Cisco ACL e FortiGate', category: 'firewall', icon: '' },
  { id: 'fw-acl-sim', label: 'Simulador de ACL', subtitle: 'Testa pacote (IP/Proto/Porta) contra lista de regras first-match wins', category: 'firewall', icon: '' },
  { id: 'fw-vpn-mtu', label: 'MTU & MSS para VPN', subtitle: 'Calcula overhead WireGuard/IPsec/OpenVPN e comandos Clamp TCP MSS', category: 'firewall', icon: '' },
  { id: 'net-mtu', label: 'Descoberta de MTU', subtitle: 'Path MTU Discovery (Don\'t Fragment) para VPN, PPPoE e MPLS', category: 'firewall', icon: '' },
];

const TOP_CATEGORIES: Array<{ key: 'redes' | 'voip' | 'servidores' | 'firewall'; label: string }> = [
  { key: 'redes', label: 'Redes em Geral' },
  { key: 'voip', label: 'VoIP' },
  { key: 'servidores', label: 'Servidores' },
  { key: 'firewall', label: 'Firewall & VPN' },
];

let currentToolId = 'dashboard';
let openDropdownCat: string | null = null;
let cleanupCurrentView: (() => void) | null = null;

const topNavMenu = document.getElementById('topNavMenu')!;
const brandHomeBtn = document.getElementById('brandHomeBtn');
const viewTitle = document.getElementById('viewTitle')!;
const viewSubtitle = document.getElementById('viewSubtitle')!;
const viewContainer = document.getElementById('viewContainer')!;
const quickAssetSelect = document.getElementById('quickAssetSelect') as HTMLSelectElement | null;

function closeAllDropdowns(): void {
  openDropdownCat = null;
  topNavMenu.querySelectorAll('.nav-dropdown.open').forEach((el) => el.classList.remove('open'));
}

function renderTopNav(): void {
  const currentTool = TOOLS.find((t) => t.id === currentToolId);

  topNavMenu.innerHTML = TOP_CATEGORIES.map((cat) => {
    const items = TOOLS.filter((t) => t.category === cat.key);
    const isCatActive = currentTool?.category === cat.key;
    const isOpen = openDropdownCat === cat.key;
    const catCls = cat.key === 'voip' ? 'cat-voip' : '';

    return `
      <div class="nav-dropdown ${isOpen ? 'open' : ''}" data-cat="${cat.key}">
        <button type="button" class="nav-trigger ${isCatActive ? 'active' : ''} ${catCls}" data-trigger="${cat.key}" aria-expanded="${isOpen}">
          <span>${esc(cat.label)}</span>
          <span class="nav-caret" aria-hidden="true">▾</span>
        </button>
        <div class="nav-panel" role="menu">
          ${items
            .map(
              (item) => `
            <button type="button" class="nav-option ${item.id === currentToolId ? 'active' : ''} ${catCls}" data-tool="${item.id}" role="menuitem">
              <span class="nav-option-title">${esc(item.label)}</span>
              <span class="nav-option-sub">${esc(item.subtitle)}</span>
            </button>
          `,
            )
            .join('')}
        </div>
      </div>
    `;
  }).join('');

  topNavMenu.querySelectorAll<HTMLButtonElement>('[data-trigger]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const cat = btn.getAttribute('data-trigger')!;
      openDropdownCat = openDropdownCat === cat ? null : cat;
      renderTopNav();
    });
  });

  topNavMenu.querySelectorAll<HTMLButtonElement>('[data-tool]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const toolId = btn.getAttribute('data-tool')!;
      closeAllDropdowns();
      navigate(toolId);
    });
  });
}

document.addEventListener('click', (e) => {
  if (!topNavMenu.contains(e.target as Node)) {
    closeAllDropdowns();
  }
});

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeAllDropdowns();
  }
});

brandHomeBtn?.addEventListener('click', () => {
  closeAllDropdowns();
  navigate('dashboard');
});

async function refreshQuickAssets(): Promise<void> {
  if (!quickAssetSelect) return;
  try {
    const res = await apiGet<{ items: InventoryAsset[] }>('/api/inventory');
    quickAssetSelect.innerHTML =
      '<option value="">Ativos Favoritos...</option>' +
      res.items
        .map((a) => `<option value="${esc(a.host)}">[${esc(a.category.toUpperCase())}] ${esc(a.name)} — ${esc(a.host)}</option>`)
        .join('');
  } catch {
    // silencioso
  }
}

quickAssetSelect?.addEventListener('change', () => {
  const host = quickAssetSelect.value;
  if (!host) return;
  const hostAwareViews = new Set([
    'net-ping',
    'net-mtr',
    'net-trace',
    'net-dns',
    'net-snmp',
    'net-bgp',
    'net-ports',
    'net-mtu',
    'voip-options',
    'srv-http',
    'srv-email',
  ]);
  if (hostAwareViews.has(currentToolId)) {
    navigate(currentToolId, host);
  } else {
    navigate('net-ping', host);
  }
  showToast(`Alvo selecionado: ${host}`);
  quickAssetSelect.value = '';
});

function navigate(toolId: string, prefill?: string): void {
  const entry = TOOLS.find((t) => t.id === toolId) ?? TOOLS[0]!;
  if (cleanupCurrentView) {
    cleanupCurrentView();
    cleanupCurrentView = null;
  }

  currentToolId = entry.id;
  viewTitle.textContent = entry.label;
  viewSubtitle.textContent = entry.subtitle;
  window.location.hash = entry.id;
  renderTopNav();

  let cleanup: (() => void) | undefined;
  switch (entry.id) {
    case 'dashboard':
      renderDashboardView(viewContainer, TOOLS, navigate);
      break;
    case 'inv-hosts':
      renderInventoryView(viewContainer, navigate, () => void refreshQuickAssets());
      break;
    case 'net-ping':
      cleanup = renderPingView(viewContainer, prefill);
      break;
    case 'net-mtr':
      cleanup = renderMtrView(viewContainer, prefill);
      break;
    case 'net-trace':
      cleanup = renderTracerouteView(viewContainer, prefill);
      break;
    case 'net-dns':
      renderDnsView(viewContainer, prefill);
      break;
    case 'net-snmp':
      renderSnmpView(viewContainer, prefill);
      break;
    case 'net-bgp':
      renderBgpView(viewContainer, prefill);
      break;
    case 'net-lanscan':
      renderLanScanView(viewContainer, navigate);
      break;
    case 'net-ports':
      renderPortScanView(viewContainer, prefill);
      break;
    case 'net-mtu':
      renderMtuView(viewContainer, prefill);
      break;
    case 'net-subnet':
      renderSubnetView(viewContainer);
      break;
    case 'net-ipv6':
      renderIpv6View(viewContainer);
      break;
    case 'net-whois':
      renderWhoisMacWolView(viewContainer);
      break;
    case 'voip-options':
      renderSipOptionsView(viewContainer, prefill);
      break;
    case 'voip-stun':
      renderStunNatView(viewContainer);
      break;
    case 'voip-dns':
      renderVoipDnsView(viewContainer);
      break;
    case 'voip-analyzer':
      renderSipAnalyzerView(viewContainer);
      break;
    case 'voip-dialplan':
      renderDialplanView(viewContainer);
      break;
    case 'voip-calc':
      renderVoipCalcView(viewContainer);
      break;
    case 'srv-http':
      renderHttpTlsView(viewContainer, prefill);
      break;
    case 'srv-email':
      renderEmailRblView(viewContainer, prefill);
      break;
    case 'srv-ntp':
      renderNtpView(viewContainer);
      break;
    case 'srv-monitor':
      cleanup = renderMonitorView(viewContainer);
      break;
    case 'srv-host':
      renderHostView(viewContainer);
      break;
    case 'srv-diff':
      renderDiffView(viewContainer);
      break;
    case 'srv-sysadmin':
      renderSysadminView(viewContainer);
      break;
    case 'srv-cheatsheet':
      renderCheatsheetView(viewContainer);
      break;
    case 'srv-utils':
      renderUtilitiesView(viewContainer);
      break;
    case 'fw-wireguard':
      renderWireGuardView(viewContainer);
      break;
    case 'fw-rules':
      renderFirewallRulesView(viewContainer);
      break;
    case 'fw-acl-sim':
      renderAclSimulatorView(viewContainer);
      break;
    case 'fw-vpn-mtu':
      renderVpnMtuView(viewContainer);
      break;
  }

  if (typeof cleanup === 'function') {
    cleanupCurrentView = cleanup;
  }
}

async function checkServerHealth(): Promise<void> {
  const dot = document.getElementById('serverStatusDot');
  const txt = document.getElementById('serverStatusText');
  const badge = document.getElementById('runtimeBadge');
  try {
    const h = await apiGet<{ version: string; node: string; platform: string }>('/api/health');
    if (dot) dot.className = 'status-dot online';
    if (txt) txt.textContent = `Servidor online • v${h.version}`;
    if (badge) badge.textContent = `Node ${h.node}`;
  } catch {
    if (dot) dot.className = 'status-dot offline';
    if (txt) txt.textContent = 'Servidor desconectado';
  }
}

const initialHash = window.location.hash.replace(/^#/, '');
navigate(TOOLS.some((t) => t.id === initialHash) ? initialHash : 'dashboard');
void checkServerHealth();
void refreshQuickAssets();
