import type { WireGuardKeyBundle } from '../../shared/types.js';
import { apiPost } from '../api.js';
import { bindCopyButtons, copyToClipboard, downloadTextFile, esc } from '../utils.js';

// ============================================================================
// 1. GERADOR WIREGUARD (CHAVES X25519 REAIS + LINUX + CLIENTE + MIKROTIK V7)
// ============================================================================

export function renderWireGuardView(container: HTMLElement): void {
  let keys: WireGuardKeyBundle | null = null;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Gerador WireGuard (Chaves Curve25519 / X25519 Reais)</h3>
          <p class="card-desc">Gera chaves criptográficas nativas em Node.js compatíveis com Linux, Windows, macOS, celular e MikroTik RouterOS v7.</p>
        </div>
        <button type="button" class="btn btn-primary" id="wgGenBtn">Gerar Novas Chaves</button>
      </div>

      <div class="form-row">
        <div class="field md">
          <label for="wgEndpoint">Endpoint Público do Servidor</label>
          <input type="text" id="wgEndpoint" class="mono" value="" placeholder="Ex: vpn.empresa.com.br" />
        </div>
        <div class="field sm">
          <label for="wgPort">Porta UDP</label>
          <input type="number" id="wgPort" value="51820" min="1" max="65535" />
        </div>
        <div class="field md">
          <label for="wgSrvIp">IP Túnel Servidor</label>
          <input type="text" id="wgSrvIp" class="mono" value="" placeholder="Ex: 10.99.0.1/24" />
        </div>
        <div class="field md">
          <label for="wgCliIp">IP Túnel Cliente</label>
          <input type="text" id="wgCliIp" class="mono" value="" placeholder="Ex: 10.99.0.2/32" />
        </div>
      </div>

      <div class="form-row mt-3">
        <div class="field md">
          <label for="wgLanSubnet">Rede Interna (Split-Tunnel)</label>
          <input type="text" id="wgLanSubnet" class="mono" value="" placeholder="Ex: 192.168.10.0/24" />
        </div>
        <div class="field md">
          <label for="wgDns">DNS para o Cliente</label>
          <input type="text" id="wgDns" class="mono" value="" placeholder="Ex: 192.168.10.1" />
        </div>
        <div class="field sm">
          <label for="wgMtu">MTU Túnel</label>
          <input type="number" id="wgMtu" value="1420" min="1280" max="1500" />
        </div>
        <label class="checkbox-label">
          <input type="checkbox" id="wgFullTunnel" />
          Full-Tunnel (0.0.0.0/0)
        </label>
        <label class="checkbox-label">
          <input type="checkbox" id="wgUsePsk" checked />
          Usar PresharedKey
        </label>
      </div>
    </div>

    <div class="card mt-3" id="wgKeysCard">
      <h3 class="card-title mb-2">Chaves Geradas (Base64 • 32 bytes)</h3>
      <div class="kv-grid" id="wgKeysGrid"><div class="muted small">Clique em "Gerar Novas Chaves" para gerar um par X25519.</div></div>
    </div>

    <div class="grid grid-2 mt-3">
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Servidor Linux (/etc/wireguard/wg0.conf)</h3>
          <div class="flex-gap">
            <button type="button" class="btn btn-secondary btn-sm" id="wgCopySrv">Copiar</button>
            <button type="button" class="btn btn-secondary btn-sm" id="wgDlSrv">Baixar .conf</button>
          </div>
        </div>
        <pre class="terminal-box" id="wgSrvOut"></pre>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Cliente / Peer (cliente.conf)</h3>
          <div class="flex-gap">
            <button type="button" class="btn btn-secondary btn-sm" id="wgCopyCli">Copiar</button>
            <button type="button" class="btn btn-secondary btn-sm" id="wgDlCli">Baixar .conf</button>
          </div>
        </div>
        <pre class="terminal-box" id="wgCliOut"></pre>
      </div>
    </div>

    <div class="card mt-3">
      <div class="card-header">
        <h3 class="card-title">MikroTik RouterOS v7 (CLI)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="wgCopyMk">Copiar Script MikroTik</button>
      </div>
      <pre class="terminal-box" id="wgMkOut"></pre>
    </div>
  `;

  const epIn = container.querySelector<HTMLInputElement>('#wgEndpoint')!;
  const portIn = container.querySelector<HTMLInputElement>('#wgPort')!;
  const srvIpIn = container.querySelector<HTMLInputElement>('#wgSrvIp')!;
  const cliIpIn = container.querySelector<HTMLInputElement>('#wgCliIp')!;
  const lanIn = container.querySelector<HTMLInputElement>('#wgLanSubnet')!;
  const dnsIn = container.querySelector<HTMLInputElement>('#wgDns')!;
  const mtuIn = container.querySelector<HTMLInputElement>('#wgMtu')!;
  const fullCheck = container.querySelector<HTMLInputElement>('#wgFullTunnel')!;
  const pskCheck = container.querySelector<HTMLInputElement>('#wgUsePsk')!;

  const keysGrid = container.querySelector<HTMLElement>('#wgKeysGrid')!;
  const srvOut = container.querySelector<HTMLElement>('#wgSrvOut')!;
  const cliOut = container.querySelector<HTMLElement>('#wgCliOut')!;
  const mkOut = container.querySelector<HTMLElement>('#wgMkOut')!;

  const renderConfigs = () => {
    if (!keys) return;
    const ep = epIn.value.trim() || 'vpn.empresa.com.br';
    const port = portIn.value.trim() || '51820';
    const srvIp = srvIpIn.value.trim() || '10.99.0.1/24';
    const cliIp = cliIpIn.value.trim() || '10.99.0.2/32';
    const allowedCli = fullCheck.checked ? '0.0.0.0/0, ::/0' : lanIn.value.trim() || '10.99.0.0/24';
    const dns = dnsIn.value.trim();
    const mtu = mtuIn.value.trim() || '1420';
    const pskLine = pskCheck.checked ? `PresharedKey = ${keys.presharedKey}\n` : '';

    keysGrid.innerHTML = `
      <div class="kv-item"><span class="kv-key">Servidor — Chave Pública</span><span class="kv-val small">${esc(keys.serverPublicKey)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(keys.serverPublicKey)}">Copiar</button></div>
      <div class="kv-item"><span class="kv-key">Cliente — Chave Pública</span><span class="kv-val small">${esc(keys.clientPublicKey)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(keys.clientPublicKey)}">Copiar</button></div>
      <div class="kv-item"><span class="kv-key">PresharedKey (PSK)</span><span class="kv-val small">${esc(keys.presharedKey)}</span><button class="btn btn-secondary btn-sm mt-2" data-copy="${esc(keys.presharedKey)}">Copiar</button></div>
    `;
    bindCopyButtons(keysGrid);

    srvOut.textContent = `[Interface]
Address = ${srvIp}
ListenPort = ${port}
PrivateKey = ${keys.serverPrivateKey}
MTU = ${mtu}
# Descomente para NAT de saída (ajuste eth0):
# PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
# PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

[Peer]
# Cliente 01
PublicKey = ${keys.clientPublicKey}
${pskLine}AllowedIPs = ${cliIp}`;

    cliOut.textContent = `[Interface]
PrivateKey = ${keys.clientPrivateKey}
Address = ${cliIp}
${dns ? `DNS = ${dns}\n` : ''}MTU = ${mtu}

[Peer]
PublicKey = ${keys.serverPublicKey}
${pskLine}Endpoint = ${ep}:${port}
AllowedIPs = ${allowedCli}
PersistentKeepalive = 25`;

    const mkPsk = pskCheck.checked ? ` preshared-key="${keys.presharedKey}"` : '';
    mkOut.textContent = `# MikroTik RouterOS v7 — Servidor WireGuard
/interface wireguard
add name=wg-redetools listen-port=${port} mtu=${mtu} private-key="${keys.serverPrivateKey}"

/ip address
add address=${srvIp} interface=wg-redetools

/interface wireguard peers
add interface=wg-redetools public-key="${keys.clientPublicKey}"${mkPsk} allowed-address=${cliIp} comment="Cliente 01"

/ip firewall filter
add chain=input protocol=udp dst-port=${port} action=accept comment="WireGuard VPN" place-before=0`;
  };

  const regenerate = async () => {
    keys = await apiPost<WireGuardKeyBundle>('/api/firewall/wireguard-keys', {});
    renderConfigs();
  };

  container.querySelector('#wgGenBtn')?.addEventListener('click', () => void regenerate());
  [epIn, portIn, srvIpIn, cliIpIn, lanIn, dnsIn, mtuIn, fullCheck, pskCheck].forEach((el) => {
    el.addEventListener('input', renderConfigs);
    el.addEventListener('change', renderConfigs);
  });

  container.querySelector('#wgCopySrv')?.addEventListener('click', () => void copyToClipboard(srvOut.textContent ?? '', 'wg0.conf copiado!'));
  container.querySelector('#wgDlSrv')?.addEventListener('click', () => downloadTextFile('wg0.conf', srvOut.textContent ?? ''));
  container.querySelector('#wgCopyCli')?.addEventListener('click', () => void copyToClipboard(cliOut.textContent ?? '', 'cliente.conf copiado!'));
  container.querySelector('#wgDlCli')?.addEventListener('click', () => downloadTextFile('cliente.conf', cliOut.textContent ?? ''));
  container.querySelector('#wgCopyMk')?.addEventListener('click', () => void copyToClipboard(mkOut.textContent ?? '', 'Script MikroTik WireGuard copiado!'));

  // Aguarda clique em Gerar Novas Chaves
}

// ============================================================================
// 2. GERADOR MULTI-VENDOR DE REGRAS DE FIREWALL
// ============================================================================

function cidrToCiscoWildcard(cidrInput: string): string {
  const clean = cidrInput.trim().toLowerCase();
  if (!clean || clean === 'any' || clean === '0.0.0.0/0') return 'any';
  const [ip, prefixStr] = clean.split('/');
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return clean;
  if (!prefixStr || prefixStr === '32') return `host ${ip}`;
  const prefix = Number.parseInt(prefixStr, 10);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return `host ${ip}`;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wc = (~mask) >>> 0;
  const wcStr = [(wc >>> 24) & 255, (wc >>> 16) & 255, (wc >>> 8) & 255, wc & 255].join('.');
  return `${ip} ${wcStr}`;
}

export function renderFirewallRulesView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Gerador Multi-Vendor de Regras de Firewall</h3>
          <p class="card-desc">Configure a regra uma vez e copie a sintaxe exata para MikroTik, iptables, nftables, UFW, Cisco IOS ACL e FortiGate.</p>
        </div>
      </div>

      <div class="form-row">
        <div class="field sm">
          <label for="fwAction">Ação</label>
          <select id="fwAction">
            <option value="accept">ALLOW / ACCEPT</option>
            <option value="drop">DROP (Silencioso)</option>
            <option value="reject">REJECT</option>
          </select>
        </div>
        <div class="field sm">
          <label for="fwChain">Chain / Direção</label>
          <select id="fwChain">
            <option value="input">INPUT (Para o Firewall)</option>
            <option value="forward">FORWARD (Tráfego LAN/WAN)</option>
            <option value="output">OUTPUT (Saída)</option>
          </select>
        </div>
        <div class="field sm">
          <label for="fwProto">Protocolo</label>
          <select id="fwProto">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="any">ANY / IP</option>
          </select>
        </div>
        <div class="field md">
          <label for="fwSrc">Origem (IP/CIDR ou any)</label>
          <input type="text" id="fwSrc" class="mono" value="" placeholder="Ex: 10.10.0.0/24 ou any" />
        </div>
        <div class="field md">
          <label for="fwDst">Destino (IP/CIDR ou any)</label>
          <input type="text" id="fwDst" class="mono" value="" placeholder="Ex: any ou 192.168.10.20/32" />
        </div>
      </div>

      <div class="form-row mt-3">
        <div class="field md">
          <label for="fwPort">Porta Destino (ex: 5060 ou 10000-20000)</label>
          <input type="text" id="fwPort" class="mono" value="" placeholder="Ex: 443 ou 10000-20000" />
        </div>
        <div class="field md">
          <label for="fwIface">Interface Entrada (opcional)</label>
          <input type="text" id="fwIface" class="mono" placeholder="Ex: ether1-WAN ou eth0" />
        </div>
        <div class="field lg">
          <label for="fwComment">Comentário</label>
          <input type="text" id="fwComment" value="" placeholder="Descrição da regra" />
        </div>
      </div>
    </div>

    <div class="grid grid-2 mt-3" id="fwVendorsOut"></div>
  `;

  const actionEl = container.querySelector<HTMLSelectElement>('#fwAction')!;
  const chainEl = container.querySelector<HTMLSelectElement>('#fwChain')!;
  const protoEl = container.querySelector<HTMLSelectElement>('#fwProto')!;
  const srcEl = container.querySelector<HTMLInputElement>('#fwSrc')!;
  const dstEl = container.querySelector<HTMLInputElement>('#fwDst')!;
  const portEl = container.querySelector<HTMLInputElement>('#fwPort')!;
  const ifaceEl = container.querySelector<HTMLInputElement>('#fwIface')!;
  const commentEl = container.querySelector<HTMLInputElement>('#fwComment')!;
  const out = container.querySelector<HTMLElement>('#fwVendorsOut')!;

  const render = () => {
    const action = actionEl.value;
    const chain = chainEl.value;
    const proto = protoEl.value;
    const src = srcEl.value.trim() || 'any';
    const dst = dstEl.value.trim() || 'any';
    const port = portEl.value.trim();
    const iface = ifaceEl.value.trim();
    const comment = (commentEl.value.trim() || 'Regra RedeTools').replace(/"/g, '');
    const hasPort = (proto === 'tcp' || proto === 'udp') && Boolean(port);

    // 1. MikroTik
    const mkParts = ['/ip firewall filter add', `chain=${chain}`];
    if (proto !== 'any') mkParts.push(`protocol=${proto}`);
    if (src !== 'any') mkParts.push(`src-address=${src}`);
    if (dst !== 'any') mkParts.push(`dst-address=${dst}`);
    if (hasPort) mkParts.push(`dst-port=${port}`);
    if (iface) mkParts.push(`in-interface=${iface}`);
    mkParts.push(`action=${action}`, `comment="${comment}"`);
    const mkCmd = mkParts.join(' ');

    // 2. iptables
    const iptChain = chain.toUpperCase();
    const iptTarget = action === 'accept' ? 'ACCEPT' : action === 'drop' ? 'DROP' : 'REJECT';
    const iptParts = ['sudo iptables -A', iptChain];
    if (iface) iptParts.push('-i', iface);
    if (proto !== 'any') iptParts.push('-p', proto);
    if (src !== 'any') iptParts.push('-s', src);
    if (dst !== 'any') iptParts.push('-d', dst);
    if (hasPort) iptParts.push('--dport', port.replace('-', ':'));
    iptParts.push('-m comment --comment', `"${comment}"`, '-j', iptTarget);
    const iptCmd = iptParts.join(' ');

    // 3. nftables
    const nftParts = ['sudo nft add rule inet filter', chain];
    if (iface) nftParts.push(`iifname "${iface}"`);
    if (src !== 'any') nftParts.push(`ip saddr ${src}`);
    if (dst !== 'any') nftParts.push(`ip daddr ${dst}`);
    if (proto === 'icmp') nftParts.push('ip protocol icmp');
    else if (hasPort) nftParts.push(`${proto} dport ${port.includes('-') ? port : port}`);
    else if (proto !== 'any') nftParts.push(`meta l4proto ${proto}`);
    nftParts.push(action, `comment "${comment}"`);
    const nftCmd = nftParts.join(' ');

    // 4. UFW
    const ufwAct = action === 'accept' ? 'allow' : action === 'drop' ? 'deny' : 'reject';
    const ufwParts = ['sudo ufw', ufwAct];
    if (iface) ufwParts.push('in on', iface);
    if (proto !== 'any' && !hasPort) ufwParts.push('proto', proto);
    if (src !== 'any') ufwParts.push('from', src);
    else ufwParts.push('from any');
    if (dst !== 'any') ufwParts.push('to', dst);
    else ufwParts.push('to any');
    if (hasPort) ufwParts.push('port', port.replace('-', ':'), 'proto', proto);
    ufwParts.push('comment', `'${comment}'`);
    const ufwCmd = ufwParts.join(' ');

    // 5. Cisco IOS Extended ACL
    const ciscoAct = action === 'accept' ? 'permit' : 'deny';
    const ciscoProto = proto === 'any' ? 'ip' : proto;
    const ciscoSrc = cidrToCiscoWildcard(src);
    const ciscoDst = cidrToCiscoWildcard(dst);
    let ciscoPort = '';
    if (hasPort) {
      ciscoPort = port.includes('-') ? ` range ${port.replace('-', ' ')}` : ` eq ${port}`;
    }
    const ciscoCmd = `! ${comment}\naccess-list 110 ${ciscoAct} ${ciscoProto} ${ciscoSrc} ${ciscoDst}${ciscoPort}`;

    // 6. FortiGate CLI
    const fgAct = action === 'accept' ? 'accept' : 'deny';
    const fgService = proto === 'icmp' ? 'ALL_ICMP' : hasPort ? `${proto.toUpperCase()}_${port}` : 'ALL';
    const fgCmd = `config firewall policy
  edit 0
    set name "${comment}"
    set srcintf "${iface || 'wan1'}"
    set dstintf "${chain === 'input' ? 'local' : 'lan'}"
    set srcaddr "${src === 'any' ? 'all' : src}"
    set dstaddr "${dst === 'any' ? 'all' : dst}"
    set action ${fgAct}
    set schedule "always"
    set service "${fgService}"
    set logtraffic all
  next
end`;

    const cards = [
      { title: 'MikroTik RouterOS', cmd: mkCmd },
      { title: 'Linux iptables', cmd: iptCmd },
      { title: 'Linux nftables', cmd: nftCmd },
      { title: 'Ubuntu / Debian UFW', cmd: ufwCmd },
      { title: 'Cisco IOS Extended ACL', cmd: ciscoCmd },
      { title: 'FortiGate CLI', cmd: fgCmd },
    ];

    out.innerHTML = cards
      .map(
        (c) => `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">${esc(c.title)}</h3>
          <button type="button" class="btn btn-secondary btn-sm" data-copy="${esc(c.cmd)}">Copiar</button>
        </div>
        <pre class="terminal-box">${esc(c.cmd)}</pre>
      </div>`,
      )
      .join('');
    bindCopyButtons(out);
  };

  container.querySelectorAll<HTMLButtonElement>('[data-fw]').forEach((b) =>
    b.addEventListener('click', () => {
      const [a, ch, pr, s, d, pt, cm] = (b.getAttribute('data-fw') ?? '').split('|');
      actionEl.value = a ?? 'accept';
      chainEl.value = ch ?? 'input';
      protoEl.value = pr ?? 'tcp';
      srcEl.value = s ?? 'any';
      dstEl.value = d ?? 'any';
      portEl.value = pt ?? '';
      commentEl.value = cm ?? '';
      render();
    }),
  );

  // Aguarda preenchimento para gerar regras
  const renderIfFilled = () => {
    if (!srcEl.value.trim() && !dstEl.value.trim() && !portEl.value.trim() && !commentEl.value.trim()) {
      out.innerHTML = '';
      return;
    }
    render();
  };
  [actionEl, chainEl, protoEl, srcEl, dstEl, portEl, ifaceEl, commentEl].forEach((el) => {
    el.addEventListener('input', renderIfFilled);
    el.addEventListener('change', renderIfFilled);
  });
}

// ============================================================================
// 3. SIMULADOR DE ACL / REGRAS DE FIREWALL (FIRST-MATCH WINS)
// ============================================================================

function parseIpv4Uint(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const o = Number.parseInt(p, 10);
    if (o < 0 || o > 255) return null;
    num = (num * 256 + o) >>> 0;
  }
  return num >>> 0;
}

function ipMatchesCidr(ipStr: string, cidrStr: string): boolean {
  const c = cidrStr.trim().toLowerCase();
  if (c === 'any' || c === '*' || c === '0.0.0.0/0') return true;
  const ip = parseIpv4Uint(ipStr);
  if (ip === null) return false;
  const [netStr, prefStr] = c.split('/');
  const net = parseIpv4Uint(netStr ?? '');
  if (net === null) return false;
  const prefix = prefStr !== undefined ? Number.parseInt(prefStr, 10) : 32;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}

function portMatchesSpec(port: number, spec: string): boolean {
  const s = spec.trim().toLowerCase();
  if (s === 'any' || s === '*') return true;
  for (const token of s.split(',')) {
    const t = token.trim();
    if (t.includes('-')) {
      const [a, b] = t.split('-').map((n) => Number.parseInt(n, 10));
      if (Number.isFinite(a) && Number.isFinite(b) && port >= a! && port <= b!) return true;
    } else if (Number.parseInt(t, 10) === port) {
      return true;
    }
  }
  return false;
}

export function renderAclSimulatorView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Simulador de ACL / Regras de Firewall</h3>
          <p class="card-desc">Testa um pacote (Origem → Destino + Protocolo + Porta) de cima para baixo (first-match wins) e mostra exatamente qual regra liberou ou bloqueou.</p>
        </div>
      </div>

      <div class="form-row">
        <div class="field md">
          <label for="aclSrcIp">IP Origem do Pacote</label>
          <input type="text" id="aclSrcIp" class="mono" value="" placeholder="Ex: 192.168.20.55" />
        </div>
        <div class="field md">
          <label for="aclDstIp">IP Destino do Pacote</label>
          <input type="text" id="aclDstIp" class="mono" value="" placeholder="Ex: 10.0.0.20" />
        </div>
        <div class="field sm">
          <label for="aclProto">Protocolo</label>
          <select id="aclProto">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
          </select>
        </div>
        <div class="field sm">
          <label for="aclPort">Porta Destino</label>
          <input type="number" id="aclPort" value="" placeholder="Ex: 443" min="1" max="65535" />
        </div>
        <button type="button" class="btn btn-primary" id="aclTestBtn">Testar Pacote</button>
      </div>

      <div class="field mt-3">
        <label for="aclRules">Lista de Regras (Sintaxe: ALLOW|DENY &lt;proto&gt; &lt;origem&gt; &lt;destino&gt; &lt;porta|any&gt; # comentário)</label>
        <textarea id="aclRules" class="mono" rows="9" placeholder="Digite suas regras, uma por linha..."></textarea>
      </div>
    </div>

    <div id="aclResult" class="mt-3"></div>
  `;

  const srcIn = container.querySelector<HTMLInputElement>('#aclSrcIp')!;
  const dstIn = container.querySelector<HTMLInputElement>('#aclDstIp')!;
  const protoIn = container.querySelector<HTMLSelectElement>('#aclProto')!;
  const portIn = container.querySelector<HTMLInputElement>('#aclPort')!;
  const rulesArea = container.querySelector<HTMLTextAreaElement>('#aclRules')!;
  const resEl = container.querySelector<HTMLElement>('#aclResult')!;

  const evaluate = () => {
    const srcIp = srcIn.value.trim();
    const dstIp = dstIn.value.trim();
    const proto = protoIn.value.toLowerCase();
    const port = Number.parseInt(portIn.value, 10) || 0;

    if (parseIpv4Uint(srcIp) === null || parseIpv4Uint(dstIp) === null) {
      resEl.innerHTML = `<div class="alert alert-err">Informe endereços IPv4 válidos para Origem e Destino.</div>`;
      return;
    }

    interface ParsedRule {
      lineNum: number;
      action: 'ALLOW' | 'DENY';
      proto: string;
      src: string;
      dst: string;
      portSpec: string;
      comment: string;
      matched: boolean;
      evaluated: boolean;
    }

    const parsed: ParsedRule[] = [];
    let winner: ParsedRule | null = null;

    rulesArea.value.split(/\r?\n/).forEach((rawLine, idx) => {
      const [bodyPart, commentPart] = rawLine.split('#');
      const body = (bodyPart ?? '').trim();
      if (!body) return;
      const tokens = body.split(/\s+/);
      if (tokens.length < 5) return;
      const actRaw = tokens[0]!.toUpperCase();
      const action: 'ALLOW' | 'DENY' = actRaw === 'ALLOW' || actRaw === 'PERMIT' || actRaw === 'ACCEPT' ? 'ALLOW' : 'DENY';
      const rProto = tokens[1]!.toLowerCase();
      const rSrc = tokens[2]!;
      const rDst = tokens[3]!;
      const rPort = tokens[4]!;

      let matched = false;
      const evaluated = winner === null;
      if (evaluated) {
        const protoOk = rProto === 'any' || rProto === 'ip' || rProto === proto;
        const srcOk = ipMatchesCidr(srcIp, rSrc);
        const dstOk = ipMatchesCidr(dstIp, rDst);
        const portOk = proto === 'icmp' ? true : portMatchesSpec(port, rPort);
        matched = protoOk && srcOk && dstOk && portOk;
      }

      const rule: ParsedRule = {
        lineNum: idx + 1,
        action,
        proto: rProto,
        src: rSrc,
        dst: rDst,
        portSpec: rPort,
        comment: (commentPart ?? '').trim(),
        matched,
        evaluated,
      };
      parsed.push(rule);
      if (matched && !winner) winner = rule;
    });

    const finalAllow = winner ? (winner as ParsedRule).action === 'ALLOW' : false;
    const banner = winner
      ? `<div class="alert ${finalAllow ? 'alert-ok' : 'alert-err'}"><strong>${finalAllow ? 'PACOTE PERMITIDO' : 'PACOTE BLOQUEADO'}</strong> — Casou na <strong>Linha #${(winner as ParsedRule).lineNum}</strong> (${esc((winner as ParsedRule).comment || `${(winner as ParsedRule).action} ${(winner as ParsedRule).proto} ${(winner as ParsedRule).src} → ${(winner as ParsedRule).dst}:${(winner as ParsedRule).portSpec}`)})</div>`
      : `<div class="alert alert-err"><strong>PACOTE BLOQUEADO (Implicit Deny All)</strong> — Nenhuma regra casou; firewall descarta por padrão.</div>`;

    resEl.innerHTML = `
      ${banner}
      <div class="card">
        <h3 class="card-title mb-2">Avaliação Passo a Passo (${esc(srcIp)} → ${esc(dstIp)} • ${esc(proto.toUpperCase())}${proto !== 'icmp' ? `/${port}` : ''})</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Linha</th><th>Ação</th><th>Proto</th><th>Origem</th><th>Destino</th><th>Porta</th><th>Comentário</th><th>Status</th></tr></thead>
            <tbody>
              ${parsed
                .map((r) => {
                  const rowBg = r.matched
                    ? r.action === 'ALLOW'
                      ? 'style="background:rgba(102,161,130,0.22)"'
                      : 'style="background:rgba(255,103,102,0.22)"'
                    : '';
                  const st = r.matched
                    ? `<span class="badge ${r.action === 'ALLOW' ? 'badge-ok' : 'badge-err'}">MATCH</span>`
                    : r.evaluated
                      ? '<span class="badge badge-neutral">Não casou</span>'
                      : '<span class="muted small">Ignorada</span>';
                  return `<tr ${rowBg}>
                    <td class="mono muted">#${r.lineNum}</td>
                    <td><span class="badge ${r.action === 'ALLOW' ? 'badge-ok' : 'badge-err'}">${r.action}</span></td>
                    <td class="mono">${esc(r.proto.toUpperCase())}</td>
                    <td class="mono small">${esc(r.src)}</td>
                    <td class="mono small">${esc(r.dst)}</td>
                    <td class="mono small">${esc(r.portSpec)}</td>
                    <td class="small muted">${esc(r.comment || '—')}</td>
                    <td>${st}</td>
                  </tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  };

  container.querySelector('#aclTestBtn')?.addEventListener('click', evaluate);
}

// ============================================================================
// 4. CALCULADORA DE OVERHEAD, MTU & CLAMP TCP MSS PARA VPN
// ============================================================================

const BASE_LINKS: Record<string, { label: string; mtu: number }> = {
  eth: { label: 'Ethernet Padrão (1500 B)', mtu: 1500 },
  pppoe: { label: 'Fibra / Link PPPoE (1492 B)', mtu: 1492 },
  vlan: { label: 'Ethernet + QinQ/VLAN ajustado (1496 B)', mtu: 1496 },
  lte: { label: '4G / 5G / LTE Móvel (1420 B)', mtu: 1420 },
  jumbo: { label: 'LAN / Datacenter Jumbo Frame (9000 B)', mtu: 9000 },
};

const VPN_PROTOCOLS: Record<string, { label: string; overhead: number; notes: string }> = {
  wg4: { label: 'WireGuard sobre IPv4 (+60 B)', overhead: 60, notes: '20B IPv4 + 8B UDP + 32B WireGuard (4B header + 12B counter + 16B Poly1305)' },
  wg6: { label: 'WireGuard sobre IPv6 (+80 B)', overhead: 80, notes: '40B IPv6 + 8B UDP + 32B WireGuard' },
  ipsec_gcm: { label: 'IPsec ESP AES-GCM + NAT-T (+73 B)', overhead: 73, notes: 'Moderno (IKEv2 + AES-GCM-128/256), mais leve que CBC+HMAC' },
  ipsec_cbc: { label: 'IPsec ESP AES-CBC + SHA256 + NAT-T (+92 B)', overhead: 92, notes: 'Padrão legado em FortiGate/Cisco/MikroTik com padding ESP' },
  gre_ipsec: { label: 'GRE over IPsec (+100 B)', overhead: 100, notes: 'Usado para roteamento dinâmico OSPF/BGP sobre IPsec' },
  ovpn_udp: { label: 'OpenVPN UDP (AES-GCM) (+69 B)', overhead: 69, notes: '20B IP + 8B UDP + ~41B OpenVPN' },
  ovpn_tcp: { label: 'OpenVPN TCP (+77 B)', overhead: 77, notes: 'Overhead TCP extra (evite TCP-over-TCP se possível)' },
  l2tp_ipsec: { label: 'L2TP / IPsec (+102 B)', overhead: 102, notes: 'Alto overhead — requer ajuste de MSS para não travar HTTPS' },
  vxlan: { label: 'VXLAN Overlay (+50 B)', overhead: 50, notes: '20B IP + 8B UDP + 8B VXLAN + 14B Ethernet interno' },
};

export function renderVpnMtuView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Calculadora de Overhead, MTU &amp; TCP MSS para VPN</h3>
          <p class="card-desc">Evite conexões HTTPS/RDP travando dentro da VPN calculando o MTU exato do túnel e o comando de Clamp TCP MSS.</p>
        </div>
      </div>

      <div class="form-row">
        <div class="field md">
          <label for="vmLink">Link Físico / Transporte</label>
          <select id="vmLink">
            ${Object.entries(BASE_LINKS).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('')}
          </select>
        </div>
        <div class="field lg">
          <label for="vmProto">Protocolo de Túnel / VPN</label>
          <select id="vmProto">
            ${Object.entries(VPN_PROTOCOLS).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('')}
          </select>
        </div>
        <div class="field sm">
          <label for="vmIface">Interface Túnel</label>
          <input type="text" id="vmIface" class="mono" value="" placeholder="Ex: wg0" />
        </div>
      </div>

      <div class="kpi-grid mt-3" id="vmKpis"></div>
      <div id="vmNotes" class="alert alert-info"></div>
    </div>

    <div class="grid grid-3 mt-3" id="vmCommands"></div>
  `;

  const linkSel = container.querySelector<HTMLSelectElement>('#vmLink')!;
  const protoSel = container.querySelector<HTMLSelectElement>('#vmProto')!;
  const ifaceIn = container.querySelector<HTMLInputElement>('#vmIface')!;
  const kpis = container.querySelector<HTMLElement>('#vmKpis')!;
  const notes = container.querySelector<HTMLElement>('#vmNotes')!;
  const cmds = container.querySelector<HTMLElement>('#vmCommands')!;

  const recalc = () => {
    const link = BASE_LINKS[linkSel.value] ?? BASE_LINKS.eth!;
    const vpn = VPN_PROTOCOLS[protoSel.value] ?? VPN_PROTOCOLS.wg4!;
    const iface = ifaceIn.value.trim() || 'wg0';

    const tunnelMtu = link.mtu - vpn.overhead;
    const tcpMss = tunnelMtu - 40; // 20B IPv4 + 20B TCP
    const tcpMssV6 = tunnelMtu - 60; // 40B IPv6 + 20B TCP
    const efficiency = ((tunnelMtu / link.mtu) * 100).toFixed(1);

    kpis.innerHTML = `
      <div class="kpi"><div class="kpi-label">MTU Efetivo do Túnel</div><div class="kpi-value ok">${tunnelMtu} B</div><div class="small muted">Base ${link.mtu} − ${vpn.overhead} B</div></div>
      <div class="kpi"><div class="kpi-label">TCP MSS IPv4 Ideal</div><div class="kpi-value">${tcpMss} B</div><div class="small muted">MTU − 40 bytes</div></div>
      <div class="kpi"><div class="kpi-label">TCP MSS IPv6 Ideal</div><div class="kpi-value">${tcpMssV6} B</div><div class="small muted">MTU − 60 bytes</div></div>
      <div class="kpi"><div class="kpi-label">Eficiência Útil</div><div class="kpi-value">${efficiency}%</div><div class="small muted">Overhead: ${vpn.overhead} B/pkt</div></div>
    `;

    notes.innerHTML = `<strong>Detalhe técnico:</strong> ${esc(vpn.notes)}.`;

    const mkCmd = `/ip firewall mangle
add chain=forward out-interface=${iface} protocol=tcp tcp-flags=syn tcp-mss=${tcpMss + 1}-65535 action=change-mss new-mss=${tcpMss} passthrough=yes comment="Clamp MSS VPN ${iface}"`;
    const ciscoCmd = `interface Tunnel0
 ip mtu ${tunnelMtu}
 ip tcp adjust-mss ${tcpMss}`;
    const linuxCmd = `sudo iptables -t mangle -A FORWARD -o ${iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss ${tcpMss}`;

    const blocks = [
      { title: 'MikroTik Mangle (Clamp MSS)', cmd: mkCmd },
      { title: 'Cisco IOS (Tunnel Interface)', cmd: ciscoCmd },
      { title: 'Linux iptables (TCPMSS)', cmd: linuxCmd },
    ];

    cmds.innerHTML = blocks
      .map(
        (b) => `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">${esc(b.title)}</h3>
          <button type="button" class="btn btn-secondary btn-sm" data-copy="${esc(b.cmd)}">Copiar</button>
        </div>
        <pre class="terminal-box">${esc(b.cmd)}</pre>
      </div>`,
      )
      .join('');
    bindCopyButtons(cmds);
  };

  [linkSel, protoSel, ifaceIn].forEach((el) => {
    el.addEventListener('input', recalc);
    el.addEventListener('change', recalc);
  });
  recalc();
}
