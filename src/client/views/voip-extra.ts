import type { StunNatResponse } from '../../shared/types.js';
import { apiPost } from '../api.js';
import { buildEvidenceReport, copyToClipboard, esc } from '../utils.js';

// ============================================================================
// 1. DETECTOR DE IP PUBLICO & TIPO DE NAT VIA STUN (RFC 5389)
// ============================================================================

export function renderStunNatView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Detector de NAT &amp; IP Público via STUN (RFC 5389)</h3>
          <p class="card-desc">Envia STUN Binding Requests a partir da mesma porta UDP local para dois servidores distintos e identifica se há NAT Simétrico / CGNAT (causa comum de áudio mudo em VoIP).</p>
        </div>
      </div>
      <form id="stunForm" class="form-row">
        <div class="field md">
          <label for="stunS1">STUN Primário</label>
          <input type="text" id="stunS1" class="mono" value="" placeholder="Ex: stun.l.google.com" required />
        </div>
        <div class="field sm">
          <label for="stunP1">Porta 1</label>
          <input type="number" id="stunP1" value="19302" min="1" max="65535" />
        </div>
        <div class="field md">
          <label for="stunS2">STUN Secundário</label>
          <input type="text" id="stunS2" class="mono" value="" placeholder="Ex: stun.cloudflare.com" required />
        </div>
        <div class="field sm">
          <label for="stunP2">Porta 2</label>
          <input type="number" id="stunP2" value="3478" min="1" max="65535" />
        </div>
        <button type="submit" class="btn btn-voip" id="stunBtn">Testar NAT / STUN</button>
      </form>
    </div>

    <div id="stunOut" class="mt-3"></div>
  `;

  const btn = container.querySelector<HTMLButtonElement>('#stunBtn')!;
  const out = container.querySelector<HTMLElement>('#stunOut')!;

  container.querySelector('#stunForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Consultando servidores STUN UDP...</div>`;

    try {
      const res = await apiPost<StunNatResponse>('/api/voip/stun', {
        primaryServer: container.querySelector<HTMLInputElement>('#stunS1')!.value.trim(),
        primaryPort: Number.parseInt(container.querySelector<HTMLInputElement>('#stunP1')!.value, 10),
        secondaryServer: container.querySelector<HTMLInputElement>('#stunS2')!.value.trim(),
        secondaryPort: Number.parseInt(container.querySelector<HTMLInputElement>('#stunP2')!.value, 10),
      });

      const alertCls =
        res.natType === 'no-nat' || res.natType === 'cone-nat'
          ? 'alert-ok'
          : res.natType === 'symmetric-nat' || res.natType === 'blocked'
            ? 'alert-err'
            : 'alert-warn';

      const ev = buildEvidenceReport(
        'STUN NAT Discovery',
        res.publicIp ?? 'N/A',
        `- **IP Público:** ${res.publicIp ?? 'Não detectado'}\n` +
          `- **Porta Local UDP:** ${res.localPort}\n` +
          `- **Tipo de NAT:** ${res.natLabel}\n` +
          `- **Diagnóstico VoIP:** ${res.voipAdvice}\n\n` +
          res.probes
            .map((p) => `- ${p.server}:${p.port} → ${p.reachable ? `${p.publicIp}:${p.publicPort} (${p.rttMs} ms)` : p.error}`)
            .join('\n'),
      );

      out.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">IP Público Detectado</div><div class="kpi-value ${res.publicIp ? 'ok' : 'err'}" style="font-size:16px">${esc(res.publicIp ?? 'Bloqueado')}</div></div>
          <div class="kpi"><div class="kpi-label">Porta Local UDP</div><div class="kpi-value">${res.localPort}</div><div class="small muted mono">${esc(res.localIps.join(', ') || '127.0.0.1')}</div></div>
          <div class="kpi"><div class="kpi-label">Classificação NAT</div><div class="kpi-value" style="font-size:13.5px">${esc(res.natLabel)}</div></div>
        </div>

        <div class="alert ${alertCls}"><strong>Diagnóstico VoIP:</strong> ${esc(res.voipAdvice)}</div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Sondas STUN Executadas</h3>
            <button class="btn btn-secondary btn-sm" id="stunCopyEv">Copiar Evidência</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Servidor STUN</th><th>Status</th><th>IP Público Mapeado</th><th>Porta Externa</th><th>RTT</th></tr></thead>
              <tbody>
                ${res.probes
                  .map(
                    (p) => `<tr>
                    <td class="mono">${esc(p.server)}:${p.port}</td>
                    <td>${p.reachable ? '<span class="badge badge-ok">OK</span>' : '<span class="badge badge-err">ERRO</span>'}</td>
                    <td class="mono">${esc(p.publicIp ?? p.error ?? '—')}</td>
                    <td class="mono"><strong>${p.publicPort ?? '—'}</strong></td>
                    <td class="mono">${p.rttMs} ms</td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;

      out.querySelector('#stunCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência STUN copiada!'));
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 2. TESTADOR DE DIALPLAN (ASTERISK / REGEX) & GERADOR PJSIP.CONF
// ============================================================================

function asteriskPatternToRegex(pattern: string): RegExp {
  const clean = pattern.trim();
  const body = clean.startsWith('_') ? clean.slice(1) : clean;
  let rx = '^';
  let i = 0;

  while (i < body.length) {
    const ch = body[i]!;
    if (ch === '[') {
      const end = body.indexOf(']', i);
      if (end !== -1) {
        rx += body.slice(i, end + 1);
        i = end + 1;
        continue;
      }
    }
    if (ch === 'X' || ch === 'x') rx += '[0-9]';
    else if (ch === 'Z' || ch === 'z') rx += '[1-9]';
    else if (ch === 'N' || ch === 'n') rx += '[2-9]';
    else if (ch === '.') rx += '.+';
    else if (ch === '!') rx += '.*';
    else rx += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    i++;
  }
  rx += '$';
  return new RegExp(rx);
}

export function renderDialplanView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-dtab="dialplan">Testador de Dialplan (Asterisk / Regex)</button>
      <button class="tab-btn" data-dtab="pjsip">Gerador pjsip.conf (Ramal / Tronco)</button>
    </div>

    <div id="panelDialplan">
      <div class="card">
        <div class="form-row">
          <div class="field md">
            <label for="dpMode">Sintaxe</label>
            <select id="dpMode">
              <option value="asterisk">Asterisk Pattern (_X, Z, N, .)</option>
              <option value="regex">Regex Padrão (FreeSWITCH / Kamailio)</option>
            </select>
          </div>
          <div class="field lg">
            <label for="dpPattern">Padrão / Expressão</label>
            <input type="text" id="dpPattern" class="mono" value="" placeholder="Ex: _0[1-9][1-9]9XXXXXXXX" />
          </div>
          <div class="field sm">
            <label for="dpStrip">Strip dígitos</label>
            <input type="number" id="dpStrip" value="0" min="0" max="10" />
          </div>
          <div class="field sm">
            <label for="dpPrepend">Prefixo (Prepend)</label>
            <input type="text" id="dpPrepend" class="mono" value="" placeholder="Ex: 55" />
          </div>
        </div>

        <div class="field mt-3">
          <label for="dpNumbers">Números de Teste (um por linha)</label>
          <textarea id="dpNumbers" class="mono" rows="6" placeholder="Digite os números para testar, um por linha..."></textarea>
        </div>
      </div>

      <div class="card mt-3">
        <div class="card-header">
          <h3 class="card-title">Resultado da Simulação</h3>
          <span class="badge badge-neutral mono" id="dpCompiledRx"></span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Número Discado</th><th>Match</th><th>Número Transformado (Saída)</th></tr></thead>
            <tbody id="dpBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div id="panelPjsip" style="display:none">
      <div class="card">
        <div class="form-row">
          <div class="field md">
            <label for="pjType">Modelo</label>
            <select id="pjType">
              <option value="endpoint">Ramal SIP (Endpoint + Auth + AOR)</option>
              <option value="trunk">Tronco SIP Operadora (Registration + Identify)</option>
            </select>
          </div>
          <div class="field md">
            <label for="pjName">ID / Ramal / Nome Tronco</label>
            <input type="text" id="pjName" class="mono" value="" placeholder="Ex: 2001" />
          </div>
          <div class="field md">
            <label for="pjSecret">Senha (Secret)</label>
            <input type="text" id="pjSecret" class="mono" value="" placeholder="Informe a senha SIP" />
          </div>
          <div class="field md">
            <label for="pjContext">Contexto</label>
            <input type="text" id="pjContext" class="mono" value="" placeholder="from-internal" />
          </div>
        </div>
        <div class="form-row mt-3">
          <div class="field md" id="pjHostWrap" style="display:none">
            <label for="pjHost">Servidor Operadora (IP / Domínio)</label>
            <input type="text" id="pjHost" class="mono" value="" placeholder="sip.operadora.com.br" />
          </div>
          <div class="field md">
            <label for="pjCodecs">Codecs (allow)</label>
            <input type="text" id="pjCodecs" class="mono" value="" placeholder="alaw,ulaw,g729" />
          </div>
          <div class="field md">
            <label for="pjTransport">Transport</label>
            <input type="text" id="pjTransport" class="mono" value="" placeholder="transport-udp" />
          </div>
          <button type="button" class="btn btn-voip" id="pjCopyBtn">Copiar pjsip.conf</button>
        </div>
      </div>
      <div class="card mt-3">
        <h3 class="card-title mb-2">Bloco Gerado (/etc/asterisk/pjsip.conf)</h3>
        <pre class="terminal-box" id="pjOut"></pre>
      </div>
    </div>
  `;

  // Tabs
  const panelDp = container.querySelector<HTMLElement>('#panelDialplan')!;
  const panelPj = container.querySelector<HTMLElement>('#panelPjsip')!;
  container.querySelectorAll<HTMLButtonElement>('[data-dtab]').forEach((b) => {
    b.addEventListener('click', () => {
      container.querySelectorAll('[data-dtab]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      const isDp = b.getAttribute('data-dtab') === 'dialplan';
      panelDp.style.display = isDp ? '' : 'none';
      panelPj.style.display = isDp ? 'none' : '';
    });
  });

  // Dialplan logic
  const modeSel = container.querySelector<HTMLSelectElement>('#dpMode')!;
  const patIn = container.querySelector<HTMLInputElement>('#dpPattern')!;
  const stripIn = container.querySelector<HTMLInputElement>('#dpStrip')!;
  const prepIn = container.querySelector<HTMLInputElement>('#dpPrepend')!;
  const numsIn = container.querySelector<HTMLTextAreaElement>('#dpNumbers')!;
  const rxBadge = container.querySelector<HTMLElement>('#dpCompiledRx')!;
  const dpBody = container.querySelector<HTMLElement>('#dpBody')!;

  const evalDialplan = () => {
    if (!patIn.value.trim()) {
      rxBadge.textContent = 'Aguardando padrão';
      dpBody.innerHTML = '<tr><td colspan="3" class="muted">Informe um padrão e números para testar.</td></tr>';
      return;
    }
    try {
      const rx = modeSel.value === 'asterisk' ? asteriskPatternToRegex(patIn.value) : new RegExp(patIn.value);
      rxBadge.textContent = rx.toString();
      const strip = Math.max(0, Number.parseInt(stripIn.value, 10) || 0);
      const prepend = prepIn.value;
      const lines = numsIn.value
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);

      dpBody.innerHTML = lines
        .map((num) => {
          const ok = rx.test(num);
          const transformed = ok ? prepend + num.slice(strip) : '—';
          return `<tr>
            <td class="mono">${esc(num)}</td>
            <td>${ok ? '<span class="badge badge-ok">MATCH</span>' : '<span class="badge badge-neutral">NÃO CASA</span>'}</td>
            <td class="mono">${ok ? `<strong>${esc(transformed)}</strong>` : '<span class="muted">—</span>'}</td>
          </tr>`;
        })
        .join('');
    } catch (err) {
      rxBadge.textContent = 'Expressão inválida';
      dpBody.innerHTML = `<tr><td colspan="3"><div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div></td></tr>`;
    }
  };

  container.querySelectorAll<HTMLButtonElement>('[data-dp]').forEach((b) => {
    b.addEventListener('click', () => {
      const [m, p, s, pr] = (b.getAttribute('data-dp') ?? '').split('|');
      modeSel.value = m ?? 'asterisk';
      patIn.value = p ?? '';
      stripIn.value = s ?? '0';
      prepIn.value = pr ?? '';
      evalDialplan();
    });
  });

  [modeSel, patIn, stripIn, prepIn, numsIn].forEach((el) => {
    el.addEventListener('input', evalDialplan);
    el.addEventListener('change', evalDialplan);
  });
  evalDialplan();

  // PJSIP Generator
  const pjType = container.querySelector<HTMLSelectElement>('#pjType')!;
  const pjName = container.querySelector<HTMLInputElement>('#pjName')!;
  const pjSecret = container.querySelector<HTMLInputElement>('#pjSecret')!;
  const pjContext = container.querySelector<HTMLInputElement>('#pjContext')!;
  const pjHost = container.querySelector<HTMLInputElement>('#pjHost')!;
  const pjHostWrap = container.querySelector<HTMLElement>('#pjHostWrap')!;
  const pjCodecs = container.querySelector<HTMLInputElement>('#pjCodecs')!;
  const pjTransport = container.querySelector<HTMLInputElement>('#pjTransport')!;
  const pjOut = container.querySelector<HTMLElement>('#pjOut')!;

  const renderPjsip = () => {
    const isTrunk = pjType.value === 'trunk';
    pjHostWrap.style.display = isTrunk ? '' : 'none';
    const id = pjName.value.trim();
    const secret = pjSecret.value.trim();
    if (!id) {
      pjOut.textContent = '(preencha o ID/Ramal acima para gerar a configuração pjsip.conf)';
      return;
    }
    const ctx = pjContext.value.trim() || (isTrunk ? 'from-trunk' : 'from-internal');
    const codecs = pjCodecs.value.trim() || 'alaw,ulaw';
    const trans = pjTransport.value.trim() || 'transport-udp';
    const host = pjHost.value.trim() || '<SERVIDOR_OPERADORA>';

    const cfg = isTrunk
      ? `; === TRONCO SIP PJSIP: ${id} ===
[${id}]
type=registration
transport=${trans}
outbound_auth=${id}-auth
server_uri=sip:${host}
client_uri=sip:${id}@${host}
retry_interval=60
expiration=3600

[${id}-auth]
type=auth
auth_type=userpass
username=${id}
password=${secret}

[${id}-aor]
type=aor
contact=sip:${host}:5060
qualify_frequency=30

[${id}-endpoint]
type=endpoint
transport=${trans}
context=${ctx}
disallow=all
allow=${codecs}
outbound_auth=${id}-auth
aors=${id}-aor
from_user=${id}
from_domain=${host}
direct_media=no
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
dtmf_mode=rfc4733

[${id}-identify]
type=identify
endpoint=${id}-endpoint
match=${host}`
      : `; === RAMAL SIP PJSIP: ${id} ===
[${id}]
type=endpoint
transport=${trans}
context=${ctx}
disallow=all
allow=${codecs}
auth=${id}-auth
aors=${id}
direct_media=no
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
dtmf_mode=rfc4733
callerid="Ramal ${id}" <${id}>

[${id}-auth]
type=auth
auth_type=userpass
username=${id}
password=${secret}

[${id}]
type=aor
max_contacts=2
remove_existing=yes
qualify_frequency=60`;

    pjOut.textContent = cfg;
  };

  [pjType, pjName, pjSecret, pjContext, pjHost, pjCodecs, pjTransport].forEach((el) => {
    el.addEventListener('input', renderPjsip);
    el.addEventListener('change', renderPjsip);
  });
  container.querySelector('#pjCopyBtn')?.addEventListener('click', () => void copyToClipboard(pjOut.textContent ?? '', 'Config PJSIP copiada!'));
  renderPjsip();
}
