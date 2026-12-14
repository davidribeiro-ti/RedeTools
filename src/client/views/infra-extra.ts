import type {
  EmailAuditResponse,
  InventoryAsset,
  NtpCheckResponse,
  RblCheckResponse,
} from '../../shared/types.js';
import { apiDelete, apiGet, apiPost } from '../api.js';
import {
  bindCopyButtons,
  buildEvidenceReport,
  copyToClipboard,
  downloadTextFile,
  esc,
} from '../utils.js';

// ============================================================================
// 1. AUDITORIA DE E-MAIL (MX/SPF/DMARC/DKIM/SMTP) & BLACKLIST RBL
// ============================================================================

export function renderEmailRblView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-etab="email">Auditoria MX / SPF / DMARC / DKIM / SMTP</button>
      <button class="tab-btn" data-etab="rbl">Blacklist de IP (RBL / DNSBL)</button>
    </div>

    <div id="panelEmail">
      <div class="card">
        <form id="emailForm" class="form-row">
          <div class="field lg">
            <label for="emDomain">Domínio de E-mail</label>
            <input type="text" id="emDomain" class="mono" value="${esc(prefill || '')}" placeholder="Ex: suaempresa.com.br" required />
          </div>
          <div class="field md">
            <label for="emDkim">Seletor DKIM (opcional)</label>
            <input type="text" id="emDkim" class="mono" placeholder="Ex: default, selector1, google" />
          </div>
          <div class="field sm">
            <label for="emSmtpPort">Porta SMTP</label>
            <input type="number" id="emSmtpPort" value="25" min="1" max="65535" />
          </div>
          <label class="checkbox-label">
            <input type="checkbox" id="emTestSmtp" checked />
            Testar Handshake SMTP / STARTTLS
          </label>
          <button type="submit" class="btn btn-primary" id="emBtn">Auditar Domínio</button>
        </form>
      </div>
      <div id="emOut" class="mt-3"></div>
    </div>

    <div id="panelRbl" style="display:none">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Checagem de Blacklist (DNSBL / RBL)</h3>
            <p class="card-desc">Consulta simultaneamente 8 listas negras públicas (Spamhaus, Barracuda, SpamCop, SORBS, UCEPROTECT, CBL, PSBL, Mailspike).</p>
          </div>
        </div>
        <form id="rblForm" class="form-row">
          <div class="field lg">
            <label for="rblTarget">IP Público ou Domínio (SMTP / VoIP / Link)</label>
            <input type="text" id="rblTarget" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 200.160.2.3 ou mail.empresa.com.br" required />
          </div>
          <button type="submit" class="btn btn-primary" id="rblBtn">Verificar Blacklists</button>
        </form>
      </div>
      <div id="rblOut" class="mt-3"></div>
    </div>
  `;

  const pEmail = container.querySelector<HTMLElement>('#panelEmail')!;
  const pRbl = container.querySelector<HTMLElement>('#panelRbl')!;
  container.querySelectorAll<HTMLButtonElement>('[data-etab]').forEach((b) => {
    b.addEventListener('click', () => {
      container.querySelectorAll('[data-etab]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      const isEmail = b.getAttribute('data-etab') === 'email';
      pEmail.style.display = isEmail ? '' : 'none';
      pRbl.style.display = isEmail ? 'none' : '';
    });
  });

  // Email audit
  const emOut = container.querySelector<HTMLElement>('#emOut')!;
  const emBtn = container.querySelector<HTMLButtonElement>('#emBtn')!;
  container.querySelector('#emailForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    emBtn.disabled = true;
    emOut.innerHTML = `<div class="card muted">Auditando MX, SPF, DMARC, DKIM e SMTP...</div>`;
    try {
      const res = await apiPost<EmailAuditResponse>('/api/servers/email-audit', {
        domain: container.querySelector<HTMLInputElement>('#emDomain')!.value.trim(),
        dkimSelector: container.querySelector<HTMLInputElement>('#emDkim')!.value.trim() || undefined,
        testSmtp: container.querySelector<HTMLInputElement>('#emTestSmtp')!.checked,
        smtpPort: Number.parseInt(container.querySelector<HTMLInputElement>('#emSmtpPort')!.value, 10),
      });

      const ev = buildEvidenceReport(
        'Auditoria de E-mail',
        res.domain,
        `### MX (${res.mx.length})\n` +
          res.mx.map((m) => `- [${m.priority}] ${m.exchange} (${m.ips.join(', ')})`).join('\n') +
          `\n\n### SPF\n- Registro: \`${res.spf.record ?? 'Ausente'}\`\n- DNS Lookups: ${res.spf.lookupCount}/10 | Política: ${res.spf.qualifier}\n` +
          `\n### DMARC\n- Registro: \`${res.dmarc.record ?? 'Ausente'}\`\n- Política: ${res.dmarc.policy ?? '-'}\n` +
          (res.smtp ? `\n### SMTP (${res.smtp.host}:${res.smtp.port})\n- Conectado: ${res.smtp.connected} | STARTTLS: ${res.smtp.supportsStartTls}\n- Banner: \`${res.smtp.banner || res.smtp.error}\`` : ''),
      );

      emOut.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">Registros MX</div><div class="kpi-value ${res.mx.length ? 'ok' : 'err'}">${res.mx.length}</div></div>
          <div class="kpi"><div class="kpi-label">SPF Lookups (Máx 10)</div><div class="kpi-value ${!res.spf.found || res.spf.exceedsLimit ? 'err' : 'ok'}">${res.spf.found ? `${res.spf.lookupCount} / 10` : 'Ausente'}</div></div>
          <div class="kpi"><div class="kpi-label">DMARC Política</div><div class="kpi-value ${res.dmarc.found ? (res.dmarc.policy === 'none' ? 'warn' : 'ok') : 'err'}" style="font-size:16px">${esc(res.dmarc.policy ?? 'Ausente')}</div></div>
          <div class="kpi"><div class="kpi-label">SMTP STARTTLS</div><div class="kpi-value ${res.smtp?.supportsStartTls ? 'ok' : res.smtp ? 'warn' : ''}" style="font-size:15px">${res.smtp ? (res.smtp.connected ? (res.smtp.supportsStartTls ? 'ATIVO' : 'SEM TLS') : 'BLOQUEADO') : 'Não testado'}</div></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h3 class="card-title">SPF &amp; DMARC${res.dkim ? ` &amp; DKIM (${esc(res.dkim.selector)})` : ''}</h3>
            <button class="btn btn-secondary btn-sm" id="emCopyEv">Copiar Evidência</button>
          </div>
          ${res.spf.issues.map((i) => `<div class="alert alert-warn"><strong>SPF:</strong> ${esc(i)}</div>`).join('')}
          ${res.dmarc.issues.map((i) => `<div class="alert alert-warn"><strong>DMARC:</strong> ${esc(i)}</div>`).join('')}

          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">SPF (${esc(res.spf.qualifier)})</span><span class="kv-val small">${esc(res.spf.record ?? 'Não encontrado')}</span></div>
            <div class="kv-item"><span class="kv-key">DMARC (p=${esc(res.dmarc.policy ?? '—')} | pct=${esc(res.dmarc.pct ?? '—')}%)</span><span class="kv-val small">${esc(res.dmarc.record ?? 'Não encontrado')}</span></div>
            ${
              res.dkim
                ? `<div class="kv-item"><span class="kv-key">DKIM (${esc(res.dkim.selector)}._domainkey)</span><span class="kv-val small">${esc(res.dkim.record ?? 'Não encontrado')}</span></div>`
                : ''
            }
          </div>
        </div>

        <div class="grid grid-2 mt-3">
          <div class="card">
            <h3 class="card-title mb-2">Servidores MX (${res.mx.length})</h3>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Prioridade</th><th>Exchange</th><th>IPs</th></tr></thead>
                <tbody>
                  ${
                    res.mx.length
                      ? res.mx.map((m) => `<tr><td class="mono">${m.priority}</td><td class="mono">${esc(m.exchange)}</td><td class="mono small muted">${esc(m.ips.join(', ') || '—')}</td></tr>`).join('')
                      : '<tr><td colspan="3" class="muted">Nenhum MX publicado.</td></tr>'
                  }
                </tbody>
              </table>
            </div>
          </div>

          ${
            res.smtp
              ? `<div class="card">
                  <h3 class="card-title mb-2">Handshake SMTP (${esc(res.smtp.host)}:${res.smtp.port})</h3>
                  ${
                    res.smtp.connected
                      ? `<div class="alert alert-ok">Conectado em ${res.smtp.rttMs} ms • STARTTLS: <strong>${res.smtp.supportsStartTls ? 'Suportado' : 'Não anunciado'}</strong></div>
                         <pre class="terminal-box">Banner: ${esc(res.smtp.banner)}\n\nExtensões EHLO:\n${esc(res.smtp.extensions.join('\n'))}</pre>`
                      : `<div class="alert alert-err">${esc(res.smtp.error ?? 'Falha na conexão SMTP')}</div>`
                  }
                </div>`
              : ''
          }
        </div>
      `;

      emOut.querySelector('#emCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência E-mail copiada!'));
    } catch (err) {
      emOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      emBtn.disabled = false;
    }
  });

  // RBL Check
  const rblOut = container.querySelector<HTMLElement>('#rblOut')!;
  const rblBtn = container.querySelector<HTMLButtonElement>('#rblBtn')!;
  container.querySelector('#rblForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    rblBtn.disabled = true;
    rblOut.innerHTML = `<div class="card muted">Consultando 8 listas DNSBL/RBL...</div>`;
    try {
      const res = await apiPost<RblCheckResponse>('/api/servers/rbl-check', {
        target: container.querySelector<HTMLInputElement>('#rblTarget')!.value.trim(),
      });

      const ev = buildEvidenceReport(
        'Checagem de Blacklist (RBL)',
        `${res.input} (${res.ip})`,
        `Listagens encontradas: ${res.listedCount}/${res.totalChecked}\n\n` +
          res.results.map((r) => `- ${r.provider} (${r.zone}): ${r.listed ? `LISTADO (${r.returnCode}) ${r.reason ?? ''}` : 'LIMPO'}`).join('\n'),
      );

      rblOut.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">IP Verificado</div><div class="kpi-value" style="font-size:16px">${esc(res.ip)}</div></div>
          <div class="kpi"><div class="kpi-label">Listas Verificadas</div><div class="kpi-value">${res.totalChecked}</div></div>
          <div class="kpi"><div class="kpi-label">Listagens Ativas</div><div class="kpi-value ${res.listedCount === 0 ? 'ok' : 'err'}">${res.listedCount}</div></div>
          <div class="kpi"><div class="kpi-label">Duração</div><div class="kpi-value">${res.durationMs} ms</div></div>
        </div>
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Resultado DNSBL</h3>
            <button class="btn btn-secondary btn-sm" id="rblCopyEv">Copiar Evidência</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Provedor</th><th>Zona DNSBL</th><th>Status</th><th>Retorno / Motivo</th><th>Tempo</th></tr></thead>
              <tbody>
                ${res.results
                  .map(
                    (r) => `<tr>
                    <td><strong>${esc(r.provider)}</strong></td>
                    <td class="mono small muted">${esc(r.zone)}</td>
                    <td>${r.listed ? '<span class="badge badge-err">LISTADO</span>' : '<span class="badge badge-ok">LIMPO</span>'}</td>
                    <td class="mono small">${esc(r.reason ?? r.returnCode ?? '—')}</td>
                    <td class="mono">${r.durationMs} ms</td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;

      rblOut.querySelector('#rblCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência RBL copiada!'));
    } catch (err) {
      rblOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      rblBtn.disabled = false;
    }
  });
}

// ============================================================================
// 2. CLIENTE NTP (DRIFT DE RELOGIO UDP 123)
// ============================================================================

export function renderNtpView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Checagem de Sincronismo NTP (UDP 123)</h3>
          <p class="card-desc">Mede o atraso (offset) entre o relógio local e um servidor NTP oficial — essencial para Active Directory/Kerberos, TLS, TOTP e logs.</p>
        </div>
      </div>
      <form id="ntpForm" class="form-row">
        <div class="field lg">
          <label for="ntpServer">Servidor NTP</label>
          <input type="text" id="ntpServer" class="mono" value="" placeholder="Ex: a.st1.ntp.br ou IP do NTP interno" required />
        </div>
        <div class="field sm">
          <label for="ntpPort">Porta UDP</label>
          <input type="number" id="ntpPort" value="123" min="1" max="65535" />
        </div>
        <button type="submit" class="btn btn-primary" id="ntpBtn">Consultar NTP</button>
      </form>
    </div>

    <div id="ntpOut" class="mt-3"></div>
  `;

  const srvIn = container.querySelector<HTMLInputElement>('#ntpServer')!;
  const btn = container.querySelector<HTMLButtonElement>('#ntpBtn')!;
  const out = container.querySelector<HTMLElement>('#ntpOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-ntp]').forEach((b) => {
    b.addEventListener('click', () => {
      srvIn.value = b.getAttribute('data-ntp') ?? '';
    });
  });

  container.querySelector('#ntpForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Consultando servidor NTP UDP 123...</div>`;
    try {
      const res = await apiPost<NtpCheckResponse>('/api/servers/ntp', {
        server: srvIn.value.trim(),
        port: Number.parseInt(container.querySelector<HTMLInputElement>('#ntpPort')!.value, 10),
      });

      const alertCls = res.status === 'ok' ? 'alert-ok' : res.status === 'warning' ? 'alert-warn' : 'alert-err';
      const ev = buildEvidenceReport(
        'Sincronismo NTP',
        `${res.server} (${res.resolvedIp})`,
        `- **Status:** ${res.message}\n- **Offset:** ${res.offsetMs} ms\n- **Delay RTT:** ${res.delayMs} ms\n- **Stratum:** ${res.stratum} (Ref: ${res.referenceId})\n- **Hora Servidor (UTC):** ${res.serverTimeIso}\n- **Hora Local (UTC):** ${res.localTimeIso}`,
      );

      out.innerHTML = `
        <div class="alert ${alertCls}">${esc(res.message)}</div>
        ${
          res.reachable
            ? `<div class="kpi-grid">
                <div class="kpi"><div class="kpi-label">Desvio (Offset)</div><div class="kpi-value ${res.status === 'ok' ? 'ok' : res.status === 'warning' ? 'warn' : 'err'}">${res.offsetMs >= 0 ? '+' : ''}${res.offsetMs} ms</div></div>
                <div class="kpi"><div class="kpi-label">Atraso de Rede (Delay)</div><div class="kpi-value">${res.delayMs} ms</div></div>
                <div class="kpi"><div class="kpi-label">Stratum / Ref ID</div><div class="kpi-value" style="font-size:15px">Stratum ${res.stratum}</div><div class="small muted mono">${esc(res.referenceId)}</div></div>
                <div class="kpi"><div class="kpi-label">IP Resolvido</div><div class="kpi-value" style="font-size:15px">${esc(res.resolvedIp)}</div></div>
              </div>
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Comparação de Relógio</h3>
                  <button class="btn btn-secondary btn-sm" id="ntpCopyEv">Copiar Evidência</button>
                </div>
                <div class="kv-grid">
                  <div class="kv-item"><span class="kv-key">Hora Servidor NTP (Local BR)</span><span class="kv-val">${esc(new Date(res.serverTimeIso).toLocaleString('pt-BR'))}</span></div>
                  <div class="kv-item"><span class="kv-key">Hora Estação Local (BR)</span><span class="kv-val">${esc(new Date(res.localTimeIso).toLocaleString('pt-BR'))}</span></div>
                  <div class="kv-item"><span class="kv-key">Servidor UTC (ISO)</span><span class="kv-val small">${esc(res.serverTimeIso)}</span></div>
                  <div class="kv-item"><span class="kv-key">Local UTC (ISO)</span><span class="kv-val small">${esc(res.localTimeIso)}</span></div>
                </div>
              </div>`
            : ''
        }
      `;

      out.querySelector('#ntpCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência NTP copiada!'));
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// 3. DIFF DE CONFIGURACOES (LINHA A LINHA — LCS PURO)
// ============================================================================

interface DiffLine {
  type: 'same' | 'add' | 'del';
  text: string;
  lineA?: number;
  lineB?: number;
}

function computeLineDiff(textA: string, textB: string): DiffLine[] {
  const a = textA.replace(/\r\n/g, '\n').split('\n');
  const b = textB.replace(/\r\n/g, '\n').split('\n');
  const m = a.length;
  const n = b.length;

  // Para configs muito grandes (>600 linhas) faz fallback simples por linha para manter instantaneo
  if (m * n > 360000) {
    const out: DiffLine[] = [];
    const maxLen = Math.max(m, n);
    for (let i = 0; i < maxLen; i++) {
      if (a[i] === b[i]) out.push({ type: 'same', text: a[i] ?? '', lineA: i + 1, lineB: i + 1 });
      else {
        if (i < m) out.push({ type: 'del', text: a[i]!, lineA: i + 1 });
        if (i < n) out.push({ type: 'add', text: b[i]!, lineB: i + 1 });
      }
    }
    return out;
  }

  const dp: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    const row = dp[i]!;
    const nextRow = dp[i + 1]!;
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) row[j] = nextRow[j + 1]! + 1;
      else row[j] = Math.max(nextRow[j]!, row[j + 1]!);
    }
  }

  const res: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      res.push({ type: 'same', text: a[i]!, lineA: i + 1, lineB: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      res.push({ type: 'del', text: a[i]!, lineA: i + 1 });
      i++;
    } else {
      res.push({ type: 'add', text: b[j]!, lineB: j + 1 });
      j++;
    }
  }
  while (i < m) res.push({ type: 'del', text: a[i]!, lineA: ++i });
  while (j < n) res.push({ type: 'add', text: b[j]!, lineB: ++j });
  return res;
}

export function renderDiffView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Diff de Configurações (Antes × Depois)</h3>
          <p class="card-desc">Compare backups de MikroTik, Cisco, Nginx, Asterisk, Firewall ou .env antes e depois de uma janela de manutenção.</p>
        </div>
        <div class="flex-gap">
          <button type="button" class="btn btn-primary btn-sm" id="diffRunBtn">Comparar</button>
          <button type="button" class="btn btn-secondary btn-sm" id="diffCopyBtn">Copiar Diff Unificado</button>
        </div>
      </div>

      <div class="grid grid-2">
        <div class="field">
          <label for="diffA">Configuração A (Original / Antes)</label>
          <textarea id="diffA" class="mono" rows="9" placeholder="Cole a configuração original..."></textarea>
        </div>
        <div class="field">
          <label for="diffB">Configuração B (Alterada / Depois)</label>
          <textarea id="diffB" class="mono" rows="9" placeholder="Cole a nova configuração..."></textarea>
        </div>
      </div>
    </div>

    <div id="diffOut" class="mt-3"></div>
  `;

  const areaA = container.querySelector<HTMLTextAreaElement>('#diffA')!;
  const areaB = container.querySelector<HTMLTextAreaElement>('#diffB')!;
  const out = container.querySelector<HTMLElement>('#diffOut')!;
  let lastUnified = '';

  const runDiff = () => {
    const lines = computeLineDiff(areaA.value, areaB.value);
    const added = lines.filter((l) => l.type === 'add').length;
    const removed = lines.filter((l) => l.type === 'del').length;
    const same = lines.filter((l) => l.type === 'same').length;

    lastUnified = lines
      .map((l) => `${l.type === 'add' ? '+' : l.type === 'del' ? '-' : ' '} ${l.text}`)
      .join('\n');

    out.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Linhas Adicionadas</div><div class="kpi-value ok">+${added}</div></div>
        <div class="kpi"><div class="kpi-label">Linhas Removidas</div><div class="kpi-value err">-${removed}</div></div>
        <div class="kpi"><div class="kpi-label">Inalteradas</div><div class="kpi-value">${same}</div></div>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Resultado Linha a Linha</h3>
        <div class="terminal-box" style="max-height:460px;padding:0">
          ${lines
            .map((l) => {
              const bg =
                l.type === 'add'
                  ? 'background:rgba(102,161,130,0.22);color:#e2f5ea'
                  : l.type === 'del'
                    ? 'background:rgba(255,103,102,0.22);color:#ffe3e3'
                    : 'color:#c8c8c8';
              const sign = l.type === 'add' ? '+' : l.type === 'del' ? '-' : ' ';
              const numA = l.lineA != null ? String(l.lineA).padStart(3, ' ') : '   ';
              const numB = l.lineB != null ? String(l.lineB).padStart(3, ' ') : '   ';
              return `<div style="${bg};padding:2px 10px;border-bottom:1px solid rgba(255,255,255,0.04)"><span style="opacity:0.45">${numA} ${numB}</span> <strong>${sign}</strong> ${esc(l.text)}</div>`;
            })
            .join('')}
        </div>
      </div>
    `;
  };

  container.querySelector('#diffRunBtn')?.addEventListener('click', runDiff);
  container.querySelector('#diffCopyBtn')?.addEventListener('click', () => {
    if (!lastUnified) runDiff();
    void copyToClipboard(lastUnified, 'Diff unificado copiado!');
  });
}

// ============================================================================
// 4. SYSADMIN: CRON SIMULATOR + CHMOD CALCULATOR + JWT DECODER
// ============================================================================

function matchCronField(expr: string, value: number, min: number, max: number): boolean {
  const parts = expr.split(',');
  for (const part of parts) {
    const [rangeStr, stepStr] = part.split('/');
    const step = stepStr ? Number.parseInt(stepStr, 10) : 1;
    if (!Number.isFinite(step) || step <= 0) return false;

    if (rangeStr === '*') {
      if ((value - min) % step === 0) return true;
      continue;
    }

    if (rangeStr!.includes('-')) {
      const [sStr, eStr] = rangeStr!.split('-');
      const s = Number.parseInt(sStr!, 10);
      const e = Number.parseInt(eStr!, 10);
      if (value >= s && value <= e && (value - s) % step === 0) return true;
      continue;
    }

    const single = Number.parseInt(rangeStr!, 10);
    if (Number.isFinite(single)) {
      if (stepStr) {
        if (value >= single && value <= max && (value - single) % step === 0) return true;
      } else if (value === single) {
        return true;
      }
    }
  }
  return false;
}

function getNextCronRuns(expr: string, count = 6): { runs: Date[]; error?: string } {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) {
    return { runs: [], error: 'Informe exatamente 5 campos: minuto hora dia-mês mês dia-semana.' };
  }
  const [fMin, fHour, fDom, fMon, fDow] = fields as [string, string, string, string, string];
  const runs: Date[] = [];
  const cursor = new Date();
  cursor.setSeconds(0, 0);
  cursor.setMinutes(cursor.getMinutes() + 1);

  const maxIterations = 525600; // até 1 ano em minutos
  for (let i = 0; i < maxIterations && runs.length < count; i++) {
    const dow = cursor.getDay(); // 0=Dom .. 6=Sab
    const domMatch = matchCronField(fDom, cursor.getDate(), 1, 31);
    const dowMatch = matchCronField(fDow.replace(/\b7\b/g, '0'), dow, 0, 6);
    const dayOk = fDom === '*' && fDow === '*' ? true : fDom === '*' ? dowMatch : fDow === '*' ? domMatch : domMatch || dowMatch;

    if (
      dayOk &&
      matchCronField(fMon, cursor.getMonth() + 1, 1, 12) &&
      matchCronField(fHour, cursor.getHours(), 0, 23) &&
      matchCronField(fMin, cursor.getMinutes(), 0, 59)
    ) {
      runs.push(new Date(cursor.getTime()));
    }
    cursor.setMinutes(cursor.getMinutes() + 1);
  }
  return { runs };
}

function describeCronPt(expr: string): string {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) return 'Expressão cron incompleta (use 5 campos).';
  const [min, hour, dom, mon, dow] = fields as [string, string, string, string, string];
  const parts: string[] = [];
  if (min === '*' && hour === '*') parts.push('A cada minuto');
  else if (min.startsWith('*/') && hour === '*') parts.push(`A cada ${min.slice(2)} minutos`);
  else if (hour.startsWith('*/')) parts.push(`No minuto ${min}, a cada ${hour.slice(2)} horas`);
  else parts.push(`Às ${hour.padStart(2, '0')}:${min.padStart(2, '0')}`);

  if (dom !== '*') parts.push(`no(s) dia(s) ${dom} do mês`);
  if (mon !== '*') parts.push(`no(s) mês(es) ${mon}`);
  if (dow !== '*') parts.push(`nos dias da semana (${dow} — 0=Dom, 1=Seg..6=Sáb)`);
  return parts.join(', ') + '.';
}

export function renderSysadminView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="tabs">
      <button class="tab-btn active" data-stab="cron">Simulador Crontab</button>
      <button class="tab-btn" data-stab="chmod">Calculadora chmod / umask</button>
      <button class="tab-btn" data-stab="jwt">Decodificador JWT</button>
    </div>

    <div id="sysCron">
      <div class="card">
        <div class="form-row">
          <div class="field lg">
            <label for="cronExpr">Expressão Cron (minuto hora dia-mês mês dia-semana)</label>
            <input type="text" id="cronExpr" class="mono" value="" placeholder="Ex: */15 8-18 * * 1-5" />
          </div>
          <button type="button" class="btn btn-secondary" id="cronCopyBtn">Copiar Linha Crontab</button>
        </div>
        <div id="cronDesc" class="alert alert-info mt-3" style="display:none"></div>
        <div class="table-wrap mt-2">
          <table>
            <thead><tr><th>#</th><th>Próxima Execução (Local)</th><th>ISO UTC</th></tr></thead>
            <tbody id="cronRunsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div id="sysChmod" style="display:none">
      <div class="card">
        <div class="grid grid-3">
          <div class="kv-item">
            <span class="kv-key">Dono (Owner / u)</span>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="400" /> Leitura (r = 4)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="200" /> Escrita (w = 2)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="100" /> Execução (x = 1)</label>
          </div>
          <div class="kv-item">
            <span class="kv-key">Grupo (Group / g)</span>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="40" /> Leitura (r = 4)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="20" /> Escrita (w = 2)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="10" /> Execução (x = 1)</label>
          </div>
          <div class="kv-item">
            <span class="kv-key">Outros (Others / o)</span>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="4" /> Leitura (r = 4)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="2" /> Escrita (w = 2)</label>
            <label class="checkbox-label"><input type="checkbox" class="ch-bit" data-w="1" /> Execução (x = 1)</label>
          </div>
        </div>
        <div class="kpi-grid mt-3" id="chmodOut"></div>
      </div>
    </div>

    <div id="sysJwt" style="display:none">
      <div class="card">
        <div class="field">
          <label for="jwtIn">Token JWT (eyJ...)</label>
          <textarea id="jwtIn" class="mono" rows="4" placeholder="Cole um JWT para inspecionar Header, Payload e validade (exp/iat) localmente no navegador..."></textarea>
        </div>
        <div id="jwtOut" class="mt-3"></div>
      </div>
    </div>
  `;

  // Tabs
  const panels: Record<string, HTMLElement> = {
    cron: container.querySelector('#sysCron')!,
    chmod: container.querySelector('#sysChmod')!,
    jwt: container.querySelector('#sysJwt')!,
  };
  container.querySelectorAll<HTMLButtonElement>('[data-stab]').forEach((b) => {
    b.addEventListener('click', () => {
      container.querySelectorAll('[data-stab]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      const t = b.getAttribute('data-stab')!;
      for (const [k, el] of Object.entries(panels)) el.style.display = k === t ? '' : 'none';
    });
  });

  // Cron
  const cronIn = container.querySelector<HTMLInputElement>('#cronExpr')!;
  const cronDesc = container.querySelector<HTMLElement>('#cronDesc')!;
  const cronBody = container.querySelector<HTMLElement>('#cronRunsBody')!;
  const updateCron = () => {
    if (!cronIn.value.trim()) {
      cronDesc.style.display = 'none';
      cronBody.innerHTML = '<tr><td colspan="3" class="muted">Informe uma expressão cron de 5 campos para calcular as próximas execuções.</td></tr>';
      return;
    }
    cronDesc.style.display = '';
    cronDesc.textContent = describeCronPt(cronIn.value);
    const { runs, error } = getNextCronRuns(cronIn.value, 6);
    if (error) {
      cronBody.innerHTML = `<tr><td colspan="3" class="muted">${esc(error)}</td></tr>`;
      return;
    }
    cronBody.innerHTML = runs.length
      ? runs
          .map(
            (d, i) =>
              `<tr><td class="mono muted">${i + 1}</td><td class="mono"><strong>${esc(d.toLocaleString('pt-BR'))}</strong></td><td class="mono small muted">${esc(d.toISOString())}</td></tr>`,
          )
          .join('')
      : '<tr><td colspan="3" class="muted">Nenhuma execução encontrada nos próximos 12 meses.</td></tr>';
  };
  cronIn.addEventListener('input', updateCron);
  container.querySelectorAll<HTMLButtonElement>('[data-cron]').forEach((b) =>
    b.addEventListener('click', () => {
      cronIn.value = b.getAttribute('data-cron') ?? '';
      updateCron();
    }),
  );
  container.querySelector('#cronCopyBtn')?.addEventListener('click', () =>
    void copyToClipboard(`${cronIn.value.trim()} /caminho/do/script.sh`, 'Linha crontab copiada!'),
  );
  updateCron();

  // chmod
  const chmodChecks = Array.from(container.querySelectorAll<HTMLInputElement>('.ch-bit'));
  const chmodOut = container.querySelector<HTMLElement>('#chmodOut')!;
  const renderChmod = () => {
    const val = (w: number) => chmodChecks.find((c) => Number(c.dataset.w) === w)?.checked ?? false;
    const u = (val(400) ? 4 : 0) + (val(200) ? 2 : 0) + (val(100) ? 1 : 0);
    const g = (val(40) ? 4 : 0) + (val(20) ? 2 : 0) + (val(10) ? 1 : 0);
    const o = (val(4) ? 4 : 0) + (val(2) ? 2 : 0) + (val(1) ? 1 : 0);
    const octal = `${u}${g}${o}`;
    const triad = (n: number) => `${n & 4 ? 'r' : '-'}${n & 2 ? 'w' : '-'}${n & 1 ? 'x' : '-'}`;
    const symbolic = `-${triad(u)}${triad(g)}${triad(o)}`;
    const cmd = `chmod ${octal} arquivo`;
    const umask = `0${7 - u}${7 - g}${7 - o}`;

    chmodOut.innerHTML = `
      <div class="kpi"><div class="kpi-label">Octal</div><div class="kpi-value ok">${octal}</div></div>
      <div class="kpi"><div class="kpi-label">Simbólico</div><div class="kpi-value">${symbolic}</div></div>
      <div class="kpi"><div class="kpi-label">umask equivalente (dir)</div><div class="kpi-value">${umask}</div></div>
      <div class="kpi"><div class="kpi-label">Comando</div><div class="kpi-value" style="font-size:14px">${cmd}</div><button class="btn btn-secondary btn-sm mt-2" data-copy="${cmd}">Copiar</button></div>
    `;
    bindCopyButtons(chmodOut);
  };
  chmodChecks.forEach((c) => c.addEventListener('change', renderChmod));
  container.querySelectorAll<HTMLButtonElement>('[data-cm]').forEach((b) =>
    b.addEventListener('click', () => {
      const code = b.getAttribute('data-cm') ?? '755';
      const [u, g, o] = code.split('').map((n) => Number.parseInt(n, 10));
      const set = (w: number, on: boolean) => {
        const el = chmodChecks.find((c) => Number(c.dataset.w) === w);
        if (el) el.checked = on;
      };
      set(400, Boolean(u! & 4));
      set(200, Boolean(u! & 2));
      set(100, Boolean(u! & 1));
      set(40, Boolean(g! & 4));
      set(20, Boolean(g! & 2));
      set(10, Boolean(g! & 1));
      set(4, Boolean(o! & 4));
      set(2, Boolean(o! & 2));
      set(1, Boolean(o! & 1));
      renderChmod();
    }),
  );
  renderChmod();

  // JWT decoder
  const jwtIn = container.querySelector<HTMLTextAreaElement>('#jwtIn')!;
  const jwtOut = container.querySelector<HTMLElement>('#jwtOut')!;
  const decodeBase64Url = (s: string) => {
    const pad = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(pad.padEnd(pad.length + ((4 - (pad.length % 4)) % 4), '='));
    return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  };
  jwtIn.addEventListener('input', () => {
    const raw = jwtIn.value.trim();
    if (!raw) {
      jwtOut.innerHTML = '';
      return;
    }
    const parts = raw.split('.');
    if (parts.length < 2) {
      jwtOut.innerHTML = `<div class="alert alert-err">Formato JWT inválido (esperado header.payload.signature).</div>`;
      return;
    }
    try {
      const header = JSON.parse(decodeBase64Url(parts[0]!)) as Record<string, unknown>;
      const payload = JSON.parse(decodeBase64Url(parts[1]!)) as Record<string, unknown>;
      let expAlert = '';
      if (typeof payload.exp === 'number') {
        const expDate = new Date(payload.exp * 1000);
        const expired = expDate.getTime() < Date.now();
        expAlert = `<div class="alert ${expired ? 'alert-err' : 'alert-ok'}">${expired ? 'TOKEN EXPIRADO' : 'Token dentro da validade'} — expira em ${expDate.toLocaleString('pt-BR')}</div>`;
      }
      jwtOut.innerHTML = `
        ${expAlert}
        <div class="grid grid-2">
          <div><div class="small muted mb-2">HEADER</div><pre class="terminal-box">${esc(JSON.stringify(header, null, 2))}</pre></div>
          <div><div class="small muted mb-2">PAYLOAD</div><pre class="terminal-box">${esc(JSON.stringify(payload, null, 2))}</pre></div>
        </div>
      `;
    } catch (err) {
      jwtOut.innerHTML = `<div class="alert alert-err">Não foi possível decodificar o JWT: ${esc(String(err))}</div>`;
    }
  });
}

// ============================================================================
// 5. CHEATSHEET DINAMICO DE COMANDOS (RUNBOOK INTERATIVO)
// ============================================================================

export function renderCheatsheetView(container: HTMLElement): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Gerador Dinâmico de Comandos (Runbook do Analista)</h3>
          <p class="card-desc">Altere os parâmetros abaixo e todos os comandos de diagnóstico são montados automaticamente prontos para copiar.</p>
        </div>
      </div>
      <div class="form-row">
        <div class="field md"><label for="csHost">Host / IP Alvo</label><input type="text" id="csHost" class="mono" value="" placeholder="Ex: 192.168.10.50" /></div>
        <div class="field sm"><label for="csPort">Porta</label><input type="text" id="csPort" class="mono" value="" placeholder="Ex: 5060" /></div>
        <div class="field sm"><label for="csIface">Interface Linux</label><input type="text" id="csIface" class="mono" value="" placeholder="Ex: eth0" /></div>
        <div class="field md"><label for="csService">Serviço / Domínio</label><input type="text" id="csService" class="mono" value="" placeholder="Ex: asterisk" /></div>
      </div>
    </div>

    <div id="csGroups" class="mt-3 grid grid-2"></div>
  `;

  const hostIn = container.querySelector<HTMLInputElement>('#csHost')!;
  const portIn = container.querySelector<HTMLInputElement>('#csPort')!;
  const ifaceIn = container.querySelector<HTMLInputElement>('#csIface')!;
  const srvIn = container.querySelector<HTMLInputElement>('#csService')!;
  const groupsEl = container.querySelector<HTMLElement>('#csGroups')!;

  const render = () => {
    const h = hostIn.value.trim() || '<HOST>';
    const p = portIn.value.trim() || '<PORTA>';
    const iface = ifaceIn.value.trim() || '<INTERFACE>';
    const s = srvIn.value.trim() || '<SERVICO>';

    const sections = [
      {
        title: 'Redes & Captura (Linux / TCPDump)',
        cmds: [
          { desc: 'Capturar tráfego do host/porta em arquivo .pcap', cmd: `sudo tcpdump -i ${iface} -nn -s 0 host ${h} and port ${p} -w captura_${h}.pcap` },
          { desc: 'Monitorar pacotes ao vivo no terminal', cmd: `sudo tcpdump -i ${iface} -nn -v host ${h}` },
          { desc: 'MTR contínuo (latência + rota + perda)', cmd: `mtr -rwzc 30 ${h}` },
          { desc: 'Listar sockets escutando com processo', cmd: `sudo ss -tulnp | grep :${p}` },
          { desc: 'Ver rota usada pelo kernel até o IP', cmd: `ip route get ${h}` },
        ],
      },
      {
        title: 'VoIP / Asterisk / sngrep',
        cmds: [
          { desc: 'Capturar SIP + RTP filtrado por host no sngrep', cmd: `sudo sngrep -r host ${h}` },
          { desc: 'Ativar log SIP PJSIP para um IP específico no Asterisk', cmd: `asterisk -rx "pjsip set logger host ${h}"` },
          { desc: 'Ver endpoints e registros PJSIP', cmd: `asterisk -rx "pjsip show endpoints" && asterisk -rx "pjsip show registrations"` },
          { desc: 'Ver canais ativos e codecs negociados', cmd: `asterisk -rx "core show channels verbose"` },
          { desc: 'Capturar SIP + RTP (10000-20000) via tcpdump', cmd: `sudo tcpdump -i ${iface} -nn -s 0 "(port 5060 or portrange 10000-20000) and host ${h}" -w voip_${h}.pcap` },
        ],
      },
      {
        title: 'Servidores, TLS & Logs (Systemd)',
        cmds: [
          { desc: 'Inspecionar certificado SSL/TLS e cadeia completa', cmd: `openssl s_client -connect ${h}:${p === '5060' ? '443' : p} -servername ${h} -showcerts < /dev/null` },
          { desc: 'Medir tempos HTTP detalhados com curl', cmd: `curl -sk -o /dev/null -w "DNS:%{time_namelookup}s TCP:%{time_connect}s TLS:%{time_appconnect}s TTFB:%{time_starttransfer}s Total:%{time_total}s Code:%{http_code}\\n" https://${h}` },
          { desc: 'Acompanhar logs do serviço em tempo real', cmd: `sudo journalctl -u ${s} -f --since "15 minutes ago"` },
          { desc: 'Reiniciar serviço e checar status', cmd: `sudo systemctl restart ${s} && sudo systemctl status ${s} --no-pager` },
          { desc: 'Top processos por consumo de memória/CPU', cmd: `ps aux --sort=-%mem | head -n 15` },
        ],
      },
      {
        title: 'MikroTik / Windows PowerShell',
        cmds: [
          { desc: 'MikroTik: desativar SIP ALG (obrigatório p/ VoIP)', cmd: `/ip firewall service-port set sip disabled=yes` },
          { desc: 'MikroTik: acompanhar conexões NAT de um host', cmd: `/ip firewall connection print where src-address~"${h}" or dst-address~"${h}"` },
          { desc: 'MikroTik: Torch rápido na interface', cmd: `/tool torch interface=${iface} src-address=${h}/32` },
          { desc: 'Windows PowerShell: testar porta TCP', cmd: `Test-NetConnection -ComputerName ${h} -Port ${p}` },
          { desc: 'Windows: limpar cache DNS e renovar IP', cmd: `ipconfig /flushdns` },
        ],
      },
    ];

    groupsEl.innerHTML = sections
      .map(
        (sec) => `
      <div class="card">
        <h3 class="card-title mb-3">${esc(sec.title)}</h3>
        <div class="grid" style="gap:10px">
          ${sec.cmds
            .map(
              (c) => `
            <div class="kv-item">
              <div class="flex-between">
                <span class="kv-key">${esc(c.desc)}</span>
                <button class="btn btn-secondary btn-sm" data-copy="${esc(c.cmd)}">Copiar</button>
              </div>
              <div class="kv-val small mt-2" style="color:#e2f5ea">${esc(c.cmd)}</div>
            </div>`,
            )
            .join('')}
        </div>
      </div>
    `,
      )
      .join('');

    bindCopyButtons(groupsEl);
  };

  [hostIn, portIn, ifaceIn, srvIn].forEach((el) => el.addEventListener('input', render));
  render();
}

// ============================================================================
// 6. INVENTARIO / FAVORITOS DE ATIVOS (PERSISTENTE NO DISCO)
// ============================================================================

export function renderInventoryView(
  container: HTMLElement,
  navigate: (toolId: string, prefill?: string) => void,
  onInventoryUpdated?: () => void,
): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Inventário &amp; Ativos Favoritos</h3>
          <p class="card-desc">Salvos localmente em <span class="mono">data/inventory.json</span>. Abra qualquer ativo em 1 clique direto no Ping, Port Scan, DNS, SIP OPTIONS ou HTTP/TLS.</p>
        </div>
      </div>

      <form id="invForm" class="form-row">
        <div class="field md">
          <label for="invName">Nome do Ativo</label>
          <input type="text" id="invName" placeholder="Ex: PBX Matriz / Firewall Edge" required />
        </div>
        <div class="field lg">
          <label for="invHost">IP, Domínio ou URL</label>
          <input type="text" id="invHost" class="mono" placeholder="Ex: 192.168.10.2 ou sip.empresa.com.br" required />
        </div>
        <div class="field sm">
          <label for="invPort">Porta (opc.)</label>
          <input type="number" id="invPort" placeholder="5060" min="1" max="65535" />
        </div>
        <div class="field sm">
          <label for="invCat">Categoria</label>
          <select id="invCat">
            <option value="rede">Rede</option>
            <option value="voip">VoIP</option>
            <option value="servidor">Servidor</option>
            <option value="outro">Outro</option>
          </select>
        </div>
        <div class="field md">
          <label for="invNotes">Observação</label>
          <input type="text" id="invNotes" placeholder="VLAN 20 / Operadora X" />
        </div>
        <button type="submit" class="btn btn-primary">Salvar Ativo</button>
      </form>
    </div>

    <div class="card mt-3">
      <div class="card-header">
        <h3 class="card-title">Meus Ativos Salvos</h3>
        <input type="search" id="invSearch" placeholder="Filtrar ativos..." style="width:240px" />
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Nome</th><th>Categoria</th><th>Host / IP</th><th>Obs.</th><th>Abrir em</th><th>Remover</th></tr></thead>
          <tbody id="invBody"><tr><td colspan="6" class="muted">Carregando inventário...</td></tr></tbody>
        </table>
      </div>
    </div>
  `;

  const tbody = container.querySelector<HTMLElement>('#invBody')!;
  const searchIn = container.querySelector<HTMLInputElement>('#invSearch')!;
  let items: InventoryAsset[] = [];

  const renderTable = () => {
    const q = searchIn.value.trim().toLowerCase();
    const list = items.filter(
      (i) =>
        !q ||
        i.name.toLowerCase().includes(q) ||
        i.host.toLowerCase().includes(q) ||
        (i.notes ?? '').toLowerCase().includes(q) ||
        i.category.includes(q),
    );
    tbody.innerHTML = list.length
      ? list
          .map((item) => {
            const catBadge =
              item.category === 'voip'
                ? 'badge-voip'
                : item.category === 'rede'
                  ? 'badge-accent'
                  : 'badge-ok';
            return `<tr>
              <td><strong>${esc(item.name)}</strong></td>
              <td><span class="badge ${catBadge}">${esc(item.category)}</span></td>
              <td class="mono">${esc(item.host)}${item.port ? `:${item.port}` : ''}</td>
              <td class="small muted">${esc(item.notes ?? '—')}</td>
              <td class="flex-gap">
                <button class="btn btn-secondary btn-sm" data-go="net-ping|${esc(item.host)}">Ping</button>
                <button class="btn btn-secondary btn-sm" data-go="net-ports|${esc(item.host)}">Portas</button>
                <button class="btn btn-secondary btn-sm" data-go="voip-options|${esc(item.host)}">SIP</button>
                <button class="btn btn-secondary btn-sm" data-go="srv-http|${esc(item.host)}">HTTP</button>
              </td>
              <td><button class="btn btn-danger btn-sm" data-del="${esc(item.id)}">Excluir</button></td>
            </tr>`;
          })
          .join('')
      : '<tr><td colspan="6" class="muted">Nenhum ativo encontrado.</td></tr>';

    tbody.querySelectorAll<HTMLButtonElement>('[data-go]').forEach((b) =>
      b.addEventListener('click', () => {
        const [toolId, host] = (b.getAttribute('data-go') ?? '').split('|');
        if (toolId) navigate(toolId, host);
      }),
    );

    tbody.querySelectorAll<HTMLButtonElement>('[data-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const id = b.getAttribute('data-del')!;
        const res = await apiDelete<{ items: InventoryAsset[] }>(`/api/inventory?id=${encodeURIComponent(id)}`);
        items = res.items;
        renderTable();
        onInventoryUpdated?.();
      }),
    );
  };

  const load = async () => {
    const res = await apiGet<{ items: InventoryAsset[] }>('/api/inventory');
    items = res.items;
    renderTable();
  };

  searchIn.addEventListener('input', renderTable);

  container.querySelector('#invForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const portStr = container.querySelector<HTMLInputElement>('#invPort')!.value.trim();
    const res = await apiPost<{ items: InventoryAsset[] }>('/api/inventory', {
      name: container.querySelector<HTMLInputElement>('#invName')!.value.trim(),
      host: container.querySelector<HTMLInputElement>('#invHost')!.value.trim(),
      port: portStr ? Number.parseInt(portStr, 10) : undefined,
      category: container.querySelector<HTMLSelectElement>('#invCat')!.value,
      notes: container.querySelector<HTMLInputElement>('#invNotes')!.value.trim() || undefined,
    });
    items = res.items;
    container.querySelector<HTMLInputElement>('#invName')!.value = '';
    container.querySelector<HTMLInputElement>('#invHost')!.value = '';
    container.querySelector<HTMLInputElement>('#invPort')!.value = '';
    container.querySelector<HTMLInputElement>('#invNotes')!.value = '';
    renderTable();
    onInventoryUpdated?.();
  });

  void load();
}
