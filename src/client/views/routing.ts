import type {
  BgpAsnResponse,
  MtrUpdateEvent,
  SnmpDeviceSummaryResponse,
  SnmpWalkResponse,
} from '../../shared/types.js';
import { apiPost } from '../api.js';
import {
  buildEvidenceReport,
  copyToClipboard,
  downloadTextFile,
  esc,
  formatBytes,
} from '../utils.js';

// ============================================================================
// 1. MTR INTEGRADO (TRACEROUTE + PING CONTINUO POR SALTO)
// ============================================================================

export function renderMtrView(container: HTMLElement, prefill?: string): () => void {
  let activeEs: EventSource | null = null;
  let lastEvent: MtrUpdateEvent | null = null;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">MTR Integrado (Ping + Traceroute Contínuo)</h3>
          <p class="card-desc">Descobre todos os saltos da rota e monitora perda de pacotes, latência e jitter por salto em tempo real, diferenciando rate-limit ICMP de perda real propagada.</p>
        </div>
      </div>
      <form id="mtrForm" class="form-row">
        <div class="field lg">
          <label for="mtrHost">Host ou IP Destino</label>
          <input type="text" id="mtrHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 1.1.1.1 ou dominio.com" required />
        </div>
        <div class="field sm">
          <label for="mtrCycles">Ciclos</label>
          <input type="number" id="mtrCycles" value="10" min="2" max="50" />
        </div>
        <div class="field sm">
          <label for="mtrMaxHops">Máx. Saltos</label>
          <input type="number" id="mtrMaxHops" value="20" min="2" max="35" />
        </div>
        <button type="submit" class="btn btn-primary" id="mtrStartBtn">Iniciar MTR</button>
        <button type="button" class="btn btn-danger" id="mtrStopBtn" disabled>Parar</button>
      </form>
    </div>

    <div id="mtrAlertArea" class="mt-3"></div>

    <div class="card mt-3">
      <div class="card-header">
        <div>
          <h3 class="card-title">Tabela de Saltos MTR</h3>
          <p class="card-desc" id="mtrProgressText">Aguardando execução...</p>
        </div>
        <div class="flex-gap">
          <button type="button" class="btn btn-secondary btn-sm" id="mtrCopyEvBtn" disabled>Copiar Evidência</button>
          <button type="button" class="btn btn-secondary btn-sm" id="mtrDlEvBtn" disabled>Baixar .MD</button>
          <span class="badge badge-neutral" id="mtrStateBadge">Pronto</span>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Host / IP</th>
              <th>Perda %</th>
              <th>Env.</th>
              <th>Último</th>
              <th>Mín</th>
              <th>Méd</th>
              <th>Máx</th>
              <th>Jitter</th>
              <th>Diagnóstico</th>
            </tr>
          </thead>
          <tbody id="mtrTableBody">
            <tr><td colspan="10" class="muted">Inicie um MTR para mapear em qual salto exato ocorre latência ou perda de pacotes.</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  `;

  const hostIn = container.querySelector<HTMLInputElement>('#mtrHost')!;
  const cyclesIn = container.querySelector<HTMLInputElement>('#mtrCycles')!;
  const maxHopsIn = container.querySelector<HTMLInputElement>('#mtrMaxHops')!;
  const startBtn = container.querySelector<HTMLButtonElement>('#mtrStartBtn')!;
  const stopBtn = container.querySelector<HTMLButtonElement>('#mtrStopBtn')!;
  const copyEvBtn = container.querySelector<HTMLButtonElement>('#mtrCopyEvBtn')!;
  const dlEvBtn = container.querySelector<HTMLButtonElement>('#mtrDlEvBtn')!;
  const stateBadge = container.querySelector<HTMLElement>('#mtrStateBadge')!;
  const progressText = container.querySelector<HTMLElement>('#mtrProgressText')!;
  const alertArea = container.querySelector<HTMLElement>('#mtrAlertArea')!;
  const tbody = container.querySelector<HTMLElement>('#mtrTableBody')!;

  container.querySelectorAll<HTMLButtonElement>('[data-mtr]').forEach((b) =>
    b.addEventListener('click', () => {
      hostIn.value = b.getAttribute('data-mtr') ?? '';
    }),
  );

  const buildMtrMd = (ev: MtrUpdateEvent) =>
    buildEvidenceReport(
      'MTR Contínuo',
      ev.host,
      `- **Ciclos:** ${ev.cycle}/${ev.totalCycles}\n- **Diagnóstico:** ${ev.diagnosis}\n\n` +
        `| Salto | IP / Host | Perda % | Env | Último | Mín | Méd | Máx | Jitter |\n|---|---|---|---|---|---|---|---|---|\n` +
        ev.hops
          .map(
            (h) =>
              `| ${h.hop} | ${h.ip ? (h.hostname ? `${h.hostname} (${h.ip})` : h.ip) : '*'} | ${h.lossPercent}% | ${h.sent} | ${h.lastMs ?? '-'} ms | ${h.bestMs ?? '-'} ms | ${h.avgMs ?? '-'} ms | ${h.worstMs ?? '-'} ms | ${h.jitterMs ?? '-'} ms |`,
          )
          .join('\n'),
    );

  const renderUpdate = (ev: MtrUpdateEvent) => {
    lastEvent = ev;
    copyEvBtn.disabled = false;
    dlEvBtn.disabled = false;

    const phaseLabel =
      ev.phase === 'discovering'
        ? `Fase 1/2: Descobrindo saltos da rota (${ev.hops.length} saltos)...`
        : ev.phase === 'probing'
          ? `Fase 2/2: Ciclo ${ev.cycle} de ${ev.totalCycles} (${ev.hops.length} saltos)`
          : `Concluído: ${ev.cycle} ciclos em ${ev.hops.length} saltos`;
    progressText.textContent = phaseLabel;

    const isAlert = /ALERTA/i.test(ev.diagnosis);
    alertArea.innerHTML = `<div class="alert ${isAlert ? 'alert-err' : ev.phase === 'done' ? 'alert-ok' : 'alert-info'}">${esc(ev.diagnosis)}</div>`;

    tbody.innerHTML = ev.hops.length
      ? ev.hops
          .map((h) => {
            const hostCell = !h.ip
              ? '<span class="muted">* (sem resposta ICMP)</span>'
              : h.hostname
                ? `<strong>${esc(h.hostname)}</strong> <span class="muted">(${esc(h.ip)})</span>`
                : `<strong>${esc(h.ip)}</strong>`;

            const lossCls = !h.ip ? 'badge-neutral' : h.lossPercent === 0 ? 'badge-ok' : h.rateLimitedSuspect ? 'badge-warn' : 'badge-err';
            const statusTag = !h.ip
              ? '<span class="badge badge-neutral">Oculto</span>'
              : h.rateLimitedSuspect
                ? '<span class="badge badge-warn">ICMP Rate-Limit</span>'
                : h.lossPercent > 0
                  ? '<span class="badge badge-err">Perda</span>'
                  : '<span class="badge badge-ok">OK</span>';

            return `<tr>
              <td class="mono">${h.hop}</td>
              <td class="mono small">${hostCell}</td>
              <td><span class="badge ${lossCls}">${h.ip ? `${h.lossPercent}%` : '—'}</span></td>
              <td class="mono">${h.sent}</td>
              <td class="mono">${h.lastMs != null ? `${h.lastMs} ms` : '—'}</td>
              <td class="mono">${h.bestMs != null ? `${h.bestMs} ms` : '—'}</td>
              <td class="mono"><strong>${h.avgMs != null ? `${h.avgMs} ms` : '—'}</strong></td>
              <td class="mono">${h.worstMs != null ? `${h.worstMs} ms` : '—'}</td>
              <td class="mono">${h.jitterMs != null ? `${h.jitterMs} ms` : '—'}</td>
              <td>${statusTag}</td>
            </tr>`;
          })
          .join('')
      : '<tr><td colspan="10" class="muted">Descobrindo saltos...</td></tr>';
  };

  const stop = (label = 'Interrompido') => {
    if (activeEs) {
      activeEs.close();
      activeEs = null;
    }
    startBtn.disabled = false;
    stopBtn.disabled = true;
    stateBadge.textContent = label;
    stateBadge.className = label === 'Concluído' ? 'badge badge-ok' : 'badge badge-neutral';
  };

  stopBtn.addEventListener('click', () => stop('Interrompido'));
  copyEvBtn.addEventListener('click', () => {
    if (lastEvent) void copyToClipboard(buildMtrMd(lastEvent), 'Evidência MTR copiada!');
  });
  dlEvBtn.addEventListener('click', () => {
    if (lastEvent) downloadTextFile(`mtr-${lastEvent.host.replace(/[^a-zA-Z0-9.-]/g, '_')}.md`, buildMtrMd(lastEvent));
  });

  container.querySelector('#mtrForm')?.addEventListener('submit', (e) => {
    e.preventDefault();
    stop();
    lastEvent = null;
    copyEvBtn.disabled = true;
    dlEvBtn.disabled = true;
    alertArea.innerHTML = '';
    tbody.innerHTML = '<tr><td colspan="10" class="muted">Descobrindo saltos da rota...</td></tr>';
    progressText.textContent = 'Fase 1/2: Descobrindo rota...';

    const params = new URLSearchParams({
      host: hostIn.value.trim(),
      cycles: cyclesIn.value,
      maxHops: maxHopsIn.value,
    });

    startBtn.disabled = true;
    stopBtn.disabled = false;
    stateBadge.textContent = 'Executando';
    stateBadge.className = 'badge badge-accent';

    const es = new EventSource(`/api/network/mtr/stream?${params.toString()}`);
    activeEs = es;

    es.addEventListener('update', (ev) => {
      renderUpdate(JSON.parse((ev as MessageEvent).data) as MtrUpdateEvent);
    });

    es.addEventListener('done', (ev) => {
      renderUpdate(JSON.parse((ev as MessageEvent).data) as MtrUpdateEvent);
      stop('Concluído');
    });

    es.addEventListener('error', (ev) => {
      const me = ev as MessageEvent;
      if (me.data) {
        const { message } = JSON.parse(me.data) as { message: string };
        alertArea.innerHTML = `<div class="alert alert-err">${esc(message)}</div>`;
      }
      stop('Finalizado');
    });
  });

  return () => stop();
}

// ============================================================================
// 2. CONSULTA SNMP RAPIDA (v1 / v2c EM UDP PURO)
// ============================================================================

export function renderSnmpView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Consulta SNMP Rápida (v1 / v2c via UDP 161)</h3>
          <p class="card-desc">Consulta direta em UDP puro (ASN.1 BER) para Switches, OLTs, MikroTik e servidores Linux/Windows.</p>
        </div>
      </div>

      <div class="form-row">
        <div class="field lg">
          <label for="snmpHost">Equipamento (IP ou Hostname)</label>
          <input type="text" id="snmpHost" class="mono" value="${esc(prefill || '')}" placeholder="Ex: 192.168.1.1 ou 10.0.0.254" required />
        </div>
        <div class="field md">
          <label for="snmpCommunity">Community</label>
          <input type="text" id="snmpCommunity" class="mono" value="" placeholder="public" />
        </div>
        <div class="field sm">
          <label for="snmpVersion">Versão</label>
          <select id="snmpVersion">
            <option value="2c" selected>SNMPv2c</option>
            <option value="1">SNMPv1</option>
          </select>
        </div>
        <div class="field sm">
          <label for="snmpPort">Porta UDP</label>
          <input type="number" id="snmpPort" value="161" min="1" max="65535" />
        </div>
      </div>
    </div>

    <div class="tabs mt-3">
      <button class="tab-btn active" data-snmptab="summary">Resumo &amp; Interfaces (Switch / MikroTik / OLT)</button>
      <button class="tab-btn" data-snmptab="custom">SNMP Get / Walk (OID Custom)</button>
    </div>

    <div id="snmpPanelSummary">
      <div class="card">
        <div class="form-row">
          <div class="field sm">
            <label for="snmpMaxIfs">Máx. Interfaces</label>
            <input type="number" id="snmpMaxIfs" value="48" min="1" max="128" />
          </div>
          <div class="field sm">
            <label for="snmpTimeout">Timeout (ms)</label>
            <input type="number" id="snmpTimeout" value="2500" min="400" max="8000" />
          </div>
          <button type="button" class="btn btn-primary" id="snmpSummaryBtn">Ler Equipamento &amp; Interfaces</button>
        </div>
      </div>
      <div id="snmpSummaryOut" class="mt-3"></div>
    </div>

    <div id="snmpPanelCustom" style="display:none">
      <div class="card">
        <div class="form-row">
          <div class="field sm">
            <label for="snmpMode">Operação</label>
            <select id="snmpMode">
              <option value="walk">SNMP Walk</option>
              <option value="get">SNMP Get</option>
            </select>
          </div>
          <div class="field lg">
            <label for="snmpOid">OID (ou múltiplos OIDs separados por vírgula no Get)</label>
            <input type="text" id="snmpOid" class="mono" value="" placeholder="Ex: 1.3.6.1.2.1.1 ou 1.3.6.1.2.1.1.5.0" />
          </div>
          <div class="field sm">
            <label for="snmpWalkLimit">Limite Walk</label>
            <input type="number" id="snmpWalkLimit" value="64" min="1" max="200" />
          </div>
          <button type="button" class="btn btn-primary" id="snmpCustomBtn">Executar OID</button>
        </div>
      </div>
      <div id="snmpCustomOut" class="mt-3"></div>
    </div>
  `;

  const hostIn = container.querySelector<HTMLInputElement>('#snmpHost')!;
  const commIn = container.querySelector<HTMLInputElement>('#snmpCommunity')!;
  const verSel = container.querySelector<HTMLSelectElement>('#snmpVersion')!;
  const portIn = container.querySelector<HTMLInputElement>('#snmpPort')!;

  const pSummary = container.querySelector<HTMLElement>('#snmpPanelSummary')!;
  const pCustom = container.querySelector<HTMLElement>('#snmpPanelCustom')!;
  container.querySelectorAll<HTMLButtonElement>('[data-snmptab]').forEach((b) =>
    b.addEventListener('click', () => {
      container.querySelectorAll('[data-snmptab]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      const isSum = b.getAttribute('data-snmptab') === 'summary';
      pSummary.style.display = isSum ? '' : 'none';
      pCustom.style.display = isSum ? 'none' : '';
    }),
  );

  // Summary
  const sumBtn = container.querySelector<HTMLButtonElement>('#snmpSummaryBtn')!;
  const sumOut = container.querySelector<HTMLElement>('#snmpSummaryOut')!;
  let lastSum: SnmpDeviceSummaryResponse | null = null;
  let onlyUp = false;

  const renderSummary = () => {
    if (!lastSum) return;
    if (!lastSum.reachable) {
      sumOut.innerHTML = `<div class="alert alert-err">${esc(lastSum.error ?? 'Equipamento não respondeu ao SNMP.')}</div>`;
      return;
    }

    const upCount = lastSum.interfaces.filter((i) => i.operStatus === 'UP').length;
    const rows = onlyUp ? lastSum.interfaces.filter((i) => i.operStatus === 'UP') : lastSum.interfaces;

    const ev = buildEvidenceReport(
      'Consulta SNMP (Resumo & Interfaces)',
      `${lastSum.host}:${lastSum.port} (SNMPv${lastSum.version})`,
      `- **sysName:** ${lastSum.sysName ?? '-'}\n` +
        `- **sysUpTime:** ${lastSum.sysUpTime ?? '-'}\n` +
        `- **sysDescr:** ${lastSum.sysDescr ?? '-'}\n` +
        `- **Interfaces:** ${upCount}/${lastSum.interfaces.length} UP\n\n` +
        `| # | Interface | Admin | Oper | Velocidade | MAC |\n|---|---|---|---|---|---|\n` +
        lastSum.interfaces
          .map((i) => `| ${i.index} | ${i.name} | ${i.adminStatus} | ${i.operStatus} | ${i.speedLabel} | ${i.mac ?? '-'} |`)
          .join('\n'),
    );

    sumOut.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">sysName</div><div class="kpi-value ok" style="font-size:15px">${esc(lastSum.sysName ?? 'N/A')}</div><div class="small muted">RTT: ${lastSum.rttMs} ms</div></div>
        <div class="kpi"><div class="kpi-label">Uptime (sysUpTime)</div><div class="kpi-value" style="font-size:14px">${esc(lastSum.sysUpTime?.split(' (')[0] ?? 'N/A')}</div></div>
        <div class="kpi"><div class="kpi-label">Interfaces UP / Total</div><div class="kpi-value ok">${upCount} / ${lastSum.interfaces.length}</div></div>
        <div class="kpi"><div class="kpi-label">Localização</div><div class="kpi-value" style="font-size:13.5px">${esc(lastSum.sysLocation ?? 'Não informada')}</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Identificação MIB-II</h3>
          <button class="btn btn-secondary btn-sm" id="snmpCopyEvBtn">Copiar Evidência</button>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><span class="kv-key">sysDescr</span><span class="kv-val small">${esc(lastSum.sysDescr ?? '—')}</span></div>
          <div class="kv-item"><span class="kv-key">sysObjectID</span><span class="kv-val small">${esc(lastSum.sysObjectId ?? '—')}</span></div>
          <div class="kv-item"><span class="kv-key">sysContact</span><span class="kv-val small">${esc(lastSum.sysContact ?? '—')}</span></div>
          <div class="kv-item"><span class="kv-key">sysUpTime Bruto</span><span class="kv-val small">${esc(lastSum.sysUpTime ?? '—')}</span></div>
        </div>
      </div>

      <div class="card mt-3">
        <div class="card-header">
          <h3 class="card-title">Interfaces (ifTable — ${lastSum.interfaces.length})</h3>
          <label class="checkbox-label" style="padding:0">
            <input type="checkbox" id="snmpOnlyUp" ${onlyUp ? 'checked' : ''} />
            Mostrar apenas UP (${upCount})
          </label>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Idx</th><th>Interface</th><th>Admin</th><th>Oper</th><th>Velocidade</th><th>MAC</th><th>In / Out Octets</th></tr></thead>
            <tbody>
              ${
                rows.length === 0
                  ? '<tr><td colspan="7" class="muted">Nenhuma interface retornada pela ifTable.</td></tr>'
                  : rows
                      .map(
                        (i) => `<tr>
                    <td class="mono muted">${i.index}</td>
                    <td class="mono"><strong>${esc(i.name)}</strong></td>
                    <td><span class="badge ${i.adminStatus === 'UP' ? 'badge-ok' : 'badge-neutral'}">${esc(i.adminStatus)}</span></td>
                    <td><span class="badge ${i.operStatus === 'UP' ? 'badge-ok' : 'badge-err'}">${esc(i.operStatus)}</span></td>
                    <td class="mono">${esc(i.speedLabel)}</td>
                    <td class="mono small muted">${esc(i.mac ?? '—')}</td>
                    <td class="mono small muted">${i.inOctets ? formatBytes(Number(i.inOctets)) : '—'} / ${i.outOctets ? formatBytes(Number(i.outOctets)) : '—'}</td>
                  </tr>`,
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    sumOut.querySelector<HTMLInputElement>('#snmpOnlyUp')?.addEventListener('change', (ev) => {
      onlyUp = (ev.target as HTMLInputElement).checked;
      renderSummary();
    });
    sumOut.querySelector('#snmpCopyEvBtn')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência SNMP copiada!'));
  };

  sumBtn.addEventListener('click', async () => {
    if (!hostIn.value.trim()) {
      sumOut.innerHTML = '<div class="alert alert-err">Informe o IP ou hostname do equipamento.</div>';
      return;
    }
    sumBtn.disabled = true;
    sumOut.innerHTML = `<div class="card muted">Consultando SNMPv${esc(verSel.value)} em ${esc(hostIn.value.trim())}:${esc(portIn.value)}...</div>`;
    try {
      lastSum = await apiPost<SnmpDeviceSummaryResponse>('/api/network/snmp/summary', {
        host: hostIn.value.trim(),
        port: Number.parseInt(portIn.value, 10),
        community: commIn.value,
        version: verSel.value as '1' | '2c',
        timeoutMs: Number.parseInt(container.querySelector<HTMLInputElement>('#snmpTimeout')!.value, 10),
        maxInterfaces: Number.parseInt(container.querySelector<HTMLInputElement>('#snmpMaxIfs')!.value, 10),
      });
      renderSummary();
    } catch (err) {
      sumOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      sumBtn.disabled = false;
    }
  });

  // Custom Get/Walk
  const modeSel = container.querySelector<HTMLSelectElement>('#snmpMode')!;
  const oidIn = container.querySelector<HTMLInputElement>('#snmpOid')!;
  const customBtn = container.querySelector<HTMLButtonElement>('#snmpCustomBtn')!;
  const customOut = container.querySelector<HTMLElement>('#snmpCustomOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-oid]').forEach((b) =>
    b.addEventListener('click', () => {
      const [m, o] = (b.getAttribute('data-oid') ?? '').split('|');
      modeSel.value = m === 'get' ? 'get' : 'walk';
      oidIn.value = o ?? '';
    }),
  );

  customBtn.addEventListener('click', async () => {
    if (!hostIn.value.trim()) {
      customOut.innerHTML = '<div class="alert alert-err">Informe o IP ou hostname do equipamento no topo.</div>';
      return;
    }
    customBtn.disabled = true;
    customOut.innerHTML = `<div class="card muted">Executando SNMP ${esc(modeSel.value.toUpperCase())} em ${esc(oidIn.value.trim())}...</div>`;
    try {
      const res = await apiPost<SnmpWalkResponse>('/api/network/snmp/query', {
        host: hostIn.value.trim(),
        port: Number.parseInt(portIn.value, 10),
        community: commIn.value,
        version: verSel.value as '1' | '2c',
        mode: modeSel.value as 'get' | 'walk',
        oid: oidIn.value.trim(),
        maxItems: Number.parseInt(container.querySelector<HTMLInputElement>('#snmpWalkLimit')!.value, 10),
      });

      if (res.error) {
        customOut.innerHTML = `<div class="alert alert-err">${esc(res.error)}</div>`;
      } else {
        customOut.innerHTML = `
          <div class="card">
            <div class="card-header">
              <h3 class="card-title mono">${esc(res.mode.toUpperCase())} ${esc(res.rootOid)} (${res.items.length} itens • ${res.durationMs} ms)</h3>
              <button class="btn btn-secondary btn-sm" id="snmpWalkCopyBtn">Copiar Tabela</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>OID</th><th>Tipo</th><th>Valor</th></tr></thead>
                <tbody>
                  ${
                    res.items.length === 0
                      ? '<tr><td colspan="3" class="muted">Nenhum valor retornado para este OID.</td></tr>'
                      : res.items
                          .map(
                            (it) => `<tr>
                        <td class="mono small">${esc(it.oid)}</td>
                        <td><span class="badge badge-neutral">${esc(it.type)}</span></td>
                        <td class="mono small">${esc(it.value)}</td>
                      </tr>`,
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>
        `;
        customOut.querySelector('#snmpWalkCopyBtn')?.addEventListener('click', () => {
          const txt = res.items.map((i) => `${i.oid} = ${i.type}: ${i.value}`).join('\n');
          void copyToClipboard(txt, 'Saída SNMP copiada!');
        });
      }
    } catch (err) {
      customOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      customBtn.disabled = false;
    }
  });
}

// ============================================================================
// 3. CONSULTA ASN / PREFIXOS BGP (RIPESTAT + RDAP)
// ============================================================================

export function renderBgpView(container: HTMLElement, prefill?: string): void {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Consulta ASN &amp; Prefixos BGP (RIPEstat + RDAP)</h3>
          <p class="card-desc">Informe um ASN, IP público ou domínio para listar o titular, vizinhos BGP e todos os blocos IPv4/IPv6 anunciados.</p>
        </div>
      </div>
      <form id="bgpForm" class="form-row">
        <div class="field lg">
          <label for="bgpQuery">ASN, IP Público ou Domínio</label>
          <input type="text" id="bgpQuery" class="mono" value="${esc(prefill || '')}" placeholder="Ex: AS15169, 26599, 8.8.8.8 ou dominio.com.br" required />
        </div>
        <button type="submit" class="btn btn-primary" id="bgpBtn">Consultar BGP / RDAP</button>
      </form>
    </div>

    <div id="bgpOut" class="mt-3"></div>
  `;

  const qIn = container.querySelector<HTMLInputElement>('#bgpQuery')!;
  const btn = container.querySelector<HTMLButtonElement>('#bgpBtn')!;
  const out = container.querySelector<HTMLElement>('#bgpOut')!;

  container.querySelectorAll<HTMLButtonElement>('[data-bgp]').forEach((b) =>
    b.addEventListener('click', () => {
      qIn.value = b.getAttribute('data-bgp') ?? '';
    }),
  );

  container.querySelector('#bgpForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    out.innerHTML = `<div class="card muted">Consultando RIPEstat BGP e RDAP para ${esc(qIn.value.trim())}...</div>`;

    try {
      const res = await apiPost<BgpAsnResponse>('/api/network/bgp', { query: qIn.value.trim() });

      const ev = buildEvidenceReport(
        'Consulta ASN / Prefixos BGP',
        `${res.asnLabel} — ${res.holder}`,
        `- **Consulta:** ${res.query}${res.resolvedIp ? ` (IP ${res.resolvedIp} / ${res.matchedPrefix ?? '-'})` : ''}\n` +
          `- **Titular:** ${res.holder}\n` +
          `- **País / RIR:** ${res.country ?? '-'} / ${res.rir ?? '-'}\n` +
          `- **Prefixos Anunciados:** ${res.ipv4Prefixes.length} IPv4 | ${res.ipv6Prefixes.length} IPv6\n` +
          `- **Vizinhos BGP:** ${res.neighbours.total} (Upstreams/Left: ${res.neighbours.left}, Clientes/Right: ${res.neighbours.right})\n\n` +
          `### Primeiros Prefixos IPv4\n` +
          res.ipv4Prefixes.slice(0, 30).map((p) => `- \`${p}\``).join('\n'),
      );

      let activeTab: 'v4' | 'v6' | 'peers' = 'v4';
      let filterText = '';

      const renderList = () => {
        const listContainer = out.querySelector<HTMLElement>('#bgpListContainer')!;
        const q = filterText.trim().toLowerCase();

        if (activeTab === 'v4' || activeTab === 'v6') {
          const src = activeTab === 'v4' ? res.ipv4Prefixes : res.ipv6Prefixes;
          const filtered = src.filter((p) => !q || p.toLowerCase().includes(q));
          const display = filtered.slice(0, 200);
          listContainer.innerHTML = `
            <div class="flex-between mb-2">
              <span class="small muted">Exibindo ${display.length} de ${filtered.length} prefixos ${activeTab.toUpperCase()}</span>
              <div class="flex-gap">
                <button class="btn btn-secondary btn-sm" id="bgpCopyPrefixes">Copiar Lista</button>
                ${activeTab === 'v4' ? '<button class="btn btn-secondary btn-sm" id="bgpMkList">Copiar Address-List MikroTik</button>' : ''}
              </div>
            </div>
            <div class="table-wrap" style="max-height:380px;overflow:auto">
              <table>
                <thead><tr><th>#</th><th>Bloco CIDR (${activeTab.toUpperCase()})</th></tr></thead>
                <tbody>
                  ${
                    display.length === 0
                      ? '<tr><td colspan="2" class="muted">Nenhum prefixo encontrado.</td></tr>'
                      : display.map((p, i) => `<tr><td class="mono muted">${i + 1}</td><td class="mono">${esc(p)}</td></tr>`).join('')
                  }
                </tbody>
              </table>
            </div>
          `;
          listContainer.querySelector('#bgpCopyPrefixes')?.addEventListener('click', () =>
            void copyToClipboard(filtered.join('\n'), `${filtered.length} prefixos copiados!`),
          );
          listContainer.querySelector('#bgpMkList')?.addEventListener('click', () => {
            const listName = `AS${res.asn}`;
            const mk = `/ip firewall address-list\n` + filtered.map((p) => `add list=${listName} address=${p} comment="${res.holder.replace(/"/g, '')}"`).join('\n');
            void copyToClipboard(mk, `Script MikroTik address-list (${filtered.length} blocos) copiado!`);
          });
        } else {
          const filtered = res.neighbours.samples.filter((n) => !q || `as${n.asn}`.includes(q) || n.type.includes(q));
          listContainer.innerHTML = `
            <div class="table-wrap">
              <table>
                <thead><tr><th>ASN Vizinho</th><th>Relação (RIPEstat)</th><th>Relevância (Power)</th></tr></thead>
                <tbody>
                  ${
                    filtered.length === 0
                      ? '<tr><td colspan="3" class="muted">Nenhum vizinho BGP listado.</td></tr>'
                      : filtered
                          .map(
                            (n) => `<tr>
                        <td class="mono"><strong>AS${n.asn}</strong></td>
                        <td><span class="badge ${n.type === 'left' ? 'badge-accent' : n.type === 'right' ? 'badge-ok' : 'badge-neutral'}">${n.type === 'left' ? 'Upstream (Left)' : n.type === 'right' ? 'Downstream / Cliente (Right)' : 'Peer / Uncertain'}</span></td>
                        <td class="mono">${n.power}</td>
                      </tr>`,
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          `;
        }
      };

      out.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">ASN</div><div class="kpi-value ok">${esc(res.asnLabel)}</div><div class="small muted">${res.announced ? 'Anunciado no BGP' : 'Não anunciado'}</div></div>
          <div class="kpi"><div class="kpi-label">Prefixos IPv4</div><div class="kpi-value">${res.ipv4Prefixes.length}</div></div>
          <div class="kpi"><div class="kpi-label">Prefixos IPv6</div><div class="kpi-value">${res.ipv6Prefixes.length}</div></div>
          <div class="kpi"><div class="kpi-label">Vizinhos BGP</div><div class="kpi-value">${res.neighbours.total}</div><div class="small muted">Up: ${res.neighbours.left} • Down: ${res.neighbours.right}</div></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${esc(res.holder)}</h3>
              <p class="card-desc">${res.resolvedIp ? `IP ${esc(res.resolvedIp)} → Bloco ${esc(res.matchedPrefix ?? '—')} • ` : ''}Consulta em ${res.durationMs} ms</p>
            </div>
            <button class="btn btn-secondary btn-sm" id="bgpCopyEv">Copiar Evidência</button>
          </div>
          <div class="kv-grid">
            <div class="kv-item"><span class="kv-key">RIR / Bloco</span><span class="kv-val small">${esc(res.rir ?? '—')}</span></div>
            <div class="kv-item"><span class="kv-key">País (RDAP)</span><span class="kv-val">${esc(res.country ?? '—')}</span></div>
            <div class="kv-item"><span class="kv-key">Handle RDAP</span><span class="kv-val">${esc(res.rdap?.handle ?? '—')}</span></div>
            <div class="kv-item"><span class="kv-key">Contato Abuse</span><span class="kv-val small">${esc(res.rdap?.abuseEmail ?? '—')}</span></div>
          </div>
        </div>

        <div class="card mt-3">
          <div class="flex-between mb-3">
            <div class="tabs" style="margin-bottom:0;border-bottom:none">
              <button class="tab-btn active" data-bgptab="v4">Prefixos IPv4 (${res.ipv4Prefixes.length})</button>
              <button class="tab-btn" data-bgptab="v6">Prefixos IPv6 (${res.ipv6Prefixes.length})</button>
              <button class="tab-btn" data-bgptab="peers">Vizinhos BGP (${res.neighbours.samples.length})</button>
            </div>
            <input type="search" id="bgpFilterIn" placeholder="Filtrar prefixo ou ASN..." style="width:230px" />
          </div>
          <div id="bgpListContainer"></div>
        </div>
      `;

      out.querySelector('#bgpCopyEv')?.addEventListener('click', () => void copyToClipboard(ev, 'Evidência BGP copiada!'));
      out.querySelectorAll<HTMLButtonElement>('[data-bgptab]').forEach((b) =>
        b.addEventListener('click', () => {
          out.querySelectorAll('[data-bgptab]').forEach((x) => x.classList.remove('active'));
          b.classList.add('active');
          activeTab = b.getAttribute('data-bgptab') as 'v4' | 'v6' | 'peers';
          renderList();
        }),
      );
      out.querySelector<HTMLInputElement>('#bgpFilterIn')?.addEventListener('input', (evIn) => {
        filterText = (evIn.target as HTMLInputElement).value;
        renderList();
      });

      renderList();
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}
