export function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function showToast(message: string): void {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 2800);
}

export async function copyToClipboard(text: string, label = 'Copiado para a área de transferência!'): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
    showToast(label);
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  parts.push(`${mins}m`);
  return parts.join(' ');
}

export function renderSparklineSvg(values: Array<number | null>): string {
  const w = 640;
  const h = 110;
  const padX = 12;
  const padY = 14;

  const valid = values.filter((v): v is number => v !== null && Number.isFinite(v));
  if (values.length === 0) {
    return `<svg class="sparkline-svg" viewBox="0 0 ${w} ${h}"><text x="50%" y="54%" fill="#949494" text-anchor="middle" font-size="12" font-family="monospace">Aguardando amostras de latência...</text></svg>`;
  }

  const maxVal = Math.max(10, ...valid) * 1.15;
  const stepX = values.length > 1 ? (w - padX * 2) / (values.length - 1) : 0;

  let pathD = '';
  let dots = '';
  let drawing = false;

  values.forEach((v, i) => {
    const x = values.length === 1 ? w / 2 : padX + i * stepX;
    if (v === null) {
      drawing = false;
      dots += `<line x1="${x.toFixed(1)}" y1="${padY}" x2="${x.toFixed(1)}" y2="${h - padY}" stroke="#ff6766" stroke-dasharray="3,3" stroke-width="1.5" opacity="0.85" />`;
      dots += `<rect x="${(x - 3).toFixed(1)}" y="${(h - padY - 3).toFixed(1)}" width="6" height="6" fill="#ff6766" />`;
      return;
    }
    const y = h - padY - (v / maxVal) * (h - padY * 2);
    pathD += `${drawing ? 'L' : 'M'} ${x.toFixed(1)} ${y.toFixed(1)} `;
    drawing = true;
    dots += `<rect x="${(x - 3).toFixed(1)}" y="${(y - 3).toFixed(1)}" width="6" height="6" fill="#66a182"><title>#${i + 1}: ${v} ms</title></rect>`;
  });

  const midLabel = `${(maxVal / 2).toFixed(0)} ms`;
  const topLabel = `${maxVal.toFixed(0)} ms`;

  return `
    <svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <line x1="${padX}" y1="${padY}" x2="${w - padX}" y2="${padY}" stroke="#4a4a4a" stroke-width="1" />
      <line x1="${padX}" y1="${h / 2}" x2="${w - padX}" y2="${h / 2}" stroke="#4a4a4a" stroke-dasharray="4,4" stroke-width="1" />
      <line x1="${padX}" y1="${h - padY}" x2="${w - padX}" y2="${h - padY}" stroke="#4a4a4a" stroke-width="1" />
      <text x="${padX + 2}" y="${padY - 3}" fill="#949494" font-size="10" font-family="monospace">${topLabel}</text>
      <text x="${padX + 2}" y="${h / 2 - 3}" fill="#949494" font-size="10" font-family="monospace">${midLabel}</text>
      ${pathD ? `<path d="${pathD}" fill="none" stroke="#66a182" stroke-width="2" stroke-linejoin="miter" stroke-linecap="square" />` : ''}
      ${dots}
    </svg>
  `;
}

export function bindCopyButtons(root: HTMLElement): void {
  root.querySelectorAll<HTMLElement>('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const text = btn.getAttribute('data-copy') ?? '';
      void copyToClipboard(text);
    });
  });
}

export function buildEvidenceReport(toolName: string, target: string, bodyMarkdown: string): string {
  const now = new Date().toLocaleString('pt-BR');
  return [
    `## Evidência Técnica — ${toolName}`,
    `- **Alvo:** \`${target}\``,
    `- **Data/Hora:** ${now}`,
    `- **Ferramenta:** RedeTools`,
    '',
    bodyMarkdown.trim(),
    '',
  ].join('\n');
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast(`Arquivo ${filename} baixado!`);
}

