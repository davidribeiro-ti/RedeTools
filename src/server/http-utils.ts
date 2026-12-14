import type { IncomingMessage, ServerResponse } from 'node:http';
import { isIP } from 'node:net';

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

export function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

export function sendError(res: ServerResponse, statusCode: number, error: string, details?: string): void {
  sendJson(res, statusCode, details ? { error, details } : { error });
}

export async function readJsonBody<T = Record<string, unknown>>(req: IncomingMessage): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error('Corpo da requisicao excede o limite de 1 MB.'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({} as T);
        return;
      }
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(raw) as T);
      } catch {
        reject(new Error('JSON invalido no corpo da requisicao.'));
      }
    });

    req.on('error', (err) => reject(err));
  });
}

export interface SseStream {
  send: (event: string, data: unknown) => void;
  close: () => void;
  isClosed: () => boolean;
}

export function initSse(req: IncomingMessage, res: ServerResponse, onClose?: () => void): SseStream {
  let closed = false;

  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });

  res.write(': connected\n\n');

  const markClosed = () => {
    if (!closed) {
      closed = true;
      onClose?.();
    }
  };

  req.on('close', markClosed);
  res.on('close', markClosed);

  return {
    send(event: string, data: unknown) {
      if (closed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    },
    close() {
      if (closed) return;
      closed = true;
      if (!res.writableEnded) {
        res.end();
      }
    },
    isClosed: () => closed,
  };
}

/**
 * Valida hostname ou IPv4/IPv6 de forma estrita para impedir injecao de argumentos.
 */
export function validateHost(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new Error('Informe um host ou endereco IP valido.');
  }
  const host = raw.trim();
  if (!host || host.length > 253) {
    throw new Error('Host vazio ou muito longo.');
  }
  if (host.startsWith('-')) {
    throw new Error('Host invalido.');
  }
  if (isIP(host) !== 0) {
    return host;
  }
  // Hostname / FQDN (inclui underscores para consultas SRV como _sip._udp.dominio)
  const hostnameRegex = /^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\.?$/;
  if (!hostnameRegex.test(host)) {
    throw new Error(`Host ou IP invalido: "${host}"`);
  }
  return host;
}

export function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  const num = typeof value === 'number' ? value : Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

export function validatePort(value: unknown, fallback?: number): number {
  const num = typeof value === 'number' ? value : Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(num)) {
    if (fallback !== undefined) return fallback;
    throw new Error('Porta invalida.');
  }
  const port = Math.trunc(num);
  if (port < 1 || port > 65535) {
    throw new Error(`Porta fora do intervalo permitido (1-65535): ${port}`);
  }
  return port;
}
