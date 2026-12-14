#!/usr/bin/env node
import { spawn } from 'node:child_process';
import os from 'node:os';
import { createRedeToolsServer } from './server/app.js';

interface CliOptions {
  port: number;
  host: string;
  open: boolean;
  help: boolean;
  token?: string;
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    port: Number.parseInt(process.env.PORT ?? '3777', 10) || 3777,
    host: process.env.HOST ?? '127.0.0.1',
    open: false,
    help: false,
    token: process.env.REDETOOLS_TOKEN?.trim() || undefined,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-o' || arg === '--open') {
      opts.open = true;
    } else if (arg === '-p' || arg === '--port') {
      const next = argv[++i];
      const parsed = Number.parseInt(next ?? '', 10);
      if (Number.isFinite(parsed) && parsed >= 1 && parsed <= 65535) {
        opts.port = parsed;
      } else {
        console.error(`Porta invalida: ${next}`);
        process.exit(1);
      }
    } else if (arg.startsWith('--port=')) {
      const parsed = Number.parseInt(arg.slice(7), 10);
      if (Number.isFinite(parsed) && parsed >= 1 && parsed <= 65535) {
        opts.port = parsed;
      } else {
        console.error(`Porta invalida: ${arg}`);
        process.exit(1);
      }
    } else if (arg === '-H' || arg === '--host') {
      opts.host = argv[++i] ?? '127.0.0.1';
    } else if (arg.startsWith('--host=')) {
      opts.host = arg.slice(7) || '127.0.0.1';
    } else if (arg === '--lan') {
      opts.host = '0.0.0.0';
    } else if (arg === '-t' || arg === '--token') {
      opts.token = argv[++i]?.trim() || undefined;
    } else if (arg.startsWith('--token=')) {
      opts.token = arg.slice(8).trim() || undefined;
    }
  }

  return opts;
}

function printHelp(): void {
  console.log(`
RedeTools — Maleta de Ferramentas para Analistas de Redes, VoIP e Servidores

Uso:
  redetools [opcoes]
  npm start -- [opcoes]

Opcoes:
  -p, --port <numero>   Porta HTTP do servidor web (padrao: 3777)
  -H, --host <ip>       Endereco de bind (padrao: 127.0.0.1)
      --lan             Atalho para --host 0.0.0.0 (acessivel na rede local)
  -t, --token <chave>   Protege o acesso web e API com token (recomendado com --lan)
  -o, --open            Abre automaticamente no navegador padrao
  -h, --help            Exibe esta ajuda

Exemplos:
  npm start
  npm start -- --port 8080 --open
  npm start -- --lan --port 3777 --token minha-chave-segura
`);
}

function openBrowser(url: string): void {
  try {
    if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
  } catch {
    // Se nao conseguir abrir o navegador, usuario pode usar o link impresso no terminal
  }
}

function getLanIpv4Addresses(): string[] {
  const ips: string[] = [];
  const ifs = os.networkInterfaces();
  for (const entries of Object.values(ifs)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal) {
        ips.push(entry.address);
      }
    }
  }
  return ips;
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  const server = createRedeToolsServer({ token: opts.token });

  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`\x1b[31m[ERRO]\x1b[0m A porta ${opts.port} ja esta em uso. Tente: npm start -- --port ${opts.port + 1}`);
    } else {
      console.error(`\x1b[31m[ERRO]\x1b[0m Falha ao iniciar servidor: ${err.message}`);
    }
    process.exit(1);
  });

  server.listen(opts.port, opts.host, () => {
    const localUrl = `http://${opts.host === '0.0.0.0' ? '127.0.0.1' : opts.host}:${opts.port}`;
    const cyan = '\x1b[36m';
    const green = '\x1b[32m';
    const dim = '\x1b[2m';
    const bold = '\x1b[1m';
    const reset = '\x1b[0m';

    console.log('');
    console.log(`${cyan}${bold}  ╔══════════════════════════════════════════════════════════╗${reset}`);
    console.log(`${cyan}${bold}  ║  REDETOOLS v1.0  •  Maleta de Redes, VoIP e Servidores   ║${reset}`);
    console.log(`${cyan}${bold}  ╚══════════════════════════════════════════════════════════╝${reset}`);
    console.log('');
    console.log(`  ${green}● Servidor ativo:${reset}  ${bold}${localUrl}${reset}`);
    if (opts.host === '0.0.0.0') {
      const lanIps = getLanIpv4Addresses();
      for (const ip of lanIps) {
        console.log(`  ${green}● Acesso LAN:${reset}      http://${ip}:${opts.port}`);
      }
    }
    console.log(`  ${dim}● Runtime:${reset}         Node.js ${process.version} (${process.platform}/${process.arch}) • 100% TypeScript`);
    if (opts.token) {
      console.log(`  ${green}● Protecao:${reset}        Token ativo (acesse ${localUrl}/?token=${opts.token})`);
    } else if (opts.host === '0.0.0.0') {
      console.log(`  \x1b[33m● Aviso LAN:${reset}       Sem --token definido. Para proteger na rede, use: --lan --token <chave>`);
    }
    console.log(`  ${dim}● Parar servidor:${reset}  Pressione Ctrl+C`);
    console.log('');

    if (opts.open) {
      openBrowser(opts.token ? `${localUrl}/?token=${encodeURIComponent(opts.token)}` : localUrl);
    }
  });

  const shutdown = () => {
    console.log('\n  Encerrando RedeTools...');
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 2000).unref();
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main();
