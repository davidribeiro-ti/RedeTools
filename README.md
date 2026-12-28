<div align="center">

<img src="docs/images/redetools-logo.svg" alt="RedeTools Logo" width="520" />

# RedeTools

**Maleta web minimalista de diagnóstico para analistas de Redes, VoIP, Servidores e Firewall/VPN**

[![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-Zero-2EA043?style=flat-square)](#arquitetura)
[![License](https://img.shields.io/badge/License-MIT-0EA5E9?style=flat-square)](#licença)

*Construída 100% com TypeScript e APIs nativas do Node.js — sem Express, sem React e sem dependências pesadas de runtime.*

</div>

---

![RedeTools — Preview da Interface](docs/images/redetools-preview.svg)

## Sumário

- [Visão Geral](#visão-geral)
- [Ferramentas Incluídas](#ferramentas-incluídas)
- [Início Rápido](#início-rápido)
- [Opções da CLI](#opções-da-cli)
- [Scripts de Desenvolvimento e Testes](#scripts-de-desenvolvimento-e-testes)
- [Arquitetura](#arquitetura)
- [Licença](#licença)

---

## Visão Geral

O **RedeTools** concentra em uma interface web local, rápida e autossuficiente os diagnósticos diários de operações **NOC, Redes, Telecom/VoIP e Infraestrutura**. Ele sobe diretamente pelo terminal, utiliza streaming em tempo real via **Server-Sent Events (SSE)** e implementa protocolos de rede nativamente sobre `node:net`, `node:dgram`, `node:dns`, `node:tls` e `node:crypto`.

---

## Ferramentas Incluídas

### 1. Redes & Roteamento

| Ferramenta | Capacidades |
| --- | --- |
| **Ping & TCP Ping (Tempo Real)** | Streaming SSE (ICMP ou handshake TCP `host:porta`), sparkline SVG ao vivo, perda, mín/méd/máx, jitter e cópia de evidência. |
| **MTR Integrado** | Combina Traceroute + Ping contínuo paralelo por salto via SSE, diferenciando rate-limit ICMP (CoPP) de perda real propagada. |
| **Traceroute** | Rastreamento salto a salto (`tracert`/`traceroute`) com atualização em tempo real. |
| **DNS & Propagação** | Consultas `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `PTR`, `CAA` e `NAPTR`, resolver customizado e comparativo entre 5 servidores DNS. |
| **SNMP Rápido (v1 / v2c)** | Encoder/decoder ASN.1 BER em UDP puro: `sysName`, `sysUpTime`, `sysDescr`, `ifTable` (Switches, OLTs, MikroTik) e `Get`/`Walk` customizados. |
| **ASN & Prefixos BGP** | Consulta RIPEstat + RDAP por ASN, IP público ou domínio, vizinhos BGP, blocos IPv4/IPv6 e gerador de `/ip firewall address-list` MikroTik. |
| **Scanner LAN & Portas TCP** | Descoberta `/23`–`/32` (ICMP + TCP + ARP + MAC OUI + DNS reverso) e port scan com banner grabbing e perfis prontos (Web, VoIP, Infra, AD, DBs). |
| **IPv4/VLSM & IPv6** | Sub-redes, wildcard ACL, planejador VLSM automático, compressão RFC 5952, `ip6.arpa` e divisor `/64`. |
| **WHOIS, MAC OUI & WoL** | WHOIS porta 43 com referral, lookup OUI com cache local (`data/oui-cache.json`) e envio de Magic Packet Wake-on-LAN. |

### 2. VoIP & Telecom

| Ferramenta | Capacidades |
| --- | --- |
| **SIP OPTIONS Ping (UDP / TCP)** | Envia pacote RFC 3261 `OPTIONS` real para PBX/SBC/operadora, mede RTT, status SIP, `User-Agent`, métodos `Allow` e dump completo. |
| **STUN & Tipo de NAT (RFC 5389)** | Cliente STUN UDP puro que identifica IP público, porta mapeada e classifica *Sem NAT*, *NAT Cone* ou *NAT Simétrico / CGNAT*. |
| **DNS VoIP (RFC 3263)** | Resolução automática de `NAPTR`, `_sip._udp`, `_sip._tcp`, `_sips._tcp` e IPs finais. |
| **Analisador SIP/SDP & Códigos** | Decodifica traces (`sngrep`/Wireshark/Asterisk) alertando IP privado em SDP/Contact, `rport` e DTMF RFC 2833 + referência `1xx–6xx`. |
| **Dialplan & PJSIP** | Testador de padrões Asterisk/Regex e gerador de `pjsip.conf` para ramais e troncos SIP. |
| **Banda VoIP & MOS** | Banda simétrica e PPS por codec (`G.711`, `G.729`, `G.722`, `Opus`, `GSM`, `iLBC`, `G.726`) + estimador MOS / R-Factor (E-Model). |

### 3. Servidores & Operação

- **HTTP/HTTPS & Certificado TLS:** Tempos DNS/TCP/TLS/TTFB/Total, cadeia de redirects, cabeçalhos e validade detalhada do certificado (SANs, dias restantes, cipher).
- **E-mail & Blacklist (RBL/DNSBL):** Auditoria `MX`, `SPF` (com contagem recursiva do limite de 10 lookups), `DMARC`, `DKIM`, handshake **SMTP STARTTLS** e checagem em 8 blacklists públicas.
- **Relógio NTP (UDP 123):** Mede `offset` (ms), delay, Stratum e RefID contra `a.st1.ntp.br`, `pool.ntp.org` ou NTP interno.
- **Monitor Watchdog (NOC):** Monitoramento multi-alvos (`TCP`, `HTTP/S`, `SIP UDP`, `ICMP`) com auto-refresh e histórico de uptime.
- **Diagnóstico Local, Diff & Runbook:** Interfaces/rotas/portas locais, diff LCS para configs (MikroTik, Cisco, Nginx, Asterisk, `.env`), simulador Cron/`chmod`/JWT, runbook dinâmico de comandos e inventário de ativos favoritos (`data/inventory.json`).

### 4. Firewall & VPN

- **Gerador WireGuard (X25519 real):** Chaves Curve25519 (`node:crypto`) + `PresharedKey` com arquivos prontos para Linux (`wg0.conf`), cliente e MikroTik RouterOS v7.
- **Gerador Multi-Vendor de Firewall:** Sintaxe simultânea para **MikroTik**, `iptables`, `nftables`, **UFW**, **Cisco IOS Extended ACL** e **FortiGate CLI**.
- **Simulador de ACL & Path MTU / MSS:** Avaliação *first-match wins* + *Implicit Deny All*, cálculo de overhead/MTU/MSS para WireGuard, IPsec, GRE, OpenVPN, L2TP e VXLAN e descoberta ao vivo de Path MTU.

---

## Início Rápido

Requer **Node.js 20+** (testado em Node.js 24).

```bash
# 1. Clone o repositório
git clone https://github.com/davidribeiro-ti/RedeTools.git
cd RedeTools

# 2. Instale as dependências de compilação TypeScript
npm install

# 3. Compile servidor e interface
npm run build

# 4. Inicie o servidor local
npm start -- --open
```

---

## Opções da CLI

| Flag | Variável de Ambiente | Padrão | Descrição |
| --- | --- | --- | --- |
| `-p, --port <num>` | `PORT` | `3777` | Porta HTTP do servidor web |
| `-H, --host <ip>` | `HOST` | `127.0.0.1` | Endereço de bind |
| `--lan` | — | — | Atalho para `--host 0.0.0.0` (acesso na rede local) |
| `-t, --token <chave>` | `REDETOOLS_TOKEN` | — | Protege a interface web e a API com autenticação por token |
| `-o, --open` | — | `false` | Abre automaticamente no navegador padrão |
| `-h, --help` | — | — | Exibe a ajuda completa |

> **Recomendação de segurança:** Ao expor na rede com `--lan`, utilize sempre `--token <chave-forte>` (ou `REDETOOLS_TOKEN`).

```bash
npm start -- --lan --port 3777 --token minha-chave-segura
```

---

## Scripts de Desenvolvimento e Testes

```bash
npm run typecheck   # Valida tipos TypeScript (servidor + frontend)
npm run build       # Compila servidor, frontend e copia assets
npm test            # Executa a suíte nativa (node:test)
npm run check       # Executa typecheck + build + test em sequência
npm run clean       # Remove o diretório dist/
```

---

## Arquitetura

```text
RedeTools/
├── docs/images/              # Logotipo e preview SVG
├── scripts/                  # Utilitários de build (clean e copy-assets)
├── src/
│   ├── cli.ts                # Entrada CLI (--port, --host, --lan, --token, --open)
│   ├── server/
│   │   ├── app.ts            # Servidor HTTP nativo, auth por token e SSE
│   │   ├── http-utils.ts     # Helpers HTTP e streaming
│   │   └── tools/            # Módulos de diagnóstico (network, routing, snmp, voip, servers, firewall)
│   ├── client/               # SPA em TypeScript puro (ES Modules, sem framework)
│   └── shared/types.ts       # Contratos compartilhados entre servidor e cliente
└── tests/redetools.test.mjs  # Testes automatizados (APIs, mocks UDP SIP/STUN/SNMP/NTP, WireGuard e auth)
```

---

## Licença

Distribuído sob a licença **MIT**.
