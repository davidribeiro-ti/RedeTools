<p align="center">
  <img src="docs/images/redetools-logo.svg" alt="RedeTools Logo" width="560" />
</p>

# RedeTools v1.0.0

Maleta web minimalista de diagnóstico e utilitários para o dia a dia de analistas de **Redes, VoIP, Servidores e Firewall/VPN**.

![RedeTools — Preview da Interface](docs/images/redetools-preview.svg)

Construída **exclusivamente com TypeScript e Node.js nativo** — **zero dependências de runtime** (sem Express, sem React, sem frameworks pesados) — inicializada diretamente pelo terminal e acessível no navegador.

---

## Ferramentas Incluídas

### 1. Redes em Geral
- **Ping & TCP Ping (Tempo Real)**: streaming SSE (ICMP ou handshake TCP `host:porta`) com sparkline SVG ao vivo, perda, mín/méd/máx, jitter e cópia de evidência.
- **MTR Integrado**: combina Traceroute + Ping contínuo paralelo por salto via SSE, diferenciando rate-limit ICMP (CoPP) de perda real propagada até o destino.
- **Traceroute**: rastreamento salto a salto (`tracert`/`traceroute`) com streaming em tempo real.
- **DNS & Propagação**: consulta `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `PTR`, `CAA` e `NAPTR`, resolver customizado e comparação lado a lado entre 5 servidores DNS.
- **SNMP Rápido (v1 / v2c em UDP puro)**: encoder/decoder ASN.1 BER nativo — puxa `sysName`, `sysUpTime`, `sysDescr`, `ifTable` (status `UP`/`DOWN`, velocidade, MAC e tráfego In/Out de Switches, OLTs e MikroTik) e executa `Get` / `Walk` em OIDs customizados.
- **ASN & Prefixos BGP (RIPEstat + RDAP)**: aceita ASN, IP público ou domínio; lista titular, país/RIR, contato abuse, vizinhos BGP e todos os blocos IPv4/IPv6 anunciados, com gerador de `/ip firewall address-list` para MikroTik.
- **Scanner de Rede Local (LAN)**: descobre hosts ativos (`/23`–`/32`) via ICMP + TCP fallback e cruza com tabela ARP, MAC, fabricante OUI (offline + API `macvendors.com` com cache local) e DNS reverso.
- **Scanner de Portas TCP & Banner Grabbing**: perfis prontos (Web, VoIP/Asterisk, Linux/Infra, Windows/AD, MikroTik/Switches, Bancos de Dados) e captura de banner.
- **IPv4 / CIDR & Planejador VLSM**: rede, broadcast, faixa útil, máscara decimal, wildcard ACL, binário/hex e alocação automática de sub-redes VLSM.
- **Calculadora IPv6**: expansão completa, compressão RFC 5952, classificação de escopo, DNS reverso (`ip6.arpa`) e divisor de sub-redes `/64`.
- **WHOIS / MAC OUI / Wake-on-LAN**: WHOIS porta 43 com referral automático, normalizador + lookup OUI (`api.macvendors.com` + cache `data/oui-cache.json`) e envio de Magic Packet WoL via UDP.

### 2. VoIP
- **SIP OPTIONS Ping (UDP / TCP)**: envia pacote real RFC 3261 `OPTIONS` para PBX/SBC/operadora, mede RTT, lê status SIP, `Server`/`User-Agent`, métodos `Allow` e dump completo.
- **STUN & Tipo de NAT (RFC 5389)**: cliente STUN UDP puro que identifica IP público, porta mapeada e classifica **Sem NAT**, **NAT Cone** ou **NAT Simétrico / CGNAT**.
- **DNS VoIP (RFC 3263)**: resolução automática de `NAPTR`, `_sip._udp`, `_sip._tcp`, `_sips._tcp` e IPs finais.
- **Analisador SIP/SDP & Códigos SIP**: decodifica traces (`sngrep`/Wireshark/Asterisk) com alertas automáticos de IP privado em SDP/Contact, `rport` e DTMF RFC 2833 + tabela pesquisável `1xx–6xx`.
- **Dialplan & PJSIP**: testador de padrões Asterisk (`_0[1-9][1-9]9XXXXXXXX`, strip/prepend) ou Regex + gerador de `pjsip.conf` para Ramal ou Tronco SIP.
- **Calculadora de Banda VoIP & MOS**: banda simétrica e PPS por codec (`G.711`, `G.729`, `G.722`, `Opus`, `GSM`, `iLBC`, `G.726`) + estimador MOS / R-Factor (E-Model).

### 3. Servidores
- **HTTP / HTTPS & Certificado SSL/TLS**: tempos DNS/TCP/TLS/TTFB/Total, cadeia de redirects, cabeçalhos, preview do corpo e validade detalhada do certificado TLS (dias restantes, SANs, emissor, protocolo e cipher).
- **E-mail & Blacklist (RBL/DNSBL)**: auditoria `MX`, `SPF` (contagem recursiva do limite de 10 lookups), `DMARC`, `DKIM`, handshake **SMTP STARTTLS** e verificação simultânea em 8 blacklists públicas.
- **Relógio NTP (UDP 123)**: mede desvio (`offset` em ms), delay, Stratum e RefID contra `a.st1.ntp.br`, `pool.ntp.org` ou NTP interno.
- **Monitor Watchdog (NOC)**: monitoramento multi-alvos (`TCP`, `HTTP/S`, `SIP UDP` e `ICMP`) com auto-refresh e histórico de uptime.
- **Diagnóstico Local**: interfaces locais, CPU/RAM, DNS do sistema, tabela ARP, tabela de rotas e portas abertas locais.
- **Diff de Configurações**: comparação linha a linha (LCS) para MikroTik, Cisco, Nginx, Asterisk e `.env` com exportação de diff unificado.
- **Cron / `chmod` / JWT**: simulador Crontab em português com próximas 6 execuções, calculadora `chmod`/`umask` e decodificador local de tokens JWT.
- **Comandos (Runbook Dinâmico)**: preencha IP, porta, interface e serviço e copie comandos prontos de `tcpdump`, `sngrep`, `asterisk pjsip`, `openssl`, `curl`, `ss`, `journalctl`, MikroTik e PowerShell.
- **Utilitários Rápidos**: gerador de senhas/SIP secrets, Base64/URL encode-decode, Unix Timestamp e conversor de banda.
- **Ativos Favoritos (Inventário)**: salvo em `data/inventory.json` com seletor rápido no topo para abrir qualquer ativo em 1 clique nas ferramentas.

### 4. Firewall & VPN
- **Gerador WireGuard (X25519 Real)**: gera pares de chaves Curve25519 reais (`node:crypto`) + `PresharedKey` e monta configs `.conf` prontas para **Servidor Linux (`wg0.conf`)**, **Cliente (`cliente.conf`)** e **MikroTik RouterOS v7**.
- **Gerador Multi-Vendor de Regras de Firewall**: gera simultaneamente sintaxe pronta para **MikroTik**, **`iptables`**, **`nftables`**, **UFW**, **Cisco IOS Extended ACL** e **FortiGate CLI**.
- **Simulador de ACL / Regras**: simula um pacote (`IP Origem → Destino`, protocolo e porta) em ordem *first-match wins* + *Implicit Deny All*.
- **MTU & Clamp TCP MSS para VPN**: calcula overhead, MTU efetivo e MSS TCP (IPv4/IPv6) para WireGuard, IPsec, GRE, OpenVPN, L2TP e VXLAN + comandos de Clamp MSS (MikroTik/Cisco/Linux).
- **Descoberta de MTU (Path MTU Discovery)**: busca binária ao vivo com flag Don't Fragment (`-f` / `-M do`).

---

## Como Rodar

Requer **Node.js 20+** (testado em Node.js 24).

```bash
# 1. Instalar devDependencies do compilador TypeScript
npm install

# 2. Compilar servidor e frontend TypeScript
npm run build

# 3. Iniciar no terminal
npm start
```

### Opções da CLI no Terminal

```bash
# Abrir automaticamente no navegador padrão
npm start -- --open

# Escolher outra porta
npm start -- --port 8080

# Expor para a rede local (LAN) com proteção por token
npm start -- --lan --port 3777 --token minha-chave-segura

# Ver ajuda completa
npm start -- --help
```

### Scripts de Desenvolvimento e Qualidade

```bash
npm run typecheck   # Verifica tipos TypeScript (servidor + frontend)
npm run build       # Compila servidor, frontend e versiona assets
npm test            # Roda a suíte de testes nativa (node:test)
npm run check       # Executa typecheck + build + test em sequência
npm run clean       # Limpa a pasta dist/
```

---

## Arquitetura

- `src/cli.ts`: ponto de entrada CLI (`--port`, `--host`, `--lan`, `--token`, `--open`, `--help`).
- `src/server/`: servidor HTTP nativo (`node:http`), autenticação opcional por token, streaming SSE e módulos de diagnóstico usando apenas a biblioteca padrão do Node (`net`, `dgram`, `dns`, `tls`, `crypto`, `os`, `child_process`).
- `src/client/`: SPA em TypeScript puro compilado para ES Modules com tema minimalista matte e navegação horizontal por menus suspensos.
- `src/shared/types.ts`: contratos TypeScript compartilhados entre backend e frontend.
- `tests/redetools.test.mjs`: suíte automatizada nativa (`node:test`) cobrindo APIs, mocks UDP (SIP, STUN, SNMPv2c BER, NTP), WireGuard X25519, proteção `--token` e integridade dos módulos JS.
