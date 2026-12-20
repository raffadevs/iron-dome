# Iron Dome

[![CI](https://github.com/raffadevs/iron-dome/actions/workflows/ci.yml/badge.svg)](https://github.com/raffadevs/iron-dome/actions/workflows/ci.yml)
![Java 17](https://img.shields.io/badge/Java-17-orange)
![Spring Boot 3](https://img.shields.io/badge/Spring%20Boot-3.3-6db33f)
![Vue 3](https://img.shields.io/badge/Vue-3-42b883)
![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)

**Uma camada de proteção que se coloca na frente de qualquer aplicação web, sem mexer no
código dela, e um harness que ataca a aplicação para provar que a proteção funciona.**

![Painel do Iron Dome](docs/painel.png)

## O que resolve

| Problema real | O que o escudo faz |
|---|---|
| Sistema legado com SQL injection e XSS que ninguém tem tempo de corrigir agora | Bloqueia os ataques na entrada, antes de chegarem à aplicação |
| Alguém faz engenharia reversa do frontend e escreve um robô que usa a sua API | A API só aceita requisições assinadas com uma chave que nasce no navegador e nunca trafega |
| Requisição capturada e reenviada (pedido duplicado, pagamento repetido) | Cada requisição tem carimbo de tempo e nonce; o reenvio é recusado |
| Força bruta e credential stuffing no login | Limite de taxa por IP e por rota, e banimento automático de quem insiste |
| Erro que mostra stack trace, versão do servidor e source maps | Respostas "limpas": sem pistas de tecnologia, sem código-fonte original |
| "Como provo que estamos protegidos?" | O harness ataca antes e depois do escudo e gera um relatório comparativo |

## Documentação

A pasta [`docs/`](docs/README.md) traz a arquitetura completa, organizada pelo **arc42**, com
diagramas no **C4 model** e descrição conforme a **ISO/IEC/IEEE 42010**:

| | |
|---|---|
| **Arquitetura** | [12 seções arc42](docs/README.md#arquitetura-arc42): contexto, containers, componentes, classes, 8 cenários de execução, implantação, conceitos transversais, qualidade, riscos |
| **Decisões** | [10 ADRs](docs/adr/README.md) com contexto, opções e consequências |
| **Normas** | [Conformidade](docs/normas/conformidade.md) com ISO/IEC 25010:2023, ISO/IEC 27001:2022, OWASP Top 10:2025, OWASP ASVS 5.0, NIST e RFCs |
| **Segurança** | [Modelo de ameaças](docs/normas/modelo-de-ameacas.md) com DFD, fronteiras de confiança, STRIDE e CWE |
| **Uso** | [Início rápido](docs/guias/inicio-rapido.md), [exemplos de uso](docs/guias/exemplos-de-uso.md), [referência da API e do protocolo](docs/guias/referencia-api.md), [operação](docs/guias/operacao.md) |
| **Extensão** | [Como criar regras, ataques e defesas](docs/guias/estendendo.md) |
| **Evolução** | [Potencial arquitetural](docs/evolucao/potencial-arquitetural.md): plano de controle, escala horizontal, sidecar, SPI de plugins |

## Arquitetura

```mermaid
flowchart LR
    N[Navegador<br/>Vue 3 + Web Crypto] -- "requisição assinada (HMAC)" --> E
    H[escudo-harness<br/>22 ataques] -. "ataca direto" .-> A
    H -. "ataca pelo escudo" .-> E

    subgraph E[escudo-proxy &middot; Spring Boot]
        direction TB
        F1[1. Cabeçalhos de segurança<br/>e limite de corpo] --> F2[2. Reputação de IP]
        F2 --> F3[3. Limite de taxa<br/>token bucket]
        F3 --> F4[4. WAF<br/>23 regras, anomaly scoring]
        F4 --> F5[5. Canal seguro<br/>ECDH + HKDF + HMAC]
        F5 --> P[Proxy reverso<br/>limpa a resposta]
        AU[(Auditoria encadeada<br/>por SHA-256)]
    end

    P --> A[Aplicação protegida<br/>qualquer linguagem]
```

O repositório tem quatro partes:

| Módulo | O que é |
|---|---|
| [`escudo-proxy`](escudo-proxy) | Proxy reverso em Spring Boot com a cadeia de proteção |
| [`escudo-harness`](escudo-harness) | Ferramenta de linha de comando, em Java puro e sem dependências, que dispara ataques controlados e gera relatório HTML e JSON |
| [`app-alvo`](app-alvo) | Aplicação vulnerável de propósito, usada como alvo no laboratório |
| [`frontend`](frontend) | Painel em Vue 3 com o canal seguro, build ofuscado e um laboratório de ataques no navegador |

## Como cada camada funciona

### 1. WAF com pontuação de anomalia

As regras (SQL injection, XSS, path traversal, command injection, SSRF, Log4Shell e
scanners conhecidos) não bloqueiam sozinhas: cada uma soma pontos, e a requisição só cai
quando a soma passa do limiar. É o modelo do OWASP Core Rule Set. Um `<img>` num
comentário não bloqueia ninguém; `<img src=x onerror=alert(1)>` bloqueia.

Antes das regras, um **normalizador** desfaz as técnicas de evasão:

| Evasão | Exemplo | Depois de normalizar |
|---|---|---|
| Codificação dupla | `%253Cscript%253E` | `<script>` |
| Entidades HTML | `&#x3c;script&#x3e;` | `<script>` |
| Escapes Unicode de JSON | `\u003cscript\u003e` | `<script>` |
| Comentários SQL | `UN/**/ION SEL/**/ECT` | `union select` |
| Caracteres de largura total | `＜ｓｃｒｉｐｔ＞` | `<script>` |
| Tab dentro do esquema | `jav&#x09;ascript:` | detectado |

Os testes trazem 37 payloads reais que precisam ser bloqueados e 17 textos legítimos (nomes
com apóstrofo, endereços, JSON, fórmulas de planilha) que **não** podem ser. Cada valor é
cortado em 16 KB antes dos regex, para o próprio WAF não virar alvo de ReDoS.

### 2. Canal seguro contra engenharia reversa da API

O problema clássico: a "chave de API" do frontend está no JavaScript, então quem abre o
bundle consegue copiá-la. Aqui não existe chave no código.

```mermaid
sequenceDiagram
    participant N as Navegador
    participant E as Escudo
    N->>N: gera par ECDH P-256 (privada não extraível)
    N->>E: chave pública
    E->>E: confere se o ponto está na curva
    E->>E: gera o próprio par ECDH
    E-->>N: chave pública do escudo + sal + id da sessão
    Note over N,E: os dois calculam o mesmo segredo,<br/>que nunca trafega, e derivam a chave HMAC com HKDF-SHA256
    N->>E: requisição + timestamp + nonce + HMAC(método, caminho, corpo...)
    E->>E: confere janela de tempo, assinatura (tempo constante) e nonce inédito
    E->>N: resposta da aplicação
```

O que isso impede:

- **Robô que copia a chamada:** sem a chave da sessão, a assinatura não confere.
- **Replay:** o nonce só vale uma vez e o carimbo de tempo expira em 30 s.
- **Adulteração:** o hash do corpo entra na assinatura; mudar `quantidade: 1` para `999` invalida tudo.
- **Sessão roubada:** a sessão fica amarrada ao User-Agent de quem fez o handshake.
- **Invalid curve attack:** chaves públicas fora da curva P-256 são recusadas antes do ECDH.

A compatibilidade entre Java e Web Crypto é verificada por um vetor de teste gerado no
backend e conferido no frontend (`tests/canalSeguro.test.ts`), e o HKDF é validado contra o
vetor oficial da RFC 5869.

### 3. Frontend difícil de ler

| Medida | Efeito |
|---|---|
| Sem source maps no build (e o escudo e o nginx recusam `.map`) | O código original, com nomes e comentários, não é entregue |
| Ofuscação no build (`plugins/ofuscacao.ts`) | Nomes em hexadecimal, strings em tabela RC4, fluxo achatado, código morto; para de funcionar se for formatado |
| Subresource Integrity (`plugins/sri.ts`) | O navegador recusa um script alterado no caminho |
| Referências nativas capturadas no carregamento | Um script injetado depois que troque `fetch` não intercepta o canal |
| Detecção de adulteração | Aviso quando funções nativas são substituídas, DevTools abertas, depurador ativo ou página dentro de iframe |
| CSP restritiva | Sem `eval`, sem script inline, sem iframe de terceiros |

> Ofuscação aumenta o custo de quem lê, mas não impede a leitura. A garantia de verdade é a
> do servidor: sem a assinatura do canal, a API não responde. Detalhes em [SECURITY.md](SECURITY.md).

### 4. Limite de taxa, reputação e auditoria

- **Token bucket** por IP, com baldes extras mais rígidos para `/login` e para o handshake.
- **Reputação:** cada evento soma pontos ao IP (bloqueio do WAF = 10, assinatura inválida = 5,
  limite excedido = 2). Passou de 30 em 10 minutos, o IP fica banido por 15 minutos.
- **Auditoria à prova de adulteração:** cada evento guarda o hash do anterior. Mudar ou
  apagar um registro quebra a cadeia, e `GET /__escudo/admin/auditoria/verificar` aponta o
  primeiro registro adulterado.
- **Respostas de bloqueio** em RFC 9457 (`problem+json`) com só um número de incidente: o atacante não fica
  sabendo qual regra o pegou, e o suporte encontra o evento pelo número.

## O harness

```
java -jar escudo-harness.jar \
  --alvo http://localhost:8081 --rotulo Direto \
  --alvo http://localhost:8080 --rotulo "Com escudo" \
  --token-admin "$ESCUDO_ADMIN_TOKEN" --saida relatorio
```

São 22 ataques em quatro categorias, classificados pelo **OWASP Top 10:2025**:

| Categoria | Ataques |
|---|---|
| Injeção (A05, A01, A03, A02) | SQL injection por UNION, tautologia, comentário inline e codificação dupla; XSS com script, handler de evento e largura total; path traversal; command injection; Log4Shell; scanner identificado |
| Exposição e engenharia reversa (A02, A10) | Source map exposto, stack trace no erro, cabeçalhos de versão, cabeçalhos de defesa ausentes |
| Abuso de API (A01, A04, A06, A07, A08) | API chamada sem o frontend, replay, corpo adulterado, cliente clonado com chave inventada, invalid curve, sessão usada por outro cliente |
| Força bruta (A07) | Dicionário de 30 senhas no login |

O critério é por **evidência**: um caso só é marcado como `VULNERÁVEL` quando a resposta
prova que o ataque funcionou (o hash da senha vazou, o script voltou sem escape, o pedido
foi duplicado). Não ser bloqueado não basta.

Com `--falhar-se-vulneravel`, o harness termina com código 2 se o último alvo tiver alguma
vulnerabilidade comprovada. É assim que ele roda no CI: **se uma mudança abrir uma brecha no
escudo, o build quebra.**

## Como rodar

### Com Docker

```bash
export ESCUDO_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up --build                       # painel em http://localhost:5173
docker compose --profile ataque run --rm harness  # relatório em ./relatorio/relatorio.html
```

### Sem Docker

Requisitos: JDK 17+, Maven 3.9+ e Node 22+.

```bash
mvn verify                                         # compila e roda todos os testes Java

java -jar app-alvo/target/app-alvo-1.0.0.jar &     # alvo em :8081
ESCUDO_ADMIN_TOKEN=troque-isto \
  java -jar escudo-proxy/target/escudo-proxy-1.0.0.jar &   # escudo em :8080

cd frontend && npm ci && npm run dev               # painel em :5173

java -jar escudo-harness/target/escudo-harness-1.0.0.jar \
  --alvo http://localhost:8081 --rotulo Direto \
  --alvo http://localhost:8080 --rotulo "Com escudo" \
  --token-admin troque-isto --saida relatorio
```

### Protegendo outra aplicação

Basta apontar o upstream. A aplicação protegida pode ser escrita em qualquer linguagem.

```bash
ESCUDO_UPSTREAM=http://minha-api:3000 java -jar escudo-proxy-1.0.0.jar
```

Para calibrar o WAF sem bloquear ninguém, comece com `escudo.waf.modo: MONITORAR`: os
ataques são só registrados na auditoria.

## Configuração

Tudo em [`application.yml`](escudo-proxy/src/main/resources/application.yml), no prefixo `escudo.*`:

| Propriedade | Padrão | Para quê |
|---|---|---|
| `upstream` | `http://localhost:8081` | Aplicação protegida |
| `waf.limiar` / `waf.modo` | `5` / `BLOQUEAR` | Sensibilidade do WAF; `MONITORAR` só registra |
| `limite.rotas` | `/login` 5/min, handshake 10/min | Limites extras por rota |
| `reputacao.limiar-banimento` | `30` pontos em `10m` | Quando banir um IP |
| `canal.rotas-protegidas` | `/api/**` | Rotas que exigem assinatura |
| `canal.janela-tempo` | `30s` | Diferença de relógio aceita |
| `admin.token` | vazio (painel desligado) | Token do painel administrativo |
| `confiar-x-forwarded-for` | `false` | Ligue só atrás de um balanceador confiável |

## Testes

| Onde | O que cobre |
|---|---|
| `escudo-proxy` (unitários) | WAF com payloads reais e falsos positivos, normalizador, HKDF com vetor da RFC 5869, ECDH e rejeição de ponto fora da curva, canal (replay, adulteração, janela de tempo, sessão), token bucket, reputação, cadeia de auditoria |
| `escudo-proxy` (integração) | Escudo inteiro na frente de uma aplicação falsa, com MockMvc |
| `escudo-harness` | Opções da linha de comando, nota, escape de HTML e JSON no relatório |
| `frontend` (Vitest) | Assinatura idêntica à do Java, chave não exportável, fluxo do handshake, detecção de adulteração, SRI |
| CI, job `ataque` | Os 22 ataques contra a app-alvo com e sem escudo |

## Estrutura

```
iron-dome/
├── escudo-proxy/      proxy reverso (waf, canal, limite, reputacao, auditoria, cabecalhos, proxy, admin)
├── escudo-harness/    harness de ataques (nucleo, suites, relatorio)
├── app-alvo/          aplicação vulnerável de propósito
├── frontend/          Vue 3 + plugins de build (ofuscação, SRI)
├── .github/workflows/ CI: testes, build e harness como portão de qualidade
├── docs/              arquitetura (arc42 + C4), ADRs, normas, guias e evolução
├── docker-compose.yml laboratório completo
└── SECURITY.md        uso responsável e limites do que o escudo promete
```

## Limitações conhecidas

- O estado (limites, sessões, reputação, auditoria) fica em memória: para mais de uma
  instância, o próximo passo é Redis e envio da auditoria a um SIEM.
- O WAF é baseado em regras; ataques muito específicos de uma aplicação ainda pedem regras próprias.
- Ofuscação e detecção de DevTools atrasam quem estuda o frontend, mas não o impedem.

---

Feito por [Rafael Martins](https://github.com/raffadevs). Uso responsável: veja [SECURITY.md](SECURITY.md).
